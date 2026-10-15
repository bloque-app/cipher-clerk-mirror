//! Off-VM convenience helpers for tests, prototyping, and host-side
//! tooling. Behind the `helpers` feature; not part of the kernel.
//!
//! - `MemLedger`: in-memory `LedgerState` impl backed by BTreeMaps.
//! - `MemOracle`: in-memory `Oracle` with a side-table of
//!   amount openings, plus the `commit(value)` ergonomic that builds
//!   an `Amount` and auto-records its opening in one call.
//!
//! These are not for production. They persist nothing and have no
//! concurrency or Merkle-root semantics — they're host-side scaffolding
//! for getting started quickly.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;

use crate::crypto::pedersen_h;

use crate::crypto::{Amount, AuthKey, Blinding};
use crate::error::EventResult;
use crate::ids::{AccountId, ExternalId, JournalId, TransferId};
use crate::state::{LedgerState, Oracle, PendingStatus, Reveal};
use crate::types::flags::{AccountFlags, Direction, Layer, TransferFlags};
use crate::types::{Account, Entry, Journal, Transfer};

/// One row in an account's transfer history. Sorted ascending by
/// `timestamp` since the kernel stamps strictly-monotonic timestamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryEntry {
    pub timestamp: u64,
    pub transfer_id: TransferId,
}

/// Cursor into an account's transfer history. Opaque to callers —
/// pass back the `next_cursor` from the previous [`TransferPage`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryCursor {
    pub timestamp: u64,
    pub transfer_id: TransferId,
}

/// One page of transfers from [`MemLedger::account_history`].
/// `next_cursor` is `Some` iff more pages remain.
#[derive(Clone, Debug)]
pub struct TransferPage {
    pub transfers: Vec<Transfer>,
    pub next_cursor: Option<HistoryCursor>,
}

/// In-memory `LedgerState` impl. Use for tests / prototyping; back
/// production with persistent storage and Merkle proofs.
///
/// The state-root is maintained incrementally through three sub-SMTs
/// (one per record kind) that update on every `put_*` call:
/// `root() == smt_node_hash(smt_node_hash(accounts_root,
/// transfers_root), journals_root)`. This avoids the previous
/// walk-and-rebuild cost of `root()` (O(N × leaf-bytes) per call,
/// which dominated at scale) for an O(log N) per-write update plus
/// O(1) lookup. Side indexes (`external_ids`, `voided`,
/// `pending_statuses`) are NOT in the root — they're auxiliary
/// state, not committed to.
#[derive(Default, Clone)]
pub struct MemLedger {
    pub accounts: BTreeMap<[u8; 16], Account>,
    pub transfers: BTreeMap<[u8; 16], Transfer>,
    pub external_ids: BTreeSet<[u8; 32]>,
    pub voided: BTreeSet<[u8; 16]>,
    pub journals: BTreeMap<[u8; 16], Journal>,
    pub pending_statuses: BTreeMap<[u8; 16], PendingStatus>,
    /// Secondary index: per-account list of touched transfers in
    /// timestamp-ascending order. Maintained by `put_transfer`.
    pub account_transfers: BTreeMap<[u8; 16], Vec<HistoryEntry>>,
    /// Per-record-kind SMTs. Updated incrementally on `put_*`; `root()`
    /// reads them. Keyed by 16-byte ids matching the kernel's
    /// `AccountId` / `TransferId` / `JournalId` shape.
    pub accounts_smt: crate::merkle::SparseMerkleTree,
    pub transfers_smt: crate::merkle::SparseMerkleTree,
    pub journals_smt: crate::merkle::SparseMerkleTree,
}

impl MemLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Bootstrap this ledger with a fresh journal. Returns the journal
    /// id for use in subsequent calls. The host is the only party that
    /// can do this — journal creation is off-kernel by design.
    pub fn bootstrap_journal(&mut self, registrar: AuthKey, code: u16) -> JournalId {
        let id = JournalId::random();
        let journal = Journal::new(id, registrar, code);
        self.journals_smt
            .insert(id.0, &journal_leaf_content(&journal));
        self.journals.insert(id.0, journal);
        id
    }

    /// Rebuild the per-kind sub-SMTs from the current `accounts`,
    /// `transfers`, and `journals` maps. Useful after bulk-loading
    /// records from external storage (e.g. CSV) where direct
    /// `BTreeMap::insert` was used instead of the SMT-aware `put_*`
    /// methods. After this call, `root()` reflects the loaded state.
    pub fn rebuild_smt_indexes(&mut self) {
        self.accounts_smt = crate::merkle::SparseMerkleTree::new();
        self.transfers_smt = crate::merkle::SparseMerkleTree::new();
        self.journals_smt = crate::merkle::SparseMerkleTree::new();
        for (id, a) in &self.accounts {
            self.accounts_smt.insert(*id, &account_leaf_content(a));
        }
        for (id, t) in &self.transfers {
            self.transfers_smt.insert(*id, &transfer_leaf_content(t));
        }
        for (id, j) in &self.journals {
            self.journals_smt.insert(*id, &journal_leaf_content(j));
        }
    }

    /// Pre-record the post-transfer net-balance opening for any account
    /// in `transfer` flagged `BALANCE_MUST_NOT_BE_NEGATIVE`, and for a
    /// post, the post-state Settled opening of the flagged accounts its
    /// pending touches. Call this before [`crate::apply_batch`] so the
    /// kernel's range check sees an honest opening when the post-state is
    /// non-negative; otherwise no opening is recorded and the kernel
    /// correctly rejects via `EventStatus::BalanceMustNotBeNegative`.
    ///
    /// Walks the per-account transfer history (the same secondary index
    /// `account_history` reads) to derive each side's running
    /// `(value, blinding)` opening, then applies the upcoming transfer's
    /// contribution to predict the new net.
    pub fn precompute_negativity_openings(&self, transfer: &Transfer, oracle: &mut MemOracle) {
        // Group entries by (account_id, layer_index). The kernel's
        // negativity check is per-(account, layer). A post adds its
        // pending's entries on Settled, the only layer a finalization
        // range-checks.
        let mut by_account_layer: BTreeMap<([u8; 16], usize), Vec<&Entry>> = BTreeMap::new();
        if transfer
            .flags
            .contains(TransferFlags::POST_PENDING_TRANSFER)
        {
            let pending = transfer.pending_id.and_then(|id| self.transfers.get(&id.0));
            for entry in pending.into_iter().flat_map(|p| &p.entries) {
                by_account_layer
                    .entry((entry.account_id.0, Layer::Settled.as_index()))
                    .or_default()
                    .push(entry);
            }
        }
        for entry in &transfer.entries {
            by_account_layer
                .entry((entry.account_id.0, entry.layer.as_index()))
                .or_default()
                .push(entry);
        }

        for ((acct_bytes, layer_idx), new_entries) in by_account_layer {
            let account = match self.accounts.get(&acct_bytes) {
                Some(a) => a,
                None => continue,
            };
            if !account
                .flags
                .contains(AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE)
            {
                continue;
            }

            // Walk history to derive current per-side openings.
            let mut dr_v: i128 = 0;
            let mut cr_v: i128 = 0;
            let mut dr_b: Scalar = Scalar::ZERO;
            let mut cr_b: Scalar = Scalar::ZERO;
            let mut bail = false;
            for he in self
                .account_transfers
                .get(&acct_bytes)
                .into_iter()
                .flatten()
            {
                let prior = match self.transfers.get(&he.transfer_id.0) {
                    Some(t) => t,
                    None => {
                        bail = true;
                        break;
                    }
                };
                for e in &prior.entries {
                    if e.account_id.0 != acct_bytes || e.layer.as_index() != layer_idx {
                        continue;
                    }
                    if let Some((v, b)) = oracle.openings.get(&e.amount.0).copied() {
                        let s = match Scalar::from_canonical_bytes(b.0).into_option() {
                            Some(s) => s,
                            None => {
                                bail = true;
                                break;
                            }
                        };
                        match e.direction {
                            Direction::Debit => {
                                dr_v += v as i128;
                                dr_b += s;
                            }
                            Direction::Credit => {
                                cr_v += v as i128;
                                cr_b += s;
                            }
                        }
                    } else {
                        bail = true;
                        break;
                    }
                }
                if bail {
                    break;
                }
            }
            if bail {
                continue;
            }

            // Account for kernel-internal auto-derived effects of any
            // POST_PENDING_TRANSFER / VOID_PENDING_TRANSFER touching
            // this account. Both kinds RELEASE the pending entries
            // (subtract from Pending layer); POST also adds them to
            // Settled.
            let settled_idx = Layer::Settled.as_index();
            let pending_idx = Layer::Pending.as_index();
            for t in self.transfers.values() {
                let is_post = t.flags.contains(TransferFlags::POST_PENDING_TRANSFER);
                let is_void = t.flags.contains(TransferFlags::VOID_PENDING_TRANSFER);
                if !is_post && !is_void {
                    continue;
                }
                let pending_id = match t.pending_id {
                    Some(p) => p,
                    None => continue,
                };
                let pending = match self.transfers.get(&pending_id.0) {
                    Some(p) => p,
                    None => continue,
                };
                for e in &pending.entries {
                    if e.account_id.0 != acct_bytes {
                        continue;
                    }
                    let (v, b) = match oracle.openings.get(&e.amount.0).copied() {
                        Some(o) => o,
                        None => {
                            bail = true;
                            break;
                        }
                    };
                    let s = match Scalar::from_canonical_bytes(b.0).into_option() {
                        Some(s) => s,
                        None => {
                            bail = true;
                            break;
                        }
                    };
                    // Release from Pending layer (post + void both do this).
                    if layer_idx == pending_idx && e.layer.as_index() == pending_idx {
                        match e.direction {
                            Direction::Debit => {
                                dr_v -= v as i128;
                                dr_b -= s;
                            }
                            Direction::Credit => {
                                cr_v -= v as i128;
                                cr_b -= s;
                            }
                        }
                    }
                    // Add to Settled (post only).
                    if is_post && layer_idx == settled_idx {
                        match e.direction {
                            Direction::Debit => {
                                dr_v += v as i128;
                                dr_b += s;
                            }
                            Direction::Credit => {
                                cr_v += v as i128;
                                cr_b += s;
                            }
                        }
                    }
                }
                if bail {
                    break;
                }
            }
            if bail {
                continue;
            }

            // Apply this transfer's contribution.
            for e in &new_entries {
                if let Some((v, b)) = oracle.openings.get(&e.amount.0).copied() {
                    let s = match Scalar::from_canonical_bytes(b.0).into_option() {
                        Some(s) => s,
                        None => {
                            bail = true;
                            break;
                        }
                    };
                    match e.direction {
                        Direction::Debit => {
                            dr_v += v as i128;
                            dr_b += s;
                        }
                        Direction::Credit => {
                            cr_v += v as i128;
                            cr_b += s;
                        }
                    }
                } else {
                    bail = true;
                    break;
                }
            }
            if bail {
                continue;
            }

            // Compute net (signed; reject if it would go negative —
            // the kernel will catch it anyway via the synthetic
            // mismatch reveal).
            let (net_v_signed, net_b) = match account.normal_balance {
                Direction::Debit => (dr_v - cr_v, dr_b - cr_b),
                Direction::Credit => (cr_v - dr_v, cr_b - dr_b),
            };
            if net_v_signed < 0 || net_v_signed > u64::MAX as i128 {
                continue;
            }
            let net_v = net_v_signed as u64;

            // Compute the net commitment as the kernel will: walk the
            // account's stored balance points + this transfer's entry
            // points, then subtract per normal_balance.
            let bp = &account.balances[layer_idx];
            let mut post_dr = bp.dr.to_point().unwrap_or(RistrettoPoint::identity());
            let mut post_cr = bp.cr.to_point().unwrap_or(RistrettoPoint::identity());
            for e in &new_entries {
                let p = match e.amount.to_point() {
                    Some(p) => p,
                    None => {
                        bail = true;
                        break;
                    }
                };
                match e.direction {
                    Direction::Debit => post_dr += p,
                    Direction::Credit => post_cr += p,
                }
            }
            if bail {
                continue;
            }
            let net_point = match account.normal_balance {
                Direction::Debit => post_dr - post_cr,
                Direction::Credit => post_cr - post_dr,
            };
            // Verify our derived (net_v, net_b) actually opens net_point.
            // If not (e.g. our naive history walk missed post/void
            // auto-derived effects), skip the insertion. The kernel then
            // sees no honest opening and rejects via
            // BalanceMustNotBeNegative, which is preferable to an
            // incorrect insertion that could collide with an entry's
            // real opening.
            let expected = &Scalar::from(net_v) * RISTRETTO_BASEPOINT_TABLE + net_b * pedersen_h();
            if expected != net_point {
                continue;
            }
            let net_commit = Amount::from_point(&net_point);
            oracle
                .openings
                .insert(net_commit.0, (net_v, Blinding(net_b.to_bytes())));
        }
    }

    /// Apply a batch of transfers, pre-computing the post-state net
    /// openings for any flagged accounts so the kernel's negativity
    /// check sees honest openings on the happy path.
    ///
    /// **Incremental precompute:** for non-LINKED batches, calls
    /// [`Self::precompute_negativity_openings`] on each transfer
    /// *immediately before* applying it. This makes the post/void
    /// auto-derived effects from transfer N visible to transfer
    /// N+1's precompute (the upfront-precompute approach missed this,
    /// causing a same-batch post-then-touch-flagged-account flow to
    /// spuriously fail the kernel's range check).
    ///
    /// For batches containing `LINKED` flags, falls back to the
    /// upfront-precompute + single `apply_batch` path, since
    /// chain-atomicity semantics require the whole chain to be
    /// staged together — interleaving precompute with per-event apply
    /// would break rollback.
    pub fn apply_batch_with_openings(
        &mut self,
        transfers: &[Transfer],
        oracle: &mut MemOracle,
        timestamp: u64,
    ) -> Vec<EventResult> {
        let any_linked = transfers
            .iter()
            .any(|t| t.flags.contains(crate::types::flags::TransferFlags::LINKED));
        if any_linked {
            for t in transfers {
                self.precompute_negativity_openings(t, oracle);
            }
            return crate::apply_batch(self, transfers, oracle, timestamp);
        }
        let mut out = Vec::with_capacity(transfers.len());
        let mut current_ts = timestamp;
        for t in transfers {
            self.precompute_negativity_openings(t, oracle);
            let r = crate::apply_batch(self, core::slice::from_ref(t), oracle, current_ts);
            out.extend(r);
            current_ts = current_ts.saturating_add(1);
        }
        out
    }

    /// Newest-first paginated transfer history for an account.
    ///
    /// Pass `cursor = None` for the first page, then feed back the
    /// returned `next_cursor` until it's `None`. If the account
    /// touched fewer than `limit` transfers, returns them all in one
    /// page with `next_cursor == None`.
    pub fn account_history(
        &self,
        account: &AccountId,
        cursor: Option<HistoryCursor>,
        limit: usize,
    ) -> TransferPage {
        if limit == 0 {
            return TransferPage {
                transfers: Vec::new(),
                next_cursor: None,
            };
        }
        let history: &[HistoryEntry] = self
            .account_transfers
            .get(&account.0)
            .map(|v| v.as_slice())
            .unwrap_or(&[]);

        // history is ascending; "newest-first" means iterate in reverse.
        // The cursor (if Some) is the oldest entry of the previous page;
        // the next page must contain entries strictly older than it.
        let end_exclusive = match cursor {
            None => history.len(),
            Some(c) => history.partition_point(|h| {
                (h.timestamp, h.transfer_id.0) < (c.timestamp, c.transfer_id.0)
            }),
        };

        let entries: Vec<&HistoryEntry> =
            history[..end_exclusive].iter().rev().take(limit).collect();

        let next_cursor = if end_exclusive > limit {
            entries.last().map(|e| HistoryCursor {
                timestamp: e.timestamp,
                transfer_id: e.transfer_id,
            })
        } else {
            None
        };

        let transfers: Vec<Transfer> = entries
            .iter()
            .filter_map(|e| self.transfers.get(&e.transfer_id.0).cloned())
            .collect();

        TransferPage {
            transfers,
            next_cursor,
        }
    }
}

// The SMT-leaf encoders live in `crate::state_root` (the ungated,
// no_std, canonical home next to `composite_state_root`). Re-use them
// here so MemLedger's incremental SMT and the alloc-free composite root
// share ONE definition rather than two byte-pinned copies that could
// drift. (D3 — de-duplicated 2026-06-04.)
use crate::state_root::{account_leaf_content, journal_leaf_content, transfer_leaf_content};

impl LedgerState for MemLedger {
    /// Composite root over the full kernel-checked state — see
    /// [`crate::state_root::composite_root_from_subroots`] for the
    /// shape. The record sub-roots come from the incrementally
    /// maintained `SparseMerkleTree`s (O(1)); the bookkeeping
    /// sub-roots are recomputed from the sets on each call (they're
    /// small, and MemLedger is the std-side reference, not the hot
    /// path).
    fn root(&self) -> [u8; 32] {
        use crate::merkle::{SMT_DEPTH, build_empty_chain, smt_leaf_hash};
        use crate::state_root::{
            composite_root_from_subroots, external_id_key, external_id_leaf_content,
            pending_leaf_content, sparse_root_sorted, voided_leaf_content,
        };
        let a = self.accounts_smt.root();
        let t = self.transfers_smt.root();
        let j = self.journals_smt.root();
        let empty_chain = build_empty_chain();
        let mut eid_leaves: Vec<([u8; 16], [u8; 32])> = self
            .external_ids
            .iter()
            .map(|eid| {
                (
                    external_id_key(eid),
                    smt_leaf_hash(&external_id_leaf_content(eid)),
                )
            })
            .collect();
        eid_leaves.sort_unstable_by(|x, y| x.0.cmp(&y.0));
        let voided_leaves: Vec<([u8; 16], [u8; 32])> = self
            .voided
            .iter()
            .map(|id| (*id, smt_leaf_hash(&voided_leaf_content(id))))
            .collect();
        let pending_leaves: Vec<([u8; 16], [u8; 32])> = self
            .pending_statuses
            .iter()
            .map(|(id, st)| (*id, smt_leaf_hash(&pending_leaf_content(id, st.code()))))
            .collect();
        let e = sparse_root_sorted(&eid_leaves, 0, SMT_DEPTH, &empty_chain);
        let v = sparse_root_sorted(&voided_leaves, 0, SMT_DEPTH, &empty_chain);
        let p = sparse_root_sorted(&pending_leaves, 0, SMT_DEPTH, &empty_chain);
        composite_root_from_subroots(&a, &t, &j, &e, &v, &p)
    }
    fn get_account(&self, id: &AccountId, _: &mut dyn Oracle) -> Option<Account> {
        self.accounts.get(&id.0).cloned()
    }
    fn put_account(&mut self, a: Account, _: &mut dyn Oracle) {
        self.accounts_smt.insert(a.id.0, &account_leaf_content(&a));
        self.accounts.insert(a.id.0, a);
    }
    fn get_transfer(&self, id: &TransferId, _: &mut dyn Oracle) -> Option<Transfer> {
        self.transfers.get(&id.0).cloned()
    }
    fn put_transfer(&mut self, t: Transfer, _: &mut dyn Oracle) {
        // Append history rows for each unique account touched.
        let mut seen = BTreeSet::new();
        for entry in &t.entries {
            if seen.insert(entry.account_id.0) {
                self.account_transfers
                    .entry(entry.account_id.0)
                    .or_default()
                    .push(HistoryEntry {
                        timestamp: t.timestamp,
                        transfer_id: t.id,
                    });
            }
        }
        self.transfers_smt
            .insert(t.id.0, &transfer_leaf_content(&t));
        self.transfers.insert(t.id.0, t);
    }
    fn external_id_seen(&self, eid: &ExternalId, _: &mut dyn Oracle) -> bool {
        self.external_ids.contains(&eid.0)
    }
    fn mark_external_id(&mut self, eid: &ExternalId, _: &mut dyn Oracle) {
        self.external_ids.insert(eid.0);
    }
    fn transfer_voided(&self, id: &TransferId, _: &mut dyn Oracle) -> bool {
        self.voided.contains(&id.0)
    }
    fn mark_transfer_voided(&mut self, id: &TransferId, _: &mut dyn Oracle) {
        self.voided.insert(id.0);
    }
    fn get_journal(&self, id: &JournalId, _: &mut dyn Oracle) -> Option<Journal> {
        self.journals.get(&id.0).cloned()
    }
    fn put_journal(&mut self, j: Journal, _: &mut dyn Oracle) {
        self.journals_smt.insert(j.id.0, &journal_leaf_content(&j));
        self.journals.insert(j.id.0, j);
    }
    fn pending_status(&self, id: &TransferId, _: &mut dyn Oracle) -> Option<PendingStatus> {
        self.pending_statuses.get(&id.0).copied()
    }
    fn mark_pending_status(&mut self, id: &TransferId, status: PendingStatus, _: &mut dyn Oracle) {
        self.pending_statuses.insert(id.0, status);
    }
}

/// In-memory `Oracle` impl. Tracks the (value, blinding) opening for
/// every `Amount` it commits to, so the kernel can later reveal them.
///
/// On `reveal_amount` for an unknown commitment, returns a synthetic
/// non-matching opening `(0, Blinding::ZERO)` by default, so the
/// kernel's `verify_reveal` fails and the negativity-check path
/// cleanly maps to `BalanceMustNotBeNegative`. Set `strict = true`
/// (or call [`Self::strict`]) to instead panic on missing openings —
/// useful for catching host bugs (e.g. forgotten precompute) that
/// would otherwise hide as a false negativity rejection.
#[derive(Default, Clone)]
pub struct MemOracle {
    pub openings: BTreeMap<[u8; 32], (u64, Blinding)>,
    /// When true, missing openings panic rather than returning a
    /// synthetic non-matching reveal.
    pub strict: bool,
}

impl MemOracle {
    pub fn new() -> Self {
        Self::default()
    }

    /// Build an `Amount` committing to `value` with a fresh blinding
    /// (drawn from `OsRng`) and record the opening so the kernel can
    /// reveal it later. The simplest way to construct amounts for
    /// transfers when you control both signing and verification.
    pub fn commit(&mut self, value: u64) -> Amount {
        let blinding = Blinding::random(&mut rand_core::OsRng);
        let amount = Amount::commit(value, &blinding);
        self.openings.insert(amount.0, (value, blinding));
        amount
    }

    /// `commit` with a caller-supplied blinding. Use when blindings
    /// must coordinate across multiple entries to satisfy the
    /// per-`(ledger, layer)` zero-sum invariant.
    pub fn commit_with_blinding(&mut self, value: u64, blinding: Blinding) -> Amount {
        let amount = Amount::commit(value, &blinding);
        self.openings.insert(amount.0, (value, blinding));
        amount
    }

    /// Manually record an opening for an `Amount` constructed elsewhere.
    pub fn record(&mut self, amount: Amount, value: u64, blinding: Blinding) {
        self.openings.insert(amount.0, (value, blinding));
    }

    /// Switch this oracle into strict mode: subsequent
    /// `reveal_amount` calls on unknown commitments panic instead of
    /// returning a synthetic non-matching opening.
    ///
    /// Useful in tests / debug builds — catches the "forgot to
    /// precompute openings" host bug that would otherwise surface as
    /// a confusing `BalanceMustNotBeNegative`. In production the
    /// non-strict mode is safer (kernel rejects cleanly).
    pub fn strict(mut self) -> Self {
        self.strict = true;
        self
    }
}

impl Oracle for MemOracle {
    fn reveal_amount(&mut self, a: &Amount) -> Reveal {
        if let Some((value, blinding)) = self.openings.get(&a.0).copied() {
            return Reveal { value, blinding };
        }
        if self.strict {
            panic!(
                "MemOracle (strict): no opening recorded for Amount {:02x?} — \
                 this is a host bug (forgot to precompute / record)",
                &a.0[..8],
            );
        }
        // Unknown amount: return a non-matching opening so the kernel's
        // verify_reveal step fails. Used by the negative-balance check
        // flow — when a flagged account would go negative, no valid u64
        // opening exists for the net commitment, and the kernel maps
        // the reveal failure to `EventStatus::BalanceMustNotBeNegative`.
        Reveal {
            value: 0,
            blinding: Blinding::ZERO,
        }
    }
    // merkle_path: uses the `Oracle` default (no kernel path needs Merkle
    // paths; for real proofs use `crate::merkle::SparseMerkleTree`).
    fn next_blinding(&mut self) -> Blinding {
        Blinding::random(&mut rand_core::OsRng)
    }
}
