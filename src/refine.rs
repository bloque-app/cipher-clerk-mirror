//! VOS-style refine-phase apply: pure compute against a read-only
//! snapshot, returning the proposed state delta + proof inputs.
//!
//! The parent agent's accumulate phase iterates the delta against
//! persistent storage. Refine itself doesn't mutate any state the
//! parent owns — the borrow checker enforces this because the
//! snapshot is passed as `&S: LedgerState` (immutable reference;
//! `put_*` methods take `&mut self`, so they're unreachable).
//!
//! See `docs/src/reference/vos-integration.md` for the full lifecycle.
//!
//! ## Usage shape
//!
//! ```rust,ignore
//! use cipher_clerk::refine::{apply_batch_refine, RefinedBatch};
//!
//! // Sub-actor receives:
//! let snapshot: &MemLedger = parent.snapshot_for_my_subactor();
//! let events: Vec<Transfer> = parent.batch_for_me();
//! let mut oracle: MemOracle = parent.witnesses_for_me();
//! let ts: u64 = parent.batch_seed_timestamp();
//!
//! let RefinedBatch { results, delta, root_before, root_after, .. } =
//!     apply_batch_refine(snapshot, &events, &mut oracle, ts);
//!
//! // Sub-actor returns (results, delta, root_before, root_after,
//! // optional zk proof) to parent.
//!
//! // Parent's accumulate phase:
//! delta.apply(&mut persistent_state, &mut persistent_oracle);
//! assert_eq!(persistent_state.root(), root_after);
//! ```

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use crate::error::EventResult;
use crate::ids::{AccountId, ExternalId, JournalId, TransferId};
use crate::state::{LedgerState, Oracle, PendingStatus};
use crate::types::{Account, Journal, Transfer};

/// Result of a refine-phase apply: the per-event statuses, the
/// proposed mutations, and root anchors.
///
/// `root_after` is `Some(_)` only when the refine helper could derive
/// it locally — today that means the snapshot's [`LedgerState`]
/// implementation is `Clone`, so the helper applies the delta to a
/// scratch copy and reads its root. For non-`Clone` snapshots
/// `root_after` is `None`; the parent's accumulate phase derives the
/// real post-state root after `delta.apply(&mut persistent_state)`.
#[derive(Clone, Debug)]
pub struct RefinedBatch {
    pub results: Vec<EventResult>,
    pub delta: StateDelta,
    pub root_before: [u8; 32],
    pub root_after: Option<[u8; 32]>,
}

/// A buffered set of mutations the parent's accumulate phase iterates
/// against persistent storage. Ordering follows insertion within
/// each kind (BTreeMap drain order is by key, deterministic across
/// runs).
#[derive(Clone, Debug, Default)]
pub struct StateDelta {
    pub accounts: BTreeMap<[u8; 16], Account>,
    pub transfers: BTreeMap<[u8; 16], Transfer>,
    pub external_ids: BTreeSet<[u8; 32]>,
    pub voided_transfers: BTreeSet<[u8; 16]>,
    pub journals: BTreeMap<[u8; 16], Journal>,
    pub pending_statuses: BTreeMap<[u8; 16], PendingStatus>,
}

impl StateDelta {
    pub fn new() -> Self {
        Self::default()
    }

    /// Iterate the delta against a mutable `LedgerState`. Idempotent
    /// in the sense that re-applying the same delta produces the
    /// same final state (the maps are by-id; later inserts overwrite
    /// the same id's slot).
    pub fn apply<L: LedgerState>(self, state: &mut L, oracle: &mut dyn Oracle) {
        for (_, a) in self.accounts {
            state.put_account(a, oracle);
        }
        for (_, t) in self.transfers {
            state.put_transfer(t, oracle);
        }
        for eid_bytes in self.external_ids {
            state.mark_external_id(&ExternalId(eid_bytes), oracle);
        }
        for tid_bytes in self.voided_transfers {
            state.mark_transfer_voided(&TransferId(tid_bytes), oracle);
        }
        for (_, j) in self.journals {
            state.put_journal(j, oracle);
        }
        for (tid_bytes, status) in self.pending_statuses {
            state.mark_pending_status(&TransferId(tid_bytes), status, oracle);
        }
    }

    /// Number of mutations across all kinds.
    pub fn len(&self) -> usize {
        self.accounts.len()
            + self.transfers.len()
            + self.external_ids.len()
            + self.voided_transfers.len()
            + self.journals.len()
            + self.pending_statuses.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Refine-phase staging adapter: wraps a read-only snapshot of an
/// existing `LedgerState`; reads check the local overlay first then
/// fall through to the snapshot; writes accumulate into the overlay.
/// Once `apply_batch` completes, `into_delta` extracts the overlay
/// as a `StateDelta`.
struct RefineStaging<'s, S: LedgerState + ?Sized> {
    snapshot: &'s S,
    delta: StateDelta,
}

impl<'s, S: LedgerState + ?Sized> RefineStaging<'s, S> {
    fn new(snapshot: &'s S) -> Self {
        Self { snapshot, delta: StateDelta::new() }
    }

    fn into_delta(self) -> StateDelta {
        self.delta
    }
}

impl<S: LedgerState + ?Sized> LedgerState for RefineStaging<'_, S> {
    fn root(&self) -> [u8; 32] {
        // Snapshot's root reflects only the underlying state — overlay
        // mutations aren't included. The kernel doesn't read the root
        // mid-apply; callers needing the post-apply root use
        // RefinedBatch.root_after which is computed from a temporary
        // post-application replay.
        self.snapshot.root()
    }
    fn get_account(&self, id: &AccountId, o: &mut dyn Oracle) -> Option<Account> {
        if let Some(a) = self.delta.accounts.get(&id.0) {
            return Some(a.clone());
        }
        self.snapshot.get_account(id, o)
    }
    fn put_account(&mut self, a: Account, _o: &mut dyn Oracle) {
        self.delta.accounts.insert(a.id.0, a);
    }
    fn get_transfer(&self, id: &TransferId, o: &mut dyn Oracle) -> Option<Transfer> {
        if let Some(t) = self.delta.transfers.get(&id.0) {
            return Some(t.clone());
        }
        self.snapshot.get_transfer(id, o)
    }
    fn put_transfer(&mut self, t: Transfer, _o: &mut dyn Oracle) {
        self.delta.transfers.insert(t.id.0, t);
    }
    fn external_id_seen(&self, eid: &ExternalId, o: &mut dyn Oracle) -> bool {
        self.delta.external_ids.contains(&eid.0) || self.snapshot.external_id_seen(eid, o)
    }
    fn mark_external_id(&mut self, eid: &ExternalId, _o: &mut dyn Oracle) {
        self.delta.external_ids.insert(eid.0);
    }
    fn transfer_voided(&self, id: &TransferId, o: &mut dyn Oracle) -> bool {
        self.delta.voided_transfers.contains(&id.0) || self.snapshot.transfer_voided(id, o)
    }
    fn mark_transfer_voided(&mut self, id: &TransferId, _o: &mut dyn Oracle) {
        self.delta.voided_transfers.insert(id.0);
    }
    fn get_journal(&self, id: &JournalId, o: &mut dyn Oracle) -> Option<Journal> {
        if let Some(j) = self.delta.journals.get(&id.0) {
            return Some(j.clone());
        }
        self.snapshot.get_journal(id, o)
    }
    fn put_journal(&mut self, j: Journal, _o: &mut dyn Oracle) {
        self.delta.journals.insert(j.id.0, j);
    }
    fn pending_status(&self, id: &TransferId, o: &mut dyn Oracle) -> Option<PendingStatus> {
        if let Some(s) = self.delta.pending_statuses.get(&id.0) {
            return Some(*s);
        }
        self.snapshot.pending_status(id, o)
    }
    fn mark_pending_status(
        &mut self,
        id: &TransferId,
        status: PendingStatus,
        _o: &mut dyn Oracle,
    ) {
        self.delta.pending_statuses.insert(id.0, status);
    }
}

/// Refine-phase apply_batch: runs the kernel against a read-only
/// snapshot, captures the proposed mutations as a `StateDelta`, and
/// returns the (root_before, root_after) anchor pair so any
/// subsequent zk proof binds to a specific snapshot.
///
/// `snapshot` is taken as `&S: LedgerState` (immutable borrow) — the
/// borrow checker prevents the kernel from mutating it. Writes are
/// captured in an internal staging overlay and surfaced as
/// `RefinedBatch.delta`.
///
/// `root_after` is computed by applying the delta to a temporary
/// in-memory copy of the relevant subset, then taking that copy's
/// root. For `MemLedger`-backed snapshots this is fast because the
/// SMT root is incremental; production backends backed by real
/// storage compute it however they implement `root()`.
pub fn apply_batch_refine<S: LedgerState, O: Oracle>(
    snapshot: &S,
    events: &[Transfer],
    oracle: &mut O,
    batch_seed_timestamp: u64,
) -> RefinedBatch {
    let root_before = snapshot.root();
    let mut staging = RefineStaging::new(snapshot);
    let results = crate::apply_batch(&mut staging, events, oracle, batch_seed_timestamp);
    let delta = staging.into_delta();
    // Generic `&S: LedgerState` doesn't give us a Clone bound, so we
    // can't apply the delta to a scratch copy and read its root here.
    // Surface this honestly: `None` means "the parent's accumulate
    // phase is responsible for deriving root_after." Callers with a
    // `Clone`-able snapshot use `apply_batch_refine_clone` instead,
    // which fills in the real post-state root.
    RefinedBatch {
        results,
        delta,
        root_before,
        root_after: None,
    }
}

/// Like [`apply_batch_refine`], but additionally clones the snapshot,
/// applies the resulting [`StateDelta`] to the clone, and returns
/// `root_after = Some(applied.root())`. Use when the snapshot type
/// implements `Clone` (e.g. [`crate::helpers::MemLedger`]) — saves
/// the parent from having to re-derive the root after `delta.apply`.
pub fn apply_batch_refine_clone<S, O>(
    snapshot: &S,
    events: &[Transfer],
    oracle: &mut O,
    batch_seed_timestamp: u64,
) -> RefinedBatch
where
    S: LedgerState + Clone,
    O: Oracle + Clone,
{
    let mut refined = apply_batch_refine(snapshot, events, oracle, batch_seed_timestamp);
    let mut applied = snapshot.clone();
    let mut accumulate_oracle = oracle.clone();
    refined
        .delta
        .clone()
        .apply(&mut applied, &mut accumulate_oracle);
    refined.root_after = Some(applied.root());
    refined
}

#[cfg(all(test, feature = "helpers"))]
mod tests {
    use super::*;
    use crate::helpers::{MemLedger, MemOracle};
    use crate::prelude::*;

    #[test]
    fn refine_then_accumulate_matches_direct_apply() {
        // Direct apply: build a MemLedger and apply_batch against it.
        let mut direct_ledger = MemLedger::new();
        let mut direct_oracle = MemOracle::new();
        let registrar = Keypair::generate();
        let journal = direct_ledger.bootstrap_journal(registrar.public, 1);

        let alice_kp = Keypair::generate();
        let bob_kp = Keypair::generate();
        let alice = Account::open(
            AccountKind::Asset,
            journal,
            alice_kp.public,
            Iso4217::USD,
            BankCode::Vault,
        );
        let bob = Account::open(
            AccountKind::Liability,
            journal,
            bob_kp.public,
            Iso4217::USD,
            BankCode::Checking,
        );
        let creates = crate::apply_account_creations(
            &mut direct_ledger,
            &[
                CreateAccount::signed(alice.clone(), &registrar.secret),
                CreateAccount::signed(bob.clone(), &registrar.secret),
            ],
            &mut direct_oracle,
            500_000,
        );
        for r in &creates {
            assert_eq!(r.status, EventStatus::Created);
        }

        let amt = direct_oracle.commit(100);
        let t = Transfer::builder(journal)
            .debit(&alice, Layer::Settled, amt)
            .credit(&bob, Layer::Settled, amt)
            .signed_with(&[(&alice, &alice_kp.secret)]);

        let mut direct_clone = direct_ledger.clone();
        let mut direct_oracle_clone = direct_oracle.clone();
        let direct_results = crate::apply_batch(
            &mut direct_clone,
            &[t.clone()],
            &mut direct_oracle_clone,
            600_000,
        );
        assert_eq!(direct_results[0].status, EventStatus::Created);

        // Refine + replay: the refine helper produces a delta the
        // parent re-applies. Final state should match direct apply.
        let mut refine_oracle = direct_oracle.clone();
        let refined = apply_batch_refine(
            &direct_ledger,
            &[t.clone()],
            &mut refine_oracle,
            600_000,
        );
        assert_eq!(refined.results[0].status, EventStatus::Created);
        assert!(!refined.delta.is_empty());
        assert!(
            refined.root_after.is_none(),
            "non-Clone variant returns None; parent re-derives"
        );

        let mut accumulated = direct_ledger.clone();
        let mut accumulate_oracle = direct_oracle.clone();
        refined.delta.apply(&mut accumulated, &mut accumulate_oracle);
        // The Merkle root after accumulate must match direct apply.
        // (Note: direct_oracle and accumulate_oracle have the same
        // pre-state; the entry-amount opening was recorded in both.)
        assert_eq!(accumulated.root(), direct_clone.root());

        // Same scenario via the Clone-aware variant: root_after is
        // populated and equals the direct-apply root.
        let mut refine_oracle2 = direct_oracle.clone();
        let refined_clone =
            apply_batch_refine_clone(&direct_ledger, &[t], &mut refine_oracle2, 600_000);
        assert_eq!(refined_clone.root_after, Some(direct_clone.root()));
    }

    #[test]
    fn refine_does_not_mutate_snapshot() {
        // The snapshot is `&MemLedger` (immutable). Even if the
        // refine helper runs apply_batch, the original ledger's root
        // is unchanged afterward.
        let mut snapshot = MemLedger::new();
        let mut oracle = MemOracle::new();
        let registrar = Keypair::generate();
        let _journal = snapshot.bootstrap_journal(registrar.public, 1);
        let root_before = snapshot.root();
        let _refined = apply_batch_refine(&snapshot, &[], &mut oracle, 700_000);
        let root_after_snapshot = snapshot.root();
        assert_eq!(root_before, root_after_snapshot,
            "snapshot must not be mutated by refine");
    }

    #[test]
    fn empty_batch_produces_empty_delta() {
        let snapshot = MemLedger::new();
        let mut oracle = MemOracle::new();
        let refined = apply_batch_refine(&snapshot, &[], &mut oracle, 500_000);
        assert!(refined.delta.is_empty());
        assert_eq!(refined.results.len(), 0);
        assert!(refined.root_after.is_none());
    }

    #[test]
    fn empty_batch_clone_variant_yields_root_after() {
        let snapshot = MemLedger::new();
        let mut oracle = MemOracle::new();
        let refined = apply_batch_refine_clone(&snapshot, &[], &mut oracle, 500_000);
        // Empty delta → root_after equals root_before.
        assert_eq!(refined.root_after, Some(refined.root_before));
    }
}
