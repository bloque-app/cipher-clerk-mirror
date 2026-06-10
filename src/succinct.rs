//! Succinct state-transition witness.
//!
//! [`crate::snapshot::TransitionWitness`] carries the issuer's ENTIRE
//! `VecLedger` and re-hashes it twice (`root()` before + after) — cost
//! `O(ledger)`, the blocker for anything past a pilot ledger. A
//! [`SuccinctTransitionWitness`] instead carries only the **touched
//! leaves** (the accounts/transfers/journal the batch reads or writes)
//! plus a [`BatchProof`](crate::merkle::BatchProof) per sub-SMT — a
//! sparse Merkle multiproof against `root_before`. Verification:
//!
//! 1. reconstruct the composite root from the touched leaves + the
//!    proofs' frontiers and assert it equals `root_before` (so the leaves
//!    really were in the committed ledger — balances aren't free inputs);
//! 2. re-run the SAME kernel (`apply_batch_refine`) against a
//!    [`SparseLedger`] view, asserting every event applied cleanly;
//! 3. apply the resulting delta and recompute the composite root from the
//!    UPDATED leaves (reusing the same frontiers, since untouched branches
//!    don't change) and assert it equals `root_after`.
//!
//! Cost is `O(touched · log N)` — independent of ledger size. The public
//! interface (the voucher's `public_bytes` / io-hash binding) is
//! unchanged; this only replaces the witness and the verify internals.
//!
//! The composite root commits all SIX state components — accounts,
//! transfers, journal, plus the bookkeeping sets the kernel enforces
//! (`external_ids` / `voided_transfers` / `pending_statuses`, see
//! [`crate::state_root`]) — so idempotency, double-void, and
//! pending-lifecycle checks bind to `root_before` exactly like balances:
//! the witness proves each touched bookkeeping slot's pre-batch state
//! (inclusion or non-inclusion) and any read of an unproven slot panics.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::error::EventStatus;
use crate::ids::{AccountId, ExternalId, JournalId, TransferId};
use crate::merkle::{smt_leaf_hash, BatchProof, SparseMerkleTree, SMT_EMPTY_LEAF};
use crate::refine::apply_batch_refine;
use crate::snapshot::{OpeningsOracle, VecLedger};
use crate::state::{LedgerState, Oracle, PendingStatus};
use crate::state_root::{
    account_leaf_content, composite_root_from_subroots, external_id_key,
    external_id_leaf_content, journal_leaf_content, pending_leaf_content, transfer_leaf_content,
    voided_leaf_content,
};
use crate::types::{Account, Journal, Transfer};

/// Leaf hash of an optional account leaf: the tagged content hash for a
/// present leaf, or the empty sentinel for a proven-absent one.
fn account_leaf(a: &Option<Account>) -> [u8; 32] {
    a.as_ref()
        .map(|a| smt_leaf_hash(&account_leaf_content(a)))
        .unwrap_or(SMT_EMPTY_LEAF)
}
fn transfer_leaf(t: &Option<Transfer>) -> [u8; 32] {
    t.as_ref()
        .map(|t| smt_leaf_hash(&transfer_leaf_content(t)))
        .unwrap_or(SMT_EMPTY_LEAF)
}
fn journal_leaf(j: &Option<Journal>) -> [u8; 32] {
    j.as_ref()
        .map(|j| smt_leaf_hash(&journal_leaf_content(j)))
        .unwrap_or(SMT_EMPTY_LEAF)
}
/// Leaf hash of an external-id slot: `Some(eid)` = the full 32-byte id
/// occupying the slot, `None` = proven-absent.
fn external_id_leaf(e: &Option<[u8; 32]>) -> [u8; 32] {
    e.as_ref()
        .map(|eid| smt_leaf_hash(&external_id_leaf_content(eid)))
        .unwrap_or(SMT_EMPTY_LEAF)
}
/// Leaf hash of a voided-transfer slot keyed by `id`: `true` = voided
/// (presence marker), `false` = proven-absent.
fn voided_leaf(id: &[u8; 16], voided: bool) -> [u8; 32] {
    if voided {
        smt_leaf_hash(&voided_leaf_content(id))
    } else {
        SMT_EMPTY_LEAF
    }
}
/// Leaf hash of a pending-lifecycle slot keyed by `id`.
fn pending_leaf(id: &[u8; 16], status: &Option<PendingStatus>) -> [u8; 32] {
    status
        .map(|s| smt_leaf_hash(&pending_leaf_content(id, s.code())))
        .unwrap_or(SMT_EMPTY_LEAF)
}

/// A [`LedgerState`] backed only by the witness's proven touched leaves.
///
/// Reads answer from the proven set; a read of any id NOT in the witness
/// **panics** — that is the soundness backstop: the prover cannot omit an
/// account (e.g. to dodge its overdraft check) without the kernel hitting
/// an unproven read. `root()` recomputes the composite SMT root from the
/// current leaves via the three [`BatchProof`]s; mutating `put_*` then
/// recomputing yields `root_after`.
#[derive(Clone)]
pub struct SparseLedger {
    accounts_proof: BatchProof,
    transfers_proof: BatchProof,
    journals_proof: BatchProof,
    external_ids_proof: BatchProof,
    voided_proof: BatchProof,
    pending_proof: BatchProof,
    /// Proven account leaves: `Some` = present (inclusion), `None` =
    /// proven-absent (non-inclusion, e.g. a to-be-created id). A key not
    /// present here is unproven → reads panic.
    accounts: BTreeMap<[u8; 16], Option<Account>>,
    transfers: BTreeMap<[u8; 16], Option<Transfer>>,
    journals: BTreeMap<[u8; 16], Option<Journal>>,
    /// Proven bookkeeping slots, same semantics: map-entry presence =
    /// proven, value = the slot's content. External ids are keyed by
    /// [`external_id_key`] and carry the full 32-byte id when present.
    external_ids: BTreeMap<[u8; 16], Option<[u8; 32]>>,
    voided: BTreeMap<[u8; 16], bool>,
    pending: BTreeMap<[u8; 16], Option<PendingStatus>>,
}

impl SparseLedger {
    /// Composite root from the current leaves, mirroring
    /// [`crate::state_root::composite_state_root`] — see
    /// [`composite_root_from_subroots`] for the committed shape.
    fn composite_root(&self) -> [u8; 32] {
        let accts: Vec<([u8; 16], [u8; 32])> = self
            .accounts
            .iter()
            .map(|(k, v)| (*k, account_leaf(v)))
            .collect();
        let xfers: Vec<([u8; 16], [u8; 32])> = self
            .transfers
            .iter()
            .map(|(k, v)| (*k, transfer_leaf(v)))
            .collect();
        let jrnls: Vec<([u8; 16], [u8; 32])> = self
            .journals
            .iter()
            .map(|(k, v)| (*k, journal_leaf(v)))
            .collect();
        let eids: Vec<([u8; 16], [u8; 32])> = self
            .external_ids
            .iter()
            .map(|(k, v)| (*k, external_id_leaf(v)))
            .collect();
        let voids: Vec<([u8; 16], [u8; 32])> = self
            .voided
            .iter()
            .map(|(k, v)| (*k, voided_leaf(k, *v)))
            .collect();
        let pends: Vec<([u8; 16], [u8; 32])> = self
            .pending
            .iter()
            .map(|(k, v)| (*k, pending_leaf(k, v)))
            .collect();
        let ar = self.accounts_proof.root(&accts);
        let tr = self.transfers_proof.root(&xfers);
        let jr = self.journals_proof.root(&jrnls);
        let er = self.external_ids_proof.root(&eids);
        let vr = self.voided_proof.root(&voids);
        let pr = self.pending_proof.root(&pends);
        composite_root_from_subroots(&ar, &tr, &jr, &er, &vr, &pr)
    }
}

impl LedgerState for SparseLedger {
    fn root(&self) -> [u8; 32] {
        self.composite_root()
    }

    fn get_account(&self, id: &AccountId, _o: &mut dyn Oracle) -> Option<Account> {
        match self.accounts.get(&id.0) {
            Some(opt) => opt.clone(),
            None => panic!("SparseLedger: unproven account read (incomplete witness)"),
        }
    }
    fn put_account(&mut self, a: Account, _o: &mut dyn Oracle) {
        assert!(
            self.accounts.contains_key(&a.id.0),
            "SparseLedger: put_account on an unproven key"
        );
        self.accounts.insert(a.id.0, Some(a));
    }

    fn get_transfer(&self, id: &TransferId, _o: &mut dyn Oracle) -> Option<Transfer> {
        match self.transfers.get(&id.0) {
            Some(opt) => opt.clone(),
            None => panic!("SparseLedger: unproven transfer read (incomplete witness)"),
        }
    }
    fn put_transfer(&mut self, t: Transfer, _o: &mut dyn Oracle) {
        assert!(
            self.transfers.contains_key(&t.id.0),
            "SparseLedger: put_transfer on an unproven key"
        );
        self.transfers.insert(t.id.0, Some(t));
    }

    fn external_id_seen(&self, eid: &ExternalId, _o: &mut dyn Oracle) -> bool {
        let key = external_id_key(&eid.0);
        match self.external_ids.get(&key) {
            None => panic!("SparseLedger: unproven external-id read (incomplete witness)"),
            Some(None) => false,
            Some(Some(stored)) if stored == &eid.0 => true,
            // A different id occupying this slot can only come from a
            // 2^64-hard key collision (or a corrupt witness): reject
            // rather than mis-answer for either id.
            Some(Some(_)) => panic!("SparseLedger: external-id key collision"),
        }
    }
    fn mark_external_id(&mut self, eid: &ExternalId, _o: &mut dyn Oracle) {
        let key = external_id_key(&eid.0);
        match self.external_ids.get(&key) {
            None => panic!("SparseLedger: mark_external_id on an unproven slot"),
            Some(Some(stored)) if stored != &eid.0 => {
                panic!("SparseLedger: external-id key collision")
            }
            _ => {}
        }
        self.external_ids.insert(key, Some(eid.0));
    }

    fn transfer_voided(&self, id: &TransferId, _o: &mut dyn Oracle) -> bool {
        match self.voided.get(&id.0) {
            Some(v) => *v,
            None => panic!("SparseLedger: unproven voided-transfer read (incomplete witness)"),
        }
    }
    fn mark_transfer_voided(&mut self, id: &TransferId, _o: &mut dyn Oracle) {
        assert!(
            self.voided.contains_key(&id.0),
            "SparseLedger: mark_transfer_voided on an unproven slot"
        );
        self.voided.insert(id.0, true);
    }

    fn get_journal(&self, id: &JournalId, _o: &mut dyn Oracle) -> Option<Journal> {
        match self.journals.get(&id.0) {
            Some(opt) => opt.clone(),
            None => panic!("SparseLedger: unproven journal read (incomplete witness)"),
        }
    }
    fn put_journal(&mut self, j: Journal, _o: &mut dyn Oracle) {
        assert!(
            self.journals.contains_key(&j.id.0),
            "SparseLedger: put_journal on an unproven key"
        );
        self.journals.insert(j.id.0, Some(j));
    }

    fn pending_status(&self, id: &TransferId, _o: &mut dyn Oracle) -> Option<PendingStatus> {
        match self.pending.get(&id.0) {
            Some(opt) => *opt,
            None => panic!("SparseLedger: unproven pending-status read (incomplete witness)"),
        }
    }
    fn mark_pending_status(&mut self, id: &TransferId, status: PendingStatus, _o: &mut dyn Oracle) {
        assert!(
            self.pending.contains_key(&id.0),
            "SparseLedger: mark_pending_status on an unproven slot"
        );
        self.pending.insert(id.0, Some(status));
    }
}

/// A succinct witness for one `apply_batch` transition. Replaces
/// [`crate::snapshot::TransitionWitness`]'s full `VecLedger` snapshot with
/// per-sub-SMT [`BatchProof`]s plus the touched leaf contents. rkyv-archivable
/// so it crosses the zkVM witness ABI (the guest decodes it from `__VOS_WITNESS`).
#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Clone)]
pub struct SuccinctTransitionWitness {
    accounts_proof: BatchProof,
    transfers_proof: BatchProof,
    journals_proof: BatchProof,
    external_ids_proof: BatchProof,
    voided_proof: BatchProof,
    pending_proof: BatchProof,
    /// Present (included) account/transfer/journal contents.
    present_accounts: Vec<Account>,
    present_transfers: Vec<Transfer>,
    present_journals: Vec<Journal>,
    /// Touched keys proven ABSENT (non-inclusion) — e.g. a new transfer id.
    absent_accounts: Vec<[u8; 16]>,
    absent_transfers: Vec<[u8; 16]>,
    absent_journals: Vec<[u8; 16]>,
    /// Touched bookkeeping slots, proven against `root_before` like the
    /// record leaves. Present external ids carry the full 32-byte id
    /// (their SMT key is its [`external_id_key`] hash); absent slots
    /// carry just the key.
    present_external_ids: Vec<[u8; 32]>,
    absent_external_ids: Vec<[u8; 16]>,
    present_voided: Vec<[u8; 16]>,
    absent_voided: Vec<[u8; 16]>,
    present_pending: Vec<([u8; 16], PendingStatus)>,
    absent_pending: Vec<[u8; 16]>,
    /// Openings, batch, anchor — same as the full-snapshot witness.
    pub oracle: OpeningsOracle,
    pub events: Vec<Transfer>,
    pub batch_seed_timestamp: u64,
}

impl SuccinctTransitionWitness {
    fn to_sparse_ledger(&self) -> SparseLedger {
        let mut accounts: BTreeMap<[u8; 16], Option<Account>> = BTreeMap::new();
        for k in &self.absent_accounts {
            accounts.insert(*k, None);
        }
        for a in &self.present_accounts {
            accounts.insert(a.id.0, Some(a.clone()));
        }
        let mut transfers: BTreeMap<[u8; 16], Option<Transfer>> = BTreeMap::new();
        for k in &self.absent_transfers {
            transfers.insert(*k, None);
        }
        for t in &self.present_transfers {
            transfers.insert(t.id.0, Some(t.clone()));
        }
        let mut journals: BTreeMap<[u8; 16], Option<Journal>> = BTreeMap::new();
        for k in &self.absent_journals {
            journals.insert(*k, None);
        }
        for j in &self.present_journals {
            journals.insert(j.id.0, Some(j.clone()));
        }
        let mut external_ids: BTreeMap<[u8; 16], Option<[u8; 32]>> = BTreeMap::new();
        for k in &self.absent_external_ids {
            external_ids.insert(*k, None);
        }
        for eid in &self.present_external_ids {
            external_ids.insert(external_id_key(eid), Some(*eid));
        }
        let mut voided: BTreeMap<[u8; 16], bool> = BTreeMap::new();
        for k in &self.absent_voided {
            voided.insert(*k, false);
        }
        for k in &self.present_voided {
            voided.insert(*k, true);
        }
        let mut pending: BTreeMap<[u8; 16], Option<PendingStatus>> = BTreeMap::new();
        for k in &self.absent_pending {
            pending.insert(*k, None);
        }
        for (k, st) in &self.present_pending {
            pending.insert(*k, Some(*st));
        }
        SparseLedger {
            accounts_proof: self.accounts_proof.clone(),
            transfers_proof: self.transfers_proof.clone(),
            journals_proof: self.journals_proof.clone(),
            external_ids_proof: self.external_ids_proof.clone(),
            voided_proof: self.voided_proof.clone(),
            pending_proof: self.pending_proof.clone(),
            accounts,
            transfers,
            journals,
            external_ids,
            voided,
            pending,
        }
    }

    /// Prove this batch honestly takes `root_before` → `root_after`,
    /// reading balances from the proven leaves (not free inputs). Panics
    /// on any violation — inside a zkVM that is "the proof won't verify".
    /// Mirrors [`crate::snapshot::TransitionWitness::verify_transition`].
    pub fn verify_transition(&self, root_before: [u8; 32], root_after: [u8; 32]) {
        let sparse = self.to_sparse_ledger();

        // 1. The proven leaves reconstruct the committed pre-state.
        assert_eq!(
            sparse.root(),
            root_before,
            "succinct witness: reconstructed root != root_before"
        );

        // 2. Re-execute the batch via the real kernel; every event must
        //    apply cleanly (a rejected debit leaves state unchanged but
        //    still carries entries).
        let mut probe_oracle = self.oracle.clone();
        let refined = apply_batch_refine(
            &sparse,
            &self.events,
            &mut probe_oracle,
            self.batch_seed_timestamp,
        );
        for r in &refined.results {
            assert!(
                r.status == EventStatus::Created,
                "batch event did not apply cleanly (status != Created)"
            );
        }

        // 3. Apply the delta to the proven leaves and recompute the root.
        let mut applied = sparse.clone();
        let mut accumulate_oracle = self.oracle.clone();
        refined.delta.apply(&mut applied, &mut accumulate_oracle);
        assert_eq!(
            applied.root(),
            root_after,
            "succinct witness: post-apply root != root_after"
        );
    }

    /// True iff some applied transfer in `events` has a **debit** entry
    /// whose commitment equals `amount` — the tie a voucher verifier uses
    /// to bind its `amount_commit` to the proven debit. (Mirror of
    /// `TransitionWitness::has_debit_commit`.)
    pub fn has_debit_commit(&self, amount: &crate::crypto::Amount) -> bool {
        use crate::types::Direction;
        self.events.iter().any(|t| {
            t.entries
                .iter()
                .any(|e| e.direction == Direction::Debit && &e.amount == amount)
        })
    }

    /// Build a succinct witness from a full `VecLedger` snapshot (the
    /// producer side — has the whole ledger). Discovers every touched key
    /// by recording the kernel's reads + the batch's writes, then extracts
    /// a [`BatchProof`] per sub-SMT plus the touched contents.
    pub fn from_full(
        snapshot: &VecLedger,
        events: &[Transfer],
        oracle: &OpeningsOracle,
        batch_seed_timestamp: u64,
    ) -> Self {
        // Discover touched keys: record reads through a recording adapter,
        // union with the writes the batch produces.
        let rec = RecordingLedger::new(snapshot);
        let mut probe_oracle = oracle.clone();
        let refined = apply_batch_refine(&rec, events, &mut probe_oracle, batch_seed_timestamp);
        let mut acct_keys = rec.accounts.into_inner();
        let mut xfer_keys = rec.transfers.into_inner();
        let mut jrnl_keys = rec.journals.into_inner();
        let mut eid_keys = rec.external_ids.into_inner();
        let mut void_keys = rec.voided.into_inner();
        let mut pend_keys = rec.pending.into_inner();
        acct_keys.extend(refined.delta.accounts.keys().copied());
        xfer_keys.extend(refined.delta.transfers.keys().copied());
        jrnl_keys.extend(refined.delta.journals.keys().copied());
        eid_keys.extend(refined.delta.external_ids.iter().map(external_id_key));
        void_keys.extend(refined.delta.voided_transfers.iter().copied());
        pend_keys.extend(refined.delta.pending_statuses.keys().copied());

        // Build the six sub-SMTs from the snapshot (matches
        // composite_state_root's leaf hashing).
        let mut atree = SparseMerkleTree::new();
        for a in &snapshot.accounts {
            atree.insert(a.id.0, &account_leaf_content(a));
        }
        let mut ttree = SparseMerkleTree::new();
        for t in &snapshot.transfers {
            ttree.insert(t.id.0, &transfer_leaf_content(t));
        }
        let mut jtree = SparseMerkleTree::new();
        if let Some(j) = &snapshot.journal {
            jtree.insert(j.id.0, &journal_leaf_content(j));
        }
        let mut etree = SparseMerkleTree::new();
        for eid in &snapshot.external_ids {
            etree.insert(external_id_key(eid), &external_id_leaf_content(eid));
        }
        let mut vtree = SparseMerkleTree::new();
        for id in &snapshot.voided_transfers {
            vtree.insert(*id, &voided_leaf_content(id));
        }
        let mut ptree = SparseMerkleTree::new();
        for p in &snapshot.pending_statuses {
            ptree.insert(p.id, &pending_leaf_content(&p.id, p.status));
        }

        let acct_vec: Vec<[u8; 16]> = acct_keys.iter().copied().collect();
        let xfer_vec: Vec<[u8; 16]> = xfer_keys.iter().copied().collect();
        let jrnl_vec: Vec<[u8; 16]> = jrnl_keys.iter().copied().collect();
        let eid_vec: Vec<[u8; 16]> = eid_keys.iter().copied().collect();
        let void_vec: Vec<[u8; 16]> = void_keys.iter().copied().collect();
        let pend_vec: Vec<[u8; 16]> = pend_keys.iter().copied().collect();

        let accounts_proof = BatchProof::build(&atree, &acct_vec);
        let transfers_proof = BatchProof::build(&ttree, &xfer_vec);
        let journals_proof = BatchProof::build(&jtree, &jrnl_vec);
        let external_ids_proof = BatchProof::build(&etree, &eid_vec);
        let voided_proof = BatchProof::build(&vtree, &void_vec);
        let pending_proof = BatchProof::build(&ptree, &pend_vec);

        // Split touched keys into present (carry content) vs absent.
        let mut present_accounts = Vec::new();
        let mut absent_accounts = Vec::new();
        for k in &acct_vec {
            match snapshot.accounts.iter().find(|a| a.id.0 == *k) {
                Some(a) => present_accounts.push(a.clone()),
                None => absent_accounts.push(*k),
            }
        }
        let mut present_transfers = Vec::new();
        let mut absent_transfers = Vec::new();
        for k in &xfer_vec {
            match snapshot.transfers.iter().find(|t| t.id.0 == *k) {
                Some(t) => present_transfers.push(t.clone()),
                None => absent_transfers.push(*k),
            }
        }
        let mut present_journals = Vec::new();
        let mut absent_journals = Vec::new();
        for k in &jrnl_vec {
            match snapshot.journal.as_ref().filter(|j| j.id.0 == *k) {
                Some(j) => present_journals.push(j.clone()),
                None => absent_journals.push(*k),
            }
        }

        // Split the touched bookkeeping slots into present (inclusion,
        // content carried) vs absent (non-inclusion). Only the TOUCHED
        // slots travel — the sets' full history stays behind the root.
        let mut present_external_ids = Vec::new();
        let mut absent_external_ids = Vec::new();
        for k in &eid_vec {
            match snapshot
                .external_ids
                .iter()
                .find(|eid| &external_id_key(eid) == k)
            {
                Some(eid) => present_external_ids.push(*eid),
                None => absent_external_ids.push(*k),
            }
        }
        let mut present_voided = Vec::new();
        let mut absent_voided = Vec::new();
        for k in &void_vec {
            if snapshot.voided_transfers.binary_search(k).is_ok() {
                present_voided.push(*k);
            } else {
                absent_voided.push(*k);
            }
        }
        let mut present_pending = Vec::new();
        let mut absent_pending = Vec::new();
        let mut po = oracle.clone();
        for k in &pend_vec {
            match snapshot.pending_status(&TransferId(*k), &mut po) {
                Some(st) => present_pending.push((*k, st)),
                None => absent_pending.push(*k),
            }
        }

        Self {
            accounts_proof,
            transfers_proof,
            journals_proof,
            external_ids_proof,
            voided_proof,
            pending_proof,
            present_accounts,
            present_transfers,
            present_journals,
            absent_accounts,
            absent_transfers,
            absent_journals,
            present_external_ids,
            absent_external_ids,
            present_voided,
            absent_voided,
            present_pending,
            absent_pending,
            oracle: oracle.clone(),
            events: events.to_vec(),
            batch_seed_timestamp,
        }
    }
}

/// Read-recording adapter: delegates reads to an inner `VecLedger` while
/// logging the account/transfer/journal ids touched, so the witness
/// builder learns exactly which leaves to prove. Writes go nowhere (the
/// kernel's refine staging buffers them); the builder unions the recorded
/// reads with the returned delta's written keys.
struct RecordingLedger<'a> {
    inner: &'a VecLedger,
    accounts: RefCell<BTreeSet<[u8; 16]>>,
    transfers: RefCell<BTreeSet<[u8; 16]>>,
    journals: RefCell<BTreeSet<[u8; 16]>>,
    /// Touched bookkeeping slots, by sub-SMT key (external ids via
    /// [`external_id_key`]).
    external_ids: RefCell<BTreeSet<[u8; 16]>>,
    voided: RefCell<BTreeSet<[u8; 16]>>,
    pending: RefCell<BTreeSet<[u8; 16]>>,
}

impl<'a> RecordingLedger<'a> {
    fn new(inner: &'a VecLedger) -> Self {
        Self {
            inner,
            accounts: RefCell::new(BTreeSet::new()),
            transfers: RefCell::new(BTreeSet::new()),
            journals: RefCell::new(BTreeSet::new()),
            external_ids: RefCell::new(BTreeSet::new()),
            voided: RefCell::new(BTreeSet::new()),
            pending: RefCell::new(BTreeSet::new()),
        }
    }
}

impl LedgerState for RecordingLedger<'_> {
    fn root(&self) -> [u8; 32] {
        self.inner.root()
    }
    fn get_account(&self, id: &AccountId, o: &mut dyn Oracle) -> Option<Account> {
        self.accounts.borrow_mut().insert(id.0);
        self.inner.get_account(id, o)
    }
    fn put_account(&mut self, a: Account, _o: &mut dyn Oracle) {
        self.accounts.borrow_mut().insert(a.id.0);
    }
    fn get_transfer(&self, id: &TransferId, o: &mut dyn Oracle) -> Option<Transfer> {
        self.transfers.borrow_mut().insert(id.0);
        self.inner.get_transfer(id, o)
    }
    fn put_transfer(&mut self, t: Transfer, _o: &mut dyn Oracle) {
        self.transfers.borrow_mut().insert(t.id.0);
    }
    fn external_id_seen(&self, eid: &ExternalId, o: &mut dyn Oracle) -> bool {
        self.external_ids.borrow_mut().insert(external_id_key(&eid.0));
        self.inner.external_id_seen(eid, o)
    }
    fn mark_external_id(&mut self, _eid: &ExternalId, _o: &mut dyn Oracle) {}
    fn transfer_voided(&self, id: &TransferId, o: &mut dyn Oracle) -> bool {
        self.voided.borrow_mut().insert(id.0);
        self.inner.transfer_voided(id, o)
    }
    fn mark_transfer_voided(&mut self, _id: &TransferId, _o: &mut dyn Oracle) {}
    fn get_journal(&self, id: &JournalId, o: &mut dyn Oracle) -> Option<Journal> {
        self.journals.borrow_mut().insert(id.0);
        self.inner.get_journal(id, o)
    }
    fn put_journal(&mut self, j: Journal, _o: &mut dyn Oracle) {
        self.journals.borrow_mut().insert(j.id.0);
    }
    fn pending_status(&self, id: &TransferId, o: &mut dyn Oracle) -> Option<PendingStatus> {
        self.pending.borrow_mut().insert(id.0);
        self.inner.pending_status(id, o)
    }
    fn mark_pending_status(&mut self, _id: &TransferId, _s: PendingStatus, _o: &mut dyn Oracle) {}
}

#[cfg(all(test, feature = "helpers", feature = "signing"))]
mod tests {
    use super::*;
    use crate::crypto::{Amount, Blinding};
    use crate::prelude::*;
    use crate::snapshot::TransitionWitness;
    use crate::state::Opening;

    /// Honest 2-account, 1-settled-debit transition over a VecLedger:
    /// returns (snapshot-at-root_before, events, oracle, root_before, root_after).
    fn sample() -> (VecLedger, Vec<Transfer>, OpeningsOracle, [u8; 32], [u8; 32]) {
        sample_with(None)
    }

    /// Like [`sample`] but the debit carries `external_id` (signed in —
    /// the id is part of the signing payload, so it cannot be patched on
    /// after the fact).
    fn sample_with(
        external_id: Option<crate::ids::ExternalId>,
    ) -> (VecLedger, Vec<Transfer>, OpeningsOracle, [u8; 32], [u8; 32]) {
        let registrar = Keypair::generate();
        let journal = Journal::new(JournalId::random(), registrar.public, 1);
        let jid = journal.id;
        let mut ledger = VecLedger::new();
        ledger.set_journal(journal);

        let value: u64 = 100;
        let blinding = Blinding::from_bytes([3u8; 32]).expect("canonical scalar");
        let amt = Amount::commit(value, &blinding);
        let mut oracle = OpeningsOracle::new(alloc::vec![Opening {
            amount: amt,
            value,
            blinding,
        }]);

        let alice_kp = Keypair::generate();
        let bob_kp = Keypair::generate();
        let alice = Account::open(
            AccountKind::Asset,
            jid,
            alice_kp.public,
            Iso4217::USD,
            BankCode::Vault,
        );
        let bob = Account::open(
            AccountKind::Liability,
            jid,
            bob_kp.public,
            Iso4217::USD,
            BankCode::Checking,
        );
        let creates = crate::apply_account_creations(
            &mut ledger,
            &[
                CreateAccount::signed(alice.clone(), &registrar.secret),
                CreateAccount::signed(bob.clone(), &registrar.secret),
            ],
            &mut oracle,
            500_000,
        );
        for r in &creates {
            assert_eq!(r.status, EventStatus::Created);
        }

        let mut builder = Transfer::builder(jid)
            .debit(&alice, Layer::Settled, amt)
            .credit(&bob, Layer::Settled, amt);
        if let Some(eid) = external_id {
            builder = builder.external_id(eid);
        }
        let t = builder.signed_with(&[(&alice, &alice_kp.secret)]);

        let snapshot = ledger.clone();
        let events = alloc::vec![t];
        let ts = 600_000_u64;
        let root_before = snapshot.root();
        let mut probe = ledger.clone();
        let mut probe_oracle = oracle.clone();
        let _ = crate::apply_batch(&mut probe, &events, &mut probe_oracle, ts);
        let root_after = probe.root();
        (snapshot, events, oracle, root_before, root_after)
    }

    #[test]
    fn succinct_accepts_the_honest_transition() {
        let (snapshot, events, oracle, rb, ra) = sample();
        // Full-snapshot witness accepts (sanity).
        TransitionWitness {
            snapshot: snapshot.clone(),
            oracle: oracle.clone(),
            events: events.clone(),
            batch_seed_timestamp: 600_000,
        }
        .verify_transition(rb, ra);
        // Succinct witness must accept the SAME transition.
        let w = SuccinctTransitionWitness::from_full(&snapshot, &events, &oracle, 600_000);
        w.verify_transition(rb, ra);
    }

    #[test]
    #[should_panic(expected = "post-apply root != root_after")]
    fn succinct_rejects_wrong_root_after() {
        let (snapshot, events, oracle, rb, _ra) = sample();
        let w = SuccinctTransitionWitness::from_full(&snapshot, &events, &oracle, 600_000);
        w.verify_transition(rb, [0xAB; 32]);
    }

    #[test]
    #[should_panic(expected = "root != root_before")]
    fn succinct_rejects_forged_balance() {
        let (snapshot, events, oracle, rb, ra) = sample();
        let mut w = SuccinctTransitionWitness::from_full(&snapshot, &events, &oracle, 600_000);
        // Tamper a proven account leaf — the reconstructed root_before breaks.
        if let Some(a) = w.present_accounts.first_mut() {
            a.timestamp ^= 0xFF;
        }
        w.verify_transition(rb, ra);
    }

    #[test]
    fn witness_is_succinct_not_full_ledger() {
        // Padding the ledger with untouched accounts must NOT grow the
        // witness's touched-leaf set (only the batch's accounts/transfer).
        let (mut snapshot, events, oracle, _rb, _ra) = sample();
        let base = SuccinctTransitionWitness::from_full(&snapshot, &events, &oracle, 600_000);
        let base_touched = base.present_accounts.len() + base.absent_accounts.len();
        let registrar = Keypair::generate();
        for _ in 0..50 {
            let kp = Keypair::generate();
            let acct = Account::open(
                AccountKind::Asset,
                events[0].journal_id,
                kp.public,
                Iso4217::USD,
                BankCode::Vault,
            );
            // Insert directly (sorted) to bloat the ledger without the kernel.
            let mut o = oracle.clone();
            snapshot.put_account(acct, &mut o);
            let _ = &registrar;
        }
        let bloated = SuccinctTransitionWitness::from_full(&snapshot, &events, &oracle, 600_000);
        let bloated_touched = bloated.present_accounts.len() + bloated.absent_accounts.len();
        assert_eq!(
            base_touched, bloated_touched,
            "touched-leaf count must be independent of ledger size"
        );
    }

    /// A transfer carrying a fresh external id round-trips both witness
    /// flavours: the eid slot is proven absent against `root_before`, the
    /// kernel marks it, and the recomputed `root_after` (which now
    /// commits the eid sub-SMT) matches the full ledger's.
    #[test]
    fn succinct_handles_external_id_transition() {
        let eid = crate::ids::ExternalId([0xE5; 32]);
        let (snapshot, events, oracle, root_before, root_after) = sample_with(Some(eid));
        // The applied ledger must have marked the id (sanity that the
        // flow exercises the eid sub-SMT, not just empty placeholders).
        let mut probe = snapshot.clone();
        let mut probe_oracle = oracle.clone();
        let results = crate::apply_batch(&mut probe, &events, &mut probe_oracle, 600_000);
        for r in &results {
            assert_eq!(r.status, EventStatus::Created, "{:?}", r.status);
        }
        assert!(
            probe.external_ids.contains(&eid.0),
            "the applied ledger must have marked the external id"
        );

        TransitionWitness {
            snapshot: snapshot.clone(),
            oracle: oracle.clone(),
            events: events.clone(),
            batch_seed_timestamp: 600_000,
        }
        .verify_transition(root_before, root_after);
        let w = SuccinctTransitionWitness::from_full(&snapshot, &events, &oracle, 600_000);
        w.verify_transition(root_before, root_after);
    }

    /// THE Phase-0 gap-closure test: pre-root-commitment, a prover could
    /// freely claim an already-used external id was unseen (idempotency
    /// was a trust assumption). Now the eid set is in the composite root:
    /// a witness built from a doctored snapshot (the seen id erased)
    /// reconstructs a DIFFERENT `root_before` and must be rejected.
    #[test]
    #[should_panic(expected = "root != root_before")]
    fn succinct_rejects_hidden_external_id_replay() {
        let eid = crate::ids::ExternalId([0xE6; 32]);
        let (mut snapshot, events, oracle, _rb, _ra) = sample_with(Some(eid));
        // The id is already on the books at root_before — the kernel
        // would reject the batch as a replay.
        let mut o = oracle.clone();
        snapshot.mark_external_id(&eid, &mut o);
        let root_before = snapshot.root();
        // The cheating prover erases the mark so the kernel re-run
        // accepts — but the doctored eid sub-SMT cannot reconstruct the
        // committed root_before.
        let mut doctored = snapshot.clone();
        doctored.external_ids.clear();
        let w = SuccinctTransitionWitness::from_full(&doctored, &events, &oracle, 600_000);
        w.verify_transition(root_before, [0u8; 32]);
    }

    /// The bookkeeping history must NOT travel with the witness: only the
    /// touched slots do. (Pre-Phase-0 the whole sets were copied — the
    /// witness scaled with ledger history.)
    #[test]
    fn bookkeeping_witness_is_touched_only() {
        let (mut snapshot, events, oracle, _rb, _ra) =
            sample_with(Some(crate::ids::ExternalId([0xFF; 32])));
        let mut o = oracle.clone();
        for i in 0..100u8 {
            snapshot.mark_external_id(&crate::ids::ExternalId([i; 32]), &mut o);
        }
        let w = SuccinctTransitionWitness::from_full(&snapshot, &events, &oracle, 600_000);
        let touched_eids = w.present_external_ids.len() + w.absent_external_ids.len();
        assert!(
            touched_eids <= 1,
            "only the touched eid slot travels, got {touched_eids} (history must stay \
             behind the root)"
        );
        // And the witness still verifies against the 100-entry ledger.
        let root_before = snapshot.root();
        let mut probe = snapshot.clone();
        let mut probe_oracle = oracle.clone();
        let results = crate::apply_batch(&mut probe, &events, &mut probe_oracle, 600_000);
        for r in &results {
            assert_eq!(r.status, EventStatus::Created, "{:?}", r.status);
        }
        w.verify_transition(root_before, probe.root());
    }

    #[test]
    fn rkyv_round_trip_then_verify() {
        // The witness must survive the zkVM wire (rkyv) and still verify —
        // this is the format the guest decodes from __VOS_WITNESS.
        let (snapshot, events, oracle, rb, ra) = sample();
        let w = SuccinctTransitionWitness::from_full(&snapshot, &events, &oracle, 600_000);
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&w).expect("serialize");
        let w2 = rkyv::from_bytes::<SuccinctTransitionWitness, rkyv::rancor::Error>(&bytes)
            .expect("deserialize");
        w2.verify_transition(rb, ra);
    }
}
