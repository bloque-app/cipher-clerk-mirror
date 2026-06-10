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
//! **Soundness note (pre-existing):** the composite root commits only
//! accounts + transfers + journal (see [`crate::state_root`]). The kernel
//! also checks `external_ids` / `voided_transfers` / `pending_statuses`,
//! which are NOT root-committed — so here, as in the full-snapshot
//! witness, the prover supplies their pre-batch state freely. Phase 0 of
//! the succinct-witness plan root-commits them; until then idempotency /
//! double-void / pending-lifecycle carry the same trust assumption the
//! full-snapshot path already has.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::error::EventStatus;
use crate::ids::{AccountId, ExternalId, JournalId, TransferId};
use crate::merkle::{smt_leaf_hash, smt_node_hash, BatchProof, SparseMerkleTree, SMT_EMPTY_LEAF};
use crate::refine::apply_batch_refine;
use crate::snapshot::{OpeningsOracle, VecLedger};
use crate::state::{LedgerState, Oracle, PendingStatus};
use crate::state_root::{account_leaf_content, journal_leaf_content, transfer_leaf_content};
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
    /// Proven account leaves: `Some` = present (inclusion), `None` =
    /// proven-absent (non-inclusion, e.g. a to-be-created id). A key not
    /// present here is unproven → reads panic.
    accounts: BTreeMap<[u8; 16], Option<Account>>,
    transfers: BTreeMap<[u8; 16], Option<Transfer>>,
    journals: BTreeMap<[u8; 16], Option<Journal>>,
    /// Unrooted bookkeeping (pre-batch state + in-batch marks). Not part
    /// of `root()`; the prover supplies the pre-batch sets (see module
    /// soundness note).
    external_ids: BTreeSet<[u8; 32]>,
    voided: BTreeSet<[u8; 16]>,
    pending: BTreeMap<[u8; 16], PendingStatus>,
}

impl SparseLedger {
    /// Composite root from the current leaves, mirroring
    /// [`crate::state_root::composite_state_root`]:
    /// `node(node(accounts_root, transfers_root), journals_root)`.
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
        let ar = self.accounts_proof.root(&accts);
        let tr = self.transfers_proof.root(&xfers);
        let jr = self.journals_proof.root(&jrnls);
        smt_node_hash(&smt_node_hash(&ar, &tr), &jr)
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
        self.external_ids.contains(&eid.0)
    }
    fn mark_external_id(&mut self, eid: &ExternalId, _o: &mut dyn Oracle) {
        self.external_ids.insert(eid.0);
    }

    fn transfer_voided(&self, id: &TransferId, _o: &mut dyn Oracle) -> bool {
        self.voided.contains(&id.0)
    }
    fn mark_transfer_voided(&mut self, id: &TransferId, _o: &mut dyn Oracle) {
        self.voided.insert(id.0);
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
        self.pending.get(&id.0).copied()
    }
    fn mark_pending_status(&mut self, id: &TransferId, status: PendingStatus, _o: &mut dyn Oracle) {
        self.pending.insert(id.0, status);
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
    /// Present (included) account/transfer/journal contents.
    present_accounts: Vec<Account>,
    present_transfers: Vec<Transfer>,
    present_journals: Vec<Journal>,
    /// Touched keys proven ABSENT (non-inclusion) — e.g. a new transfer id.
    absent_accounts: Vec<[u8; 16]>,
    absent_transfers: Vec<[u8; 16]>,
    absent_journals: Vec<[u8; 16]>,
    /// Pre-batch unrooted bookkeeping the kernel reads.
    external_ids_before: Vec<[u8; 32]>,
    voided_before: Vec<[u8; 16]>,
    pending_before: Vec<([u8; 16], PendingStatus)>,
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
        SparseLedger {
            accounts_proof: self.accounts_proof.clone(),
            transfers_proof: self.transfers_proof.clone(),
            journals_proof: self.journals_proof.clone(),
            accounts,
            transfers,
            journals,
            external_ids: self.external_ids_before.iter().copied().collect(),
            voided: self.voided_before.iter().copied().collect(),
            pending: self.pending_before.iter().copied().collect(),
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
        acct_keys.extend(refined.delta.accounts.keys().copied());
        xfer_keys.extend(refined.delta.transfers.keys().copied());
        jrnl_keys.extend(refined.delta.journals.keys().copied());

        // Build the three sub-SMTs from the snapshot (matches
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

        let acct_vec: Vec<[u8; 16]> = acct_keys.iter().copied().collect();
        let xfer_vec: Vec<[u8; 16]> = xfer_keys.iter().copied().collect();
        let jrnl_vec: Vec<[u8; 16]> = jrnl_keys.iter().copied().collect();

        let accounts_proof = BatchProof::build(&atree, &acct_vec);
        let transfers_proof = BatchProof::build(&ttree, &xfer_vec);
        let journals_proof = BatchProof::build(&jtree, &jrnl_vec);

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

        // Pre-batch unrooted bookkeeping for the touched ids.
        let external_ids_before: Vec<[u8; 32]> = snapshot.external_ids.clone();
        let voided_before: Vec<[u8; 16]> = snapshot.voided_transfers.clone();
        let mut po = oracle.clone();
        let pending_before: Vec<([u8; 16], PendingStatus)> = snapshot
            .pending_statuses
            .iter()
            .filter_map(|p| {
                snapshot
                    .pending_status(&TransferId(p.id), &mut po)
                    .map(|st| (p.id, st))
            })
            .collect();

        Self {
            accounts_proof,
            transfers_proof,
            journals_proof,
            present_accounts,
            present_transfers,
            present_journals,
            absent_accounts,
            absent_transfers,
            absent_journals,
            external_ids_before,
            voided_before,
            pending_before,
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
}

impl<'a> RecordingLedger<'a> {
    fn new(inner: &'a VecLedger) -> Self {
        Self {
            inner,
            accounts: RefCell::new(BTreeSet::new()),
            transfers: RefCell::new(BTreeSet::new()),
            journals: RefCell::new(BTreeSet::new()),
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
        self.inner.external_id_seen(eid, o)
    }
    fn mark_external_id(&mut self, _eid: &ExternalId, _o: &mut dyn Oracle) {}
    fn transfer_voided(&self, id: &TransferId, o: &mut dyn Oracle) -> bool {
        self.transfers.borrow_mut().insert(id.0);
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
        self.transfers.borrow_mut().insert(id.0);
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

        let t = Transfer::builder(jid)
            .debit(&alice, Layer::Settled, amt)
            .credit(&bob, Layer::Settled, amt)
            .signed_with(&[(&alice, &alice_kp.secret)]);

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
