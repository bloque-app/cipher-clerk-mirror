//! Owned, rkyv-archivable, alloc-light `LedgerState` / `Oracle`.
//!
//! [`VecLedger`] is the canonical *owned* ledger snapshot for crossing a
//! wire — a zkVM-guest witness, a worker message. Unlike the borrowed
//! [`crate::state::SnapshotLedger`] adapter (or a VOS actor's field-borrowed
//! `LedgerView`), it owns its records, derives rkyv, and is `Clone` —
//! exactly the bounds [`crate::kernel::proof::Secret`] needs for its `S`.
//! Its [`LedgerState::root`] is the ungated, alloc-light
//! [`composite_state_root`] (the same bytes a VOS `clerk-ledger` actor
//! commits over its own `Vec<Account>` / `Vec<Transfer>` / journal), so a
//! kernel proof taken over a `VecLedger` binds the *same* roots the host
//! tracks.
//!
//! [`OpeningsOracle`] is the matching owned `Oracle` (the `O` in `Secret`):
//! it answers `reveal_amount` by byte-matching the caller's pre-recorded
//! [`Opening`]s. Both are `no_std + alloc` and pull no crypto-RNG, so a
//! PVM/zkVM guest can decode and re-execute them without the
//! `helpers` / `signing` machinery.

use alloc::vec::Vec;

use crate::crypto::{Amount, Blinding};
use crate::error::EventStatus;
use crate::ids::{AccountId, ExternalId, JournalId, TransferId};
use crate::refine::apply_batch_refine;
use crate::state::{LedgerState, Opening, Oracle, PendingStatus, Reveal};
use crate::state_root::composite_state_root;
use crate::types::{Account, Direction, Journal, Transfer};

/// rkyv pending-status entry: a `TransferId` (16 bytes) → lifecycle code
/// ([`PendingStatus::code`]: `0`=Pending, `1`=Posted, `2`=Voided —
/// mirrors the VOS clerk-ledger actor's `PendingStatusEntry` so a
/// snapshot built from actor state round-trips). Kept sorted by `id` in
/// [`VecLedger::pending_statuses`].
#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PendingEntry {
    pub id: [u8; 16],
    pub status: u8,
}

/// Owned, rkyv-archivable, `Clone` [`LedgerState`].
///
/// Records are kept **sorted by id** at all times: `root()` delegates to
/// [`composite_state_root`], which requires ascending leaves, and reads use
/// `binary_search`. Every `put_*` / `mark_*` preserves the ordering, and a
/// snapshot constructed from already-sorted actor state stays valid.
#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Clone, Debug, Default)]
pub struct VecLedger {
    /// Accounts, ascending by `id.0`.
    pub accounts: Vec<Account>,
    /// Transfers, ascending by `id.0`.
    pub transfers: Vec<Transfer>,
    /// Seen external-ids (idempotency keys), ascending.
    pub external_ids: Vec<[u8; 32]>,
    /// Voided transfer ids, ascending.
    pub voided_transfers: Vec<[u8; 16]>,
    /// Pending-transfer lifecycle, ascending by `id`.
    pub pending_statuses: Vec<PendingEntry>,
    /// The single bootstrap journal (journals are created off-kernel; a
    /// `VecLedger` commits to at most one, matching the actor model).
    pub journal: Option<Journal>,
}

impl VecLedger {
    /// An empty ledger (no journal). Install one with [`Self::set_journal`]
    /// or via the kernel's bootstrap path before applying transfers.
    pub fn new() -> Self {
        Self::default()
    }

    /// Install the single bootstrap journal. Overwrites any existing one.
    pub fn set_journal(&mut self, journal: Journal) {
        self.journal = Some(journal);
    }
}

impl LedgerState for VecLedger {
    fn root(&self) -> [u8; 32] {
        let pending: alloc::vec::Vec<([u8; 16], u8)> = self
            .pending_statuses
            .iter()
            .map(|p| (p.id, p.status))
            .collect();
        composite_state_root(
            &self.accounts,
            &self.transfers,
            self.journal.as_ref(),
            &self.external_ids,
            &self.voided_transfers,
            &pending,
        )
    }

    fn get_account(&self, id: &AccountId, _o: &mut dyn Oracle) -> Option<Account> {
        self.accounts
            .binary_search_by_key(&id.0, |a| a.id.0)
            .ok()
            .map(|i| self.accounts[i].clone())
    }

    fn put_account(&mut self, a: Account, _o: &mut dyn Oracle) {
        match self.accounts.binary_search_by_key(&a.id.0, |e| e.id.0) {
            Ok(i) => self.accounts[i] = a,
            Err(i) => self.accounts.insert(i, a),
        }
    }

    fn get_transfer(&self, id: &TransferId, _o: &mut dyn Oracle) -> Option<Transfer> {
        self.transfers
            .binary_search_by_key(&id.0, |t| t.id.0)
            .ok()
            .map(|i| self.transfers[i].clone())
    }

    fn put_transfer(&mut self, t: Transfer, _o: &mut dyn Oracle) {
        match self.transfers.binary_search_by_key(&t.id.0, |e| e.id.0) {
            Ok(i) => self.transfers[i] = t,
            Err(i) => self.transfers.insert(i, t),
        }
    }

    fn external_id_seen(&self, eid: &ExternalId, _o: &mut dyn Oracle) -> bool {
        self.external_ids.binary_search(&eid.0).is_ok()
    }

    fn mark_external_id(&mut self, eid: &ExternalId, _o: &mut dyn Oracle) {
        if let Err(i) = self.external_ids.binary_search(&eid.0) {
            self.external_ids.insert(i, eid.0);
        }
    }

    fn transfer_voided(&self, id: &TransferId, _o: &mut dyn Oracle) -> bool {
        self.voided_transfers.binary_search(&id.0).is_ok()
    }

    fn mark_transfer_voided(&mut self, id: &TransferId, _o: &mut dyn Oracle) {
        if let Err(i) = self.voided_transfers.binary_search(&id.0) {
            self.voided_transfers.insert(i, id.0);
        }
    }

    fn get_journal(&self, id: &JournalId, _o: &mut dyn Oracle) -> Option<Journal> {
        self.journal.as_ref().filter(|j| &j.id == id).cloned()
    }

    fn put_journal(&mut self, j: Journal, _o: &mut dyn Oracle) {
        self.journal = Some(j);
    }

    fn pending_status(&self, id: &TransferId, _o: &mut dyn Oracle) -> Option<PendingStatus> {
        self.pending_statuses
            .binary_search_by_key(&id.0, |e| e.id)
            .ok()
            .map(|i| {
                PendingStatus::from_code(self.pending_statuses[i].status).unwrap_or_else(|| {
                    panic!(
                        "out-of-range PendingStatus code {} in VecLedger (corrupt snapshot)",
                        self.pending_statuses[i].status
                    )
                })
            })
    }

    fn mark_pending_status(&mut self, id: &TransferId, status: PendingStatus, _o: &mut dyn Oracle) {
        let code = status.code();
        match self.pending_statuses.binary_search_by_key(&id.0, |e| e.id) {
            Ok(i) => self.pending_statuses[i].status = code,
            Err(i) => self.pending_statuses.insert(
                i,
                PendingEntry {
                    id: id.0,
                    status: code,
                },
            ),
        }
    }
}

/// Owned, rkyv-archivable, `Clone` [`Oracle`].
///
/// Answers `reveal_amount` from a list of caller-supplied [`Opening`]s by
/// byte-matching the commitment. A missing opening returns a junk reveal
/// the kernel's `verify_reveal` rejects (`BlindingMismatch`) — the same
/// posture as the VOS actor's `StatefulOracle`. `merkle_path` /
/// `next_blinding` use the `Oracle` trait defaults (no kernel path calls
/// them). Deliberately not `Debug` — it carries blinding factors.
#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Clone, Default)]
pub struct OpeningsOracle {
    /// Pre-recorded commitment openings, in any order.
    pub openings: Vec<Opening>,
}

impl OpeningsOracle {
    pub fn new(openings: Vec<Opening>) -> Self {
        Self { openings }
    }
}

impl Oracle for OpeningsOracle {
    fn reveal_amount(&mut self, amount: &Amount) -> Reveal {
        match self.openings.iter().find(|o| &o.amount == amount) {
            Some(o) => o.reveal(),
            None => Reveal {
                value: 0,
                blinding: Blinding([0u8; 32]),
            },
        }
    }
}

/// A self-contained, rkyv-archivable witness that a batch of transfers
/// deterministically takes a ledger from `root_before` to `root_after` —
/// the wire form a zkVM guest decodes and re-executes to PROVE a
/// state-transition.
///
/// Carries everything [`verify_transition`](Self::verify_transition) needs:
/// the owned ledger [`snapshot`](Self::snapshot) at `root_before`, the
/// [`oracle`](Self::oracle) with the batch's commitment openings, the
/// `events`, and the kernel's deterministic `batch_seed_timestamp`.
///
/// For v0.1 the snapshot is the full ledger; future witness-shrinking work
/// (per-touched-leaf Merkle proofs) can swap [`VecLedger`] for a sparse
/// adapter without changing this struct's role.
#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Clone)]
pub struct TransitionWitness {
    /// The issuer's ledger at `root_before`.
    pub snapshot: VecLedger,
    /// Pre-recorded openings for every commitment the batch reveals.
    pub oracle: OpeningsOracle,
    /// The batch being applied.
    pub events: Vec<Transfer>,
    /// Kernel deterministic-timestamp anchor for the batch.
    pub batch_seed_timestamp: u64,
}

impl TransitionWitness {
    /// Prove this batch honestly takes `root_before` → `root_after`. Panics
    /// on any violation — inside a zkVM that is "the proof won't verify".
    ///
    /// Binds the transition to the caller's `(root_before, root_after)`
    /// (which a voucher/disclosure proof has already committed publicly):
    ///
    /// 1. `snapshot.root() == root_before` — the witness ledger IS the one
    ///    the public roots describe; balances are read from it, not asserted.
    /// 2. Re-execute the batch via [`apply_batch_refine`] — the kernel
    ///    enforces double-entry zero-sum, no-overdraft (via the oracle
    ///    range-checks), idempotency, and signatures.
    /// 3. **Every event applied cleanly** (`status == Created`). A rejected
    ///    debit leaves state unchanged yet still carries its entries, so
    ///    without this a forged proof could claim a transition for a debit
    ///    the kernel refused.
    /// 4. Replaying the captured delta reproduces exactly `root_after`.
    ///
    /// This mirrors [`crate::kernel::proof::check`]'s transition logic, bound
    /// directly to the public roots and with the success assertion added
    /// (the io-binding lives in the caller's proof, so the kernel-proof
    /// digests are not re-bound here).
    pub fn verify_transition(&self, root_before: [u8; 32], root_after: [u8; 32]) {
        assert_eq!(
            self.snapshot.root(),
            root_before,
            "snapshot.root() != root_before"
        );

        let mut probe_oracle = self.oracle.clone();
        let refined = apply_batch_refine(
            &self.snapshot,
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

        let mut applied = self.snapshot.clone();
        let mut accumulate_oracle = self.oracle.clone();
        refined.delta.apply(&mut applied, &mut accumulate_oracle);
        assert_eq!(applied.root(), root_after, "post-apply root != root_after");
    }

    /// True iff some applied transfer in `events` has a **debit** entry whose
    /// commitment equals `amount` — the tie a voucher verifier uses to bind
    /// its `amount_commit` to the proven debit (so a valid transition for an
    /// *unrelated* batch can't be passed off as proving this voucher).
    pub fn has_debit_commit(&self, amount: &Amount) -> bool {
        self.events.iter().any(|t| {
            t.entries
                .iter()
                .any(|e| e.direction == Direction::Debit && &e.amount == amount)
        })
    }
}

#[cfg(all(test, feature = "helpers", feature = "signing"))]
mod tests {
    use super::*;
    use crate::kernel::proof;
    use crate::prelude::*;

    /// Build an honest single-transfer transition over a `VecLedger` +
    /// `OpeningsOracle` — the owned analogue of `kernel::proof`'s
    /// `MemLedger`/`MemOracle` `build_sample`. If this proves the owned
    /// snapshot is a drop-in kernel `S`/`O`, the guest can carry it as a
    /// witness.
    fn build_sample() -> (proof::Public, proof::Secret<VecLedger, OpeningsOracle>) {
        let registrar = Keypair::generate();
        let journal = Journal::new(JournalId::random(), registrar.public, 1);
        let jid = journal.id;
        let mut ledger = VecLedger::new();
        ledger.set_journal(journal);

        // The transfer amount + its opening, recorded so the oracle can
        // reveal it during the kernel's range check.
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
        let snapshot_oracle = oracle.clone();
        let events = alloc::vec![t];
        let batch_seed_timestamp = 600_000_u64;

        // Replay to derive root_after / results, exactly as a producer would.
        let mut probe = ledger.clone();
        let mut probe_oracle = oracle.clone();
        let results =
            crate::apply_batch(&mut probe, &events, &mut probe_oracle, batch_seed_timestamp);
        let public = proof::Public {
            root_before: snapshot.root(),
            root_after: probe.root(),
            events_digest: proof::digest_events(&events),
            event_results_digest: proof::digest_event_results(&results),
            batch_seed_timestamp,
        };
        let secret = proof::Secret {
            snapshot,
            oracle: snapshot_oracle,
            events,
        };
        (public, secret)
    }

    #[test]
    fn kernel_proof_check_passes_over_vec_ledger() {
        let (public, secret) = build_sample();
        proof::check(&public, &secret); // does not panic ⇒ owned snapshot is a valid kernel S/O
    }

    #[test]
    #[should_panic(expected = "post-apply root != root_after")]
    fn kernel_proof_check_rejects_wrong_root_after() {
        let (mut public, secret) = build_sample();
        public.root_after = [0xAB; 32];
        proof::check(&public, &secret);
    }

    #[test]
    fn vec_ledger_root_matches_composite_state_root() {
        let (_public, secret) = build_sample();
        let s = &secret.snapshot;
        let pending: alloc::vec::Vec<([u8; 16], u8)> = s
            .pending_statuses
            .iter()
            .map(|p| (p.id, p.status))
            .collect();
        assert_eq!(
            s.root(),
            composite_state_root(
                &s.accounts,
                &s.transfers,
                s.journal.as_ref(),
                &s.external_ids,
                &s.voided_transfers,
                &pending
            ),
        );
    }

    #[test]
    fn vec_ledger_rkyv_round_trips() {
        let (_public, secret) = build_sample();
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&secret.snapshot).expect("encode");
        let decoded: VecLedger =
            rkyv::from_bytes::<VecLedger, rkyv::rancor::Error>(&bytes).expect("decode");
        // Root is the wire-stable invariant the proof binds.
        assert_eq!(decoded.root(), secret.snapshot.root());
    }

    /// Same scenario as [`build_sample`], packaged as the guest's
    /// `TransitionWitness` + the bound roots + the debit commitment.
    fn sample_witness() -> (TransitionWitness, [u8; 32], [u8; 32], Amount) {
        let (public, secret) = build_sample();
        let amount_commit = secret.events[0]
            .entries
            .iter()
            .find(|e| e.direction == Direction::Debit)
            .expect("a debit entry")
            .amount;
        let witness = TransitionWitness {
            snapshot: secret.snapshot,
            oracle: secret.oracle,
            events: secret.events,
            batch_seed_timestamp: public.batch_seed_timestamp,
        };
        (
            witness,
            public.root_before,
            public.root_after,
            amount_commit,
        )
    }

    #[test]
    fn transition_witness_verifies_honest_transition() {
        let (w, rb, ra, _amt) = sample_witness();
        w.verify_transition(rb, ra); // does not panic
    }

    #[test]
    #[should_panic(expected = "snapshot.root() != root_before")]
    fn transition_witness_rejects_wrong_root_before() {
        let (w, _rb, ra, _amt) = sample_witness();
        w.verify_transition([0xAB; 32], ra);
    }

    #[test]
    #[should_panic(expected = "post-apply root != root_after")]
    fn transition_witness_rejects_wrong_root_after() {
        let (w, rb, _ra, _amt) = sample_witness();
        w.verify_transition(rb, [0xCD; 32]);
    }

    #[test]
    fn transition_witness_ties_voucher_amount_commit() {
        let (w, _rb, _ra, amt) = sample_witness();
        assert!(
            w.has_debit_commit(&amt),
            "the proven debit must be findable"
        );
        // A commitment to a different amount is not in the batch.
        let other = Amount::commit(
            999,
            &Blinding::from_bytes([7u8; 32]).expect("canonical scalar"),
        );
        assert!(!w.has_debit_commit(&other));
    }

    #[test]
    fn transition_witness_rkyv_round_trips_and_still_verifies() {
        let (w, rb, ra, amt) = sample_witness();
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&w).expect("encode");
        let decoded: TransitionWitness =
            rkyv::from_bytes::<TransitionWitness, rkyv::rancor::Error>(&bytes).expect("decode");
        decoded.verify_transition(rb, ra); // survives the wire round-trip
        assert!(decoded.has_debit_commit(&amt));
    }
}
