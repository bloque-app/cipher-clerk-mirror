//! Determinism property test: applying the same batch to two fresh
//! states (with the same accounts and seed) must produce byte-identical
//! resulting state. This is the load-bearing property for zkVM
//! re-execution proofs.
//!
//! Run with `cargo test --features signing`.

#![cfg(feature = "signing")]

extern crate alloc;

use alloc::collections::BTreeMap;
use curve25519_dalek::scalar::Scalar as DalekScalar;
use proptest::prelude::*;
use rand_core::{OsRng, RngCore};

use cipher_clerk::crypto::{Amount, AuthKey, Blinding, Keypair, SecretKey, Signature, sign};
use cipher_clerk::error::EventStatus;
use cipher_clerk::ids::{AccountId, EntryId, ExternalId, JournalId, TransferId, TxTemplateId};
use cipher_clerk::kernel::apply::signing_message_for;
use cipher_clerk::state::{LedgerState, MerklePath, Oracle, PendingStatus, Reveal};
use cipher_clerk::types::{Account, Direction, Entry, Journal, Layer, Transfer, TransferFlags};

#[derive(Default, Clone)]
struct MemState {
    accounts: BTreeMap<[u8; 16], Account>,
    transfers: BTreeMap<[u8; 16], Transfer>,
    external_ids: alloc::collections::BTreeSet<[u8; 32]>,
    voided: alloc::collections::BTreeSet<[u8; 16]>,
    journals: BTreeMap<[u8; 16], Journal>,
    pending_statuses: BTreeMap<[u8; 16], PendingStatus>,
}
impl LedgerState for MemState {
    fn root(&self) -> [u8; 32] {
        [0u8; 32]
    }
    fn get_account(&self, id: &AccountId, _: &mut dyn Oracle) -> Option<Account> {
        self.accounts.get(&id.0).cloned()
    }
    fn put_account(&mut self, a: Account, _: &mut dyn Oracle) {
        self.accounts.insert(a.id.0, a);
    }
    fn get_transfer(&self, id: &TransferId, _: &mut dyn Oracle) -> Option<Transfer> {
        self.transfers.get(&id.0).cloned()
    }
    fn put_transfer(&mut self, t: Transfer, _: &mut dyn Oracle) {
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
        self.journals.insert(j.id.0, j);
    }
    fn pending_status(&self, id: &TransferId, _: &mut dyn Oracle) -> Option<PendingStatus> {
        self.pending_statuses.get(&id.0).copied()
    }
    fn mark_pending_status(&mut self, id: &TransferId, status: PendingStatus, _: &mut dyn Oracle) {
        self.pending_statuses.insert(id.0, status);
    }
}

#[derive(Default, Clone)]
struct TestOracle {
    openings: BTreeMap<[u8; 32], (u64, Blinding)>,
}
impl Oracle for TestOracle {
    fn reveal_amount(&mut self, c: &Amount) -> Reveal {
        let (value, blinding) = self
            .openings
            .get(&c.0)
            .copied()
            .unwrap_or((u64::MAX, Blinding::ZERO));
        Reveal { value, blinding }
    }
    fn merkle_path(&mut self, _: &[u8; 32]) -> MerklePath {
        MerklePath {
            leaf: [0u8; 32],
            siblings: alloc::vec![],
            directions: alloc::vec![],
        }
    }
    fn next_blinding(&mut self) -> Blinding {
        Blinding::ZERO
    }
}

fn rand_id_16() -> [u8; 16] {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    b
}
fn rand_dalek() -> DalekScalar {
    let mut buf = [0u8; 64];
    OsRng.fill_bytes(&mut buf);
    DalekScalar::from_bytes_mod_order_wide(&buf)
}
fn keypair() -> (SecretKey, AuthKey) {
    let kp = Keypair::generate();
    (kp.secret, kp.public)
}

#[derive(Clone, Debug)]
struct Plan {
    events: Vec<(bool, u64)>,
} // (linked_to_next, amount)

fn plan_strategy() -> impl Strategy<Value = Plan> {
    prop::collection::vec((any::<bool>(), 1u64..1_000_000), 1..=8)
        .prop_map(|events| Plan { events })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 32, .. ProptestConfig::default() })]

    /// The kernel is a pure function of (state, events, oracle, seed).
    /// Applying the same batch to two fresh, identically-seeded states
    /// must produce byte-identical resulting state.
    #[test]
    fn same_batch_applied_twice_produces_identical_state(plan in plan_strategy()) {
        // One shared set of accounts.
        let journal = JournalId(rand_id_16());
        let (alice_sk, alice_auth) = keypair();
        let (_, bob_auth) = keypair();
        let alice = Account::new(AccountId(rand_id_16()), journal, alice_auth, 840, 100, Direction::Debit);
        let bob = Account::new(AccountId(rand_id_16()), journal, bob_auth, 840, 200, Direction::Credit);

        // Build the batch ONCE so both runs see the same exact bytes.
        let mut transfers = Vec::with_capacity(plan.events.len());
        let mut oracle_template = TestOracle::default();
        for (k, &(linked, value)) in plan.events.iter().enumerate() {
            let _ = k;
            let b_dalek = rand_dalek();
            let b = Blinding(b_dalek.to_bytes());
            let amount = Amount::commit(value, &b);
            oracle_template.openings.insert(amount.0, (value, b));
            let tid = TransferId(rand_id_16());
            let entries = alloc::vec![
                Entry::debit(EntryId(rand_id_16()), tid, journal, alice.id, Layer::Settled, amount, 840, 100),
                Entry::credit(EntryId(rand_id_16()), tid, journal, bob.id, Layer::Settled, amount, 840, 100),
            ];
            let flags = if linked { TransferFlags::LINKED } else { TransferFlags::NONE };
            let mut t = Transfer::new(
                tid, journal, TxTemplateId(rand_id_16()),
                entries, alloc::vec![Signature::ZERO],
            ).with_flags(flags);
            let msg = signing_message_for(&t);
            t.signatures = alloc::vec![sign(&alice_sk, &msg, &mut OsRng)];
            transfers.push(t);
        }

        // Apply to two fresh states.
        let mut state_a = MemState::default();
        state_a.accounts.insert(alice.id.0, alice.clone());
        state_a.accounts.insert(bob.id.0, bob.clone());
        let mut state_b = state_a.clone();

        let mut oracle_a = oracle_template.clone();
        let mut oracle_b = oracle_template;

        let r_a = cipher_clerk::apply_batch(&mut state_a, &transfers, &mut oracle_a, 1_000_000);
        let r_b = cipher_clerk::apply_batch(&mut state_b, &transfers, &mut oracle_b, 1_000_000);

        prop_assert_eq!(r_a.len(), r_b.len());
        for (i, (a, b)) in r_a.iter().zip(r_b.iter()).enumerate() {
            prop_assert_eq!(a.status, b.status, "status mismatch at event {}", i);
            prop_assert_eq!(a.timestamp, b.timestamp, "timestamp mismatch at event {}", i);
        }

        // Account state must match byte-for-byte.
        prop_assert_eq!(&state_a.accounts, &state_b.accounts);
        prop_assert_eq!(&state_a.transfers, &state_b.transfers);
        prop_assert_eq!(&state_a.external_ids, &state_b.external_ids);
        prop_assert_eq!(&state_a.voided, &state_b.voided);

        // Suppress unused
        let _ = EventStatus::Created;
    }
}
