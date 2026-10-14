//! Audit: a signed transfer can currently be replayed if it has no
//! external_id. This test exposes the bug and (after the kernel fix)
//! confirms it's blocked.
//!
//! Run with `cargo test --features signing`.

#![cfg(feature = "signing")]

extern crate alloc;

use alloc::collections::BTreeMap;
use curve25519_dalek::scalar::Scalar as DalekScalar;
use rand_core::{OsRng, RngCore};

use cipher_clerk::crypto::{Amount, AuthKey, Blinding, Keypair, SecretKey, Signature, sign};
use cipher_clerk::error::EventStatus;
use cipher_clerk::ids::{AccountId, EntryId, ExternalId, JournalId, TransferId, TxTemplateId};
use cipher_clerk::kernel::apply::signing_message_for;
use cipher_clerk::state::{LedgerState, MerklePath, Oracle, PendingStatus, Reveal};
use cipher_clerk::types::{Account, Direction, Entry, Journal, Layer, Transfer};

#[derive(Default)]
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

#[derive(Default)]
struct TestOracle {
    openings: BTreeMap<[u8; 32], (u64, Blinding)>,
}
impl Oracle for TestOracle {
    fn reveal_amount(&mut self, c: &Amount) -> Reveal {
        let (value, blinding) = self.openings.get(&c.0).copied().expect("missing opening");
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
fn rand_dalek_scalar() -> DalekScalar {
    let mut buf = [0u8; 64];
    OsRng.fill_bytes(&mut buf);
    DalekScalar::from_bytes_mod_order_wide(&buf)
}
fn keypair() -> (SecretKey, AuthKey) {
    let kp = Keypair::generate();
    (kp.secret, kp.public)
}

#[test]
fn duplicate_transfer_id_is_rejected_on_replay() {
    let mut state = MemState::default();
    let mut oracle = TestOracle::default();
    let journal = JournalId(rand_id_16());

    let (alice_sk, alice_auth) = keypair();
    let (_, bob_auth) = keypair();
    let alice = Account::new(
        AccountId(rand_id_16()),
        journal,
        alice_auth,
        840,
        100,
        Direction::Debit,
    );
    let bob = Account::new(
        AccountId(rand_id_16()),
        journal,
        bob_auth,
        840,
        100,
        Direction::Credit,
    );
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    // Build a balanced transfer with NO external_id (not opting into
    // idempotency).
    let v = 100u64;
    let b_dalek = rand_dalek_scalar();
    let b = Blinding(b_dalek.to_bytes());
    let amount = Amount::commit(v, &b);
    oracle.openings.insert(amount.0, (v, b));

    let tid = TransferId(rand_id_16());
    let entries = vec![
        Entry::debit(
            EntryId(rand_id_16()),
            tid,
            journal,
            alice.id,
            Layer::Settled,
            amount,
            840,
            100,
        ),
        Entry::credit(
            EntryId(rand_id_16()),
            tid,
            journal,
            bob.id,
            Layer::Settled,
            amount,
            840,
            100,
        ),
    ];
    let mut t = Transfer::new(
        tid,
        journal,
        TxTemplateId(rand_id_16()),
        entries,
        vec![Signature::ZERO],
    );
    let msg = signing_message_for(&t);
    t.signatures = vec![sign(&alice_sk, &msg, &mut OsRng)];

    // First submission: accepted.
    let r1 = cipher_clerk::apply_batch(&mut state, &[t.clone()], &mut oracle, 1_000_000);
    assert_eq!(r1[0].status, EventStatus::Created);

    // Replay: same signed transfer. Must be rejected (the kernel must
    // refuse to overwrite a stored transfer or apply its deltas twice).
    let r2 = cipher_clerk::apply_batch(&mut state, &[t], &mut oracle, 2_000_000);
    assert_ne!(
        r2[0].status,
        EventStatus::Created,
        "replay went through! kernel duplicated balance updates"
    );
    assert_eq!(
        r2[0].status,
        EventStatus::TransferIdAlreadyExists,
        "expected TransferIdAlreadyExists, got {:?}",
        r2[0].status
    );
}
