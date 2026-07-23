//! Linked-chain semantics: atomic groups, rollback on partial failure,
//! open-chain detection, and idempotency interactions across staged events.
//!
//! Run with `cargo test --features signing`.

#![cfg(feature = "signing")]

extern crate alloc;

use alloc::collections::BTreeMap;
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar as DalekScalar;
use rand_core::{OsRng, RngCore};

use cipher_clerk::crypto::{
    Amount, AuthKey, Blinding, Keypair, SecretKey, Signature, pedersen_h, sign,
};
use cipher_clerk::error::EventStatus;
use cipher_clerk::ids::{AccountId, EntryId, ExternalId, JournalId, TransferId, TxTemplateId};
use cipher_clerk::kernel::apply::signing_message_for;
use cipher_clerk::state::{LedgerState, MerklePath, Oracle, PendingStatus, Reveal};
use cipher_clerk::types::{
    Account, AccountFlags, BalancePair, Direction, Entry, Journal, Layer, Transfer, TransferFlags,
};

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
    fn get_account(&self, id: &AccountId, _w: &mut dyn Oracle) -> Option<Account> {
        self.accounts.get(&id.0).cloned()
    }
    fn put_account(&mut self, a: Account, _w: &mut dyn Oracle) {
        self.accounts.insert(a.id.0, a);
    }
    fn get_transfer(&self, id: &TransferId, _w: &mut dyn Oracle) -> Option<Transfer> {
        self.transfers.get(&id.0).cloned()
    }
    fn put_transfer(&mut self, t: Transfer, _w: &mut dyn Oracle) {
        self.transfers.insert(t.id.0, t);
    }
    fn external_id_seen(&self, eid: &ExternalId, _w: &mut dyn Oracle) -> bool {
        self.external_ids.contains(&eid.0)
    }
    fn mark_external_id(&mut self, eid: &ExternalId, _w: &mut dyn Oracle) {
        self.external_ids.insert(eid.0);
    }
    fn transfer_voided(&self, id: &TransferId, _w: &mut dyn Oracle) -> bool {
        self.voided.contains(&id.0)
    }
    fn mark_transfer_voided(&mut self, id: &TransferId, _w: &mut dyn Oracle) {
        self.voided.insert(id.0);
    }
    fn get_journal(&self, id: &JournalId, _w: &mut dyn Oracle) -> Option<Journal> {
        self.journals.get(&id.0).cloned()
    }
    fn put_journal(&mut self, j: Journal, _w: &mut dyn Oracle) {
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
    openings: BTreeMap<[u8; 32], (u64, DalekScalar)>,
}
impl TestOracle {
    fn record(&mut self, c: &Amount, value: u64, blinding: DalekScalar) {
        self.openings.insert(c.0, (value, blinding));
    }
}
impl Oracle for TestOracle {
    fn reveal_amount(&mut self, c: &Amount) -> Reveal {
        let (value, blinding) = self
            .openings
            .get(&c.0)
            .copied()
            .expect("oracle asked for missing opening");
        Reveal {
            value,
            blinding: Blinding(blinding.to_bytes()),
        }
    }
    fn merkle_path(&mut self, _key: &[u8; 32]) -> MerklePath {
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

fn rand_scalar() -> DalekScalar {
    let mut buf = [0u8; 64];
    OsRng.fill_bytes(&mut buf);
    DalekScalar::from_bytes_mod_order_wide(&buf)
}
fn commit_to(value: u64, blinding: &DalekScalar) -> Amount {
    let v = DalekScalar::from(value);
    Amount::from_point(&(&v * RISTRETTO_BASEPOINT_TABLE + blinding * pedersen_h()))
}
fn rand_id_16() -> [u8; 16] {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    b
}
fn keypair() -> (SecretKey, AuthKey) {
    let kp = Keypair::generate();
    (kp.secret, kp.public)
}
fn make_account(
    journal: JournalId,
    pk: AuthKey,
    normal: Direction,
    flags: AccountFlags,
) -> Account {
    Account {
        id: AccountId(rand_id_16()),
        journal_id: journal,
        auth_key: pk,
        ledger: 840,
        code: 100,
        flags,
        normal_balance: normal,
        balances: [BalancePair::ZERO; Layer::COUNT],
        timestamp: 0,
        user_data: [0u8; 32],
    }
}
fn make_entry(
    tid: TransferId,
    journal: JournalId,
    account: AccountId,
    dir: Direction,
    amount: Amount,
) -> Entry {
    Entry {
        id: EntryId(rand_id_16()),
        transfer_id: tid,
        journal_id: journal,
        account_id: account,
        direction: dir,
        layer: Layer::Settled,
        amount,
        ledger: 840,
        code: 100,
        timestamp: 0,
    }
}

/// Build a balanced transfer; caller controls whether LINKED is set.
fn build_transfer(
    journal: JournalId,
    debit_acct: AccountId,
    credit_acct: AccountId,
    amount: u64,
    debit_sk: &SecretKey,
    flags: TransferFlags,
    witness: &mut TestOracle,
) -> Transfer {
    let r = rand_scalar();
    let c = commit_to(amount, &r);
    witness.record(&c, amount, r);
    let tid = TransferId(rand_id_16());
    let entries = alloc::vec![
        make_entry(tid, journal, debit_acct, Direction::Debit, c),
        make_entry(tid, journal, credit_acct, Direction::Credit, c),
    ];
    let mut t = Transfer {
        id: tid,
        journal_id: journal,
        tx_template_id: TxTemplateId(rand_id_16()),
        external_id: None,
        correlation_id: tid,
        void_of: None,
        pending_id: None,
        flags,
        timestamp: 0,
        entries,
        signatures: alloc::vec![Signature::ZERO],
        user_data: [0u8; 32],
    };
    let msg = signing_message_for(&t);
    t.signatures = alloc::vec![sign(debit_sk, &msg, &mut OsRng)];
    t
}

#[test]
fn successful_chain_commits_all_events() {
    let mut state = MemState::default();
    let journal = JournalId(rand_id_16());
    let (alice_sk, alice_pk) = keypair();
    let (_, bob_pk) = keypair();
    let alice = make_account(journal, alice_pk, Direction::Debit, AccountFlags::NONE);
    let bob = make_account(journal, bob_pk, Direction::Credit, AccountFlags::NONE);
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    let mut w = TestOracle::default();
    let t1 = build_transfer(
        journal,
        alice.id,
        bob.id,
        10,
        &alice_sk,
        TransferFlags::LINKED,
        &mut w,
    );
    let t2 = build_transfer(
        journal,
        alice.id,
        bob.id,
        20,
        &alice_sk,
        TransferFlags::LINKED,
        &mut w,
    );
    let t3 = build_transfer(
        journal,
        alice.id,
        bob.id,
        30,
        &alice_sk,
        TransferFlags::NONE,
        &mut w,
    );
    let t1_id = t1.id;
    let t2_id = t2.id;
    let t3_id = t3.id;

    let results = cipher_clerk::apply_batch(&mut state, &[t1, t2, t3], &mut w, 1_000_000);
    assert_eq!(results.len(), 3);
    assert_eq!(results[0].status, EventStatus::Created);
    assert_eq!(results[1].status, EventStatus::Created);
    assert_eq!(results[2].status, EventStatus::Created);

    // All three transfers persisted.
    assert!(state.transfers.contains_key(&t1_id.0));
    assert!(state.transfers.contains_key(&t2_id.0));
    assert!(state.transfers.contains_key(&t3_id.0));
}

#[test]
fn failing_chain_rolls_back_all_events() {
    let mut state = MemState::default();
    let journal = JournalId(rand_id_16());
    let (alice_sk, alice_pk) = keypair();
    let (attacker_sk, _) = keypair();
    let (_, bob_pk) = keypair();
    let alice = make_account(journal, alice_pk, Direction::Debit, AccountFlags::NONE);
    let bob = make_account(journal, bob_pk, Direction::Credit, AccountFlags::NONE);
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    let mut w = TestOracle::default();
    // First two events are valid; third has a bad signature.
    let t1 = build_transfer(
        journal,
        alice.id,
        bob.id,
        10,
        &alice_sk,
        TransferFlags::LINKED,
        &mut w,
    );
    let t2 = build_transfer(
        journal,
        alice.id,
        bob.id,
        20,
        &alice_sk,
        TransferFlags::LINKED,
        &mut w,
    );
    let t3 = build_transfer(
        journal,
        alice.id,
        bob.id,
        30,
        &attacker_sk,
        TransferFlags::NONE,
        &mut w,
    );
    let t1_id = t1.id;
    let t2_id = t2.id;
    let t3_id = t3.id;

    let results = cipher_clerk::apply_batch(&mut state, &[t1, t2, t3], &mut w, 1_000_000);
    assert_eq!(results[0].status, EventStatus::LinkedEventFailed);
    assert_eq!(results[1].status, EventStatus::LinkedEventFailed);
    assert_eq!(results[2].status, EventStatus::InvalidSignature);
    // No transfer from this chain should be in state.
    assert!(!state.transfers.contains_key(&t1_id.0));
    assert!(!state.transfers.contains_key(&t2_id.0));
    assert!(!state.transfers.contains_key(&t3_id.0));

    // Alice's balance must be unchanged (still zero).
    let alice_after = state.accounts.get(&alice.id.0).unwrap();
    assert_eq!(
        alice_after.balances[Layer::Settled as usize].dr,
        Amount::ZERO
    );
}

#[test]
fn open_chain_yields_chain_open_status() {
    let mut state = MemState::default();
    let journal = JournalId(rand_id_16());
    let (alice_sk, alice_pk) = keypair();
    let (_, bob_pk) = keypair();
    let alice = make_account(journal, alice_pk, Direction::Debit, AccountFlags::NONE);
    let bob = make_account(journal, bob_pk, Direction::Credit, AccountFlags::NONE);
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    let mut w = TestOracle::default();
    // Two LINKED events with no terminator -> open chain.
    let t1 = build_transfer(
        journal,
        alice.id,
        bob.id,
        10,
        &alice_sk,
        TransferFlags::LINKED,
        &mut w,
    );
    let t2 = build_transfer(
        journal,
        alice.id,
        bob.id,
        20,
        &alice_sk,
        TransferFlags::LINKED,
        &mut w,
    );
    let t1_id = t1.id;
    let t2_id = t2.id;

    let results = cipher_clerk::apply_batch(&mut state, &[t1, t2], &mut w, 1_000_000);
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].status, EventStatus::LinkedChainOpen);
    assert_eq!(results[1].status, EventStatus::LinkedChainOpen);
    assert!(!state.transfers.contains_key(&t1_id.0));
    assert!(!state.transfers.contains_key(&t2_id.0));
}

#[test]
fn external_id_collision_within_chain_fails_chain() {
    let mut state = MemState::default();
    let journal = JournalId(rand_id_16());
    let (alice_sk, alice_pk) = keypair();
    let (_, bob_pk) = keypair();
    let alice = make_account(journal, alice_pk, Direction::Debit, AccountFlags::NONE);
    let bob = make_account(journal, bob_pk, Direction::Credit, AccountFlags::NONE);
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    let mut w = TestOracle::default();
    let mut t1 = build_transfer(
        journal,
        alice.id,
        bob.id,
        10,
        &alice_sk,
        TransferFlags::LINKED,
        &mut w,
    );
    let mut t2 = build_transfer(
        journal,
        alice.id,
        bob.id,
        20,
        &alice_sk,
        TransferFlags::NONE,
        &mut w,
    );
    let shared_eid = ExternalId([42u8; 32]);
    t1.external_id = Some(shared_eid);
    t2.external_id = Some(shared_eid);
    // Re-sign after mutating external_id (it's covered by the signing payload).
    let m1 = signing_message_for(&t1);
    t1.signatures = alloc::vec![sign(&alice_sk, &m1, &mut OsRng)];
    let m2 = signing_message_for(&t2);
    t2.signatures = alloc::vec![sign(&alice_sk, &m2, &mut OsRng)];

    let results = cipher_clerk::apply_batch(&mut state, &[t1, t2], &mut w, 1_000_000);
    // t1 staged the eid; t2 hits it via the staging overlay → fails;
    // chain is rewritten so t1 reads as LinkedEventFailed.
    assert_eq!(results[0].status, EventStatus::LinkedEventFailed);
    assert_eq!(results[1].status, EventStatus::ExternalIdAlreadyUsed);
    assert!(!state.external_ids.contains(&shared_eid.0));
}
