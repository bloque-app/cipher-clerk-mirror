//! CLOSING_DEBIT / CLOSING_CREDIT flags and IMPORTED timestamps.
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
        let (value, b) = self.openings.get(&c.0).copied().expect("missing opening");
        Reveal {
            value,
            blinding: Blinding(b.to_bytes()),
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
fn build_transfer(
    journal: JournalId,
    debit_acct: AccountId,
    credit_acct: AccountId,
    amount: u64,
    debit_sk: &SecretKey,
    flags: TransferFlags,
    ts: u64,
    witness: &mut TestOracle,
) -> Transfer {
    let r = rand_scalar();
    let c = commit_to(amount, &r);
    witness.record(&c, amount, r);
    let tid = TransferId(rand_id_16());
    let entries = alloc::vec![
        Entry {
            id: EntryId(rand_id_16()),
            transfer_id: tid,
            journal_id: journal,
            account_id: debit_acct,
            direction: Direction::Debit,
            layer: Layer::Settled,
            amount: c,
            ledger: 840,
            code: 100,
            timestamp: 0
        },
        Entry {
            id: EntryId(rand_id_16()),
            transfer_id: tid,
            journal_id: journal,
            account_id: credit_acct,
            direction: Direction::Credit,
            layer: Layer::Settled,
            amount: c,
            ledger: 840,
            code: 100,
            timestamp: 0
        },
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
        timestamp: ts,
        entries,
        signatures: alloc::vec![Signature::ZERO],
        user_data: [0u8; 32],
    };
    let m = signing_message_for(&t);
    t.signatures = alloc::vec![sign(debit_sk, &m, &mut OsRng)];
    t
}

#[test]
fn closing_debit_marks_account_closed_after_transfer() {
    let mut state = MemState::default();
    let journal = JournalId(rand_id_16());
    let (alice_sk, alice_pk) = keypair();
    let (_, bob_pk) = keypair();
    let alice = make_account(journal, alice_pk, Direction::Debit, AccountFlags::NONE);
    let bob = make_account(journal, bob_pk, Direction::Credit, AccountFlags::NONE);
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    let mut w = TestOracle::default();
    let t = build_transfer(
        journal,
        alice.id,
        bob.id,
        100,
        &alice_sk,
        TransferFlags::CLOSING_DEBIT,
        0,
        &mut w,
    );
    let r = cipher_clerk::apply_batch(&mut state, &[t], &mut w, 1_000_000);
    assert_eq!(r[0].status, EventStatus::Created);
    assert!(
        state.accounts[&alice.id.0]
            .flags
            .contains(AccountFlags::CLOSED)
    );
    assert!(
        !state.accounts[&bob.id.0]
            .flags
            .contains(AccountFlags::CLOSED)
    );
}

#[test]
fn transfer_on_closed_account_is_rejected() {
    let mut state = MemState::default();
    let journal = JournalId(rand_id_16());
    let (alice_sk, alice_pk) = keypair();
    let (_, bob_pk) = keypair();
    let alice = make_account(journal, alice_pk, Direction::Debit, AccountFlags::CLOSED);
    let bob = make_account(journal, bob_pk, Direction::Credit, AccountFlags::NONE);
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    let mut w = TestOracle::default();
    let t = build_transfer(
        journal,
        alice.id,
        bob.id,
        100,
        &alice_sk,
        TransferFlags::NONE,
        0,
        &mut w,
    );
    let r = cipher_clerk::apply_batch(&mut state, &[t], &mut w, 1_000_000);
    assert_eq!(r[0].status, EventStatus::DebitAccountAlreadyClosed);
}

#[test]
fn imported_uses_caller_timestamp_and_must_postdate_account() {
    let mut state = MemState::default();
    let journal = JournalId(rand_id_16());
    let (alice_sk, alice_pk) = keypair();
    let (_, bob_pk) = keypair();
    let mut alice = make_account(journal, alice_pk, Direction::Debit, AccountFlags::NONE);
    alice.timestamp = 5_000;
    let bob = make_account(journal, bob_pk, Direction::Credit, AccountFlags::NONE);
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    let mut w = TestOracle::default();

    // Backdated below alice's timestamp -> reject.
    let t_bad = build_transfer(
        journal,
        alice.id,
        bob.id,
        10,
        &alice_sk,
        TransferFlags::IMPORTED,
        4_000,
        &mut w,
    );
    let r = cipher_clerk::apply_batch(&mut state, &[t_bad], &mut w, 9_999_999);
    assert_eq!(
        r[0].status,
        EventStatus::ImportedTimestampMustPostdateAccount
    );

    // Postdates alice -> succeeds, kernel uses caller's 7_000 instead of
    // deriving from the batch seed.
    let t_ok = build_transfer(
        journal,
        alice.id,
        bob.id,
        10,
        &alice_sk,
        TransferFlags::IMPORTED,
        7_000,
        &mut w,
    );
    let r2 = cipher_clerk::apply_batch(&mut state, &[t_ok], &mut w, 9_999_999);
    assert_eq!(r2[0].status, EventStatus::Created);
    assert_eq!(r2[0].timestamp, 7_000);
}

#[test]
fn imported_with_zero_timestamp_is_rejected() {
    let mut state = MemState::default();
    let journal = JournalId(rand_id_16());
    let (alice_sk, alice_pk) = keypair();
    let (_, bob_pk) = keypair();
    let alice = make_account(journal, alice_pk, Direction::Debit, AccountFlags::NONE);
    let bob = make_account(journal, bob_pk, Direction::Credit, AccountFlags::NONE);
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    let mut w = TestOracle::default();
    let t = build_transfer(
        journal,
        alice.id,
        bob.id,
        10,
        &alice_sk,
        TransferFlags::IMPORTED,
        0,
        &mut w,
    );
    let r = cipher_clerk::apply_batch(&mut state, &[t], &mut w, 1_000_000);
    // Audit fix #5: error reflects the actual condition (IMPORTED
    // requires nonzero timestamp), not the misleading "must be zero".
    assert_eq!(r[0].status, EventStatus::ImportedTimestampMustBeNonzero);
}
