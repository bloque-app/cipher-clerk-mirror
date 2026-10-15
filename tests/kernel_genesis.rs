//! Account-creation kernel events. Journals are bootstrapped off-kernel;
//! everything downstream (including new accounts) is kernel-proven via
//! a registrar signature on the rkyv-archived account body.
//!
//! Run with `cargo test --features signing`.

#![cfg(feature = "signing")]

extern crate alloc;

use alloc::collections::BTreeMap;
use curve25519_dalek::scalar::Scalar as DalekScalar;
use rand_core::{OsRng, RngCore};

use cipher_clerk::crypto::{AuthKey, Keypair, SecretKey, sign};
use cipher_clerk::error::EventStatus;
use cipher_clerk::ids::{AccountId, ExternalId, JournalId, TransferId};
use cipher_clerk::kernel::CreateAccount;
use cipher_clerk::kernel::create_account::signing_message_for;
use cipher_clerk::state::{LedgerState, MerklePath, Oracle, PendingStatus, Reveal};
use cipher_clerk::types::{
    Account, AccountFlags, BalancePair, Direction, Journal, Layer, Transfer,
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
struct NoopOracle;
impl Oracle for NoopOracle {
    fn reveal_amount(&mut self, _: &cipher_clerk::crypto::Amount) -> Reveal {
        unreachable!("create_account does not call reveal_amount")
    }
    fn merkle_path(&mut self, _: &[u8; 32]) -> MerklePath {
        MerklePath {
            leaf: [0u8; 32],
            siblings: alloc::vec![],
            directions: alloc::vec![],
        }
    }
    fn next_blinding(&mut self) -> cipher_clerk::crypto::Blinding {
        cipher_clerk::crypto::Blinding::ZERO
    }
}

fn rand_scalar() -> DalekScalar {
    let mut buf = [0u8; 64];
    OsRng.fill_bytes(&mut buf);
    DalekScalar::from_bytes_mod_order_wide(&buf)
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

fn fresh_account(journal: JournalId, normal: Direction) -> Account {
    let (_sk, auth_key) = keypair();
    Account {
        id: AccountId(rand_id_16()),
        journal_id: journal,
        auth_key,
        ledger: 840,
        code: 100,
        flags: AccountFlags::NONE,
        normal_balance: normal,
        balances: [BalancePair::ZERO; Layer::COUNT],
        timestamp: 0,
        user_data: [0u8; 32],
    }
}

fn signed_creation(account: Account, registrar_sk: &SecretKey) -> CreateAccount {
    let msg = signing_message_for(&account);
    let sig = sign(registrar_sk, &msg, &mut OsRng);
    CreateAccount {
        account,
        signature: sig,
    }
}

#[test]
fn registrar_can_create_an_account() {
    let mut state = MemState::default();
    let mut oracle = NoopOracle;
    let journal_id = JournalId(rand_id_16());

    // Bootstrap: host writes the journal directly.
    let (registrar_sk, registrar_pk) = keypair();
    let journal = Journal::new(journal_id, registrar_pk, 1);
    state.put_journal(journal, &mut oracle);

    let account = fresh_account(journal_id, Direction::Debit);
    let account_id = account.id;
    let create = signed_creation(account, &registrar_sk);

    let results = cipher_clerk::apply_account_creations(&mut state, &[create], &mut oracle, 5_000);
    assert_eq!(results[0].status, EventStatus::Created);
    assert_eq!(results[0].timestamp, 5_000);

    let stored = state.accounts.get(&account_id.0).expect("account stored");
    assert_eq!(stored.timestamp, 5_000);
}

#[test]
fn unauthorized_creation_is_rejected() {
    let mut state = MemState::default();
    let mut oracle = NoopOracle;
    let journal_id = JournalId(rand_id_16());

    let (_real_registrar_sk, registrar_pk) = keypair();
    state.put_journal(Journal::new(journal_id, registrar_pk, 0), &mut oracle);

    // Attacker has their own key; not the registrar's.
    let (attacker_sk, _) = keypair();
    let account = fresh_account(journal_id, Direction::Debit);
    let create = signed_creation(account, &attacker_sk);

    let results = cipher_clerk::apply_account_creations(&mut state, &[create], &mut oracle, 1);
    assert_eq!(results[0].status, EventStatus::InvalidSignature);
}

#[test]
fn nonzero_balance_creation_is_rejected() {
    let mut state = MemState::default();
    let mut oracle = NoopOracle;
    let journal_id = JournalId(rand_id_16());

    let (registrar_sk, registrar_pk) = keypair();
    state.put_journal(Journal::new(journal_id, registrar_pk, 0), &mut oracle);

    // Try to create an account with a non-zero settled debit balance.
    let mut account = fresh_account(journal_id, Direction::Debit);
    account.balances[Layer::Settled as usize].dr = cipher_clerk::crypto::Amount([42u8; 32]);
    let create = signed_creation(account, &registrar_sk);

    let results = cipher_clerk::apply_account_creations(&mut state, &[create], &mut oracle, 1);
    assert_eq!(results[0].status, EventStatus::BalancesMustBeZeroOnCreate);
}

#[test]
fn duplicate_account_id_is_rejected() {
    let mut state = MemState::default();
    let mut oracle = NoopOracle;
    let journal_id = JournalId(rand_id_16());

    let (registrar_sk, registrar_pk) = keypair();
    state.put_journal(Journal::new(journal_id, registrar_pk, 0), &mut oracle);

    let account = fresh_account(journal_id, Direction::Debit);
    let create1 = signed_creation(account.clone(), &registrar_sk);
    let r1 = cipher_clerk::apply_account_creations(&mut state, &[create1], &mut oracle, 1);
    assert_eq!(r1[0].status, EventStatus::Created);

    // Second creation with the same id should be rejected.
    let create2 = signed_creation(account, &registrar_sk);
    let r2 = cipher_clerk::apply_account_creations(&mut state, &[create2], &mut oracle, 2);
    assert_eq!(r2[0].status, EventStatus::AccountIdAlreadyExists);
}

#[test]
fn creation_in_unknown_journal_is_rejected() {
    let mut state = MemState::default();
    let mut oracle = NoopOracle;

    let (registrar_sk, _) = keypair();
    let unknown_journal = JournalId(rand_id_16());
    let account = fresh_account(unknown_journal, Direction::Debit);
    let create = signed_creation(account, &registrar_sk);

    let results = cipher_clerk::apply_account_creations(&mut state, &[create], &mut oracle, 1);
    assert_eq!(results[0].status, EventStatus::JournalNotFound);
}

#[test]
fn zero_ledger_creation_is_rejected() {
    let mut state = MemState::default();
    let mut oracle = NoopOracle;
    let journal_id = JournalId(rand_id_16());

    let (registrar_sk, registrar_pk) = keypair();
    state.put_journal(Journal::new(journal_id, registrar_pk, 0), &mut oracle);

    let mut account = fresh_account(journal_id, Direction::Debit);
    account.ledger = 0;
    let create = signed_creation(account, &registrar_sk);

    let results = cipher_clerk::apply_account_creations(&mut state, &[create], &mut oracle, 1);
    assert_eq!(results[0].status, EventStatus::LedgerMustNotBeZero);
}
