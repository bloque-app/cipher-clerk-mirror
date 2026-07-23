//! Cross-feature interactions: CLOSING + LINKED + voiding.
//!
//! These cover the corners users are most likely to hit by accident:
//! - closing inside a linked chain (commits/rolls back atomically)
//! - voiding is forward-append, doesn't reopen a closed account
//! - therefore CLOSING transfers are irreversible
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
use cipher_clerk::types::{
    Account, AccountFlags, Direction, Entry, Journal, Layer, Transfer, TransferFlags,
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

fn build_xfer(
    journal: JournalId,
    debit: AccountId,
    credit: AccountId,
    debit_sk: &SecretKey,
    oracle: &mut TestOracle,
    flags: TransferFlags,
    void_of: Option<TransferId>,
    debit_dir_for_alice: Direction,
) -> Transfer {
    // Build a balanced transfer with one debit and one credit, 100 each.
    let v = 100u64;
    let b_dalek = rand_dalek_scalar();
    let b = Blinding(b_dalek.to_bytes());
    let amount = Amount::commit(v, &b);
    oracle.openings.insert(amount.0, (v, b));

    let tid = TransferId(rand_id_16());
    let entries = match debit_dir_for_alice {
        Direction::Debit => vec![
            Entry::debit(
                EntryId(rand_id_16()),
                tid,
                journal,
                debit,
                Layer::Settled,
                amount,
                840,
                100,
            ),
            Entry::credit(
                EntryId(rand_id_16()),
                tid,
                journal,
                credit,
                Layer::Settled,
                amount,
                840,
                100,
            ),
        ],
        Direction::Credit => vec![
            Entry::credit(
                EntryId(rand_id_16()),
                tid,
                journal,
                debit,
                Layer::Settled,
                amount,
                840,
                100,
            ),
            Entry::debit(
                EntryId(rand_id_16()),
                tid,
                journal,
                credit,
                Layer::Settled,
                amount,
                840,
                100,
            ),
        ],
    };
    let mut t = Transfer::new(
        tid,
        journal,
        TxTemplateId(rand_id_16()),
        entries,
        vec![Signature::ZERO],
    )
    .with_flags(flags);
    if let Some(orig) = void_of {
        t = t.voiding(orig);
    }
    let msg = signing_message_for(&t);
    t.signatures = vec![sign(debit_sk, &msg, &mut OsRng)];
    t
}

#[test]
fn closing_inside_chain_commits_atomically_on_success() {
    let mut state = MemState::default();
    let mut oracle = TestOracle::default();
    let journal = JournalId(rand_id_16());

    let (alice_sk, alice_auth) = keypair();
    let (bob_sk, bob_auth) = keypair();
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
        200,
        Direction::Credit,
    );
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    // Chain of 2 events. Second event closes alice's account.
    let t1 = build_xfer(
        journal,
        alice.id,
        bob.id,
        &alice_sk,
        &mut oracle,
        TransferFlags::LINKED,
        None,
        Direction::Debit,
    );
    let t2 = build_xfer(
        journal,
        alice.id,
        bob.id,
        &alice_sk,
        &mut oracle,
        TransferFlags::CLOSING_DEBIT,
        None,
        Direction::Debit,
    );
    let _ = bob_sk; // unused

    let r = cipher_clerk::apply_batch(&mut state, &[t1, t2], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::Created);
    assert_eq!(r[1].status, EventStatus::Created);
    assert!(
        state.accounts[&alice.id.0]
            .flags
            .contains(AccountFlags::CLOSED)
    );
}

#[test]
fn closing_inside_chain_rolls_back_on_chain_failure() {
    // Chain of two events. First event closes alice's account
    // (CLOSING_DEBIT + LINKED). Second event tries to debit alice
    // again — would fail because the staged overlay shows alice as
    // CLOSED. The whole chain must roll back so alice stays OPEN
    // in the base state.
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
        200,
        Direction::Credit,
    );
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    let t1 = build_xfer(
        journal,
        alice.id,
        bob.id,
        &alice_sk,
        &mut oracle,
        TransferFlags::LINKED | TransferFlags::CLOSING_DEBIT,
        None,
        Direction::Debit,
    );
    let t2 = build_xfer(
        journal,
        alice.id,
        bob.id,
        &alice_sk,
        &mut oracle,
        TransferFlags::NONE,
        None,
        Direction::Debit,
    );

    let r = cipher_clerk::apply_batch(&mut state, &[t1, t2], &mut oracle, 1_000_000);
    // t1 staged successfully (so reads as LinkedEventFailed after
    // chain rewrite); t2 hit the staged-CLOSED state and got the
    // closure error — that's the "real" failure that triggered the
    // rollback.
    assert_eq!(r[0].status, EventStatus::LinkedEventFailed);
    assert_eq!(r[1].status, EventStatus::DebitAccountAlreadyClosed);
    assert!(
        !state.accounts[&alice.id.0]
            .flags
            .contains(AccountFlags::CLOSED),
        "alice must stay OPEN — the chain rolled back"
    );
}

#[test]
fn cannot_void_a_closing_transfer() {
    // Once an account is closed, voiding the transfer that closed it
    // requires transacting on the closed account, which fails the
    // not_closed check. Closing is therefore irreversible.
    let mut state = MemState::default();
    let mut oracle = TestOracle::default();
    let journal = JournalId(rand_id_16());

    let (alice_sk, alice_auth) = keypair();
    let (bob_sk, bob_auth) = keypair();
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
        200,
        Direction::Credit,
    );
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    // Close alice via a CLOSING_DEBIT transfer.
    let closer = build_xfer(
        journal,
        alice.id,
        bob.id,
        &alice_sk,
        &mut oracle,
        TransferFlags::CLOSING_DEBIT,
        None,
        Direction::Debit,
    );
    let closer_id = closer.id;
    let closer_amount = closer.entries[0].amount;
    let r1 = cipher_clerk::apply_batch(&mut state, &[closer], &mut oracle, 1_000_000);
    assert_eq!(r1[0].status, EventStatus::Created);
    assert!(
        state.accounts[&alice.id.0]
            .flags
            .contains(AccountFlags::CLOSED)
    );

    // Try to void it: mirror entries, bob debits, alice credits.
    // Alice's account is CLOSED — credit on alice fails not_closed check.
    let void_id = TransferId(rand_id_16());
    let void_entries = vec![
        Entry::credit(
            EntryId(rand_id_16()),
            void_id,
            journal,
            alice.id,
            Layer::Settled,
            closer_amount,
            840,
            100,
        ),
        Entry::debit(
            EntryId(rand_id_16()),
            void_id,
            journal,
            bob.id,
            Layer::Settled,
            closer_amount,
            840,
            100,
        ),
    ];
    let mut voider = Transfer::new(
        void_id,
        journal,
        TxTemplateId(rand_id_16()),
        void_entries,
        vec![Signature::ZERO],
    )
    .voiding(closer_id);
    let msg = signing_message_for(&voider);
    voider.signatures = vec![sign(&bob_sk, &msg, &mut OsRng)];

    let r2 = cipher_clerk::apply_batch(&mut state, &[voider], &mut oracle, 2_000_000);
    assert_eq!(
        r2[0].status,
        EventStatus::CreditAccountAlreadyClosed,
        "got {:?}",
        r2[0].status
    );
}
