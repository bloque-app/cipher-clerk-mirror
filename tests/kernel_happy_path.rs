//! End-to-end kernel tests, including range checks via the witness oracle.
//!
//! Run with `cargo test --features signing`.

#![cfg(feature = "signing")]

extern crate alloc;

use alloc::collections::BTreeMap;
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar as DalekScalar;
use rand_core::{OsRng, RngCore};

use cipher_clerk::crypto::{
    Amount, AuthKey, Blinding, Keypair, SecretKey, Signature, pedersen_h, sign,
};
use cipher_clerk::error::EventStatus;
use cipher_clerk::ids::{AccountId, EntryId, JournalId, TransferId, TxTemplateId};
use cipher_clerk::kernel::apply::signing_message_for;
use cipher_clerk::state::{LedgerState, MerklePath, Oracle, PendingStatus, Reveal};
use cipher_clerk::types::{
    Account, AccountFlags, BalancePair, Direction, Entry, Journal, Layer, Transfer, TransferFlags,
};

// ----- in-memory ledger -----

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
    fn external_id_seen(&self, eid: &cipher_clerk::ids::ExternalId, _w: &mut dyn Oracle) -> bool {
        self.external_ids.contains(&eid.0)
    }
    fn mark_external_id(&mut self, eid: &cipher_clerk::ids::ExternalId, _w: &mut dyn Oracle) {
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

// ----- witness oracle for tests -----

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
            .expect("oracle asked to open amount with no recorded value");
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

// ----- helpers -----

fn rand_scalar() -> DalekScalar {
    let mut buf = [0u8; 64];
    OsRng.fill_bytes(&mut buf);
    DalekScalar::from_bytes_mod_order_wide(&buf)
}

fn commit_to(value: u64, blinding: &DalekScalar) -> Amount {
    let v = DalekScalar::from(value);
    let p: RistrettoPoint = &v * RISTRETTO_BASEPOINT_TABLE + blinding * pedersen_h();
    Amount::from_point(&p)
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

fn account(journal: JournalId, pk: AuthKey, normal: Direction, flags: AccountFlags) -> Account {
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

fn entry(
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

fn build_signed_transfer(
    journal: JournalId,
    debit_acct: AccountId,
    credit_acct: AccountId,
    amount: u64,
    debit_sk: &SecretKey,
    witness: &mut TestOracle,
) -> Transfer {
    let r = rand_scalar();
    let c_dr = commit_to(amount, &r);
    let c_cr = commit_to(amount, &r); // identical blinding ⇒ identical commitments ⇒ zero-sum

    let tid = TransferId(rand_id_16());
    witness.record(&c_dr, amount, r);
    witness.record(&c_cr, amount, r);

    let entries = alloc::vec![
        entry(tid, journal, debit_acct, Direction::Debit, c_dr),
        entry(tid, journal, credit_acct, Direction::Credit, c_cr),
    ];
    let mut t = Transfer {
        id: tid,
        journal_id: journal,
        tx_template_id: TxTemplateId(rand_id_16()),
        external_id: None,
        correlation_id: tid,
        void_of: None,
        pending_id: None,
        flags: TransferFlags::NONE,
        timestamp: 0,
        entries,
        signatures: alloc::vec![Signature::ZERO],
        user_data: [0u8; 32],
    };
    let msg = signing_message_for(&t);
    t.signatures = alloc::vec![sign(debit_sk, &msg, &mut OsRng)];
    t
}

// ----- tests -----

#[test]
fn balanced_transfer_is_accepted() {
    let mut state = MemState::default();
    let journal = JournalId(rand_id_16());

    let (alice_sk, alice_pk) = keypair();
    let (_bob_sk, bob_pk) = keypair();
    let alice = account(journal, alice_pk, Direction::Debit, AccountFlags::NONE);
    let bob = account(journal, bob_pk, Direction::Credit, AccountFlags::NONE);
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    let mut w = TestOracle::default();
    let t = build_signed_transfer(journal, alice.id, bob.id, 12_345, &alice_sk, &mut w);

    let results = cipher_clerk::apply_batch(&mut state, &[t], &mut w, 1_000_000);
    assert_eq!(results[0].status, EventStatus::Created, "{:?}", results);
    assert_ne!(results[0].timestamp, 0);
}

#[test]
fn unbalanced_transfer_is_rejected() {
    let mut state = MemState::default();
    let journal = JournalId(rand_id_16());
    let (alice_sk, alice_pk) = keypair();
    let (_, bob_pk) = keypair();
    let alice = account(journal, alice_pk, Direction::Debit, AccountFlags::NONE);
    let bob = account(journal, bob_pk, Direction::Credit, AccountFlags::NONE);
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    let r_dr = rand_scalar();
    let r_cr = rand_scalar();
    let c_dr = commit_to(100, &r_dr);
    let c_cr = commit_to(101, &r_cr);
    let mut w = TestOracle::default();
    w.record(&c_dr, 100, r_dr);
    w.record(&c_cr, 101, r_cr);

    let tid = TransferId(rand_id_16());
    let entries = alloc::vec![
        entry(tid, journal, alice.id, Direction::Debit, c_dr),
        entry(tid, journal, bob.id, Direction::Credit, c_cr),
    ];
    let mut t = Transfer {
        id: tid,
        journal_id: journal,
        tx_template_id: TxTemplateId(rand_id_16()),
        external_id: None,
        correlation_id: tid,
        void_of: None,
        pending_id: None,
        flags: TransferFlags::NONE,
        timestamp: 0,
        entries,
        signatures: alloc::vec![Signature::ZERO],
        user_data: [0u8; 32],
    };
    let msg = signing_message_for(&t);
    t.signatures = alloc::vec![sign(&alice_sk, &msg, &mut OsRng)];

    let results = cipher_clerk::apply_batch(&mut state, &[t], &mut w, 1_000_000);
    assert_eq!(results[0].status, EventStatus::UnbalancedTransfer);
}

#[test]
fn bad_signature_is_rejected() {
    let mut state = MemState::default();
    let journal = JournalId(rand_id_16());
    let (_alice_sk, alice_pk) = keypair();
    let (attacker_sk, _) = keypair();
    let (_, bob_pk) = keypair();
    let alice = account(journal, alice_pk, Direction::Debit, AccountFlags::NONE);
    let bob = account(journal, bob_pk, Direction::Credit, AccountFlags::NONE);
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    let mut w = TestOracle::default();
    let t = build_signed_transfer(journal, alice.id, bob.id, 50, &attacker_sk, &mut w);

    let results = cipher_clerk::apply_batch(&mut state, &[t], &mut w, 1_000_000);
    assert_eq!(results[0].status, EventStatus::InvalidSignature);
}

#[test]
fn lying_witness_opening_is_rejected() {
    // Build a real, balanced transfer, but make the witness lie about
    // the amount opening (claim the value is wrong). Range check should
    // catch the inconsistency.
    let mut state = MemState::default();
    let journal = JournalId(rand_id_16());
    let (alice_sk, alice_pk) = keypair();
    let (_, bob_pk) = keypair();
    let alice = account(journal, alice_pk, Direction::Debit, AccountFlags::NONE);
    let bob = account(journal, bob_pk, Direction::Credit, AccountFlags::NONE);
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    let amount = 999u64;
    let r = rand_scalar();
    let c = commit_to(amount, &r);
    let mut w = TestOracle::default();
    // Oracle lies: claim the value is 1000, not 999.
    w.openings.insert(c.0, (1000, r));

    let tid = TransferId(rand_id_16());
    let entries = alloc::vec![
        entry(tid, journal, alice.id, Direction::Debit, c),
        entry(tid, journal, bob.id, Direction::Credit, c),
    ];
    let mut t = Transfer {
        id: tid,
        journal_id: journal,
        tx_template_id: TxTemplateId(rand_id_16()),
        external_id: None,
        correlation_id: tid,
        void_of: None,
        pending_id: None,
        flags: TransferFlags::NONE,
        timestamp: 0,
        entries,
        signatures: alloc::vec![Signature::ZERO],
        user_data: [0u8; 32],
    };
    let msg = signing_message_for(&t);
    t.signatures = alloc::vec![sign(&alice_sk, &msg, &mut OsRng)];

    let results = cipher_clerk::apply_batch(&mut state, &[t], &mut w, 1_000_000);
    assert_eq!(results[0].status, EventStatus::BlindingMismatch);
}

#[test]
fn negative_balance_on_flagged_account_is_rejected() {
    // Alice is BALANCE_MUST_NOT_BE_NEGATIVE + Credit-normal (e.g. a
    // customer liability: credits add, debits subtract; net = cr - dr).
    // Starting balance is zero. Debiting Alice without prior credits
    // pushes her net to -100, which has no valid 64-bit bit decomposition,
    // so no honest opening exists. We supply a deliberately wrong
    // opening; the kernel must reject via BalanceMustNotBeNegative.
    let mut state = MemState::default();
    let journal = JournalId(rand_id_16());
    let (alice_sk, alice_pk) = keypair();
    let (_, bob_pk) = keypair();
    let alice = account(
        journal,
        alice_pk,
        Direction::Credit,
        AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE,
    );
    let bob = account(journal, bob_pk, Direction::Debit, AccountFlags::NONE);
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    let amount = 100u64;
    let r = rand_scalar();
    let c_dr = commit_to(amount, &r);
    let c_cr = commit_to(amount, &r);
    let mut w = TestOracle::default();
    w.record(&c_dr, amount, r);
    w.record(&c_cr, amount, r);

    // Compute the post-update net commitment the kernel will ask the
    // witness to open. Alice starts at (dr=0, cr=0); after this transfer
    // she has dr=c_dr_point, cr=identity. Net (credit-normal) =
    // cr - dr = -c_dr_point.
    let alice_dr_point = c_dr.to_point().unwrap();
    let alice_net_point = -alice_dr_point;
    let alice_net_commit = Amount::from_point(&alice_net_point);
    // Lie: claim this net opens to u64::MAX with the same blinding.
    // Bit-recombination won't match the commitment point.
    w.openings.insert(alice_net_commit.0, (u64::MAX, r));

    let tid = TransferId(rand_id_16());
    let entries = alloc::vec![
        entry(tid, journal, alice.id, Direction::Debit, c_dr),
        entry(tid, journal, bob.id, Direction::Credit, c_cr),
    ];
    let mut t = Transfer {
        id: tid,
        journal_id: journal,
        tx_template_id: TxTemplateId(rand_id_16()),
        external_id: None,
        correlation_id: tid,
        void_of: None,
        pending_id: None,
        flags: TransferFlags::NONE,
        timestamp: 0,
        entries,
        signatures: alloc::vec![Signature::ZERO],
        user_data: [0u8; 32],
    };
    let msg = signing_message_for(&t);
    t.signatures = alloc::vec![sign(&alice_sk, &msg, &mut OsRng)];

    let results = cipher_clerk::apply_batch(&mut state, &[t], &mut w, 1_000_000);
    assert_eq!(
        results[0].status,
        EventStatus::BalanceMustNotBeNegative,
        "got {:?}",
        results[0].status
    );
}
