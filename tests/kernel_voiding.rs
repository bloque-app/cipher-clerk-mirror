//! Voiding semantics: append-only refund/correction transfer that mirrors
//! a prior transfer's entries with directions flipped, with idempotency
//! against double-voids.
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

#[test]
fn void_reverses_balance_and_blocks_double_void() {
    let mut state = MemState::default();
    let journal = JournalId(rand_id_16());
    let (alice_sk, alice_pk) = keypair();
    let (bob_sk, bob_pk) = keypair();
    let alice = make_account(journal, alice_pk, Direction::Debit, AccountFlags::NONE);
    let bob = make_account(journal, bob_pk, Direction::Credit, AccountFlags::NONE);
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    let mut w = TestOracle::default();

    // Original transfer: alice debits 100, bob credits 100.
    let r = rand_scalar();
    let c = commit_to(100, &r);
    w.record(&c, 100, r);
    let orig_id = TransferId(rand_id_16());
    let orig_entries = alloc::vec![
        Entry {
            id: EntryId(rand_id_16()),
            transfer_id: orig_id,
            journal_id: journal,
            account_id: alice.id,
            direction: Direction::Debit,
            layer: Layer::Settled,
            amount: c,
            ledger: 840,
            code: 100,
            timestamp: 0
        },
        Entry {
            id: EntryId(rand_id_16()),
            transfer_id: orig_id,
            journal_id: journal,
            account_id: bob.id,
            direction: Direction::Credit,
            layer: Layer::Settled,
            amount: c,
            ledger: 840,
            code: 100,
            timestamp: 0
        },
    ];
    let mut original = Transfer {
        id: orig_id,
        journal_id: journal,
        tx_template_id: TxTemplateId(rand_id_16()),
        external_id: None,
        correlation_id: orig_id,
        void_of: None,
        pending_id: None,
        flags: TransferFlags::NONE,
        timestamp: 0,
        entries: orig_entries.clone(),
        signatures: alloc::vec![Signature::ZERO],
        user_data: [0u8; 32],
    };
    let m = signing_message_for(&original);
    original.signatures = alloc::vec![sign(&alice_sk, &m, &mut OsRng)];
    let r1 = cipher_clerk::apply_batch(&mut state, &[original.clone()], &mut w, 1_000_000);
    assert_eq!(r1[0].status, EventStatus::Created);
    assert_eq!(
        state.accounts[&alice.id.0].balances[Layer::Settled as usize].dr,
        c
    );

    // Voiding transfer: mirror entries (debit→credit, credit→debit), same commitment.
    // Bob is now the debited side, so Bob signs.
    let void_id = TransferId(rand_id_16());
    let void_entries = alloc::vec![
        Entry {
            id: EntryId(rand_id_16()),
            transfer_id: void_id,
            journal_id: journal,
            account_id: alice.id,
            direction: Direction::Credit,
            layer: Layer::Settled,
            amount: c,
            ledger: 840,
            code: 100,
            timestamp: 0
        },
        Entry {
            id: EntryId(rand_id_16()),
            transfer_id: void_id,
            journal_id: journal,
            account_id: bob.id,
            direction: Direction::Debit,
            layer: Layer::Settled,
            amount: c,
            ledger: 840,
            code: 100,
            timestamp: 0
        },
    ];
    let mut voider = Transfer {
        id: void_id,
        journal_id: journal,
        tx_template_id: TxTemplateId(rand_id_16()),
        external_id: None,
        correlation_id: void_id,
        void_of: Some(orig_id),
        pending_id: None,
        flags: TransferFlags::NONE,
        timestamp: 0,
        entries: void_entries,
        signatures: alloc::vec![Signature::ZERO],
        user_data: [0u8; 32],
    };
    let m = signing_message_for(&voider);
    voider.signatures = alloc::vec![sign(&bob_sk, &m, &mut OsRng)];
    let r2 = cipher_clerk::apply_batch(&mut state, &[voider.clone()], &mut w, 2_000_000);
    assert_eq!(r2[0].status, EventStatus::Created, "{:?}", r2);

    // Alice's debit balance was c; voiding adds c on credit; net is now zero
    // (dr commitment = c, cr commitment = c, so cr - dr or dr - cr = identity).
    let alice_after = &state.accounts[&alice.id.0];
    let dr = alice_after.balances[Layer::Settled as usize]
        .dr
        .to_point()
        .unwrap();
    let cr = alice_after.balances[Layer::Settled as usize]
        .cr
        .to_point()
        .unwrap();
    assert_eq!(dr, cr, "alice's net should be zero after void");

    // The original transfer is now flagged voided.
    assert!(state.voided.contains(&orig_id.0));

    // Try to void again with a fresh transfer id but same void_of.
    let void2_id = TransferId(rand_id_16());
    let void2_entries = alloc::vec![
        Entry {
            id: EntryId(rand_id_16()),
            transfer_id: void2_id,
            journal_id: journal,
            account_id: alice.id,
            direction: Direction::Credit,
            layer: Layer::Settled,
            amount: c,
            ledger: 840,
            code: 100,
            timestamp: 0
        },
        Entry {
            id: EntryId(rand_id_16()),
            transfer_id: void2_id,
            journal_id: journal,
            account_id: bob.id,
            direction: Direction::Debit,
            layer: Layer::Settled,
            amount: c,
            ledger: 840,
            code: 100,
            timestamp: 0
        },
    ];
    let mut double_voider = Transfer {
        id: void2_id,
        journal_id: journal,
        tx_template_id: TxTemplateId(rand_id_16()),
        external_id: None,
        correlation_id: void2_id,
        void_of: Some(orig_id),
        pending_id: None,
        flags: TransferFlags::NONE,
        timestamp: 0,
        entries: void2_entries,
        signatures: alloc::vec![Signature::ZERO],
        user_data: [0u8; 32],
    };
    let m = signing_message_for(&double_voider);
    double_voider.signatures = alloc::vec![sign(&bob_sk, &m, &mut OsRng)];
    let r3 = cipher_clerk::apply_batch(&mut state, &[double_voider], &mut w, 3_000_000);
    assert_eq!(r3[0].status, EventStatus::TransferAlreadyVoided);
}

#[test]
fn void_with_mismatched_entries_is_rejected() {
    let mut state = MemState::default();
    let journal = JournalId(rand_id_16());
    let (alice_sk, alice_pk) = keypair();
    let (bob_sk, bob_pk) = keypair();
    let alice = make_account(journal, alice_pk, Direction::Debit, AccountFlags::NONE);
    let bob = make_account(journal, bob_pk, Direction::Credit, AccountFlags::NONE);
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    let mut w = TestOracle::default();
    let r = rand_scalar();
    let c = commit_to(100, &r);
    w.record(&c, 100, r);
    let orig_id = TransferId(rand_id_16());
    let orig_entries = alloc::vec![
        Entry {
            id: EntryId(rand_id_16()),
            transfer_id: orig_id,
            journal_id: journal,
            account_id: alice.id,
            direction: Direction::Debit,
            layer: Layer::Settled,
            amount: c,
            ledger: 840,
            code: 100,
            timestamp: 0
        },
        Entry {
            id: EntryId(rand_id_16()),
            transfer_id: orig_id,
            journal_id: journal,
            account_id: bob.id,
            direction: Direction::Credit,
            layer: Layer::Settled,
            amount: c,
            ledger: 840,
            code: 100,
            timestamp: 0
        },
    ];
    let mut original = Transfer {
        id: orig_id,
        journal_id: journal,
        tx_template_id: TxTemplateId(rand_id_16()),
        external_id: None,
        correlation_id: orig_id,
        void_of: None,
        pending_id: None,
        flags: TransferFlags::NONE,
        timestamp: 0,
        entries: orig_entries,
        signatures: alloc::vec![Signature::ZERO],
        user_data: [0u8; 32],
    };
    let m = signing_message_for(&original);
    original.signatures = alloc::vec![sign(&alice_sk, &m, &mut OsRng)];
    let r1 = cipher_clerk::apply_batch(&mut state, &[original], &mut w, 1_000_000);
    assert_eq!(r1[0].status, EventStatus::Created);

    // Build a void with a DIFFERENT amount commitment — should be rejected
    // by the mirror check before crypto/balance checks even run.
    let r2 = rand_scalar();
    let c2 = commit_to(100, &r2); // same value, different blinding ⇒ different commitment
    w.record(&c2, 100, r2);
    let void_id = TransferId(rand_id_16());
    let void_entries = alloc::vec![
        Entry {
            id: EntryId(rand_id_16()),
            transfer_id: void_id,
            journal_id: journal,
            account_id: alice.id,
            direction: Direction::Credit,
            layer: Layer::Settled,
            amount: c2,
            ledger: 840,
            code: 100,
            timestamp: 0
        },
        Entry {
            id: EntryId(rand_id_16()),
            transfer_id: void_id,
            journal_id: journal,
            account_id: bob.id,
            direction: Direction::Debit,
            layer: Layer::Settled,
            amount: c2,
            ledger: 840,
            code: 100,
            timestamp: 0
        },
    ];
    let mut voider = Transfer {
        id: void_id,
        journal_id: journal,
        tx_template_id: TxTemplateId(rand_id_16()),
        external_id: None,
        correlation_id: void_id,
        void_of: Some(orig_id),
        pending_id: None,
        flags: TransferFlags::NONE,
        timestamp: 0,
        entries: void_entries,
        signatures: alloc::vec![Signature::ZERO],
        user_data: [0u8; 32],
    };
    let m = signing_message_for(&voider);
    voider.signatures = alloc::vec![sign(&bob_sk, &m, &mut OsRng)];
    let r2res = cipher_clerk::apply_batch(&mut state, &[voider], &mut w, 2_000_000);
    assert_eq!(r2res[0].status, EventStatus::VoidEntriesMustMirror);
}
