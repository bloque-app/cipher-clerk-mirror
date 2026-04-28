//! End-to-end happy-path test: two accounts, balanced transfer, kernel
//! verifies signature + zero-sum + balance update and persists.
//!
//! Run with `cargo test --features signing`.

#![cfg(feature = "signing")]

extern crate alloc;

use alloc::collections::BTreeMap;
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar as DalekScalar;
use rand_core::{OsRng, RngCore};

use mini_clerk::crypto::{pedersen_h, sign_schnorr, Commit, PubKey, Scalar, Signature};
use mini_clerk::error::EventStatus;
use mini_clerk::ids::{AccountId, EntryId, JournalId, TransferId, TxTemplateId};
use mini_clerk::kernel::apply::signing_message_for;
use mini_clerk::state::{AmountOpening, LedgerState, MerklePath, Witness};
use mini_clerk::types::{
    Account, AccountFlags, BalancePair, Direction, Entry, Layer, Transfer, TransferFlags,
};

// ----- in-memory ledger and witness for testing -----

#[derive(Default)]
struct MemState {
    accounts: BTreeMap<[u8; 16], Account>,
    transfers: BTreeMap<[u8; 16], Transfer>,
    external_ids: alloc::collections::BTreeSet<[u8; 32]>,
}

impl LedgerState for MemState {
    fn root(&self) -> [u8; 32] {
        [0u8; 32] // tests don't exercise the Merkle layer
    }
    fn get_account(&self, id: &AccountId, _w: &mut dyn Witness) -> Option<Account> {
        self.accounts.get(&id.0).cloned()
    }
    fn put_account(&mut self, a: Account, _w: &mut dyn Witness) {
        self.accounts.insert(a.id.0, a);
    }
    fn get_transfer(&self, id: &TransferId, _w: &mut dyn Witness) -> Option<Transfer> {
        self.transfers.get(&id.0).cloned()
    }
    fn put_transfer(&mut self, t: Transfer, _w: &mut dyn Witness) {
        self.transfers.insert(t.id.0, t);
    }
    fn external_id_seen(&self, eid: &mini_clerk::ids::ExternalId, _w: &mut dyn Witness) -> bool {
        self.external_ids.contains(&eid.0)
    }
}

/// Side-table witness: pre-loaded with openings for known commitments.
#[derive(Default)]
struct TestWitness {
    openings: BTreeMap<[u8; 32], AmountOpening>,
}

impl Witness for TestWitness {
    fn open_amount(&mut self, c: &Commit) -> AmountOpening {
        self.openings.remove(&c.0).unwrap_or(AmountOpening {
            bits: [0u8; 64],
            blinding: Scalar::ZERO,
        })
    }
    fn merkle_path(&mut self, _key: &[u8; 32]) -> MerklePath {
        MerklePath {
            leaf: [0u8; 32],
            siblings: alloc::vec![],
            directions: alloc::vec![],
        }
    }
    fn next_blinding(&mut self) -> Scalar {
        Scalar::ZERO
    }
}

// ----- helpers -----

fn rand_scalar() -> DalekScalar {
    let mut buf = [0u8; 64];
    OsRng.fill_bytes(&mut buf);
    DalekScalar::from_bytes_mod_order_wide(&buf)
}

fn commit_to(value: u64, blinding: &DalekScalar) -> Commit {
    let v = DalekScalar::from(value);
    let p = &v * RISTRETTO_BASEPOINT_TABLE + blinding * pedersen_h();
    Commit::from_point(&p)
}

fn rand_id_16() -> [u8; 16] {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    b
}

fn keypair() -> (DalekScalar, PubKey) {
    let sk = rand_scalar();
    let pk_point = &sk * RISTRETTO_BASEPOINT_TABLE;
    (sk, PubKey(pk_point.compress().to_bytes()))
}

// ----- the test -----

#[test]
fn balanced_transfer_is_accepted() {
    let mut state = MemState::default();

    let journal_id = JournalId(rand_id_16());

    // Two accounts: alice (debited) and bob (credited).
    let (alice_sk, alice_pk) = keypair();
    let alice = Account {
        id: AccountId(rand_id_16()),
        journal_id,
        spend_pk: alice_pk,
        ledger: 840,
        code: 100,
        flags: AccountFlags::NONE,
        normal_balance: Direction::Debit,
        balances: [BalancePair::ZERO; Layer::COUNT],
        timestamp: 0,
    };

    let (_bob_sk, bob_pk) = keypair();
    let bob = Account {
        id: AccountId(rand_id_16()),
        journal_id,
        spend_pk: bob_pk,
        ledger: 840,
        code: 200,
        flags: AccountFlags::NONE,
        normal_balance: Direction::Credit,
        balances: [BalancePair::ZERO; Layer::COUNT],
        timestamp: 0,
    };

    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    // One debit on alice, one credit on bob, same amount, blindings sum to zero.
    let amount: u64 = 12_345;
    let r_dr = rand_scalar();
    let r_cr = r_dr; // identical blinding ⇒ debit and credit commitments are the same point ⇒ zero-sum holds
    let dr_commit = commit_to(amount, &r_dr);
    let cr_commit = commit_to(amount, &r_cr);

    let tid = TransferId(rand_id_16());
    let entries = alloc::vec![
        Entry {
            id: EntryId(rand_id_16()),
            transfer_id: tid,
            journal_id,
            account_id: alice.id,
            direction: Direction::Debit,
            layer: Layer::Settled,
            amount: dr_commit,
            ledger: 840,
            code: 100,
            timestamp: 0,
        },
        Entry {
            id: EntryId(rand_id_16()),
            transfer_id: tid,
            journal_id,
            account_id: bob.id,
            direction: Direction::Credit,
            layer: Layer::Settled,
            amount: cr_commit,
            ledger: 840,
            code: 200,
            timestamp: 0,
        },
    ];

    // Build the unsigned transfer to compute the signing message.
    let mut transfer = Transfer {
        id: tid,
        journal_id,
        tx_template_id: TxTemplateId(rand_id_16()),
        external_id: None,
        correlation_id: tid,
        void_of: None,
        flags: TransferFlags::NONE,
        timestamp: 0,
        entries,
        signatures: alloc::vec![Signature::ZERO],
    };

    let msg = signing_message_for(&transfer).expect("signing msg");
    let sig = sign_schnorr(&alice_sk, &msg, &mut OsRng);
    transfer.signatures = alloc::vec![sig];

    // Witness needs no openings for the kernel's current path (range checks
    // come in next commit). Use empty witness.
    let mut w = TestWitness::default();

    let results = mini_clerk::apply_batch(&mut state, &[transfer], &mut w, 1_000_000);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].status, EventStatus::Created, "results: {:?}", results);
    assert_ne!(results[0].timestamp, 0);

    // Alice's debited balance should now hold `dr_commit`.
    let alice_after = state.accounts.get(&alice.id.0).unwrap();
    assert_eq!(alice_after.balances[Layer::Settled as usize].dr, dr_commit);
    assert_eq!(alice_after.balances[Layer::Settled as usize].cr, Commit::ZERO);

    let bob_after = state.accounts.get(&bob.id.0).unwrap();
    assert_eq!(bob_after.balances[Layer::Settled as usize].cr, cr_commit);
}

#[test]
fn unbalanced_transfer_is_rejected() {
    let mut state = MemState::default();
    let journal_id = JournalId(rand_id_16());

    let (alice_sk, alice_pk) = keypair();
    let alice = Account {
        id: AccountId(rand_id_16()),
        journal_id,
        spend_pk: alice_pk,
        ledger: 840,
        code: 100,
        flags: AccountFlags::NONE,
        normal_balance: Direction::Debit,
        balances: [BalancePair::ZERO; Layer::COUNT],
        timestamp: 0,
    };
    let (_bk, bob_pk) = keypair();
    let bob = Account {
        id: AccountId(rand_id_16()),
        journal_id,
        spend_pk: bob_pk,
        ledger: 840,
        code: 200,
        flags: AccountFlags::NONE,
        normal_balance: Direction::Credit,
        balances: [BalancePair::ZERO; Layer::COUNT],
        timestamp: 0,
    };
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    // Different amounts ⇒ different commitments ⇒ zero-sum fails.
    let r_dr = rand_scalar();
    let r_cr = rand_scalar();
    let dr_commit = commit_to(100, &r_dr);
    let cr_commit = commit_to(101, &r_cr);

    let tid = TransferId(rand_id_16());
    let entries = alloc::vec![
        Entry {
            id: EntryId(rand_id_16()), transfer_id: tid, journal_id,
            account_id: alice.id, direction: Direction::Debit, layer: Layer::Settled,
            amount: dr_commit, ledger: 840, code: 100, timestamp: 0,
        },
        Entry {
            id: EntryId(rand_id_16()), transfer_id: tid, journal_id,
            account_id: bob.id, direction: Direction::Credit, layer: Layer::Settled,
            amount: cr_commit, ledger: 840, code: 200, timestamp: 0,
        },
    ];
    let mut transfer = Transfer {
        id: tid, journal_id,
        tx_template_id: TxTemplateId(rand_id_16()),
        external_id: None, correlation_id: tid, void_of: None,
        flags: TransferFlags::NONE, timestamp: 0,
        entries, signatures: alloc::vec![Signature::ZERO],
    };
    let msg = signing_message_for(&transfer).unwrap();
    transfer.signatures = alloc::vec![sign_schnorr(&alice_sk, &msg, &mut OsRng)];

    let mut w = TestWitness::default();
    let results = mini_clerk::apply_batch(&mut state, &[transfer], &mut w, 1_000_000);
    assert_eq!(results[0].status, EventStatus::UnbalancedTransfer);
    assert_eq!(results[0].timestamp, 0); // failures don't get a stamp
}

#[test]
fn bad_signature_is_rejected() {
    let mut state = MemState::default();
    let journal_id = JournalId(rand_id_16());
    let (_alice_sk, alice_pk) = keypair();
    let (attacker_sk, _) = keypair();

    let alice = Account {
        id: AccountId(rand_id_16()), journal_id, spend_pk: alice_pk,
        ledger: 840, code: 100, flags: AccountFlags::NONE,
        normal_balance: Direction::Debit,
        balances: [BalancePair::ZERO; Layer::COUNT], timestamp: 0,
    };
    let (_bk, bob_pk) = keypair();
    let bob = Account {
        id: AccountId(rand_id_16()), journal_id, spend_pk: bob_pk,
        ledger: 840, code: 200, flags: AccountFlags::NONE,
        normal_balance: Direction::Credit,
        balances: [BalancePair::ZERO; Layer::COUNT], timestamp: 0,
    };
    state.accounts.insert(alice.id.0, alice.clone());
    state.accounts.insert(bob.id.0, bob.clone());

    let r = rand_scalar();
    let c = commit_to(50, &r);
    let tid = TransferId(rand_id_16());
    let entries = alloc::vec![
        Entry {
            id: EntryId(rand_id_16()), transfer_id: tid, journal_id,
            account_id: alice.id, direction: Direction::Debit, layer: Layer::Settled,
            amount: c, ledger: 840, code: 100, timestamp: 0,
        },
        Entry {
            id: EntryId(rand_id_16()), transfer_id: tid, journal_id,
            account_id: bob.id, direction: Direction::Credit, layer: Layer::Settled,
            amount: c, ledger: 840, code: 200, timestamp: 0,
        },
    ];
    let mut transfer = Transfer {
        id: tid, journal_id, tx_template_id: TxTemplateId(rand_id_16()),
        external_id: None, correlation_id: tid, void_of: None,
        flags: TransferFlags::NONE, timestamp: 0,
        entries, signatures: alloc::vec![Signature::ZERO],
    };
    let msg = signing_message_for(&transfer).unwrap();
    // Sign with the wrong key.
    transfer.signatures = alloc::vec![sign_schnorr(&attacker_sk, &msg, &mut OsRng)];

    let mut w = TestWitness::default();
    let results = mini_clerk::apply_batch(&mut state, &[transfer], &mut w, 1_000_000);
    assert_eq!(results[0].status, EventStatus::InvalidSignature);
}
