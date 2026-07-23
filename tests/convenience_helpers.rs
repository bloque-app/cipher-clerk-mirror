//! Sanity tests for `TransferBatch` and `MemLedger::account_history`.
//!
//! Run with `cargo test --features helpers --test convenience_helpers`.

#![cfg(feature = "helpers")]

use cipher_clerk::helpers::{HistoryCursor, MemLedger, MemOracle};
use cipher_clerk::prelude::*;

fn setup() -> (MemLedger, MemOracle, JournalId, Account, Account, SecretKey) {
    let mut ledger = MemLedger::new();
    let mut oracle = MemOracle::new();
    let registrar = Keypair::generate();
    let journal = ledger.bootstrap_journal(registrar.public, 1);

    let alice_kp = Keypair::generate();
    let bob_kp = Keypair::generate();
    let alice = Account::asset(journal, alice_kp.public, 840, 100);
    let bob = Account::liability(journal, bob_kp.public, 840, 200);

    let creates = cipher_clerk::apply_account_creations(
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

    (ledger, oracle, journal, alice, bob, alice_kp.secret)
}

fn make_transfer(
    journal: JournalId,
    alice: &Account,
    bob: &Account,
    oracle: &mut MemOracle,
    alice_secret: &SecretKey,
    value: u64,
) -> Transfer {
    let amt = oracle.commit(value);
    Transfer::builder(journal)
        .debit(alice, Layer::Settled, amt)
        .credit(bob, Layer::Settled, amt)
        .signed_with(&[(alice, alice_secret)])
}

#[test]
fn transfer_batch_applies_multiple_transfers_in_one_call() {
    let (mut ledger, mut oracle, journal, alice, bob, alice_secret) = setup();

    let mut batch = TransferBatch::new();
    for value in [10u64, 20, 30] {
        let t = make_transfer(journal, &alice, &bob, &mut oracle, &alice_secret, value);
        batch = batch.push(t);
    }
    assert_eq!(batch.len(), 3);

    let results = batch.apply(&mut ledger, &mut oracle, 1_000_000);
    assert_eq!(results.len(), 3);
    for r in &results {
        assert_eq!(r.status, EventStatus::Created);
    }
    assert_eq!(ledger.transfers.len(), 3);
}

#[test]
fn account_history_pages_newest_first_with_cursor() {
    let (mut ledger, mut oracle, journal, alice, bob, alice_secret) = setup();

    // Create 7 transfers; expect history of 7 for both alice and bob.
    let mut batch = TransferBatch::new();
    for v in 1u64..=7 {
        let t = make_transfer(journal, &alice, &bob, &mut oracle, &alice_secret, v);
        batch = batch.push(t);
    }
    let results = batch.apply(&mut ledger, &mut oracle, 1_000_000);
    assert_eq!(
        results
            .iter()
            .filter(|r| r.status == EventStatus::Created)
            .count(),
        7
    );

    // Page size 3: expect 3 pages of (3, 3, 1).
    let p1 = ledger.account_history(&alice.id, None, 3);
    assert_eq!(p1.transfers.len(), 3);
    assert!(p1.next_cursor.is_some());

    let p2 = ledger.account_history(&alice.id, p1.next_cursor, 3);
    assert_eq!(p2.transfers.len(), 3);
    assert!(p2.next_cursor.is_some());

    let p3 = ledger.account_history(&alice.id, p2.next_cursor, 3);
    assert_eq!(p3.transfers.len(), 1);
    assert!(p3.next_cursor.is_none());

    // Newest-first ordering: p1 should hold the highest timestamps.
    let p1_max_ts = p1.transfers.iter().map(|t| t.timestamp).max().unwrap();
    let p3_max_ts = p3.transfers.iter().map(|t| t.timestamp).max().unwrap();
    assert!(p1_max_ts > p3_max_ts);

    // Counterparty's history is symmetric.
    let bob_page = ledger.account_history(&bob.id, None, 100);
    assert_eq!(bob_page.transfers.len(), 7);
    assert!(bob_page.next_cursor.is_none());
}

#[test]
fn account_history_returns_empty_for_unknown_account_or_zero_limit() {
    let (mut ledger, mut oracle, journal, alice, bob, alice_secret) = setup();
    let _ = make_transfer(journal, &alice, &bob, &mut oracle, &alice_secret, 5);
    cipher_clerk::apply_batch(
        &mut ledger,
        &[make_transfer(
            journal,
            &alice,
            &bob,
            &mut oracle,
            &alice_secret,
            5,
        )],
        &mut oracle,
        1_000_000,
    );

    // Unknown account
    let unknown = AccountId::random();
    let p = ledger.account_history(&unknown, None, 10);
    assert!(p.transfers.is_empty());
    assert!(p.next_cursor.is_none());

    // limit=0
    let p = ledger.account_history(&alice.id, None, 0);
    assert!(p.transfers.is_empty());
    assert!(p.next_cursor.is_none());
}

#[test]
fn account_history_cursor_skips_after_seen_transfer() {
    let (mut ledger, mut oracle, journal, alice, bob, alice_secret) = setup();

    let mut batch = TransferBatch::new();
    for v in 1u64..=4 {
        batch = batch.push(make_transfer(
            journal,
            &alice,
            &bob,
            &mut oracle,
            &alice_secret,
            v,
        ));
    }
    batch.apply(&mut ledger, &mut oracle, 1_000_000);

    // Build a cursor pointing past the newest transfer
    let newest = ledger.account_history(&alice.id, None, 1).transfers[0].clone();
    let cursor = HistoryCursor {
        timestamp: newest.timestamp,
        transfer_id: newest.id,
    };

    // The next page should not include `newest`.
    let after = ledger.account_history(&alice.id, Some(cursor), 10);
    assert_eq!(after.transfers.len(), 3);
    for t in &after.transfers {
        assert_ne!(t.id, newest.id);
    }
}
