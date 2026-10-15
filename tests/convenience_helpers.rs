//! Sanity tests for `TransferBatch` and `MemLedger::account_history`.

#![cfg(feature = "helpers")]

use cipher_clerk::helpers::{HistoryCursor, MemLedger};
use cipher_clerk::prelude::*;

const BANK: Owner = [0xB0; 32];
const ALICE: Owner = [0xA1; 32];
const REGISTRAR: Owner = [0xEE; 32];

/// The bank's cash and Alice's wallet; paying from one to the other
/// needs the bank.
fn setup() -> (MemLedger, JournalId, Account<Value>, Account<Value>) {
    let mut ledger = MemLedger::new();
    let journal = ledger.bootstrap_journal(JournalId::from_os_rng(), REGISTRAR, 1);
    let open = |kind, holder| {
        Account::open(
            AccountId::from_os_rng(),
            kind,
            journal,
            holder,
            840u32,
            100u16,
        )
        .unwrap()
    };
    let cash = open(AccountKind::Asset, Holder::Operator(BANK));
    let wallet = open(AccountKind::Liability, Holder::User(ALICE));
    let creates = cipher_clerk::apply_account_creations(
        &mut ledger,
        &[cash.clone(), wallet.clone()].map(|a| Authorized::new(a, Authority::of([REGISTRAR]))),
        500_000,
    );
    for r in &creates {
        assert_eq!(r.status, EventStatus::Created);
    }
    (ledger, journal, cash, wallet)
}

fn pay(
    journal: JournalId,
    cash: &Account<Value>,
    wallet: &Account<Value>,
    value: u64,
) -> TransferEvent<Value> {
    let t = Transfer::builder(TransferId::from_os_rng(), journal)
        .debit(cash, Layer::Settled, Value(value))
        .credit(wallet, Layer::Settled, Value(value))
        .build();
    Authorized::new(t, Authority::of([BANK]))
}

#[test]
fn transfer_batch_applies_multiple_transfers_in_one_call() {
    let (mut ledger, journal, cash, wallet) = setup();
    let mut batch = TransferBatch::new();
    for value in [10u64, 20, 30] {
        batch = batch.push(pay(journal, &cash, &wallet, value));
    }
    assert_eq!(batch.len(), 3);
    let results = batch.apply(&mut ledger, 1_000_000);
    assert_eq!(results.len(), 3);
    for r in &results {
        assert_eq!(r.status, EventStatus::Created);
    }
    assert_eq!(ledger.transfers.len(), 3);
    assert_eq!(ledger.accounts[&wallet.id.0].net(Layer::Settled), 60);
}

#[test]
fn account_history_pages_newest_first_with_cursor() {
    let (mut ledger, journal, cash, wallet) = setup();
    let batch = TransferBatch::new().extend((1u64..=7).map(|v| pay(journal, &cash, &wallet, v)));
    let results = batch.apply(&mut ledger, 1_000_000);
    assert!(results.iter().all(|r| r.status == EventStatus::Created));

    // Page size 3: pages of 3, 3 and 1.
    let p1 = ledger.account_history(&cash.id, None, 3);
    assert_eq!(p1.transfers.len(), 3);
    assert!(p1.next_cursor.is_some());
    let p2 = ledger.account_history(&cash.id, p1.next_cursor, 3);
    assert_eq!(p2.transfers.len(), 3);
    assert!(p2.next_cursor.is_some());
    let p3 = ledger.account_history(&cash.id, p2.next_cursor, 3);
    assert_eq!(p3.transfers.len(), 1);
    assert!(p3.next_cursor.is_none());

    // Newest first: the first page holds the latest timestamps.
    let p1_max_ts = p1.transfers.iter().map(|t| t.timestamp).max().unwrap();
    let p3_max_ts = p3.transfers.iter().map(|t| t.timestamp).max().unwrap();
    assert!(p1_max_ts > p3_max_ts);

    // The counterparty's history is symmetric.
    let wallet_page = ledger.account_history(&wallet.id, None, 100);
    assert_eq!(wallet_page.transfers.len(), 7);
    assert!(wallet_page.next_cursor.is_none());
}

#[test]
fn account_history_returns_empty_for_unknown_account_or_zero_limit() {
    let (mut ledger, journal, cash, wallet) = setup();
    cipher_clerk::apply_batch(&mut ledger, &[pay(journal, &cash, &wallet, 5)], 1_000_000);

    let p = ledger.account_history(&AccountId::from_os_rng(), None, 10);
    assert!(p.transfers.is_empty());
    assert!(p.next_cursor.is_none());

    let p = ledger.account_history(&cash.id, None, 0);
    assert!(p.transfers.is_empty());
    assert!(p.next_cursor.is_none());
}

#[test]
fn account_history_cursor_skips_after_seen_transfer() {
    let (mut ledger, journal, cash, wallet) = setup();
    let batch = TransferBatch::new().extend((1u64..=4).map(|v| pay(journal, &cash, &wallet, v)));
    batch.apply(&mut ledger, 1_000_000);

    // A cursor at the newest transfer.
    let newest = ledger.account_history(&cash.id, None, 1).transfers[0].clone();
    let cursor = HistoryCursor {
        timestamp: newest.timestamp,
        transfer_id: newest.id,
    };

    let after = ledger.account_history(&cash.id, Some(cursor), 10);
    assert_eq!(after.transfers.len(), 3);
    assert!(after.transfers.iter().all(|t| t.id != newest.id));
}
