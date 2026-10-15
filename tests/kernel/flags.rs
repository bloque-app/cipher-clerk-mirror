//! `CLOSING_DEBIT`, `CLOSING_CREDIT` and `IMPORTED`.

use super::support::*;

fn closing_debit_closes_every_debited_account_and_only_those<V: Model>() {
    let mut book = Book::<V>::new();
    let first = book.open(BANK, Direction::Debit, AccountFlags::NONE);
    let second = book.open(CAROL, Direction::Debit, AccountFlags::NONE);
    let wallet = book.open(ALICE, Direction::Credit, AccountFlags::NONE);
    let t = book
        .builder()
        .debit(&first, Layer::Settled, V::amount(50))
        .debit(&second, Layer::Settled, V::amount(50))
        .credit(&wallet, Layer::Settled, V::amount(100))
        .flags(TransferFlags::CLOSING_DEBIT)
        .build();

    assert_eq!(book.submit(t, &[BANK, CAROL]), EventStatus::Created);
    let closed = |a: &Account<V>| book.account(a.id).flags.contains(AccountFlags::CLOSED);
    assert_eq!([&first, &second, &wallet].map(closed), [true, true, false]);
}

fn a_closed_account_takes_no_entries<V: Model>() {
    let mut book = Book::<V>::new();
    let closed = book.open(BANK, Direction::Debit, AccountFlags::CLOSED);
    let wallet = book.open(ALICE, Direction::Credit, AccountFlags::NONE);
    let from_closed = book.pay(&closed, &wallet, 100);
    let to_closed = book.pay(&wallet, &closed, 100);

    let results = book.apply(vec![
        (from_closed, by(&[BANK])),
        (to_closed, by(&[ALICE, BANK])),
    ]);

    assert_eq!(
        statuses(&results),
        [
            EventStatus::DebitAccountAlreadyClosed,
            EventStatus::CreditAccountAlreadyClosed
        ]
    );
}

fn closing_inside_a_chain_commits_with_the_chain<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let first = book
        .pay(&cash, &wallet, 100)
        .with_flags(TransferFlags::LINKED);
    let closing = book
        .pay(&cash, &wallet, 100)
        .with_flags(TransferFlags::CLOSING_DEBIT);

    let results = book.apply(vec![(first, by(&[BANK])), (closing, by(&[BANK]))]);

    assert_eq!(statuses(&results), [EventStatus::Created; 2]);
    assert!(book.account(cash.id).flags.contains(AccountFlags::CLOSED));
}

fn closing_inside_a_chain_rolls_back_with_the_chain<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let closing = book
        .pay(&cash, &wallet, 100)
        .with_flags(TransferFlags::LINKED | TransferFlags::CLOSING_DEBIT);
    // Sees the staged close and fails, rolling the close back.
    let after = book.pay(&cash, &wallet, 100);

    let results = book.apply(vec![(closing, by(&[BANK])), (after, by(&[BANK]))]);

    assert_eq!(
        statuses(&results),
        [
            EventStatus::LinkedEventFailed,
            EventStatus::DebitAccountAlreadyClosed
        ]
    );
    assert!(!book.account(cash.id).flags.contains(AccountFlags::CLOSED));
}

fn a_closing_transfer_cannot_be_voided<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let closing = book
        .pay(&cash, &wallet, 100)
        .with_flags(TransferFlags::CLOSING_DEBIT);
    let void = closing.mirrored(book.id());

    assert_eq!(book.submit(closing, &[BANK]), EventStatus::Created);
    // The void credits the closed account: closing is irreversible.
    assert_eq!(
        book.submit(void, &[BANK, ALICE]),
        EventStatus::CreditAccountAlreadyClosed
    );
}

fn an_import_keeps_its_timestamp_which_must_postdate_its_accounts<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let created_at = book.account(wallet.id).timestamp;
    let imported = |book: &mut Book<V>, timestamp| Transfer {
        flags: TransferFlags::IMPORTED,
        timestamp,
        ..book.pay(&cash, &wallet, 10)
    };
    let backdated = imported(&mut book, created_at - 1);
    let zero = imported(&mut book, 0);
    let later = imported(&mut book, created_at + 7);
    let host = by(&[BANK]).with_host();

    let results = book.apply(vec![
        (backdated, host.clone()),
        (zero, host.clone()),
        (later, host),
    ]);

    assert_eq!(
        statuses(&results),
        [
            EventStatus::ImportedTimestampMustPostdateAccount,
            EventStatus::ImportedTimestampMustBeNonzero,
            EventStatus::Created
        ]
    );
    assert_eq!(results[2].timestamp, created_at + 7);
    assert_eq!(book.account(cash.id).timestamp, created_at + 7);
}

fn an_imported_void_keeps_its_timestamp<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let original = book.pay(&cash, &wallet, 50);
    let void = Transfer {
        flags: TransferFlags::IMPORTED,
        timestamp: 5_000_000,
        ..original.mirrored(book.id())
    };

    assert_eq!(book.submit(original, &[BANK]), EventStatus::Created);
    let results = book.apply(vec![(void, by(&[BANK, ALICE]).with_host())]);

    assert_eq!(
        results,
        [EventResult {
            timestamp: 5_000_000,
            status: EventStatus::Created
        }]
    );
    assert_eq!(book.net(wallet.id, Layer::Settled), 0);
}

fn an_imported_finalization_needs_the_host<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let pending = book
        .builder()
        .debit(&cash, Layer::Pending, V::amount(10))
        .credit(&wallet, Layer::Pending, V::amount(10))
        .flags(TransferFlags::PENDING)
        .timeout(TIMEOUT)
        .build();
    let pending_id = pending.id;
    let post = |book: &mut Book<V>| Transfer {
        timestamp: 9_000_000,
        ..book.finalize(
            pending_id,
            TransferFlags::POST_PENDING_TRANSFER | TransferFlags::IMPORTED,
        )
    };
    let unmarked = post(&mut book);
    let marked = post(&mut book);

    assert_eq!(book.submit(pending, &[BANK]), EventStatus::Created);
    let results = book.apply(vec![
        (unmarked, by(&[ALICE])),
        (marked, by(&[ALICE]).with_host()),
    ]);

    assert_eq!(
        statuses(&results),
        [EventStatus::ImportedRequiresHost, EventStatus::Created]
    );
    assert_eq!(results[1].timestamp, 9_000_000);
}

spec!(
    closing_debit_closes_every_debited_account_and_only_those,
    a_closed_account_takes_no_entries,
    closing_inside_a_chain_commits_with_the_chain,
    closing_inside_a_chain_rolls_back_with_the_chain,
    a_closing_transfer_cannot_be_voided,
    an_import_keeps_its_timestamp_which_must_postdate_its_accounts,
    an_imported_void_keeps_its_timestamp,
    an_imported_finalization_needs_the_host,
);

#[test]
fn flags_compose() {
    let f = AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE | AccountFlags::CLOSED;
    assert!(f.contains(AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE));
    assert!(f.contains(AccountFlags::CLOSED));
    assert!(!AccountFlags::CLOSED.contains(AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE));
}
