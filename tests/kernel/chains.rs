//! Linked chains: atomic groups, rollback on any failure, and the open
//! chain at the end of a batch.

use super::support::*;

fn linked<V: Model>(
    book: &mut Book<V>,
    from: &Account<V>,
    to: &Account<V>,
    amount: u64,
) -> Transfer<V> {
    book.pay(from, to, amount).with_flags(TransferFlags::LINKED)
}

fn a_chain_that_succeeds_commits_every_event<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let events = vec![
        (linked(&mut book, &cash, &wallet, 10), by(&[BANK])),
        (linked(&mut book, &cash, &wallet, 20), by(&[BANK])),
        (book.pay(&cash, &wallet, 30), by(&[BANK])),
    ];
    let ids: Vec<TransferId> = events.iter().map(|(t, _)| t.id).collect();

    let results = book.apply(events);

    assert_eq!(statuses(&results), [EventStatus::Created; 3]);
    assert!(
        ids.iter()
            .all(|id| book.ledger.transfers.contains_key(&id.0))
    );
    assert_eq!(book.net(wallet.id, Layer::Settled), 60);
}

fn a_failure_rolls_back_the_whole_chain_bytewise<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let before = book.ledger.clone();
    // The middle event lacks the bank's authority.
    let events = vec![
        (linked(&mut book, &cash, &wallet, 10), by(&[BANK])),
        (linked(&mut book, &cash, &wallet, 20), by(&[MALLORY])),
        (book.pay(&cash, &wallet, 30), by(&[BANK])),
    ];

    let results = book.apply(events);

    assert_eq!(
        statuses(&results),
        [
            EventStatus::LinkedEventFailed,
            EventStatus::Unauthorized,
            EventStatus::LinkedEventFailed,
        ]
    );
    assert!(results.iter().all(|r| r.timestamp == 0));
    assert_eq!(book.ledger.accounts, before.accounts);
    assert_eq!(book.ledger.transfers, before.transfers);
}

fn a_chain_left_open_applies_nothing<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let events = vec![
        (book.pay(&cash, &wallet, 5), by(&[BANK])),
        (linked(&mut book, &cash, &wallet, 10), by(&[BANK])),
        (linked(&mut book, &cash, &wallet, 20), by(&[BANK])),
    ];

    let results = book.apply(events);

    assert_eq!(
        statuses(&results),
        [
            EventStatus::Created,
            EventStatus::LinkedChainOpen,
            EventStatus::LinkedChainOpen
        ]
    );
    assert_eq!(book.net(wallet.id, Layer::Settled), 5);
}

fn an_external_id_reused_within_a_chain_fails_it<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let eid = ExternalId([42; 32]);
    let first = linked(&mut book, &cash, &wallet, 10).with_external_id(eid);
    let second = book.pay(&cash, &wallet, 20).with_external_id(eid);

    let results = book.apply(vec![(first, by(&[BANK])), (second, by(&[BANK]))]);

    // The first staged the id; the second sees it through the overlay.
    assert_eq!(
        statuses(&results),
        [
            EventStatus::LinkedEventFailed,
            EventStatus::ExternalIdAlreadyUsed
        ]
    );
    assert!(book.ledger.external_ids.is_empty());
}

fn a_pending_and_its_post_in_one_chain<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let pending = book
        .builder()
        .debit(&cash, Layer::Pending, V::amount(100))
        .credit(&wallet, Layer::Pending, V::amount(100))
        .flags(TransferFlags::PENDING | TransferFlags::LINKED)
        .timeout(TIMEOUT)
        .build();
    let post = book.finalize(pending.id, TransferFlags::POST_PENDING_TRANSFER);
    let pending_id = pending.id;

    let results = book.apply(vec![(pending, by(&[BANK])), (post, by(&[ALICE]))]);

    assert_eq!(statuses(&results), [EventStatus::Created; 2]);
    assert_eq!(book.net(cash.id, Layer::Pending), 0);
    assert_eq!(book.net(cash.id, Layer::Settled), 100);
    assert_eq!(
        book.ledger.pending_statuses[&pending_id.0],
        PendingStatus::Posted
    );
}

fn a_failing_post_rolls_back_the_pending_it_ends<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let pending = book
        .builder()
        .debit(&cash, Layer::Pending, V::amount(100))
        .credit(&wallet, Layer::Pending, V::amount(100))
        .flags(TransferFlags::PENDING | TransferFlags::LINKED)
        .timeout(TIMEOUT)
        .build();
    let post = book.finalize(pending.id, TransferFlags::POST_PENDING_TRANSFER);
    let pending_id = pending.id;

    // The payer cannot capture its own reservation.
    let results = book.apply(vec![(pending, by(&[BANK])), (post, by(&[BANK]))]);

    assert_eq!(
        statuses(&results),
        [EventStatus::LinkedEventFailed, EventStatus::Unauthorized]
    );
    assert_eq!(book.net(cash.id, Layer::Pending), 0);
    assert!(!book.ledger.transfers.contains_key(&pending_id.0));
    assert!(!book.ledger.pending_statuses.contains_key(&pending_id.0));
}

fn events_are_stamped_by_their_place_in_the_batch<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let events = vec![
        (book.pay(&cash, &wallet, 1), by(&[BANK])),
        (book.pay(&cash, &wallet, 1), by(&[MALLORY])),
        (book.pay(&cash, &wallet, 1), by(&[BANK])),
    ];

    let results = book.apply_at(events, 1_000_000);

    let stamps: Vec<u64> = results.iter().map(|r| r.timestamp).collect();
    assert_eq!(stamps, [999_998, 0, 1_000_000]);
}

spec!(
    a_chain_that_succeeds_commits_every_event,
    a_failure_rolls_back_the_whole_chain_bytewise,
    a_chain_left_open_applies_nothing,
    an_external_id_reused_within_a_chain_fails_it,
    a_pending_and_its_post_in_one_chain,
    a_failing_post_rolls_back_the_pending_it_ends,
    events_are_stamped_by_their_place_in_the_batch,
);
