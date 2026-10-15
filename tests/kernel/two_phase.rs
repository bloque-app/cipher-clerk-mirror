//! Two-phase transfers: a `PENDING` reservation on the Pending layer,
//! then a post that settles it or a void that releases it. The payer's
//! authority creates the reservation; the payee's captures or releases
//! it. On a flagged account a reservation holds what it may spend.

use super::support::*;

fn reserve<V: Model>(
    book: &mut Book<V>,
    from: &Account<V>,
    to: &Account<V>,
    amount: u64,
) -> Transfer<V> {
    book.builder()
        .debit(from, Layer::Pending, V::amount(amount))
        .credit(to, Layer::Pending, V::amount(amount))
        .flags(TransferFlags::PENDING)
        .timeout(TIMEOUT)
        .build()
}

fn a_post_moves_the_reservation_to_settled<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let pending = reserve(&mut book, &cash, &wallet, 100);
    let pending_id = pending.id;

    assert_eq!(book.submit(pending, &[BANK]), EventStatus::Created);
    assert_eq!(book.net(cash.id, Layer::Pending), 100);
    assert_eq!(book.net(cash.id, Layer::Settled), 0);
    assert_eq!(
        book.ledger.pending_statuses[&pending_id.0],
        PendingStatus::Pending
    );

    let post = book.finalize(pending_id, TransferFlags::POST_PENDING_TRANSFER);
    assert_eq!(book.submit(post, &[ALICE]), EventStatus::Created);
    assert_eq!(book.net(cash.id, Layer::Pending), 0);
    assert_eq!(book.net(cash.id, Layer::Settled), 100);
    assert_eq!(book.net(wallet.id, Layer::Settled), 100);
    assert_eq!(
        book.ledger.pending_statuses[&pending_id.0],
        PendingStatus::Posted
    );
}

fn a_void_releases_the_reservation_without_settling<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let pending = reserve(&mut book, &cash, &wallet, 100);
    let void = book.finalize(pending.id, TransferFlags::VOID_PENDING_TRANSFER);
    let pending_id = pending.id;

    let results = book.apply(vec![(pending, by(&[BANK])), (void, by(&[ALICE]))]);

    assert_eq!(statuses(&results), [EventStatus::Created; 2]);
    for layer in [Layer::Pending, Layer::Settled] {
        assert_eq!(book.net(cash.id, layer), 0);
        assert_eq!(book.net(wallet.id, layer), 0);
    }
    assert_eq!(
        book.ledger.pending_statuses[&pending_id.0],
        PendingStatus::Voided
    );
}

fn a_pending_is_finalized_once<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let posted = reserve(&mut book, &cash, &wallet, 100);
    let voided = reserve(&mut book, &cash, &wallet, 100);
    let mut events = vec![(posted.clone(), by(&[BANK])), (voided.clone(), by(&[BANK]))];
    for (pending, first) in [
        (&posted, TransferFlags::POST_PENDING_TRANSFER),
        (&voided, TransferFlags::VOID_PENDING_TRANSFER),
    ] {
        events.push((book.finalize(pending.id, first), by(&[ALICE])));
        for again in [
            TransferFlags::POST_PENDING_TRANSFER,
            TransferFlags::VOID_PENDING_TRANSFER,
        ] {
            events.push((book.finalize(pending.id, again), by(&[ALICE])));
        }
    }

    let results = book.apply(events);

    assert_eq!(
        statuses(&results),
        [
            EventStatus::Created,
            EventStatus::Created,
            EventStatus::Created,
            EventStatus::PendingTransferAlreadyPosted,
            EventStatus::PendingTransferAlreadyPosted,
            EventStatus::Created,
            EventStatus::PendingTransferAlreadyVoided,
            EventStatus::PendingTransferAlreadyVoided,
        ]
    );
    assert_eq!(book.net(wallet.id, Layer::Settled), 100);
}

fn the_payee_captures_or_releases_and_the_payer_cannot<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let pending = reserve(&mut book, &cash, &wallet, 100);
    let post = book.finalize(pending.id, TransferFlags::POST_PENDING_TRANSFER);
    let void = book.finalize(pending.id, TransferFlags::VOID_PENDING_TRANSFER);

    let results = book.apply(vec![
        // The payer's authority creates the reservation.
        (pending.clone(), by(&[ALICE])),
        (pending, by(&[BANK])),
        // The payer cannot take it back, nor settle it for the payee.
        (void.clone(), by(&[BANK])),
        (post.clone(), by(&[BANK])),
        (post, by(&[ALICE])),
    ]);

    assert_eq!(
        statuses(&results),
        [
            EventStatus::Unauthorized,
            EventStatus::Created,
            EventStatus::Unauthorized,
            EventStatus::Unauthorized,
            EventStatus::Created,
        ]
    );
    assert_eq!(
        book.submit(void, &[ALICE]),
        EventStatus::PendingTransferAlreadyPosted
    );
}

fn a_reservation_holds_what_a_flagged_account_may_spend<V: Model>() {
    let mut book = Book::<V>::new();
    let never_negative = AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE;
    let cash = book.open(BANK, Direction::Debit, AccountFlags::NONE);
    let wallet = book.open(ALICE, Direction::Credit, never_negative);
    let dave = book.open(CAROL, Direction::Credit, never_negative);
    let fund = book.pay(&cash, &wallet, 100);
    assert_eq!(book.submit(fund, &[BANK]), EventStatus::Created);

    let hold = reserve(&mut book, &wallet, &dave, 70);
    let too_much = reserve(&mut book, &wallet, &dave, 31);
    let spend = book.pay(&wallet, &dave, 31);
    let rest = book.pay(&wallet, &dave, 30);
    let hold_id = hold.id;
    let results = book.apply(vec![
        (hold, by(&[ALICE])),
        // 70 of her 100 are held: neither another hold nor a spend may
        // reach them.
        (too_much, by(&[ALICE])),
        (spend, by(&[ALICE])),
        (rest, by(&[ALICE])),
    ]);
    assert_eq!(
        statuses(&results),
        [
            EventStatus::Created,
            EventStatus::BalanceMustNotBeNegative,
            EventStatus::BalanceMustNotBeNegative,
            EventStatus::Created,
        ]
    );
    assert_eq!(book.available(wallet.id), 0);

    // Posting settles what was held; her available balance stays 0.
    let post = book.finalize(hold_id, TransferFlags::POST_PENDING_TRANSFER);
    assert_eq!(book.submit(post, &[CAROL]), EventStatus::Created);
    assert_eq!(book.net(wallet.id, Layer::Settled), 0);
    assert_eq!(book.available(wallet.id), 0);
    assert_eq!(book.net(dave.id, Layer::Settled), 100);
}

fn a_void_gives_back_what_its_reservation_held<V: Model>() {
    let mut book = Book::<V>::new();
    let cash = book.open(BANK, Direction::Debit, AccountFlags::NONE);
    let wallet = book.open(
        ALICE,
        Direction::Credit,
        AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE,
    );
    let dave = book.open(CAROL, Direction::Credit, AccountFlags::NONE);
    let fund = book.pay(&cash, &wallet, 50);
    let hold = reserve(&mut book, &wallet, &dave, 50);
    let void = book.finalize(hold.id, TransferFlags::VOID_PENDING_TRANSFER);
    let spend = book.pay(&wallet, &dave, 50);

    let results = book.apply(vec![
        (fund, by(&[BANK])),
        (hold, by(&[ALICE])),
        (spend.clone(), by(&[ALICE])),
        (void, by(&[CAROL])),
        (spend, by(&[ALICE])),
    ]);

    assert_eq!(
        statuses(&results),
        [
            EventStatus::Created,
            EventStatus::Created,
            EventStatus::BalanceMustNotBeNegative,
            EventStatus::Created,
            EventStatus::Created,
        ]
    );
}

/// F26: before holds, a reservation funded a spend that was never
/// received. The bank reserved 100 for Alice, Alice reserved 100 for
/// Dave against it, Alice posted hers, and the bank voided its own:
/// every event was accepted, and Alice's wallet settled at −100.
fn a_reservation_cannot_fund_a_spend_before_it_is_posted<V: Model>() {
    let mut book = Book::<V>::new();
    let never_negative = AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE;
    let reserve_account = book.open(BANK, Direction::Debit, AccountFlags::NONE);
    let alice = book.open(ALICE, Direction::Credit, never_negative);
    let dave = book.open(CAROL, Direction::Credit, never_negative);
    let direct = book.pay(&alice, &dave, 100);
    let incoming = reserve(&mut book, &reserve_account, &alice, 100);
    let onward = reserve(&mut book, &alice, &dave, 100);
    let incoming_id = incoming.id;
    let onward_id = onward.id;

    let results = book.apply(vec![
        (direct, by(&[ALICE])),
        (incoming, by(&[BANK])),
        // Her Pending net would be 0, but a credit not yet posted holds
        // nothing she can spend.
        (onward.clone(), by(&[ALICE])),
    ]);
    assert_eq!(
        statuses(&results),
        [
            EventStatus::BalanceMustNotBeNegative,
            EventStatus::Created,
            EventStatus::BalanceMustNotBeNegative,
        ]
    );
    let post_onward = book.finalize(onward_id, TransferFlags::POST_PENDING_TRANSFER);
    assert_eq!(
        book.submit(post_onward, &[CAROL]),
        EventStatus::TransferNotFound
    );

    // Once the bank's reservation is posted, the money is hers.
    let post_incoming = book.finalize(incoming_id, TransferFlags::POST_PENDING_TRANSFER);
    let results = book.apply(vec![(post_incoming, by(&[ALICE])), (onward, by(&[ALICE]))]);
    assert_eq!(statuses(&results), [EventStatus::Created; 2]);
    assert_eq!(book.available(alice.id), 0);
    assert!(book.net(alice.id, Layer::Settled) >= 0);
}

fn a_reservation_against_a_flagged_asset_needs_cover<V: Model>() {
    // The mirror case: a credit reserved on a flagged debit-normal
    // account holds against its Settled net, which is 0.
    let mut book = Book::<V>::new();
    let asset = book.open(
        BANK,
        Direction::Debit,
        AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE,
    );
    let liability = book.open(ALICE, Direction::Credit, AccountFlags::NONE);
    let pending = reserve(&mut book, &liability, &asset, 100);

    assert_eq!(
        book.submit(pending, &[ALICE, BANK]),
        EventStatus::BalanceMustNotBeNegative
    );
}

fn finalization_is_checked_before_anything_moves<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let pending = reserve(&mut book, &cash, &wallet, 10);
    let settled = book.pay(&cash, &wallet, 10);
    let without_id = book
        .builder()
        .flags(TransferFlags::POST_PENDING_TRANSFER)
        .build();
    let with_entries = Transfer {
        entries: settled.entries.clone(),
        ..book.finalize(pending.id, TransferFlags::POST_PENDING_TRANSFER)
    };
    let voiding = book
        .finalize(pending.id, TransferFlags::VOID_PENDING_TRANSFER)
        .voiding(settled.id);
    let nowhere = book.id();
    let unknown = book.finalize(nowhere, TransferFlags::POST_PENDING_TRANSFER);
    let not_pending = book.finalize(settled.id, TransferFlags::POST_PENDING_TRANSFER);
    let both = book.finalize(
        pending.id,
        TransferFlags::POST_PENDING_TRANSFER | TransferFlags::VOID_PENDING_TRANSFER,
    );
    let pending_and_post = Transfer {
        flags: TransferFlags::PENDING | TransferFlags::POST_PENDING_TRANSFER,
        ..reserve(&mut book, &cash, &wallet, 10)
    };
    let on_settled = Transfer {
        flags: TransferFlags::PENDING,
        ..book.pay(&cash, &wallet, 10)
    };

    let mut events = vec![(pending, by(&[BANK])), (settled, by(&[BANK]))];
    events.extend(
        [
            without_id,
            with_entries,
            voiding,
            unknown,
            not_pending,
            both,
            pending_and_post,
            on_settled,
        ]
        .into_iter()
        .map(|t| (t, by(&[ALICE, BANK]))),
    );
    let results = book.apply(events);

    assert_eq!(
        statuses(&results),
        [
            EventStatus::Created,
            EventStatus::Created,
            EventStatus::PendingIdMustBeSet,
            EventStatus::PendingFinalizationMustHaveNoEntries,
            EventStatus::PendingFinalizationMustNotVoid,
            EventStatus::TransferNotFound,
            EventStatus::PendingTransferNotMarkedPending,
            EventStatus::PendingFlagRequiresPendingLayer,
            EventStatus::PendingFlagRequiresPendingLayer,
            EventStatus::PendingFlagRequiresPendingLayer,
        ]
    );
}

fn only_a_reservation_writes_the_pending_layer<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let unflagged = book
        .builder()
        .debit(&cash, Layer::Pending, V::amount(10))
        .credit(&wallet, Layer::Pending, V::amount(10))
        .build();
    let half = book
        .builder()
        .debit(&cash, Layer::Settled, V::amount(10))
        .credit(&wallet, Layer::Settled, V::amount(10))
        .debit(&cash, Layer::Pending, V::amount(5))
        .credit(&wallet, Layer::Pending, V::amount(5))
        .build();

    let results = book.apply(vec![(unflagged, by(&[BANK])), (half, by(&[BANK]))]);

    // Pending amounts with no reservation behind them would have no
    // post or void to release them.
    assert_eq!(
        statuses(&results),
        [EventStatus::PendingLayerRequiresPendingFlag; 2]
    );
    assert_eq!(book.net(cash.id, Layer::Pending), 0);
}

fn a_reservation_ends_only_by_its_post_or_void<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let pending = reserve(&mut book, &cash, &wallet, 100);
    let pending_id = pending.id;
    // A void of the reservation would mark it voided and leave it
    // postable, with its Pending amounts never released. Its exact
    // mirror writes the Pending layer without being a reservation; on
    // Settled it names a two-phase transfer; and a reservation voids
    // nothing.
    let mirror = pending.mirrored(book.id());
    let settled_void = Transfer {
        id: book.id(),
        entries: mirror
            .entries
            .iter()
            .map(|e| Entry {
                layer: Layer::Settled,
                ..e.clone()
            })
            .collect(),
        ..mirror.clone()
    };
    let voiding_reservation = Transfer {
        void_of: Some(pending_id),
        ..reserve(&mut book, &wallet, &cash, 100)
    };
    let payment = book.pay(&cash, &wallet, 5);
    let reservation_voiding_payment = Transfer {
        void_of: Some(payment.id),
        ..reserve(&mut book, &wallet, &cash, 5)
    };

    let setup = book.apply(vec![(pending, by(&[BANK])), (payment, by(&[BANK]))]);
    assert_eq!(statuses(&setup), [EventStatus::Created; 2]);
    let results = book.apply(vec![
        (mirror, by(&[BANK, ALICE])),
        (settled_void, by(&[BANK, ALICE])),
        (voiding_reservation, by(&[BANK, ALICE])),
        (reservation_voiding_payment, by(&[BANK, ALICE])),
    ]);

    assert_eq!(
        statuses(&results),
        [
            EventStatus::PendingLayerRequiresPendingFlag,
            EventStatus::VoidMustNotBeTwoPhase,
            EventStatus::VoidMustNotBeTwoPhase,
            EventStatus::VoidMustNotBeTwoPhase,
        ]
    );
    assert!(!book.ledger.voided.contains(&pending_id.0));
    let post = book.finalize(pending_id, TransferFlags::POST_PENDING_TRANSFER);
    assert_eq!(book.submit(post, &[ALICE]), EventStatus::Created);
    assert_eq!(book.net(wallet.id, Layer::Pending), 0);
}

fn an_account_holding_reservations_cannot_close<V: Model>() {
    let mut book = Book::<V>::new();
    let never_negative = AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE;
    let cash = book.open(BANK, Direction::Debit, AccountFlags::NONE);
    let wallet = book.open(ALICE, Direction::Credit, never_negative);
    let dave = book.open(CAROL, Direction::Credit, never_negative);
    let fund = book.pay(&cash, &wallet, 100);
    let hold = reserve(&mut book, &wallet, &dave, 70);
    let hold_id = hold.id;
    // Closing would strand the reservation: a closed account takes no
    // post or void. Neither the payer nor the payee may close.
    let close_payer = book
        .pay(&wallet, &dave, 30)
        .with_flags(TransferFlags::CLOSING_DEBIT);
    let close_payee = book
        .pay(&dave, &wallet, 0)
        .with_flags(TransferFlags::CLOSING_DEBIT);
    let closing_reservation = Transfer {
        flags: TransferFlags::PENDING | TransferFlags::CLOSING_DEBIT,
        ..reserve(&mut book, &wallet, &dave, 10)
    };
    // Even a zero reservation, which leaves the Pending pair at zero,
    // would close an account behind a reservation that is still live.
    let closing_zero_reservation = Transfer {
        flags: TransferFlags::PENDING | TransferFlags::CLOSING_DEBIT,
        ..reserve(&mut book, &cash, &dave, 0)
    };

    let results = book.apply(vec![
        (fund, by(&[BANK])),
        (hold, by(&[ALICE])),
        (close_payer.clone(), by(&[ALICE])),
        (close_payee, by(&[CAROL])),
        (closing_reservation, by(&[ALICE])),
        (closing_zero_reservation, by(&[BANK])),
    ]);
    assert_eq!(
        statuses(&results),
        [
            EventStatus::Created,
            EventStatus::Created,
            EventStatus::ClosingRequiresNoPendingBalance,
            EventStatus::ClosingRequiresNoPendingBalance,
            EventStatus::ClosingRequiresNoPendingBalance,
            EventStatus::ClosingRequiresNoPendingBalance,
        ]
    );

    // Once the reservation is released, the wallet closes.
    let void = book.finalize(hold_id, TransferFlags::VOID_PENDING_TRANSFER);
    let results = book.apply(vec![(void, by(&[CAROL])), (close_payer, by(&[ALICE]))]);
    assert_eq!(statuses(&results), [EventStatus::Created; 2]);
    assert!(book.account(wallet.id).flags.contains(AccountFlags::CLOSED));
}

/// A flagged wallet funded with 100 and a reservation of 70 from it to
/// Dave that lives for 5000, applied at the returned time.
fn held<V: Model>() -> (Book<V>, Account<V>, Account<V>, TransferId, u64) {
    let mut book = Book::<V>::new();
    let never_negative = AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE;
    let cash = book.open(BANK, Direction::Debit, AccountFlags::NONE);
    let wallet = book.open(ALICE, Direction::Credit, never_negative);
    let dave = book.open(CAROL, Direction::Credit, never_negative);
    let fund = book.pay(&cash, &wallet, 100);
    assert_eq!(book.submit(fund, &[BANK]), EventStatus::Created);
    let hold = Transfer {
        timeout: 5_000,
        ..reserve(&mut book, &wallet, &dave, 70)
    };
    let hold_id = hold.id;
    let at = book.tick();
    let r = book.apply_at(vec![(hold, by(&[ALICE]))], at);
    assert_eq!(r[0].status, EventStatus::Created);
    assert_eq!(book.available(wallet.id), 30);
    (book, wallet, dave, hold_id, at)
}

fn a_payee_who_never_finalizes_lets_the_payer_release_at_expiry<V: Model>() {
    let (mut book, wallet, _, hold_id, at) = held::<V>();
    let finalize_at = |book: &mut Book<V>, flag, owners: &[Owner], time| {
        let t = book.finalize(hold_id, flag);
        book.apply_at(vec![(t, by(owners))], time)[0].status
    };
    let (post, void) = (
        TransferFlags::POST_PENDING_TRANSFER,
        TransferFlags::VOID_PENDING_TRANSFER,
    );

    // Before expiry the payer cannot take the reservation back.
    assert_eq!(
        finalize_at(&mut book, void, &[ALICE], at + 4_999),
        EventStatus::Unauthorized
    );
    // At expiry the payee can no longer capture it.
    assert_eq!(
        finalize_at(&mut book, post, &[CAROL], at + 5_000),
        EventStatus::PendingTransferExpired
    );
    // And the payer may release it alone.
    assert_eq!(
        finalize_at(&mut book, void, &[ALICE], at + 5_000),
        EventStatus::Created
    );
    assert_eq!(book.available(wallet.id), 100);
    assert_eq!(
        book.ledger.pending_statuses[&hold_id.0],
        PendingStatus::Voided
    );
}

fn an_expired_reservation_is_released_by_either_side_or_the_host<V: Model>() {
    let void = TransferFlags::VOID_PENDING_TRANSFER;
    for (authority, released) in [
        (Authority::host(), true),
        (by(&[CAROL]), true),
        (by(&[MALLORY]), false),
    ] {
        let (mut book, wallet, _, hold_id, at) = held::<V>();
        let early = book.finalize(hold_id, void);
        let late = book.finalize(hold_id, void);

        let early = book.apply_at(vec![(early, authority.clone())], at + 1);
        let late = book.apply_at(vec![(late, authority.clone())], at + 9_000);

        // The host acts for no owner, so it cannot release early; the
        // payee always may.
        let payee = authority == by(&[CAROL]);
        let expected_early = if payee {
            EventStatus::Created
        } else {
            EventStatus::Unauthorized
        };
        assert_eq!(early[0].status, expected_early, "{authority:?}");
        let expected_late = match (payee, released) {
            (true, _) => EventStatus::PendingTransferAlreadyVoided,
            (false, true) => EventStatus::Created,
            (false, false) => EventStatus::Unauthorized,
        };
        assert_eq!(late[0].status, expected_late, "{authority:?}");
        let available = if released { 100 } else { 30 };
        assert_eq!(book.available(wallet.id), available, "{authority:?}");
    }
}

fn every_reservation_has_a_timeout_and_nothing_else_does<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let pending = reserve(&mut book, &cash, &wallet, 10);
    let forever = Transfer {
        timeout: 0,
        ..reserve(&mut book, &cash, &wallet, 10)
    };
    let timed_payment = book.pay(&cash, &wallet, 10).with_timeout(5);
    let timed_post = book
        .finalize(pending.id, TransferFlags::POST_PENDING_TRANSFER)
        .with_timeout(5);

    let results = book.apply(vec![
        (pending, by(&[BANK])),
        (forever, by(&[BANK])),
        (timed_payment, by(&[BANK])),
        (timed_post, by(&[ALICE])),
    ]);

    assert_eq!(
        statuses(&results),
        [
            EventStatus::Created,
            EventStatus::PendingTimeoutMustBeNonzero,
            EventStatus::TimeoutReservedForPendingTransfer,
            EventStatus::TimeoutReservedForPendingTransfer,
        ]
    );
}

spec!(
    a_post_moves_the_reservation_to_settled,
    a_void_releases_the_reservation_without_settling,
    a_pending_is_finalized_once,
    the_payee_captures_or_releases_and_the_payer_cannot,
    a_reservation_holds_what_a_flagged_account_may_spend,
    a_void_gives_back_what_its_reservation_held,
    a_reservation_cannot_fund_a_spend_before_it_is_posted,
    a_reservation_against_a_flagged_asset_needs_cover,
    finalization_is_checked_before_anything_moves,
    only_a_reservation_writes_the_pending_layer,
    a_reservation_ends_only_by_its_post_or_void,
    an_account_holding_reservations_cannot_close,
    a_payee_who_never_finalizes_lets_the_payer_release_at_expiry,
    an_expired_reservation_is_released_by_either_side_or_the_host,
    every_reservation_has_a_timeout_and_nothing_else_does,
);
