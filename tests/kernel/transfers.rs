//! Plain transfers: field checks, zero-sum per `(ledger, layer)`,
//! multi-entry shapes and replay.

use super::support::*;

fn a_balanced_transfer_is_accepted_and_stamped<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let issue = book.pay(&cash, &wallet, 12_345);
    let id = issue.id;

    let results = book.apply(vec![(issue, by(&[BANK]))]);

    assert_eq!(results[0].status, EventStatus::Created);
    assert_ne!(results[0].timestamp, 0);
    assert_eq!(book.net(cash.id, Layer::Settled), 12_345);
    assert_eq!(book.net(wallet.id, Layer::Settled), 12_345);
    assert_eq!(book.ledger.transfers[&id.0].timestamp, results[0].timestamp);
    assert_eq!(book.account(wallet.id).timestamp, results[0].timestamp);
}

fn an_unbalanced_transfer_is_refused<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let unbalanced = book
        .builder()
        .debit(&cash, Layer::Settled, V::amount(100))
        .credit(&wallet, Layer::Settled, V::amount(101))
        .build();

    assert_eq!(
        book.submit(unbalanced, &[BANK]),
        EventStatus::UnbalancedTransfer
    );
    assert_eq!(book.net(cash.id, Layer::Settled), 0);
}

fn a_debit_below_zero_on_a_flagged_account_is_refused<V: Model>() {
    let mut book = Book::<V>::new();
    let wallet = book.open(
        ALICE,
        Direction::Credit,
        AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE,
    );
    let cash = book.open(BANK, Direction::Debit, AccountFlags::NONE);
    let overdraft = book.pay(&wallet, &cash, 100);

    assert_eq!(
        book.submit(overdraft, &[ALICE, BANK]),
        EventStatus::BalanceMustNotBeNegative
    );
    assert_eq!(book.net(wallet.id, Layer::Settled), 0);
}

fn three_debits_and_three_credits_on_one_layer<V: Model>() {
    let mut book = Book::<V>::new();
    let debtors =
        [BANK, CAROL, MALLORY].map(|o| book.open(o, Direction::Debit, AccountFlags::NONE));
    let creditors =
        [ALICE, BOB, CAROL].map(|o| book.open(o, Direction::Credit, AccountFlags::NONE));
    // Debits 10 + 20 + 30 = 60; credits 25 + 15 + 20 = 60.
    let mut t = book.builder();
    for (a, v) in debtors.iter().zip([10, 20, 30]) {
        t = t.debit(a, Layer::Settled, V::amount(v));
    }
    for (a, v) in creditors.iter().zip([25, 15, 20]) {
        t = t.credit(a, Layer::Settled, V::amount(v));
    }

    assert_eq!(
        book.submit(t.build(), &[BANK, CAROL, MALLORY]),
        EventStatus::Created
    );
    let nets =
        |accounts: &[Account<V>; 3]| accounts.each_ref().map(|a| book.net(a.id, Layer::Settled));
    assert_eq!(nets(&debtors), [10, 20, 30]);
    assert_eq!(nets(&creditors), [25, 15, 20]);
}

fn each_currency_balances_on_its_own<V: Model>() {
    let mut book = Book::<V>::new();
    let open = |book: &mut Book<V>, owner, ledger, normal| {
        let a = Account::new(book.id(), book.journal, owner, ledger, 1u16, normal);
        book.create(a)
    };
    let cash_usd = open(&mut book, BANK, USD, Direction::Debit);
    let wallet_usd = open(&mut book, ALICE, USD, Direction::Credit);
    let cash_eur = open(&mut book, BANK, EUR, Direction::Debit);
    let wallet_eur = open(&mut book, ALICE, EUR, Direction::Credit);
    let both = |book: &mut Book<V>, eur_credit| {
        book.builder()
            .debit(&cash_usd, Layer::Settled, V::amount(100))
            .credit(&wallet_usd, Layer::Settled, V::amount(100))
            .debit(&cash_eur, Layer::Settled, V::amount(50))
            .credit(&wallet_eur, Layer::Settled, V::amount(eur_credit))
            .build()
    };
    // USD balances and EUR does not: the transfer is refused whole.
    let lopsided = both(&mut book, 51);
    let balanced = both(&mut book, 50);

    let results = book.apply(vec![(lopsided, by(&[BANK])), (balanced, by(&[BANK]))]);

    assert_eq!(
        statuses(&results),
        [EventStatus::UnbalancedTransfer, EventStatus::Created]
    );
    assert_eq!(book.net(wallet_usd.id, Layer::Settled), 100);
    assert_eq!(book.net(wallet_eur.id, Layer::Settled), 50);
}

fn a_reservation_balances_on_the_pending_layer<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let reserve = |book: &mut Book<V>, credited: u64| {
        book.builder()
            .debit(&cash, Layer::Pending, V::amount(40))
            .credit(&wallet, Layer::Pending, V::amount(credited))
            .flags(TransferFlags::PENDING)
            .timeout(TIMEOUT)
            .build()
    };
    let skewed = reserve(&mut book, 30);
    let balanced = reserve(&mut book, 40);

    let results = book.apply(vec![(skewed, by(&[BANK])), (balanced, by(&[BANK]))]);

    // Every transfer writes one layer, so zero-sum per layer holds the
    // Pending layer to its own balance.
    assert_eq!(
        statuses(&results),
        [EventStatus::UnbalancedTransfer, EventStatus::Created]
    );
    assert_eq!(book.net(cash.id, Layer::Pending), 40);
    assert_eq!(book.net(cash.id, Layer::Settled), 0);
}

fn a_self_transfer_nets_to_zero<V: Model>() {
    let (mut book, cash, _) = pair::<V>();
    let t = book
        .builder()
        .debit(&cash, Layer::Settled, V::amount(77))
        .credit(&cash, Layer::Settled, V::amount(77))
        .build();

    assert_eq!(book.submit(t, &[BANK]), EventStatus::Created);
    let pair = book.account(cash.id).balance(Layer::Settled).clone();
    assert_eq!((V::plain(&pair.dr), V::plain(&pair.cr)), (77, 77));
}

fn zero_amounts_are_accepted_under_their_owner<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let nothing = book.pay(&cash, &wallet, 0);

    assert_eq!(book.submit(nothing, &[BANK]), EventStatus::Created);
    assert_eq!(book.net(wallet.id, Layer::Settled), 0);
}

fn a_replayed_transfer_is_refused<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let issue = book.pay(&cash, &wallet, 100);

    // No external id: only the transfer id stops the replay.
    assert_eq!(book.submit(issue.clone(), &[BANK]), EventStatus::Created);
    assert_eq!(
        book.submit(issue, &[BANK]),
        EventStatus::TransferIdAlreadyExists
    );
    assert_eq!(book.net(wallet.id, Layer::Settled), 100);
}

fn an_external_id_is_used_once<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let eid = ExternalId([42; 32]);
    let first = book.pay(&cash, &wallet, 1).with_external_id(eid);
    let second = book.pay(&cash, &wallet, 2).with_external_id(eid);

    let results = book.apply(vec![(first, by(&[BANK])), (second, by(&[BANK]))]);

    assert_eq!(
        statuses(&results),
        [EventStatus::Created, EventStatus::ExternalIdAlreadyUsed]
    );
}

fn field_checks_come_first<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let zero_id = Transfer {
        id: TransferId::ZERO,
        ..book.pay(&cash, &wallet, 1)
    };
    let zero_journal = Transfer {
        journal_id: JournalId::ZERO,
        ..book.pay(&cash, &wallet, 1)
    };
    let empty = book.builder().build();
    let stray_pending_id = book.pay(&cash, &wallet, 1).finalizing(book.id());
    let stamped = Transfer {
        timestamp: 5,
        ..book.pay(&cash, &wallet, 1)
    };

    let results = book.apply(
        [zero_id, zero_journal, empty, stray_pending_id, stamped]
            .into_iter()
            .map(|t| (t, by(&[BANK])))
            .collect(),
    );

    assert_eq!(
        statuses(&results),
        [
            EventStatus::IdMustNotBeZero,
            EventStatus::JournalIdMustNotBeZero,
            EventStatus::EntriesMustNotBeEmpty,
            EventStatus::PendingIdMustNotBeSet,
            EventStatus::TimestampMustBeZero,
        ]
    );
}

fn every_account_must_exist_and_share_the_journal<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let other = JournalId([9; 16]);
    book.ledger.put_journal(Journal::new(other, REGISTRAR, 1));
    let foreign_id = book.id();
    let foreign = book.create(Account::new(
        foreign_id,
        other,
        BOB,
        USD,
        1u16,
        Direction::Credit,
    ));
    let missing = Account {
        id: book.id(),
        ..wallet.clone()
    };
    let to_foreign = book.pay(&cash, &foreign, 1);
    let to_missing = book.pay(&cash, &missing, 1);

    let results = book.apply(vec![(to_foreign, by(&[BANK])), (to_missing, by(&[BANK]))]);

    assert_eq!(
        statuses(&results),
        [
            EventStatus::AccountsMustHaveSameJournal,
            EventStatus::AccountNotFound
        ]
    );
}

spec!(
    a_balanced_transfer_is_accepted_and_stamped,
    an_unbalanced_transfer_is_refused,
    a_debit_below_zero_on_a_flagged_account_is_refused,
    three_debits_and_three_credits_on_one_layer,
    each_currency_balances_on_its_own,
    a_reservation_balances_on_the_pending_layer,
    a_self_transfer_nets_to_zero,
    zero_amounts_are_accepted_under_their_owner,
    a_replayed_transfer_is_refused,
    an_external_id_is_used_once,
    field_checks_come_first,
    every_account_must_exist_and_share_the_journal,
);
