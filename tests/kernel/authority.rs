//! The authority rule: every entry needs its account owner's authority,
//! except a credit to a credit-normal account. `IMPORTED` needs the
//! host marker, and account creation the journal's registrar. An
//! authority limited to an account set acts only for the accounts it
//! names.

use super::support::*;

/// A bank and its customers, the accounts the rule is stated on.
struct Bank<V> {
    book: Book<V>,
    /// The bank's cash: debit-normal, may go negative.
    reserve: Account<V>,
    /// Alice's and Bob's deposits: credit-normal, never negative.
    wallet: Account<V>,
    bob_wallet: Account<V>,
    /// Assets Alice and Mallory hold: debit-normal.
    alice_asset: Account<V>,
    mallory_asset: Account<V>,
}

fn bank<V: Model>() -> Bank<V> {
    let mut book = Book::new();
    let never_negative = AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE;
    Bank {
        reserve: book.open(BANK, Direction::Debit, AccountFlags::NONE),
        wallet: book.open(ALICE, Direction::Credit, never_negative),
        bob_wallet: book.open(BOB, Direction::Credit, never_negative),
        alice_asset: book.open(ALICE, Direction::Debit, never_negative),
        mallory_asset: book.open(MALLORY, Direction::Debit, AccountFlags::NONE),
        book,
    }
}

fn a_credit_cannot_drain_a_debit_normal_account<V: Model>() {
    let Bank {
        mut book,
        reserve,
        alice_asset,
        mallory_asset,
        ..
    } = bank::<V>();
    let fund = book.pay(&alice_asset, &reserve, 50);
    let drain = book.pay(&mallory_asset, &alice_asset, 50);

    let results = book.apply(vec![
        (fund, by(&[ALICE, BANK])),
        // Mallory debits her own asset and credits Alice's, which
        // lowers it: Alice must agree.
        (drain.clone(), by(&[MALLORY])),
        (drain, by(&[MALLORY, ALICE])),
    ]);

    assert_eq!(
        statuses(&results),
        [
            EventStatus::Created,
            EventStatus::Unauthorized,
            EventStatus::Created
        ]
    );
    assert_eq!(book.net(alice_asset.id, Layer::Settled), 0);
}

fn a_deposit_needs_the_owner_of_the_asset_it_debits<V: Model>() {
    let Bank {
        mut book,
        reserve,
        wallet,
        ..
    } = bank::<V>();
    // Alice records cash the bank never received.
    let deposit = book.pay(&reserve, &wallet, 100);

    let results = book.apply(vec![
        (deposit.clone(), by(&[ALICE])),
        (deposit, by(&[BANK])),
    ]);

    assert_eq!(
        statuses(&results),
        [EventStatus::Unauthorized, EventStatus::Created]
    );
}

fn a_push_payment_needs_only_the_payer_and_a_withdrawal_both_sides<V: Model>() {
    let Bank {
        mut book,
        reserve,
        wallet,
        bob_wallet,
        ..
    } = bank::<V>();
    let issue = book.pay(&reserve, &wallet, 100);
    let push = book.pay(&wallet, &bob_wallet, 10);
    let withdrawal = book.pay(&wallet, &reserve, 20);

    let results = book.apply(vec![
        (issue, by(&[BANK])),
        (push, by(&[ALICE])),
        // The bank pays the cash out, so it must agree.
        (withdrawal.clone(), by(&[ALICE])),
        (withdrawal, by(&[ALICE, BANK])),
    ]);

    assert_eq!(
        statuses(&results),
        [
            EventStatus::Created,
            EventStatus::Created,
            EventStatus::Unauthorized,
            EventStatus::Created,
        ]
    );
    assert_eq!(book.net(wallet.id, Layer::Settled), 70);
    assert_eq!(book.net(bob_wallet.id, Layer::Settled), 10);
}

fn a_debit_cannot_spend_another_owners_deposit<V: Model>() {
    let Bank {
        mut book,
        reserve,
        wallet,
        ..
    } = bank::<V>();
    let mallory_wallet = book.open(MALLORY, Direction::Credit, AccountFlags::NONE);
    let issue = book.pay(&reserve, &wallet, 100);
    // Mallory debits Alice's wallet into her own: a deposit is spent
    // only by its owner.
    let theft = book.pay(&wallet, &mallory_wallet, 100);

    let results = book.apply(vec![
        (issue, by(&[BANK])),
        (theft.clone(), by(&[MALLORY])),
        (theft, by(&[ALICE])),
    ]);

    assert_eq!(
        statuses(&results),
        [
            EventStatus::Created,
            EventStatus::Unauthorized,
            EventStatus::Created
        ]
    );
    assert_eq!(book.net(mallory_wallet.id, Layer::Settled), 100);
}

fn an_event_nobody_authorized_is_refused<V: Model>() {
    let Bank {
        mut book, wallet, ..
    } = bank::<V>();
    let eid = ExternalId([5; 32]);
    let created_at = book.account(wallet.id).timestamp;
    // A zero credit is balanced and needs no owner by the entry rule.
    let nothing = book
        .builder()
        .credit(&wallet, Layer::Settled, V::amount(0))
        .external_id(eid)
        .build();

    let results = book.apply(vec![
        (nothing.clone(), Authority::default()),
        (nothing.clone(), by(&[MALLORY])),
    ]);

    assert_eq!(
        statuses(&results),
        [EventStatus::Unauthorized, EventStatus::Unauthorized]
    );
    assert_eq!(book.account(wallet.id).timestamp, created_at);
    assert!(!book.ledger.external_ids.contains(&eid.0));
    // Its owner may still send it.
    assert_eq!(book.submit(nothing, &[ALICE]), EventStatus::Created);
}

fn an_account_stored_with_the_zero_owner_answers_to_no_one<V: Model>() {
    let Bank {
        mut book, wallet, ..
    } = bank::<V>();
    // Stored directly, as a ledger written before creation refused the
    // zero owner could hold it.
    let id = book.id();
    let orphan = Account::new(id, book.journal, [0; 32], USD, 1u16, Direction::Debit);
    book.ledger.put_account(orphan.clone());
    let drain = book.pay(&orphan, &wallet, 100);

    let results = book.apply(vec![
        (drain.clone(), Authority::of([[0; 32]])),
        (drain, Authority::of(OWNERS_ALL).with_host()),
    ]);

    assert_eq!(statuses(&results), [EventStatus::Unauthorized; 2]);
}

const OWNERS_ALL: [Owner; 6] = [REGISTRAR, BANK, ALICE, BOB, CAROL, MALLORY];

fn imports_need_the_host_and_closing_credits_the_creditor<V: Model>() {
    let Bank {
        mut book,
        reserve,
        wallet,
        ..
    } = bank::<V>();
    let imported_at = |book: &mut Book<V>, timestamp| Transfer {
        flags: TransferFlags::IMPORTED,
        timestamp,
        ..book.pay(&reserve, &wallet, 1)
    };
    let created_at = book.account(wallet.id).timestamp;
    let bank_as_host = || by(&[BANK]).with_host();
    let closing = book.pay(&reserve, &wallet, 1);
    let closing = closing.with_flags(TransferFlags::CLOSING_CREDIT);

    let events = vec![
        (imported_at(&mut book, created_at + 1), by(&[BANK])),
        // The marker confers no owner.
        (imported_at(&mut book, created_at + 1), Authority::host()),
        (imported_at(&mut book, 0), bank_as_host()),
        (imported_at(&mut book, created_at), bank_as_host()),
        // A push payment that closes Alice's wallet needs Alice.
        (closing.clone(), by(&[BANK])),
    ];
    assert_eq!(
        statuses(&book.apply(events)),
        [
            EventStatus::ImportedRequiresHost,
            EventStatus::Unauthorized,
            EventStatus::ImportedTimestampMustBeNonzero,
            EventStatus::ImportedTimestampMustPostdateAccount,
            EventStatus::Unauthorized,
        ]
    );

    let imported = imported_at(&mut book, created_at + 1);
    let ts = book.tick();
    let accepted = book.apply_at(
        vec![(imported, bank_as_host()), (closing, by(&[ALICE, BANK]))],
        ts,
    );
    assert_eq!(
        accepted,
        [
            EventResult {
                timestamp: created_at + 1,
                status: EventStatus::Created
            },
            EventResult {
                timestamp: ts,
                status: EventStatus::Created
            },
        ]
    );
    assert!(book.account(wallet.id).flags.contains(AccountFlags::CLOSED));
}

fn the_value_model_checks_sums_nets_and_range<V: Model>() {
    let Bank {
        mut book,
        reserve,
        wallet,
        ..
    } = bank::<V>();
    let issue = book.pay(&reserve, &wallet, 100);
    let overdraft = book.pay(&wallet, &reserve, 101);
    let spend_all = book.pay(&wallet, &reserve, 100);
    // The reserve's debits would pass the model's range.
    let overflow = book.pay(&reserve, &wallet, u64::MAX);
    let unbalanced = book
        .builder()
        .debit(&reserve, Layer::Settled, V::amount(5))
        .credit(&wallet, Layer::Settled, V::amount(4))
        .build();

    let results = book.apply(vec![
        (issue, by(&[BANK])),
        (overdraft, by(&[ALICE, BANK])),
        (spend_all, by(&[ALICE, BANK])),
        (overflow, by(&[BANK])),
        (unbalanced, by(&[BANK])),
    ]);

    assert_eq!(
        statuses(&results),
        [
            EventStatus::Created,
            EventStatus::BalanceMustNotBeNegative,
            EventStatus::Created,
            EventStatus::OverflowsBalance,
            EventStatus::UnbalancedTransfer,
        ]
    );
    assert_eq!(book.net(wallet.id, Layer::Settled), 0);
}

fn account_creation_is_authorized_against_the_registrar<V: Model>() {
    let mut book = Book::<V>::new();
    // A registrar the host wrote as zero matches no authority.
    let unset = JournalId([7; 16]);
    book.ledger.put_journal(Journal::new(unset, [0; 32], 1));
    let reserve = Account::<V>::new(book.id(), book.journal, BANK, USD, 1u16, Direction::Debit);
    let ownerless = Account {
        owner: [0; 32],
        ..reserve.clone()
    };
    let unset_reserve = Account {
        journal_id: unset,
        ..reserve.clone()
    };

    let results = apply_account_creations(
        &mut book.ledger,
        &[
            Authorized::new(reserve.clone(), by(&[BANK])),
            Authorized::new(reserve.clone(), Authority::host()),
            Authorized::new(unset_reserve, Authority::of([[0; 32]])),
            Authorized::new(ownerless, by(&[REGISTRAR])),
            Authorized::new(reserve, by(&[REGISTRAR])),
        ],
        10,
    );

    assert_eq!(
        statuses(&results),
        [
            EventStatus::Unauthorized,
            EventStatus::Unauthorized,
            EventStatus::Unauthorized,
            EventStatus::InvalidOwner,
            EventStatus::Created,
        ]
    );
}

fn a_limited_authority_acts_only_for_the_accounts_it_names<V: Model>() {
    let Bank {
        mut book,
        reserve,
        wallet,
        bob_wallet,
        ..
    } = bank::<V>();
    let savings = book.open(ALICE, Direction::Credit, AccountFlags::NONE);
    let fund = |book: &mut Book<V>, to: &Account<V>| book.pay(&reserve, to, 100);
    let funds = vec![
        (fund(&mut book, &wallet), by(&[BANK])),
        (fund(&mut book, &savings), by(&[BANK])),
    ];
    assert_eq!(statuses(&book.apply(funds)), [EventStatus::Created; 2]);
    // An app Alice granted her wallet, and not her savings.
    let app = by(&[ALICE]).limited_to([wallet.id]);
    let from_wallet = book.pay(&wallet, &bob_wallet, 10);
    let from_savings = book.pay(&savings, &bob_wallet, 10);
    let reservation = book
        .builder()
        .debit(&bob_wallet, Layer::Pending, V::amount(5))
        .credit(&savings, Layer::Pending, V::amount(5))
        .flags(TransferFlags::PENDING)
        .timeout(TIMEOUT)
        .build();
    let capture = book.finalize(reservation.id, TransferFlags::POST_PENDING_TRANSFER);

    let results = book.apply(vec![
        (from_wallet, app.clone()),
        (from_savings, app.clone()),
        (reservation, by(&[BOB])),
        // The payee's capture names her savings, which the app may not
        // act for.
        (capture.clone(), app.clone()),
        (capture, by(&[ALICE])),
    ]);

    assert_eq!(
        statuses(&results),
        [
            EventStatus::Created,
            EventStatus::Unauthorized,
            EventStatus::Created,
            EventStatus::Unauthorized,
            EventStatus::Created,
        ]
    );
    assert_eq!(book.net(savings.id, Layer::Settled), 105);
    // Narrowing again never widens.
    let narrower = app.clone().limited_to([wallet.id, savings.id]);
    assert_eq!(narrower.accounts(), Some(&[wallet.id][..]));
    assert!(!app.limited_to([savings.id]).controls(&wallet));
}

fn a_limited_registrar_creates_only_the_accounts_it_names<V: Model>() {
    let mut book = Book::<V>::new();
    let open = |book: &mut Book<V>| {
        Account::<V>::new(book.id(), book.journal, ALICE, USD, 1u16, Direction::Credit)
    };
    let (named, other) = (open(&mut book), open(&mut book));
    let registrar = by(&[REGISTRAR]).limited_to([named.id]);

    let results = apply_account_creations(
        &mut book.ledger,
        &[
            Authorized::new(other, registrar.clone()),
            Authorized::new(named, registrar),
        ],
        10,
    );

    assert_eq!(
        statuses(&results),
        [EventStatus::Unauthorized, EventStatus::Created]
    );
}

fn an_account_may_refuse_pushes<V: Model>() {
    let Bank {
        mut book, reserve, ..
    } = bank::<V>();
    let merchant = book.open(CAROL, Direction::Credit, AccountFlags::CREDITS_NEED_OWNER);
    let push = |book: &mut Book<V>| book.pay(&reserve, &merchant, 10);
    let unsolicited = push(&mut book);
    let accepted = push(&mut book);

    let results = book.apply(vec![
        (unsolicited, by(&[BANK])),
        (accepted, by(&[BANK, CAROL])),
    ]);

    assert_eq!(
        statuses(&results),
        [EventStatus::Unauthorized, EventStatus::Created]
    );
    assert_eq!(book.net(merchant.id, Layer::Settled), 10);
}

spec!(
    an_account_may_refuse_pushes,
    a_limited_authority_acts_only_for_the_accounts_it_names,
    a_limited_registrar_creates_only_the_accounts_it_names,
    a_credit_cannot_drain_a_debit_normal_account,
    a_deposit_needs_the_owner_of_the_asset_it_debits,
    a_push_payment_needs_only_the_payer_and_a_withdrawal_both_sides,
    a_debit_cannot_spend_another_owners_deposit,
    an_event_nobody_authorized_is_refused,
    an_account_stored_with_the_zero_owner_answers_to_no_one,
    imports_need_the_host_and_closing_credits_the_creditor,
    the_value_model_checks_sums_nets_and_range,
    account_creation_is_authorized_against_the_registrar,
);

#[test]
fn a_user_cannot_open_a_debit_normal_account() {
    use cipher_clerk::conventions::{AccountKind, Holder, UserMayNotHold};
    for kind in [AccountKind::Asset, AccountKind::Expense] {
        assert_eq!(
            Account::<Value>::open(
                AccountId([7; 16]),
                kind,
                JOURNAL,
                Holder::User(ALICE),
                USD,
                1u16
            ),
            Err(UserMayNotHold(kind))
        );
        let custody = Account::<Value>::open(
            AccountId([7; 16]),
            kind,
            JOURNAL,
            Holder::Operator(BANK),
            USD,
            1u16,
        );
        assert_eq!(custody.map(|a| a.normal_balance), Ok(Direction::Debit));
    }
    for kind in [
        AccountKind::Liability,
        AccountKind::Equity,
        AccountKind::Revenue,
    ] {
        let wallet = Account::<Value>::open(
            AccountId([7; 16]),
            kind,
            JOURNAL,
            Holder::User(ALICE),
            USD,
            1u16,
        );
        assert_eq!(
            wallet.map(|a| (a.owner, a.normal_balance)),
            Ok((ALICE, Direction::Credit))
        );
    }
}
