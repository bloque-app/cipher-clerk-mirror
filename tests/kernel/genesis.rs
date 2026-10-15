//! Account creation, authorized against the journal's registrar. The
//! host writes journals; accounts are created by the kernel.

use super::support::*;

fn fresh<V: Model>(book: &mut Book<V>) -> Account<V> {
    let id = book.id();
    Account::new(id, book.journal, ALICE, USD, 1u16, Direction::Credit)
}

fn create<V: Model>(book: &mut Book<V>, account: Account<V>, authority: Authority) -> EventResult {
    let ts = book.tick();
    apply_account_creations(&mut book.ledger, &[Authorized::new(account, authority)], ts)[0]
}

fn the_registrar_creates_an_account_stamped_by_the_kernel<V: Model>() {
    let mut book = Book::<V>::new();
    let account = fresh(&mut book);
    let id = account.id;

    let result = create(&mut book, account, by(&[REGISTRAR]));

    assert_eq!(result.status, EventStatus::Created);
    assert_ne!(result.timestamp, 0);
    assert_eq!(book.account(id).timestamp, result.timestamp);
}

fn anyone_else_is_unauthorized<V: Model>() {
    let mut book = Book::<V>::new();
    let account = fresh(&mut book);
    let id = account.id;

    // Not even the account's own owner, or the host.
    for authority in [by(&[MALLORY]), by(&[ALICE]), Authority::host()] {
        let result = create(&mut book, account.clone(), authority);
        assert_eq!(result.status, EventStatus::Unauthorized);
    }
    assert!(!book.ledger.accounts.contains_key(&id.0));
}

fn creation_cannot_mint<V: Model>() {
    let mut book = Book::<V>::new();
    let mut account = fresh(&mut book);
    account.balances[Layer::Settled.as_index()].dr = V::amount(42);

    assert_eq!(
        create(&mut book, account, by(&[REGISTRAR])).status,
        EventStatus::BalancesMustBeZeroOnCreate
    );
}

fn an_id_is_created_once<V: Model>() {
    let mut book = Book::<V>::new();
    let account = fresh(&mut book);

    assert_eq!(
        create(&mut book, account.clone(), by(&[REGISTRAR])).status,
        EventStatus::Created
    );
    assert_eq!(
        create(&mut book, account, by(&[REGISTRAR])).status,
        EventStatus::AccountIdAlreadyExists
    );
}

fn the_journal_must_exist<V: Model>() {
    let mut book = Book::<V>::new();
    let account = Account {
        journal_id: JournalId([9; 16]),
        ..fresh(&mut book)
    };

    assert_eq!(
        create(&mut book, account, by(&[REGISTRAR])).status,
        EventStatus::JournalNotFound
    );
}

fn field_checks_refuse_a_malformed_account<V: Model>() {
    let mut book = Book::<V>::new();
    let base = fresh(&mut book);
    let cases = [
        (
            Account {
                id: AccountId::ZERO,
                ..base.clone()
            },
            EventStatus::IdMustNotBeZero,
        ),
        (
            Account {
                journal_id: JournalId::ZERO,
                ..base.clone()
            },
            EventStatus::JournalIdMustNotBeZero,
        ),
        (
            Account {
                timestamp: 1,
                ..base.clone()
            },
            EventStatus::TimestampMustBeZero,
        ),
        (
            Account {
                ledger: 0,
                ..base.clone()
            },
            EventStatus::LedgerMustNotBeZero,
        ),
        // The zero owner is also the Ristretto identity's encoding,
        // which would verify every signature.
        (
            Account {
                owner: [0; 32],
                ..base
            },
            EventStatus::InvalidOwner,
        ),
    ];

    for (account, status) in cases {
        assert_eq!(create(&mut book, account, by(&[REGISTRAR])).status, status);
    }
}

fn creations_are_stamped_in_batch_order<V: Model>() {
    let mut book = Book::<V>::new();
    let accounts = [fresh(&mut book), fresh(&mut book), fresh(&mut book)];

    let results = apply_account_creations(
        &mut book.ledger,
        &accounts.map(|a| Authorized::new(a, by(&[REGISTRAR]))),
        100,
    );

    let stamps: Vec<u64> = results.iter().map(|r| r.timestamp).collect();
    assert_eq!(stamps, [98, 99, 100]);
}

spec!(
    the_registrar_creates_an_account_stamped_by_the_kernel,
    anyone_else_is_unauthorized,
    creation_cannot_mint,
    an_id_is_created_once,
    the_journal_must_exist,
    field_checks_refuse_a_malformed_account,
    creations_are_stamped_in_batch_order,
);
