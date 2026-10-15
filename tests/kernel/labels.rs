//! An entry's `ledger` and `code` must equal its account's. Zero-sum
//! groups entries by their own labels, so a mislabelled entry would let
//! a debtor convert between currencies at 1:1 on their own authority.

use super::support::*;

/// Alice's USD and EUR wallets and the bank's USD and EUR vaults.
struct Desk<V> {
    book: Book<V>,
    alice_usd: Account<V>,
    alice_eur: Account<V>,
    vault_usd: Account<V>,
    vault_eur: Account<V>,
}

fn desk<V: Model>() -> Desk<V> {
    let mut book = Book::new();
    let mut open = |owner, ledger, code: u16, normal| {
        let id = book.id();
        let journal = book.journal;
        book.create(Account::new(id, journal, owner, ledger, code, normal))
    };
    Desk {
        alice_usd: open(ALICE, USD, 100, Direction::Credit),
        alice_eur: open(ALICE, EUR, 100, Direction::Credit),
        vault_usd: open(BANK, USD, 1, Direction::Debit),
        vault_eur: open(BANK, EUR, 1, Direction::Debit),
        book,
    }
}

/// `amount` from `from` to `to` on `layer`, both entries labelled
/// `(ledger, code)` whatever the accounts' own labels.
fn labelled<V: Model>(
    book: &mut Book<V>,
    from: &Account<V>,
    to: &Account<V>,
    amount: u64,
    (ledger, code): (u32, u16),
    layer: Layer,
) -> Transfer<V> {
    book.builder()
        .entry(Entry::debit(
            from.id,
            layer,
            V::amount(amount),
            ledger,
            code,
        ))
        .entry(Entry::credit(to.id, layer, V::amount(amount), ledger, code))
        .build()
}

fn a_one_to_one_cross_currency_conversion_is_refused<V: Model>() {
    let Desk {
        mut book,
        alice_usd,
        alice_eur,
        ..
    } = desk::<V>();
    // Both entries labelled USD: the USD group sums to zero, and Alice
    // is the only owner the rule asks for.
    let t = labelled(
        &mut book,
        &alice_usd,
        &alice_eur,
        100,
        (USD, 100),
        Layer::Settled,
    );
    let id = t.id;

    assert_eq!(book.submit(t, &[ALICE]), EventStatus::EntryLedgerMismatch);
    assert!(!book.ledger.transfers.contains_key(&id.0));
    assert_eq!(book.net(alice_eur.id, Layer::Settled), 0);
}

fn an_entry_code_differing_from_its_account_is_refused<V: Model>() {
    let Desk {
        mut book,
        alice_usd,
        vault_usd,
        ..
    } = desk::<V>();
    // The currency matches; only the code label is wrong.
    let t = labelled(
        &mut book,
        &alice_usd,
        &vault_usd,
        5,
        (USD, 300),
        Layer::Settled,
    );

    assert_eq!(
        book.submit(t, &[ALICE, BANK]),
        EventStatus::EntryLedgerMismatch
    );
}

fn a_two_currency_exchange_passes_and_balances_per_currency<V: Model>() {
    let Desk {
        mut book,
        alice_usd,
        alice_eur,
        vault_usd,
        vault_eur,
    } = desk::<V>();
    // Labelled by their accounts, a one-way move between currencies is
    // simply unbalanced.
    let one_way = book.pay(&alice_usd, &alice_eur, 100);
    // 100 USD for 90 EUR: the vaults' cash moves too, so the bank
    // agrees.
    let exchange = book
        .builder()
        .debit(&alice_usd, Layer::Settled, V::amount(100))
        .credit(&vault_usd, Layer::Settled, V::amount(100))
        .debit(&vault_eur, Layer::Settled, V::amount(90))
        .credit(&alice_eur, Layer::Settled, V::amount(90))
        .build();

    let results = book.apply(vec![
        (one_way, by(&[ALICE])),
        (exchange.clone(), by(&[ALICE])),
        (exchange, by(&[ALICE, BANK])),
    ]);

    assert_eq!(
        statuses(&results),
        [
            EventStatus::UnbalancedTransfer,
            EventStatus::Unauthorized,
            EventStatus::Created
        ]
    );
    // Alice's USD claim and the USD vault each fell by 100; her EUR
    // claim and the EUR vault each grew by 90.
    let net = |a: &Account<V>| book.net(a.id, Layer::Settled);
    assert_eq!(
        [&alice_usd, &vault_usd, &alice_eur, &vault_eur].map(net),
        [-100, -100, 90, 90]
    );
}

/// Stores `t` as accepted without the kernel, as a ledger written by an
/// earlier version could hold it.
fn inject<V: Model>(book: &mut Book<V>, t: Transfer<V>) {
    book.ledger.put_transfer(t);
}

fn finalizing_a_mislabelled_pending_is_refused<V: Model>() {
    for flag in [
        TransferFlags::POST_PENDING_TRANSFER,
        TransferFlags::VOID_PENDING_TRANSFER,
    ] {
        let Desk {
            mut book,
            alice_usd,
            alice_eur,
            ..
        } = desk::<V>();
        let pending = labelled(
            &mut book,
            &alice_usd,
            &alice_eur,
            100,
            (USD, 100),
            Layer::Pending,
        )
        .with_flags(TransferFlags::PENDING)
        .with_timeout(TIMEOUT);
        let pending_id = pending.id;
        inject(&mut book, pending);
        book.ledger
            .mark_pending_status(&pending_id, PendingStatus::Pending);
        let finalize = book.finalize(pending_id, flag);

        assert_eq!(
            book.submit(finalize, &[ALICE]),
            EventStatus::EntryLedgerMismatch,
            "{flag:?}"
        );
        assert_eq!(
            book.ledger.pending_statuses.get(&pending_id.0),
            Some(&PendingStatus::Pending)
        );
    }
}

fn a_void_mirroring_a_mislabelled_original_is_refused<V: Model>() {
    let Desk {
        mut book,
        alice_usd,
        alice_eur,
        ..
    } = desk::<V>();
    let original = labelled(
        &mut book,
        &alice_eur,
        &alice_usd,
        100,
        (USD, 100),
        Layer::Settled,
    );
    let void = original.mirrored(book.id());
    inject(&mut book, original);

    assert_eq!(
        book.submit(void, &[ALICE]),
        EventStatus::EntryLedgerMismatch
    );
}

fn a_void_whose_codes_differ_does_not_mirror<V: Model>() {
    let Desk {
        mut book,
        alice_usd,
        vault_usd,
        ..
    } = desk::<V>();
    let original = book.pay(&alice_usd, &vault_usd, 10);
    let mut void = original.mirrored(book.id());
    for e in &mut void.entries {
        e.code = e.code.wrapping_add(1);
    }

    assert_eq!(book.submit(original, &[ALICE, BANK]), EventStatus::Created);
    // The mirror check comes before authority.
    assert_eq!(book.submit(void, &[]), EventStatus::VoidEntriesMustMirror);
}

spec!(
    a_one_to_one_cross_currency_conversion_is_refused,
    an_entry_code_differing_from_its_account_is_refused,
    a_two_currency_exchange_passes_and_balances_per_currency,
    finalizing_a_mislabelled_pending_is_refused,
    a_void_mirroring_a_mislabelled_original_is_refused,
    a_void_whose_codes_differ_does_not_mirror,
);
