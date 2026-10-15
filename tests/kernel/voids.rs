//! Voids: an appended transfer that mirrors an earlier one with every
//! direction flipped, at most once per original, under the rule over
//! its own entries.

use super::support::*;

fn a_void_reverses_its_original_once<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let original = book.pay(&cash, &wallet, 100);
    let original_id = original.id;
    let void = original.mirrored(book.id());
    let again = original.mirrored(book.id());

    let results = book.apply(vec![
        (original, by(&[BANK])),
        (void, by(&[BANK, ALICE])),
        (again, by(&[BANK, ALICE])),
    ]);

    assert_eq!(
        statuses(&results),
        [
            EventStatus::Created,
            EventStatus::Created,
            EventStatus::TransferAlreadyVoided
        ]
    );
    assert_eq!(book.net(cash.id, Layer::Settled), 0);
    assert_eq!(book.net(wallet.id, Layer::Settled), 0);
    assert!(book.ledger.voided.contains(&original_id.0));
}

fn a_void_must_mirror_its_original<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let original = book.pay(&cash, &wallet, 100);
    // Balanced, the same accounts, another amount.
    let other_amount = book.pay(&wallet, &cash, 99).voiding(original.id);
    let unflipped = Transfer {
        id: book.id(),
        ..original.clone()
    }
    .voiding(original.id);
    let short = Transfer {
        entries: original.mirrored(TransferId::ZERO).entries[..1].to_vec(),
        ..book.pay(&wallet, &cash, 100).voiding(original.id)
    };

    assert_eq!(book.submit(original, &[BANK]), EventStatus::Created);
    let results = book.apply(
        [other_amount, unflipped, short]
            .into_iter()
            .map(|t| (t, by(&[BANK, ALICE])))
            .collect(),
    );

    assert_eq!(statuses(&results), [EventStatus::VoidEntriesMustMirror; 3]);
}

fn voiding_needs_an_original<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let ghost = book.pay(&cash, &wallet, 1);
    let void = ghost.mirrored(book.id());

    assert_eq!(
        book.submit(void, &[BANK, ALICE]),
        EventStatus::TransferNotFound
    );
}

fn a_void_needs_the_owners_its_mirrored_entries_name<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let bob_wallet = book.open(BOB, Direction::Credit, AccountFlags::NONE);
    let issue = book.pay(&cash, &wallet, 100);
    let push = book.pay(&wallet, &bob_wallet, 40);
    let void_issue = issue.mirrored(book.id());
    let void_push = push.mirrored(book.id());

    let results = book.apply(vec![
        (issue, by(&[BANK])),
        (push, by(&[ALICE])),
        // Voiding the issue spends Alice's deposit and shrinks the
        // bank's cash: both agree.
        (void_issue.clone(), by(&[BANK])),
        (void_issue.clone(), by(&[ALICE])),
        // Voiding a push takes the payment back from Bob: the payer
        // alone cannot.
        (void_push.clone(), by(&[ALICE])),
        (void_push, by(&[BOB])),
        (void_issue, by(&[BANK, ALICE])),
    ]);

    assert_eq!(
        statuses(&results),
        [
            EventStatus::Created,
            EventStatus::Created,
            EventStatus::Unauthorized,
            EventStatus::Unauthorized,
            EventStatus::Unauthorized,
            EventStatus::Created,
            EventStatus::Created,
        ]
    );
    assert_eq!(book.net(wallet.id, Layer::Settled), 0);
    assert_eq!(book.net(bob_wallet.id, Layer::Settled), 0);
}

fn voiding_a_void_reapplies_the_original<V: Model>() {
    let (mut book, cash, wallet) = pair::<V>();
    let original = book.pay(&cash, &wallet, 100);
    let void = original.mirrored(book.id());
    let void_of_void = void.mirrored(book.id());
    let void_id = void.id;

    let results = book.apply(vec![
        (original, by(&[BANK])),
        (void, by(&[BANK, ALICE])),
        (void_of_void, by(&[BANK])),
    ]);

    assert_eq!(statuses(&results), [EventStatus::Created; 3]);
    assert!(book.ledger.voided.contains(&void_id.0));
    // Applied, undone, applied again.
    let settled = book.account(cash.id).balance(Layer::Settled).clone();
    assert_eq!((V::plain(&settled.dr), V::plain(&settled.cr)), (200, 100));
    assert_eq!(book.net(wallet.id, Layer::Settled), 100);
}

spec!(
    a_void_reverses_its_original_once,
    a_void_must_mirror_its_original,
    voiding_needs_an_original,
    a_void_needs_the_owners_its_mirrored_entries_name,
    voiding_a_void_reapplies_the_original,
);
