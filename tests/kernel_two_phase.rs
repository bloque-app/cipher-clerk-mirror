//! Two-phase pending transfers: PENDING → POST_PENDING_TRANSFER /
//! VOID_PENDING_TRANSFER. Mirrors TigerBeetle's pending/post/void
//! lifecycle but using our Layer::Pending balance bucket as the
//! reservation site.
//!
//! Run with `cargo test --features helpers`.

#![cfg(feature = "helpers")]

use cipher_clerk::helpers::{MemLedger, MemOracle};
use cipher_clerk::prelude::*;
use cipher_clerk::state::PendingStatus;

fn opened_pair() -> (
    MemLedger,
    MemOracle,
    JournalId,
    Account,
    Keypair,
    Account,
    Keypair,
) {
    let mut ledger = MemLedger::new();
    let mut oracle = MemOracle::new();
    let registrar = Keypair::generate();
    let journal = ledger.bootstrap_journal(registrar.public, 1);
    let alice_kp = Keypair::generate();
    let bob_kp = Keypair::generate();
    let alice = Account::asset(journal, alice_kp.public, 840, 100);
    let bob = Account::liability(journal, bob_kp.public, 840, 200);
    let r = cipher_clerk::apply_account_creations(
        &mut ledger,
        &[
            CreateAccount::signed(alice.clone(), &registrar.secret),
            CreateAccount::signed(bob.clone(), &registrar.secret),
        ],
        &mut oracle,
        500_000,
    );
    for s in &r {
        assert_eq!(s.status, EventStatus::Created);
    }
    (ledger, oracle, journal, alice, alice_kp, bob, bob_kp)
}

#[test]
fn pending_then_post_moves_balance_to_settled() {
    let (mut ledger, mut oracle, journal, alice, alice_kp, bob, _bob_kp) = opened_pair();

    let amount = oracle.commit(100);
    let pending = Transfer::builder(journal)
        .debit(&alice, Layer::Pending, amount)
        .credit(&bob, Layer::Pending, amount)
        .flags(TransferFlags::PENDING)
        .signed_with(&[(&alice, &alice_kp.secret)]);
    let pending_id = pending.id;

    let r = cipher_clerk::apply_batch(&mut ledger, &[pending], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::Created);

    // Balance is on Pending, not Settled.
    assert_ne!(
        ledger.accounts[&alice.id.0].balance(Layer::Pending).dr,
        Amount::ZERO
    );
    assert_eq!(
        ledger.accounts[&alice.id.0].balance(Layer::Settled).dr,
        Amount::ZERO
    );

    // Post the pending. Posting transfer has no entries; just pending_id + flag.
    let post = Transfer::draft(TransferId::random(), journal, vec![])
        .finalizing(pending_id)
        .with_flags(TransferFlags::POST_PENDING_TRANSFER)
        .signed_by(&[&alice_kp.secret]);
    let r = cipher_clerk::apply_batch(&mut ledger, &[post], &mut oracle, 2_000_000);
    assert_eq!(r[0].status, EventStatus::Created, "{:?}", r);

    // Pending released, Settled now holds the value.
    assert_eq!(
        ledger.accounts[&alice.id.0].balance(Layer::Pending).dr,
        Amount::ZERO
    );
    assert_ne!(
        ledger.accounts[&alice.id.0].balance(Layer::Settled).dr,
        Amount::ZERO
    );

    // Pending status is Posted.
    assert_eq!(
        ledger.pending_statuses[&pending_id.0],
        PendingStatus::Posted
    );
}

#[test]
fn pending_then_void_releases_without_settling() {
    let (mut ledger, mut oracle, journal, alice, alice_kp, bob, _bob_kp) = opened_pair();

    let amount = oracle.commit(100);
    let pending = Transfer::builder(journal)
        .debit(&alice, Layer::Pending, amount)
        .credit(&bob, Layer::Pending, amount)
        .flags(TransferFlags::PENDING)
        .signed_with(&[(&alice, &alice_kp.secret)]);
    let pending_id = pending.id;
    let r = cipher_clerk::apply_batch(&mut ledger, &[pending], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::Created);

    // Void the pending.
    let void = Transfer::draft(TransferId::random(), journal, vec![])
        .finalizing(pending_id)
        .with_flags(TransferFlags::VOID_PENDING_TRANSFER)
        .signed_by(&[&alice_kp.secret]);
    let r = cipher_clerk::apply_batch(&mut ledger, &[void], &mut oracle, 2_000_000);
    assert_eq!(r[0].status, EventStatus::Created);

    // Both Pending and Settled are zero again.
    assert_eq!(
        ledger.accounts[&alice.id.0].balance(Layer::Pending).dr,
        Amount::ZERO
    );
    assert_eq!(
        ledger.accounts[&alice.id.0].balance(Layer::Settled).dr,
        Amount::ZERO
    );
    assert_eq!(
        ledger.pending_statuses[&pending_id.0],
        PendingStatus::Voided
    );
}

#[test]
fn cannot_double_finalize() {
    let (mut ledger, mut oracle, journal, alice, alice_kp, bob, _bob_kp) = opened_pair();
    let amount = oracle.commit(100);
    let pending = Transfer::builder(journal)
        .debit(&alice, Layer::Pending, amount)
        .credit(&bob, Layer::Pending, amount)
        .flags(TransferFlags::PENDING)
        .signed_with(&[(&alice, &alice_kp.secret)]);
    let pending_id = pending.id;
    cipher_clerk::apply_batch(&mut ledger, &[pending], &mut oracle, 1_000_000);

    // Post once → ok.
    let post1 = Transfer::draft(TransferId::random(), journal, vec![])
        .finalizing(pending_id)
        .with_flags(TransferFlags::POST_PENDING_TRANSFER)
        .signed_by(&[&alice_kp.secret]);
    let r = cipher_clerk::apply_batch(&mut ledger, &[post1], &mut oracle, 2_000_000);
    assert_eq!(r[0].status, EventStatus::Created);

    // Try to void the now-posted pending → rejected.
    let void = Transfer::draft(TransferId::random(), journal, vec![])
        .finalizing(pending_id)
        .with_flags(TransferFlags::VOID_PENDING_TRANSFER)
        .signed_by(&[&alice_kp.secret]);
    let r = cipher_clerk::apply_batch(&mut ledger, &[void], &mut oracle, 3_000_000);
    assert_eq!(r[0].status, EventStatus::PendingTransferAlreadyPosted);

    // Try to post again → also rejected.
    let post2 = Transfer::draft(TransferId::random(), journal, vec![])
        .finalizing(pending_id)
        .with_flags(TransferFlags::POST_PENDING_TRANSFER)
        .signed_by(&[&alice_kp.secret]);
    let r = cipher_clerk::apply_batch(&mut ledger, &[post2], &mut oracle, 4_000_000);
    assert_eq!(r[0].status, EventStatus::PendingTransferAlreadyPosted);
}

#[test]
fn pending_with_settled_layer_entry_is_rejected() {
    let (mut ledger, mut oracle, journal, alice, alice_kp, bob, _bob_kp) = opened_pair();
    let amount = oracle.commit(100);
    // PENDING flag but entries on Settled — kernel must reject.
    let bad = Transfer::builder(journal)
        .debit(&alice, Layer::Settled, amount)
        .credit(&bob, Layer::Settled, amount)
        .flags(TransferFlags::PENDING)
        .signed_with(&[(&alice, &alice_kp.secret)]);
    let r = cipher_clerk::apply_batch(&mut ledger, &[bad], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::PendingFlagRequiresPendingLayer);
}

#[test]
fn finalize_unknown_pending_is_rejected() {
    let (mut ledger, mut oracle, journal, _alice, alice_kp, _bob, _bob_kp) = opened_pair();
    let post = Transfer::draft(TransferId::random(), journal, vec![])
        .finalizing(TransferId::random()) // nonexistent
        .with_flags(TransferFlags::POST_PENDING_TRANSFER)
        .signed_by(&[&alice_kp.secret]);
    let r = cipher_clerk::apply_batch(&mut ledger, &[post], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::TransferNotFound);
}

#[test]
fn void_of_cannot_end_a_pending() {
    let (mut ledger, mut oracle, journal, alice, alice_kp, bob, bob_kp) = opened_pair();
    let amount = oracle.commit(100);
    let pending = Transfer::builder(journal)
        .debit(&alice, Layer::Pending, amount)
        .credit(&bob, Layer::Pending, amount)
        .flags(TransferFlags::PENDING)
        .signed_with(&[(&alice, &alice_kp.secret)]);
    let pending_id = pending.id;
    let r = cipher_clerk::apply_batch(&mut ledger, &[pending], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::Created);

    // The payee mirror-voids the pending. Accepted, it would reverse the
    // entries yet leave the pending postable.
    let mirror = Transfer::builder(journal)
        .voiding(pending_id)
        .credit(&alice, Layer::Pending, amount)
        .debit(&bob, Layer::Pending, amount)
        .signed_with(&[(&bob, &bob_kp.secret)]);
    let r = cipher_clerk::apply_batch(&mut ledger, &[mirror], &mut oracle, 2_000_000);
    assert_eq!(r[0].status, EventStatus::PendingFinalizationMustNotVoid);
    assert!(!ledger.voided.contains(&pending_id.0));

    // It ends by its own post.
    let post = Transfer::draft(TransferId::random(), journal, vec![])
        .finalizing(pending_id)
        .with_flags(TransferFlags::POST_PENDING_TRANSFER)
        .signed_by(&[&alice_kp.secret]);
    let r = cipher_clerk::apply_batch(&mut ledger, &[post], &mut oracle, 3_000_000);
    assert_eq!(r[0].status, EventStatus::Created);
    let b = &ledger.accounts[&bob.id.0];
    assert_eq!(b.balance(Layer::Settled).cr, amount);
    assert_eq!(b.balance(Layer::Pending), &BalancePair::ZERO);
    assert_eq!(
        ledger.pending_statuses[&pending_id.0],
        PendingStatus::Posted
    );
}
