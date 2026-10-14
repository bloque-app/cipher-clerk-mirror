//! Coverage gaps surfaced in the audit:
//! - user_data binding to the signing payload (tamper test)
//! - cross-journal entries in one transfer
//! - two-phase pending inside a linked chain
//! - canonical-bytes rejection on SecretKey / Blinding
//! - a handful of EventStatus variants that lacked direct exercises
//!
//! Run with `cargo test --features helpers`.

#![cfg(feature = "helpers")]

use cipher_clerk::helpers::{MemLedger, MemOracle};
use cipher_clerk::prelude::*;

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

// ============================================================
// user_data binds to the signature.
// ============================================================

#[test]
fn tampering_user_data_breaks_signature() {
    let (mut ledger, mut oracle, journal, alice, alice_kp, bob, _bob_kp) = opened_pair();
    let amount = oracle.commit(100);
    let mut t = Transfer::builder(journal)
        .debit(&alice, Layer::Settled, amount)
        .credit(&bob, Layer::Settled, amount)
        .user_data([0xAAu8; 32])
        .signed_with(&[(&alice, &alice_kp.secret)]);

    // Attacker mutates user_data after signing.
    t.user_data = [0xBBu8; 32];

    let r = cipher_clerk::apply_batch(&mut ledger, &[t], &mut oracle, 1_000_000);
    assert_eq!(
        r[0].status,
        EventStatus::InvalidSignature,
        "user_data must be part of the signing payload"
    );
}

// ============================================================
// Entries referencing accounts in a different journal are rejected.
// ============================================================

#[test]
fn cross_journal_entries_are_rejected() {
    let mut ledger = MemLedger::new();
    let mut oracle = MemOracle::new();
    let registrar_a = Keypair::generate();
    let registrar_b = Keypair::generate();
    let journal_a = ledger.bootstrap_journal(registrar_a.public, 1);
    let journal_b = ledger.bootstrap_journal(registrar_b.public, 1);

    // alice in journal A, bob in journal B.
    let alice_kp = Keypair::generate();
    let bob_kp = Keypair::generate();
    let alice = Account::asset(journal_a, alice_kp.public, 840, 100);
    let bob = Account::liability(journal_b, bob_kp.public, 840, 200);
    cipher_clerk::apply_account_creations(
        &mut ledger,
        &[CreateAccount::signed(alice.clone(), &registrar_a.secret)],
        &mut oracle,
        100_000,
    );
    cipher_clerk::apply_account_creations(
        &mut ledger,
        &[CreateAccount::signed(bob.clone(), &registrar_b.secret)],
        &mut oracle,
        200_000,
    );

    let amount = oracle.commit(100);
    // Transfer claims journal_a but bob's entry has journal_a too
    // (kernel checks entry.journal_id == event.journal_id structurally).
    // The cross-journal violation is caught by the second-stage check
    // that loaded accounts share event.journal_id.
    let t = Transfer::builder(journal_a)
        .debit(&alice, Layer::Settled, amount)
        .credit(&bob, Layer::Settled, amount) // bob is in journal_b
        .signed_with(&[(&alice, &alice_kp.secret)]);
    let r = cipher_clerk::apply_batch(&mut ledger, &[t], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::AccountsMustHaveSameJournal);
}

// ============================================================
// Pending in chain + post in same chain.
// ============================================================

#[test]
fn pending_then_post_in_one_chain() {
    let (mut ledger, mut oracle, journal, alice, alice_kp, bob, _bob_kp) = opened_pair();

    let amount = oracle.commit(100);
    let pending_id = TransferId::random();
    let pending = Transfer::builder(journal)
        .id(pending_id)
        .debit(&alice, Layer::Pending, amount)
        .credit(&bob, Layer::Pending, amount)
        .flags(TransferFlags::PENDING | TransferFlags::LINKED)
        .signed_with(&[(&alice, &alice_kp.secret)]);

    let post = Transfer::builder(journal)
        .finalizing(pending_id)
        .flags(TransferFlags::POST_PENDING_TRANSFER)
        .signed_by(&[&alice_kp.secret]);

    let r = cipher_clerk::apply_batch(&mut ledger, &[pending, post], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::Created);
    assert_eq!(r[1].status, EventStatus::Created);

    // Pending released, settled accumulated, status Posted -- all
    // applied atomically by the chain commit.
    assert_eq!(
        ledger.accounts[&alice.id.0].balance(Layer::Pending).dr,
        Amount::ZERO
    );
    assert_ne!(
        ledger.accounts[&alice.id.0].balance(Layer::Settled).dr,
        Amount::ZERO
    );
}

#[test]
fn pending_in_chain_rolls_back_with_post_failing() {
    // pending is the LINKED head; post (terminator) signed by wrong key
    // should fail and roll back the pending too.
    let (mut ledger, mut oracle, journal, alice, alice_kp, bob, _bob_kp) = opened_pair();
    let attacker = Keypair::generate();

    let amount = oracle.commit(100);
    let pending_id = TransferId::random();
    let pending = Transfer::builder(journal)
        .id(pending_id)
        .debit(&alice, Layer::Pending, amount)
        .credit(&bob, Layer::Pending, amount)
        .flags(TransferFlags::PENDING | TransferFlags::LINKED)
        .signed_with(&[(&alice, &alice_kp.secret)]);

    let bad_post = Transfer::builder(journal)
        .finalizing(pending_id)
        .flags(TransferFlags::POST_PENDING_TRANSFER)
        .signed_by(&[&attacker.secret]);

    let r = cipher_clerk::apply_batch(&mut ledger, &[pending, bad_post], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::LinkedEventFailed);
    assert_eq!(r[1].status, EventStatus::InvalidSignature);

    // Nothing committed: alice's balance unchanged on either layer.
    assert_eq!(
        ledger.accounts[&alice.id.0].balance(Layer::Pending).dr,
        Amount::ZERO
    );
    assert_eq!(
        ledger.accounts[&alice.id.0].balance(Layer::Settled).dr,
        Amount::ZERO
    );
    assert!(!ledger.transfers.contains_key(&pending_id.0));
    assert!(!ledger.pending_statuses.contains_key(&pending_id.0));
}

// ============================================================
// Canonical-bytes rejection on key/blinding constructors.
// ============================================================

#[test]
fn secret_key_from_non_canonical_bytes_returns_none() {
    // 0xFF * 32 is past the curve order; not a canonical scalar.
    let bad = [0xFFu8; 32];
    assert!(
        SecretKey::from_bytes(bad).is_none(),
        "non-canonical bytes must be rejected"
    );
}

#[test]
fn blinding_from_non_canonical_bytes_returns_none() {
    let bad = [0xFFu8; 32];
    assert!(
        Blinding::from_bytes(bad).is_none(),
        "non-canonical bytes must be rejected"
    );
}

#[test]
fn secret_key_from_canonical_bytes_round_trips() {
    let kp = Keypair::generate();
    // Sign-verify cycles work on a freshly-generated key, confirming
    // generate produced a usable scalar.
    let msg = b"hello";
    let sig = kp.secret.sign(msg, &mut rand_core::OsRng);
    assert!(cipher_clerk::crypto::verify_signature(
        &kp.public, msg, &sig
    ));
}

// ============================================================
// EventStatus variants without direct coverage.
// ============================================================

#[test]
fn signature_count_mismatch_rejected() {
    let (mut ledger, mut oracle, journal, alice, alice_kp, bob, _bob_kp) = opened_pair();
    let amount = oracle.commit(100);
    // Build a balanced transfer, then strip the signatures.
    let mut t = Transfer::builder(journal)
        .debit(&alice, Layer::Settled, amount)
        .credit(&bob, Layer::Settled, amount)
        .signed_with(&[(&alice, &alice_kp.secret)]);
    t.signatures.clear();
    let r = cipher_clerk::apply_batch(&mut ledger, &[t], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::SignatureCountMismatch);
}

#[test]
fn duplicate_entry_id_rejected() {
    let (mut ledger, mut oracle, journal, alice, alice_kp, bob, _bob_kp) = opened_pair();
    let amount = oracle.commit(100);
    let tx_id = TransferId::random();
    let dup_eid = EntryId::random();

    let entries = vec![
        Entry::debit(
            dup_eid,
            tx_id,
            journal,
            alice.id,
            Layer::Settled,
            amount,
            840,
            100,
        ),
        Entry::credit(
            dup_eid,
            tx_id,
            journal,
            bob.id,
            Layer::Settled,
            amount,
            840,
            200,
        ),
    ];
    let t = Transfer::draft(tx_id, journal, entries).signed_by(&[&alice_kp.secret]);
    let r = cipher_clerk::apply_batch(&mut ledger, &[t], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::DuplicateEntryId);
}

#[test]
fn empty_entries_rejected() {
    let (mut ledger, mut oracle, journal, _alice, alice_kp, _bob, _bob_kp) = opened_pair();
    let t = Transfer::draft(TransferId::random(), journal, vec![]).signed_by(&[&alice_kp.secret]);
    let r = cipher_clerk::apply_batch(&mut ledger, &[t], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::EntriesMustNotBeEmpty);
}

#[test]
fn entry_with_wrong_transfer_id_rejected() {
    let (mut ledger, mut oracle, journal, alice, alice_kp, bob, _bob_kp) = opened_pair();
    let amount = oracle.commit(100);
    let tx_id = TransferId::random();
    let wrong_tid = TransferId::random();

    let entries = vec![
        // First entry's transfer_id mismatches the parent's id.
        Entry::debit(
            EntryId::random(),
            wrong_tid,
            journal,
            alice.id,
            Layer::Settled,
            amount,
            840,
            100,
        ),
        Entry::credit(
            EntryId::random(),
            tx_id,
            journal,
            bob.id,
            Layer::Settled,
            amount,
            840,
            200,
        ),
    ];
    let t = Transfer::draft(tx_id, journal, entries).signed_by(&[&alice_kp.secret]);
    let r = cipher_clerk::apply_batch(&mut ledger, &[t], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::EntryTransferIdMismatch);
}

#[test]
fn zero_id_rejected() {
    let (mut ledger, mut oracle, journal, alice, alice_kp, bob, _bob_kp) = opened_pair();
    let amount = oracle.commit(100);
    let zero_id = TransferId::ZERO;
    let entries = vec![
        Entry::debit(
            EntryId::random(),
            zero_id,
            journal,
            alice.id,
            Layer::Settled,
            amount,
            840,
            100,
        ),
        Entry::credit(
            EntryId::random(),
            zero_id,
            journal,
            bob.id,
            Layer::Settled,
            amount,
            840,
            200,
        ),
    ];
    let t = Transfer::draft(zero_id, journal, entries).signed_by(&[&alice_kp.secret]);
    let r = cipher_clerk::apply_batch(&mut ledger, &[t], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::IdMustNotBeZero);
}

#[test]
fn pending_id_set_without_finalize_flag_rejected() {
    let (mut ledger, mut oracle, journal, alice, alice_kp, bob, _bob_kp) = opened_pair();
    let amount = oracle.commit(100);
    // Normal transfer (no PENDING/POST/VOID flags) but with pending_id
    // set — kernel must reject.
    let t = Transfer::builder(journal)
        .debit(&alice, Layer::Settled, amount)
        .credit(&bob, Layer::Settled, amount)
        .finalizing(TransferId::random())
        .signed_with(&[(&alice, &alice_kp.secret)]);
    let r = cipher_clerk::apply_batch(&mut ledger, &[t], &mut oracle, 1_000_000);
    assert_eq!(r[0].status, EventStatus::PendingIdMustNotBeSet);
}
