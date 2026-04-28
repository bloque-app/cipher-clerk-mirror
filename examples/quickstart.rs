//! Quick-start: bootstrap a journal, create two accounts, post a
//! balanced transfer with a hidden amount.
//!
//! Run with:
//!   cargo run --features helpers --example quickstart

use mini_clerk::helpers::{MemLedger, MemOracle};
use mini_clerk::prelude::*;

fn main() {
    let mut ledger = MemLedger::new();
    let mut oracle = MemOracle::new();

    // ----- bootstrap a journal (off-kernel, one-time) -----
    let journal_id = JournalId::random();
    let registrar = Keypair::generate(&mut rand_core::OsRng);
    ledger.put_journal(
        Journal::new(journal_id, registrar.public, /* journal-type code */ 1),
        &mut oracle,
    );

    // ----- create two accounts via kernel-proven CreateAccount events -----
    let alice_kp = Keypair::generate(&mut rand_core::OsRng);
    let bob_kp = Keypair::generate(&mut rand_core::OsRng);
    let alice = Account::new(
        AccountId::random(), journal_id, alice_kp.public, 840, 100, Direction::Debit,
    );
    let bob = Account::new(
        AccountId::random(), journal_id, bob_kp.public, 840, 200, Direction::Credit,
    );
    let creates = vec![
        CreateAccount::signed(alice.clone(), &registrar.secret),
        CreateAccount::signed(bob.clone(),   &registrar.secret),
    ];
    let r = mini_clerk::apply_account_creations(&mut ledger, &creates, &mut oracle, 500_000);
    for status in &r { assert_eq!(status.status, EventStatus::Created); }
    println!("opened two accounts: alice (asset) and bob (liability)");

    // ----- build a balanced transfer -----
    // oracle.commit(value) builds an Amount AND records its opening so
    // the kernel can later reveal it. Same Amount on both entries
    // makes zero-sum trivially hold.
    let amount = oracle.commit(100);
    let tx_id = TransferId::random();
    let entries = vec![
        Entry::debit(EntryId::random(), tx_id, journal_id, alice.id, Layer::Settled, amount, 840, 100),
        Entry::credit(EntryId::random(), tx_id, journal_id, bob.id, Layer::Settled, amount, 840, 200),
    ];
    let transfer = Transfer::new(
        tx_id, journal_id, TxTemplateId::random(), entries, vec![],
    ).signed_by(&[&alice_kp.secret]);

    // ----- apply -----
    let results = mini_clerk::apply_batch(&mut ledger, &[transfer], &mut oracle, 1_000_000);
    println!("transfer status:           {:?}", results[0].status);
    println!("kernel-stamped timestamp:  {}", results[0].timestamp);
    assert_eq!(results[0].status, EventStatus::Created);

    let alice_after = &ledger.accounts[&alice.id.0];
    println!(
        "alice settled-layer dr (first 8 bytes): {:02x?}",
        &alice_after.balance(Layer::Settled).dr.0[..8]
    );

    println!("\nBalanced double-entry transfer posted with hidden amount.");
}
