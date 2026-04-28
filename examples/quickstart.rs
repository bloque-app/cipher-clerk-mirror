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
    let registrar = Keypair::generate();
    let journal = ledger.bootstrap_journal(registrar.public, /* code */ 1);

    // ----- create two accounts via kernel-proven CreateAccount events -----
    let alice_kp = Keypair::generate();
    let bob_kp = Keypair::generate();
    let alice = Account::asset(journal, alice_kp.public, /* ISO 4217 USD */ 840, 100);
    let bob   = Account::liability(journal, bob_kp.public, 840, 200);

    let r = mini_clerk::apply_account_creations(
        &mut ledger,
        &[CreateAccount::signed(alice.clone(), &registrar.secret),
          CreateAccount::signed(bob.clone(),   &registrar.secret)],
        &mut oracle, 500_000);
    for s in &r { assert_eq!(s.status, EventStatus::Created); }
    println!("opened two accounts: alice (asset) and bob (liability)");

    // ----- build & sign a balanced transfer -----
    let amount = oracle.commit(100);
    let transfer = Transfer::builder(journal)
        .debit(&alice, Layer::Settled, amount)
        .credit(&bob,  Layer::Settled, amount)
        .signed_with(&[(&alice, &alice_kp.secret)]);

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
