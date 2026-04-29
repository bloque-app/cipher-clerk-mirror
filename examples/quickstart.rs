//! Quick-start, with concept explanations inline.
//!
//! Walks through the four moving parts of a private double-entry ledger
//! built with mini-clerk:
//!
//!   1. The **ledger** (storage) and the **oracle** (private inputs).
//!   2. A **journal** with a **registrar** that authorizes new accounts.
//!   3. **Accounts** — asset (debit-normal) and liability (credit-normal).
//!   4. A balanced **transfer** with hidden amounts, signed by the
//!      account holder being debited.
//!
//! Run with:
//!   cargo run --features helpers --example quickstart

use cipher_clerk::helpers::{MemLedger, MemOracle};
use cipher_clerk::prelude::*;

fn main() {
    // ============================================================
    // 1. Ledger and oracle.
    // ============================================================
    //
    // A `LedgerState` impl holds the world state — accounts, transfers,
    // journals, idempotency keys, voided-transfer marks. `MemLedger` is
    // a BTreeMap-backed in-memory implementation we ship for tests and
    // prototyping; in production you'd plug in real storage.
    //
    // An `Oracle` is the kernel's private-input port. When the kernel
    // needs to verify a hidden `Amount`, it asks the oracle for the
    // integer value and the blinding that opens it. `MemOracle` keeps
    // a side-table of (Amount → opening) and provides a `commit(value)`
    // helper that builds an Amount AND records its opening in one call.
    let mut ledger = MemLedger::new();
    let mut oracle = MemOracle::new();

    // ============================================================
    // 2. Journal + registrar.
    // ============================================================
    //
    // A *journal* is a named scope inside which accounts live and
    // transact with each other. Think of it as a single company's
    // books, or a single product's books — accounts in different
    // journals can't transact directly.
    //
    // Each journal has a *registrar*: the public key whose signature
    // authorizes new accounts in this journal. This is the one piece
    // of bootstrap that happens off-kernel: the host writes the first
    // journal directly. From here on, account creations are
    // kernel-proven.
    let registrar = Keypair::generate();
    let journal = ledger.bootstrap_journal(registrar.public, /* code */ 1);

    // ============================================================
    // 3. Accounts.
    // ============================================================
    //
    // Each account has its own keypair. The public half goes on the
    // account record (as `auth_key`); the secret stays with the
    // account holder and is used to sign transfers that debit them.
    //
    // `Account::asset` is shorthand for a debit-normal account
    // (balance = debits − credits, must be ≥ 0 if flagged). Use
    // `Account::liability` for credit-normal accounts. Both auto-
    // generate a fresh AccountId.
    //
    // The `ledger` field (840 here = ISO 4217 USD) tags the currency.
    // Two accounts on different `ledger` values cannot directly
    // transact. The `code` is application-defined account-type tagging
    // (e.g. "checking", "savings", "AR"); the kernel does not interpret it.
    let alice_kp = Keypair::generate();
    let bob_kp = Keypair::generate();
    let alice = Account::asset(journal, alice_kp.public, /* USD */ 840, 100);
    let bob = Account::liability(journal, bob_kp.public, /* USD */ 840, 200);

    // To bring accounts into existence, the registrar signs each one.
    // `CreateAccount::signed` packages the account body with the
    // registrar's signature. The kernel verifies the signature against
    // the journal's `registrar_auth_key`, checks balances are zero
    // (creation cannot mint), and persists the account.
    let create_results = cipher_clerk::apply_account_creations(
        &mut ledger,
        &[
            CreateAccount::signed(alice.clone(), &registrar.secret),
            CreateAccount::signed(bob.clone(), &registrar.secret),
        ],
        &mut oracle,
        /* batch seed timestamp */ 500_000,
    );
    for r in &create_results {
        assert_eq!(r.status, EventStatus::Created);
    }
    println!("opened two accounts: alice (asset) and bob (liability)");

    // ============================================================
    // 4. Build & sign a balanced transfer.
    // ============================================================
    //
    // `oracle.commit(100)` builds an Amount that hides the value 100
    // behind a fresh random blinding, AND records the opening so the
    // kernel can later verify it. Without that recording, the kernel
    // wouldn't be able to range-check the amount.
    //
    // `Transfer::builder(journal)` is a fluent builder that pulls
    // per-entry boilerplate (transfer_id, entry_id, journal_id,
    // ledger, code) from the builder and the touched accounts.
    //
    // `signed_with` takes (account, secret_key) pairs and looks up
    // the right key for each debited account by id — no need to
    // remember the kernel's first-appearance ordering convention.
    let amount = oracle.commit(100);
    let transfer = Transfer::builder(journal)
        .debit(&alice, Layer::Settled, amount)
        .credit(&bob, Layer::Settled, amount)
        .signed_with(&[(&alice, &alice_kp.secret)]);

    // ============================================================
    // 5. Apply.
    // ============================================================
    //
    // `apply_batch` is the kernel's main entry point: it validates and
    // applies a slice of transfers. Returns one `EventResult` per
    // event; `Created` means accepted, anything else is a closed
    // EventStatus describing why it was rejected.
    //
    // The `1_000_000` is the host-stamped batch seed timestamp. The
    // kernel derives a strictly-monotonic per-event timestamp from it
    // (no clock reads inside the kernel — that's what makes
    // re-execution deterministic).
    let results = cipher_clerk::apply_batch(&mut ledger, &[transfer], &mut oracle, 1_000_000);
    println!("transfer status:           {:?}", results[0].status);
    println!("kernel-stamped timestamp:  {}", results[0].timestamp);
    assert_eq!(results[0].status, EventStatus::Created);

    // Inspect the resulting balance. `account.balance(Layer::Settled)`
    // returns the (dr, cr) pair of commitment bytes. Anyone can read
    // them, but only parties holding the matching blinding can recover
    // the underlying value.
    let alice_after = &ledger.accounts[&alice.id.0];
    println!(
        "alice settled-layer dr (first 8 bytes): {:02x?}",
        &alice_after.balance(Layer::Settled).dr.0[..8]
    );

    println!("\nBalanced double-entry transfer posted with hidden amount.");
}
