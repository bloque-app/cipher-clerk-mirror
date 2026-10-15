//! Shielded send: alice → bob via the local note pool (L2 graph privacy).
//!
//! Walks through the full L1 + L2 stack from the library API, with no
//! CLI in the loop. Demonstrates:
//!
//!   1. Setting up a clerk with a vault, shielded-pool, and two
//!      account holders.
//!   2. Funding alice from the vault.
//!   3. Bob deriving a `SpendKey` and the corresponding `IncomingViewingKey`
//!      so notes can be addressed to him.
//!   4. Alice sealing a note for bob through the shielded pool — one
//!      kernel transfer, one note commitment inserted into the pool.
//!   5. Bob opening the note: nullifier published, transparent credit
//!      to bob's account, double-spend protection.
//!   6. The chain only sees seal and open; the link between them is
//!      unobservable.
//!
//! Run with:
//!
//!   cargo run --features helpers,viewing-keys,notes --example shielded_send

use cipher_clerk::helpers::{MemLedger, MemOracle};
use cipher_clerk::notes::{Note, NotePool, open, seal};
use cipher_clerk::prelude::*;
use cipher_clerk::viewing_keys::SpendKey;
use rand_core::RngCore;

/// Helper: open an account, signed by the journal's registrar, and
/// confirm the kernel accepts it.
fn open_account(
    ledger: &mut MemLedger,
    oracle: &mut MemOracle,
    journal: JournalId,
    registrar: &Keypair,
    kind: AccountKind,
    currency: u32,
) -> (Account, Keypair) {
    let kp = Keypair::generate();
    let account = Account::open(kind, journal, kp.public, currency, BankCode::Checking);
    let r = cipher_clerk::apply_account_creations(
        ledger,
        &[CreateAccount::signed(account.clone(), &registrar.secret)],
        oracle,
        500_000,
    );
    assert_eq!(r[0].status, EventStatus::Created);
    (account, kp)
}

fn random_rho() -> [u8; 32] {
    let mut buf = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut buf);
    buf
}

fn main() {
    // ============================================================
    // 1. Bootstrap a clerk.
    // ============================================================
    //
    // The journal carries the registrar's pubkey. The vault is the
    // standing asset account that backs deposits; the shielded-pool
    // is a second asset account whose balance mirrors the total
    // value held in the L2 note pool.
    let mut ledger = MemLedger::new();
    let mut oracle = MemOracle::new();
    let registrar = Keypair::generate();
    let journal = ledger.bootstrap_journal(registrar.public, /* code */ 1);
    let usd = Iso4217::USD.as_ledger_id();

    let (alice, alice_kp) = open_account(
        &mut ledger,
        &mut oracle,
        journal,
        &registrar,
        AccountKind::Liability,
        usd,
    );
    let (bob, bob_kp) = open_account(
        &mut ledger,
        &mut oracle,
        journal,
        &registrar,
        AccountKind::Liability,
        usd,
    );
    let (vault, vault_kp) = open_account(
        &mut ledger,
        &mut oracle,
        journal,
        &registrar,
        AccountKind::Asset,
        usd,
    );
    let (shielded_pool, pool_kp) = open_account(
        &mut ledger,
        &mut oracle,
        journal,
        &registrar,
        AccountKind::Asset,
        usd,
    );
    println!("Opened: alice, bob, vault, shielded_pool (USD).");

    // ============================================================
    // 2. Fund alice from the vault.
    // ============================================================
    //
    // A normal transparent transfer. The vault is debited, alice is
    // credited; the kernel checks zero-sum and applies.
    let fund = oracle.commit(200);
    let fund_t = Transfer::builder(journal)
        .debit(&vault, Layer::Settled, fund)
        .credit(&alice, Layer::Settled, fund)
        .signed_with(&[(&vault, &vault_kp.secret)]);
    let r = ledger.apply_batch_with_openings(&[fund_t], &mut oracle, 600_000);
    assert_eq!(r[0].status, EventStatus::Created);
    println!("Funded alice with 200 USD from the vault.");

    // ============================================================
    // 3. Bob's spend key.
    // ============================================================
    //
    // Bob's account auth_key signs transfers debiting his account.
    // For receiving shielded notes he also needs a SpendKey: its
    // public form (`pk = ivk * G`) is what notes are addressed to
    // (`note.owner`); its scalar derives the IVK that unlocks the
    // sealed envelope; its bytes are the input to the per-note
    // nullifier so spends can be detected.
    //
    // In the helper-mode showcase the same keypair plays both roles
    // (auth + spend); production deployments would derive the spend
    // material from a separate seed.
    let bob_spend = SpendKey::from_bytes(bob_kp.secret.to_bytes())
        .expect("bob_kp's secret is a canonical scalar");
    let bob_ivk_pk = bob_kp.public; // owner of notes targeted at bob

    // ============================================================
    // 4. Alice seals a note for bob.
    // ============================================================
    //
    // Build a fresh `Note` with bob's pubkey as the owner. The note
    // carries the asset tag, value, owner pubkey, a Pedersen blinding
    // (private), and a uniqueness nonce `rho` (also private — used
    // in the nullifier derivation).
    //
    // `notes::seal` does the kernel-bridge plumbing:
    //   - Debit alice by `note.value` against the shielded-pool.
    //   - Insert `note.commitment()` into the pool's Merkle tree.
    //   - Return the `ShieldedTransfer` linking the kernel transfer
    //     to the new commitment.
    let mut pool = NotePool::new();
    let note = Note {
        asset_tag: usd,
        value: 50,
        owner: bob_ivk_pk,
        blinding: Blinding::random(&mut rand_core::OsRng),
        rho: random_rho(),
    };
    let stx = seal(
        &mut ledger,
        &mut pool,
        &mut oracle,
        journal,
        &alice,
        &alice_kp.secret,
        &shielded_pool,
        note.clone(),
        700_000,
    )
    .expect("seal succeeds");
    assert!(pool.contains_commitment(&note.commitment().unwrap()));
    println!(
        "Alice sealed 50 USD into a note for bob. Pool commit: {}",
        hex_short(&stx.created[0].0),
    );

    // ============================================================
    // 5. Bob opens the note.
    // ============================================================
    //
    // Bob proves spend authority by deriving the nullifier from his
    // SpendKey + the note's `rho`. The pool refuses any subsequent
    // spend of the same note (double-spend protection). The kernel
    // applies a transparent debit on shielded_pool and a credit on
    // bob's account — the standard ledger update.
    //
    // From the chain's perspective:
    //   - At step 4 the chain saw alice → shielded_pool, value
    //     hidden in a Pedersen commit.
    //   - At step 5 the chain sees shielded_pool → bob, also hidden.
    //   - The two operations are unlinkable: the nullifier reveals
    //     no information about which pool slot was spent.
    let stx = open(
        &mut ledger,
        &mut pool,
        &mut oracle,
        journal,
        &note,
        &bob_spend,
        &shielded_pool,
        &pool_kp.secret,
        &bob,
        800_000,
    )
    .expect("open succeeds");
    assert!(pool.is_spent(&note.nullifier(&bob_spend).expect("canonical blinding")));
    println!(
        "Bob opened the note. Nullifier published: {}",
        hex_short(&stx.spent[0].0),
    );

    // ============================================================
    // 6. Double-spend rejection.
    // ============================================================
    //
    // Trying to spend the same note again is rejected by the pool
    // (the nullifier is already in the spent set). The kernel never
    // sees this case in production — the pool is the source of
    // truth for which notes have been spent.
    match open(
        &mut ledger,
        &mut pool,
        &mut oracle,
        journal,
        &note,
        &bob_spend,
        &shielded_pool,
        &pool_kp.secret,
        &bob,
        900_000,
    ) {
        Err(cipher_clerk::notes::NotePoolError::DoubleSpend) => {
            println!("Second open attempt rejected as DoubleSpend (expected).");
        }
        other => panic!("unexpected: {other:?}"),
    }

    println!("\nL2 shielded send complete.");
    println!(
        "  Pool size: {} commitment(s), {} nullifier(s).",
        pool.commitments.len(),
        pool.nullifiers.len(),
    );
}

fn hex_short(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(16);
    for b in &bytes[..8.min(bytes.len())] {
        s.push_str(&format!("{:02x}", b));
    }
    s.push_str("…");
    s
}
