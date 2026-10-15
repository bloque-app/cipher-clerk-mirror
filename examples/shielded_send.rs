//! Shielded send: alice → bob via the local note pool (L2, a prototype
//! that is not for value).
//!
//! Walks through the note pool from the library API, with no CLI in
//! the loop. Demonstrates:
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
//!   6. What the ledger still sees: the transparent legs of seal and
//!      open, which link them by amount until a zk proof hides them.
//!
//! Run with:
//!
//!   cargo run --features helpers,viewing-keys,notes --example shielded_send

use cipher_clerk::crypto::Blinding;
use cipher_clerk::helpers::MemLedger;
use cipher_clerk::notes::{Note, NotePool, open, seal};
use cipher_clerk::prelude::*;
use cipher_clerk::viewing_keys::SpendKey;
use rand_core::RngCore;

/// Helper: open an account for `holder` under the journal's registrar,
/// and confirm the kernel accepts it.
fn open_account(
    ledger: &mut MemLedger,
    journal: JournalId,
    registrar: Owner,
    kind: AccountKind,
    holder: Holder,
    currency: u32,
) -> Account<Value> {
    let account = Account::open(
        AccountId::from_os_rng(),
        kind,
        journal,
        holder,
        currency,
        BankCode::Checking,
    )
    .expect("the holder may hold this kind");
    let r = cipher_clerk::apply_account_creations(
        ledger,
        &[Authorized::new(account.clone(), Authority::of([registrar]))],
        500_000,
    );
    assert_eq!(r[0].status, EventStatus::Created);
    account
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
    // The journal names its registrar, here the clerk's operator. The
    // vault is the standing asset account that backs deposits; the
    // shielded pool is a second asset account whose balance mirrors
    // the total value held in the L2 note pool. The operator holds
    // both; Alice and Bob hold their deposits. The clerk acts as the
    // host: it names the owners each event acts for.
    let mut ledger = MemLedger::new();
    let operator: Owner = [0x0C; 32];
    let journal = ledger.bootstrap_journal(JournalId::from_os_rng(), operator, /* code */ 1);
    let usd = Iso4217::USD.as_ledger_id();
    let alice_kp = Keypair::generate(&mut rand_core::OsRng);
    let bob_kp = Keypair::generate(&mut rand_core::OsRng);

    let mut create = |kind, holder| open_account(&mut ledger, journal, operator, kind, holder, usd);
    let alice = create(AccountKind::Liability, Holder::User(alice_kp.public.0));
    let bob = create(AccountKind::Liability, Holder::User(bob_kp.public.0));
    let vault = create(AccountKind::Asset, Holder::Operator(operator));
    let shielded_pool = create(AccountKind::Asset, Holder::Operator(operator));
    println!("Opened: alice, bob, vault, shielded_pool (USD).");

    // ============================================================
    // 2. Fund alice from the vault.
    // ============================================================
    //
    // A normal transparent transfer. The vault is debited, alice is
    // credited; the kernel checks zero-sum and the operator's authority
    // over the vault, and applies.
    let fund_t = Transfer::builder(TransferId::from_os_rng(), journal)
        .debit(&vault, Layer::Settled, Value(200))
        .credit(&alice, Layer::Settled, Value(200))
        .build();
    let r = cipher_clerk::apply_batch(
        &mut ledger,
        &[Authorized::new(fund_t, Authority::of([operator]))],
        600_000,
    );
    assert_eq!(r[0].status, EventStatus::Created);
    println!("Funded alice with 200 USD from the vault.");

    // ============================================================
    // 3. Bob's spend key.
    // ============================================================
    //
    // Bob's account is owned by his public key. For receiving
    // shielded notes he also needs a SpendKey: its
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
    //   - Debit alice by `note.value` against the shielded pool, on
    //     the authority of Alice and of the operator, whose pool asset
    //     the credit shrinks.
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
        journal,
        TransferId::from_os_rng(),
        &alice,
        &shielded_pool,
        Authority::of([alice.owner, operator]),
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
    // bob's account, on the operator's authority over the pool.
    //
    // From the ledger's perspective:
    //   - At step 4 it saw alice → shielded_pool, 50 USD.
    //   - At step 5 it sees shielded_pool → bob, 50 USD.
    //   - The nullifier reveals nothing about which pool slot was
    //     spent, but the amounts and timing link the two: the zk
    //     proof that would hide them is not built.
    let stx = open(
        &mut ledger,
        &mut pool,
        journal,
        TransferId::from_os_rng(),
        &note,
        &bob_spend,
        &shielded_pool,
        &bob,
        Authority::of([operator]),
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
        journal,
        TransferId::from_os_rng(),
        &note,
        &bob_spend,
        &shielded_pool,
        &bob,
        Authority::of([operator]),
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
    s.push('…');
    s
}
