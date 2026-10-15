//! Cross-clerk transparent payment via a signed voucher.
//!
//! Two independent clerks share a parent or chain. Alice on clerk A
//! pays bob on clerk B; the value crosses through a peer-bound
//! pseudo-account on each side and is carried by a signed
//! `Voucher` that anchors to clerk A's state-root.
//!
//! Walks through:
//!
//!   1. Bootstrap two independent clerks (each its own ledger, oracle,
//!      registrar, and clerk signing key).
//!   2. Set up the peer-bound pseudo-accounts: outgoing-to-bob's-clerk
//!      on A, incoming-from-alice's-clerk on B.
//!   3. Alice produces a `Voucher` — a local debit on A plus a sealed
//!      envelope encrypting the opening to bob's IVK. The voucher is
//!      signed by clerk A's key, anchored to A's pre/post state-roots.
//!   4. Bob verifies the voucher (clerk A's signature, state-roots,
//!      envelope-commit binding), decrypts the envelope with his IVK,
//!      and posts the matching credit on B.
//!
//! Run with:
//!
//!   cargo run --features helpers,viewing-keys,voucher --example cross_clerk_payment

use cipher_clerk::helpers::{MemLedger, MemOracle};
use cipher_clerk::prelude::*;
use cipher_clerk::viewing_keys::{EncryptedEnvelope, SpendKey};
use cipher_clerk::voucher::{self, Voucher};

/// Open an account, signed by the journal's registrar.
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

fn main() {
    // ============================================================
    // 1. Bootstrap two clerks.
    // ============================================================
    //
    // Each clerk has its own ledger, oracle, and registrar/clerk
    // keypair. Production deployments would persist the ledger and
    // oracle to real storage; this example uses in-memory helpers.
    let mut ledger_a = MemLedger::new();
    let mut oracle_a = MemOracle::new();
    let clerk_a_kp = Keypair::generate();
    let journal_a = ledger_a.bootstrap_journal(clerk_a_kp.public, /* code */ 1);
    let usd = Iso4217::USD.as_ledger_id();

    let mut ledger_b = MemLedger::new();
    let mut oracle_b = MemOracle::new();
    let clerk_b_kp = Keypair::generate();
    let journal_b = ledger_b.bootstrap_journal(clerk_b_kp.public, /* code */ 1);

    println!("Two clerks bootstrapped (clerk A, clerk B).");

    // Alice lives on clerk A; bob lives on clerk B.
    let (alice, alice_kp) = open_account(
        &mut ledger_a,
        &mut oracle_a,
        journal_a,
        &clerk_a_kp,
        AccountKind::Liability,
        usd,
    );
    let (bob, bob_kp) = open_account(
        &mut ledger_b,
        &mut oracle_b,
        journal_b,
        &clerk_b_kp,
        AccountKind::Liability,
        usd,
    );
    println!("Opened alice@A and bob@B.");

    // Each clerk needs an asset vault to fund accounts; alice gets
    // 1000 USD from clerk A's vault.
    let (vault_a, vault_a_kp) = open_account(
        &mut ledger_a,
        &mut oracle_a,
        journal_a,
        &clerk_a_kp,
        AccountKind::Asset,
        usd,
    );
    let fund = oracle_a.commit(1000);
    let fund_t = Transfer::builder(journal_a)
        .debit(&vault_a, Layer::Settled, fund)
        .credit(&alice, Layer::Settled, fund)
        .signed_with(&[(&vault_a, &vault_a_kp.secret)]);
    let r = ledger_a.apply_batch_with_openings(&[fund_t], &mut oracle_a, 600_000);
    assert_eq!(r[0].status, EventStatus::Created);
    println!("Funded alice with 1000 USD on clerk A.");

    // ============================================================
    // 2. Bob's incoming viewing key.
    // ============================================================
    //
    // Bob derives a `SpendKey` and the corresponding IVK. He shares
    // the IVK's public form with senders so they can seal envelopes
    // to him; the secret stays on his clerk.
    let bob_spend =
        SpendKey::from_bytes(bob_kp.secret.to_bytes()).expect("bob_kp's secret is canonical");
    let bob_ivk = bob_spend.incoming_viewing_key();
    let bob_ivk_pk = bob_ivk.public();

    // ============================================================
    // 3. Peer-bound pseudo-accounts.
    // ============================================================
    //
    // On A: an outgoing-to-clerk-B liability mirrors what A owes B.
    // On B: an incoming-from-clerk-A asset mirrors what A owes B
    // from B's perspective.
    //
    // These pseudo-accounts keep both clerks' books balanced
    // independently. Bilateral settlement later nets these out
    // against an on-chain settlement claim.
    let (outgoing_to_b, _outgoing_kp) = open_account(
        &mut ledger_a,
        &mut oracle_a,
        journal_a,
        &clerk_a_kp,
        AccountKind::Liability,
        usd,
    );
    let (incoming_from_a, incoming_kp) = open_account(
        &mut ledger_b,
        &mut oracle_b,
        journal_b,
        &clerk_b_kp,
        AccountKind::Asset,
        usd,
    );

    // ============================================================
    // 4. Alice's send: local debit + voucher production.
    // ============================================================
    //
    // The voucher is the wire-stable record clerk B will receive.
    // It carries:
    //   - amount_commit: the Pedersen commitment to the value.
    //   - envelope:      the (value, blinding) opening sealed under
    //                    bob's IVK. Without the IVK, the envelope is
    //                    unreadable.
    //   - state_root_before / state_root_after: bound to clerk A's
    //                    state at the time of the local debit.
    //   - proof:         the integrity-rule proof (signature mode in
    //                    this example; an external runtime would
    //                    produce Mode::External bytes instead).
    //   - signature:     clerk A's signature over the whole wire
    //                    payload, so clerk B knows it's from clerk A.
    let amount = 250u64;
    let root_before = ledger_a.root();

    // Local debit: alice → outgoing-to-B.
    let amt = oracle_a.commit(amount);
    let t = Transfer::builder(journal_a)
        .debit(&alice, Layer::Settled, amt)
        .credit(&outgoing_to_b, Layer::Settled, amt)
        .signed_with(&[(&alice, &alice_kp.secret)]);
    let r = ledger_a.apply_batch_with_openings(&[t], &mut oracle_a, 700_000);
    assert_eq!(r[0].status, EventStatus::Created);

    let root_after = ledger_a.root();

    // Look up the blinding so we can seal the opening to bob.
    let blinding = oracle_a
        .openings
        .get(&amt.0)
        .map(|(_, b)| *b)
        .expect("opening recorded by oracle.commit");

    // Seal the (value, blinding) opening under bob's ivk_pk, bound to
    // the amount commitment it opens.
    let envelope =
        EncryptedEnvelope::seal(amount, &blinding, &bob_ivk_pk, &Voucher::envelope_aad(&amt))
            .expect("seal");

    // Build the inner integrity-rule proof. In Mode::Signature this
    // is a Schnorr sig over voucher::proof::public_bytes; for an
    // external runtime, replace this with the runtime's proof bytes
    // and Mode::External.
    let vp_public = voucher::proof::Public {
        issuer: clerk_a_kp.public,
        amount_commit: amt,
        state_root_before: root_before,
        state_root_after: root_after,
    };
    let inner_proof = cipher_clerk::proof::signature::sign(
        &voucher::proof::public_bytes(&vp_public),
        &clerk_a_kp.secret,
    );

    // Sign the outer voucher with clerk A's key.
    let vch = Voucher::sign(
        amt,
        envelope,
        root_before,
        root_after,
        inner_proof,
        &clerk_a_kp.secret,
    );
    let wire = vch.to_bytes();
    println!("Clerk A produced voucher: {} bytes.", wire.len());

    // ============================================================
    // 5. Bob's receive: verify voucher + post local credit.
    // ============================================================
    //
    // Bob's clerk:
    //   - Parses the voucher bytes.
    //   - Verifies clerk A's signature against the known public key.
    //   - Verifies the voucher's state-root anchor (here against
    //     A's last-known root; in practice, this is the previous
    //     voucher's state_root_after or a bridge-attested root).
    //   - Decrypts the envelope with bob's IVK to recover (value,
    //     blinding).
    //   - Confirms the recovered opening matches the on-voucher
    //     amount_commit (defense-in-depth: voucher::verify_with_envelope
    //     does this binding check in one call).
    //   - Posts a transparent credit on B: incoming-from-A → bob.
    let parsed = Voucher::from_bytes(&wire).expect("parse");

    // Voucher::verify_against checks the issuer's signature and
    // (optionally) pins the state-root the voucher claims. Pass
    // `Some(expected_root_before)` to detect a stale voucher; pass
    // `None` to skip that anchor.
    parsed
        .verify_against(&clerk_a_kp.public, Some(root_before))
        .expect("clerk A sig + state-root match");

    // Decrypt the sealed opening with bob's IVK.
    let (rx_value, rx_blinding) = parsed
        .envelope
        .open(&bob_ivk, &Voucher::envelope_aad(&parsed.amount_commit))
        .expect("decrypts");

    // Defense-in-depth: confirm the opening binds to the on-voucher
    // amount_commit. Without this check, a malicious clerk could
    // ship an envelope encrypting different bytes than the
    // commitment opens to.
    let recomputed = Amount::commit(rx_value, &rx_blinding);
    assert_eq!(recomputed.0, parsed.amount_commit.0);
    assert_eq!(rx_value, amount);

    // Record the opening on B's oracle so the kernel can verify the
    // matching credit-side commitment.
    oracle_b.commit_with_blinding(rx_value, rx_blinding);

    // Local credit: incoming-from-A → bob.
    let amt_b = parsed.amount_commit; // same Pedersen commitment, both sides see it
    let t = Transfer::builder(journal_b)
        .debit(&incoming_from_a, Layer::Settled, amt_b)
        .credit(&bob, Layer::Settled, amt_b)
        .signed_with(&[(&incoming_from_a, &incoming_kp.secret)]);
    let r = ledger_b.apply_batch_with_openings(&[t], &mut oracle_b, 800_000);
    assert_eq!(r[0].status, EventStatus::Created);
    println!("Clerk B verified the voucher and credited bob {amount} USD.");

    println!("\nCross-clerk transparent payment complete.");
    println!("  alice@A -250  /  outgoing-to-B@A +250  →  bound by amount_commit");
    println!("  incoming-from-A@B +250  /  bob@B +250    →  same amount_commit");
}
