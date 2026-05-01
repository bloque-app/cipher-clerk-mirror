//! Full L3 stack: alice → bob via a stealth address, with an FMD flag
//! attached so a delegated scanner can prefilter without seeing the
//! body.
//!
//! Demonstrates:
//!
//!   1. Bob deriving an unlinkable Bech32m payment address
//!      (`cclerk1...`) from his SpendKey + DiversifierKey.
//!   2. Alice sealing a note to that address; the envelope uses the
//!      diversified basepoint so the address acts as a one-time
//!      destination.
//!   3. Wrapping the resulting voucher in a `FlaggedShieldedVoucher`
//!      against the address's bundled `ck_d`.
//!   4. A delegated scanner (running with only the per-address
//!      detection key, no access to bob's IVK) prefiltering the
//!      flagged voucher.
//!   5. Bob's wallet (with the IVK) decrypting the note for real.
//!
//! Run with:
//!
//!   cargo run --features helpers,stealth-experimental,voucher --example stealth_send

use cipher_clerk::fmd::voucher::FlaggedShieldedVoucher;
use cipher_clerk::fmd::Precision;
use cipher_clerk::helpers::MemOracle;
use cipher_clerk::prelude::*;
use cipher_clerk::stealth::{Address, DiversifierKey};
use cipher_clerk::viewing_keys::{EncryptedNoteEnvelope, SpendKey};
use rand_core::RngCore;

fn main() {
    let mut rng = rand_core::OsRng;
    let mut oracle = MemOracle::new();

    // ============================================================
    // 1. Bob's keys and address.
    // ============================================================
    //
    // SpendKey is bob's root key. From it derive:
    //   - ivk: incoming viewing key, decrypts envelopes addressed
    //     to any of bob's stealth addresses.
    //   - dk:  diversifier key, deterministically generates fresh
    //     diversifiers from a u32 index.
    //
    // `Address::new(&ivk, &dk, index)` produces an 80-byte
    // (d, pk_d, ck_d) triple. Two addresses at different indices
    // are unlinkable to anyone without `ivk`.
    let bob_spend = SpendKey::generate();
    let bob_ivk = bob_spend.incoming_viewing_key();
    let bob_dk = DiversifierKey::derive_from_ivk(&bob_ivk);
    let addr = Address::new(&bob_ivk, &bob_dk, /* index */ 0);

    let bech = addr.to_bech32();
    println!("Bob's stealth address: {bech}");
    assert!(bech.starts_with("cclerk1"));

    // The address is a public Bech32m string; bob hands it to alice.
    let resolved = Address::from_bech32(&bech).expect("round-trip");
    assert_eq!(resolved, addr);

    // ============================================================
    // 2. Alice seals a note to the address.
    // ============================================================
    //
    // `seal_note_to_address` uses the address's diversified basepoint
    // as the ephemeral basepoint for ECDH. The recipient's decryption
    // collapses to `r * pk_d` regardless of basepoint, so bob's wallet
    // scans every incoming envelope with one IVK — independent of
    // which of his addresses was used.
    let asset_tag = Iso4217::USD.as_ledger_id();
    let value = 250u64;
    let note_blinding = Blinding::random(&mut rng);
    let mut rho = [0u8; 32];
    rng.fill_bytes(&mut rho);
    let transfer_blinding = Blinding::random(&mut rng);
    oracle.commit_with_blinding(value, transfer_blinding);

    let envelope = EncryptedNoteEnvelope::seal_note_to_address(
        asset_tag,
        value,
        &note_blinding,
        &rho,
        &transfer_blinding,
        &resolved,
    )
    .expect("seal_note_to_address");
    println!("Alice sealed {value} USD to bob's stealth address.");

    // ============================================================
    // 3. Bob's wallet decrypts the note.
    // ============================================================
    //
    // No address lookup needed — open_note tries one IVK and
    // recovers the full note. The owner field on the note matches
    // the address's pk_d, which lets bob match the note back to a
    // specific address if he wants to.
    let opened = envelope.open_note(&bob_ivk).expect("decrypts");
    let (rx_asset, rx_value, rx_owner, rx_note_blinding, rx_rho, rx_transfer_blinding) = opened;
    assert_eq!(rx_asset, asset_tag);
    assert_eq!(rx_value, value);
    assert_eq!(rx_owner, addr.pk_d);
    assert_eq!(rx_note_blinding.0, note_blinding.0);
    assert_eq!(rx_rho, rho);
    assert_eq!(rx_transfer_blinding.0, transfer_blinding.0);
    println!("Bob's wallet decrypted: {rx_value} USD, asset_tag={rx_asset}.");

    // ============================================================
    // 4. FMD flagging via the bundled ck_d.
    // ============================================================
    //
    // To make the voucher detectable by a delegated scanner without
    // giving the scanner the IVK, attach an FMD flag against the
    // address's bundled compact clue key. Pick a precision γ — the
    // false-positive rate is 2^-γ.
    //
    // (In a real flow the flag wraps a `ShieldedVoucher`; this
    // example shows the FMD primitive directly with a plain envelope
    // for clarity. The CLI's `shielded send --fmd-precision` does
    // both halves.)
    let precision = Precision::new(8).expect("γ ∈ 1..=24");

    // A scanner runs with only the per-address detection key.
    // Capability separation: this dk works only for this stealth
    // address, not for bob's other addresses, and never reveals
    // ivk or dtk for any other address.
    let scanner_dk = bob_ivk.compact_fmd_secret(&addr.d).detection_key(precision);

    // The sender's flag work — would normally be attached to a
    // ShieldedVoucher in production. Here the primitive directly:
    let flag = addr
        .ck_d
        .flag(precision, &mut rng)
        .expect("ck_d decompresses");
    let matched = scanner_dk.test(&flag);
    assert!(matched, "scanner should match the address's own flag");
    println!("Scanner prefiltered the flag at γ={} → match.", precision.as_u8());

    // An unrelated detection key (different stealth address) should
    // miss most of the time.
    let other_addr = Address::new(&bob_ivk, &bob_dk, /* index */ 99);
    let other_scanner_dk = bob_ivk
        .compact_fmd_secret(&other_addr.d)
        .detection_key(precision);
    let mismatch = other_scanner_dk.test(&flag);
    println!(
        "Scanner with a different-address dk: matches? {} (FP rate ≈ 1/{})",
        mismatch,
        1u32 << precision.as_u8(),
    );

    // ============================================================
    // 5. Combining into a flagged voucher (sketch).
    // ============================================================
    //
    // In a full cross-clerk flow you'd build a `ShieldedVoucher`
    // around the envelope (signed by alice's clerk, anchored to
    // alice's state-root), then wrap it via:
    //
    //   FlaggedShieldedVoucher::new_compact(voucher, &addr.ck_d, γ, rng)
    //
    // The wire bytes carry both halves; the receiver auto-detects
    // the flagged form by domain prefix and unwraps it back to the
    // bare voucher for the standard receive flow.
    //
    // The CLI's `shielded send --to-address ... --fmd-precision γ`
    // does this end-to-end across two clerks.
    let _ = FlaggedShieldedVoucher::matches_compact;

    println!("\nFull L3 stack demonstrated.");
}
