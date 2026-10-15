//! Audit-grade key handoff: a regulator decrypts shielded vouchers
//! given the holder's `FullViewingKey`.
//!
//! Walks through:
//!
//!   1. The clerk produces a shielded voucher addressed to bob's
//!      incoming viewing key (the standard L1 + L2 sender flow).
//!   2. Bob exports his `FullViewingKey` (64 bytes, hex) and hands it
//!      to a regulator. The fvk decrypts every voucher addressed to
//!      bob; it cannot sign anything.
//!   3. The regulator parses the voucher bytes, calls `fvk.scan_voucher`,
//!      and reads the note's plaintext value, asset, and the
//!      kernel-stamped state-root pair.
//!
//! This is the deployment shape behind `cipherclerk audit export` and
//! `cipherclerk audit scan` in the CLI.
//!
//! Run with:
//!
//!   cargo run --features helpers,viewing-keys,voucher,notes --example audit_handoff

use cipher_clerk::notes::Note;
use cipher_clerk::prelude::*;
use cipher_clerk::proof::Proof;
use cipher_clerk::viewing_keys::{EncryptedNoteEnvelope, FullViewingKey, SpendKey};
use cipher_clerk::voucher::ShieldedVoucher;
use rand_core::RngCore;

fn main() {
    let mut rng = rand_core::OsRng;

    // ============================================================
    // 1. Holder + issuer setup.
    // ============================================================
    //
    // Bob holds a SpendKey; from it he derives the IVK that owns
    // notes, and the FVK that's audit-grade.
    let bob_spend = SpendKey::generate();
    let bob_fvk = bob_spend.full_viewing_key();
    let bob_ivk_pk = bob_fvk.ivk.public();

    // The clerk that issues the shielded voucher signs it; the
    // regulator will verify against this clerk's pubkey.
    let issuer = Keypair::generate();

    // ============================================================
    // 2. A shielded voucher addressed to bob.
    // ============================================================
    //
    // The note carries (asset, value, owner, blinding, rho); the
    // envelope encrypts the lot under bob's IVK pubkey.
    let value = 777u64;
    let asset_tag = Iso4217::USD.as_ledger_id();
    let note_blinding = Blinding::random(&mut rng);
    let mut rho = [0u8; 32];
    rng.fill_bytes(&mut rho);
    let transfer_blinding = Blinding::random(&mut rng);

    let note = Note {
        asset_tag,
        value,
        owner: bob_ivk_pk,
        blinding: note_blinding,
        rho,
    };
    let amount_commit = Amount::commit(note.value, &transfer_blinding);
    let note_commit = note.commitment().expect("canonical blinding");
    let envelope = EncryptedNoteEnvelope::seal_note(
        note.asset_tag,
        note.value,
        &note.owner,
        &note.blinding,
        &note.rho,
        &transfer_blinding,
        &bob_ivk_pk,
        &ShieldedVoucher::envelope_aad(&amount_commit, &note_commit),
    )
    .expect("seal");
    let voucher = ShieldedVoucher::sign(
        amount_commit,
        note_commit,
        envelope,
        /* state_root_before */ [0xa1; 32],
        /* state_root_after  */ [0xa2; 32],
        Proof::default(),
        &issuer.secret,
    );
    println!("Issued shielded voucher for {value} USD addressed to bob.");

    // ============================================================
    // 3. Bob exports his FVK (64 bytes, hex) for handoff.
    // ============================================================
    //
    // The 64 bytes are `ovk_bytes (32) || ivk_bytes (32)`. Hand to
    // an auditor over a confidential channel; the recipient cannot
    // sign anything with the FVK, only decrypt.
    let exported = bob_fvk.to_bytes();
    let exported_hex = hex_encode(&exported);
    println!("Bob's FVK (hex): {}…", &exported_hex[..32]);

    // ============================================================
    // 4. Regulator side.
    // ============================================================
    //
    // The regulator parses the exported FVK, then trial-decrypts
    // each voucher with `scan_voucher`. The single call covers
    // signature verification (against the issuer pubkey),
    // envelope decryption, and the commitment-binding check.
    let parsed_fvk = FullViewingKey::from_bytes(&exported).expect("FVK bytes are canonical");
    let decrypted = parsed_fvk
        .scan_voucher(&voucher, &issuer.public)
        .expect("FVK decrypts a voucher addressed to its IVK");

    println!(
        "Regulator decrypted: value={} asset={} state_root_after={:02x?}…",
        decrypted.note.value,
        decrypted.note.asset_tag,
        &voucher.state_root_after[..4],
    );
    assert_eq!(decrypted.note.value, value);
    assert_eq!(decrypted.note.asset_tag, asset_tag);

    // ============================================================
    // 5. Confirm the FVK cannot sign.
    // ============================================================
    //
    // FullViewingKey carries no signing material — only the
    // viewing halves. A regulator handed an FVK can read but
    // cannot impersonate.
    //
    // (Intentionally no `bob_fvk.sign(...)` call here — the type
    //  doesn't expose one.)
    println!("FVK exposes only ovk + ivk; no signing surface.");

    println!("\nAudit-grade handoff complete.");
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}
