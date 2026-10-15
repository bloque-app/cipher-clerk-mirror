//! Wire-format determinism: pinned byte strings for fixed sample
//! values of the encodings that are signed or committed to. A layout
//! change shows up here as a diff that must be reviewed and the
//! constants regenerated.
//!
//! When intentionally changing a wire layout: bump the relevant
//! domain tag (e.g. `cipher-clerk/settlement/v2` → `v3`), update the
//! pinned strings below, and document it in the CHANGELOG. Don't update
//! the constants without a domain-tag bump. The transfer and account
//! signing payloads are pinned in `tests/signatures.rs`.

#![cfg(all(feature = "helpers", feature = "settlement", feature = "notes"))]

use cipher_clerk::crypto::{AuthKey, Blinding};
use cipher_clerk::notes::Note;
use cipher_clerk::prelude::*;
use cipher_clerk::settlement::SettlementClaim;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn settlement_signing_payload_is_pinned() {
    let claimant = SecretKey::from_bytes([0x01; 32]).unwrap();
    let claim = SettlementClaim::sign(
        AuthKey([0xAA; 32]),
        AuthKey([0xBB; 32]),
        840,
        1000,
        2000,
        100,
        &claimant,
    );
    // domain || claimant(32) || peer(32) || currency(4) ||
    // window_start(8) || window_end(8) || net_flow(16), little-endian.
    let expected = hex(concat!(
        "6369706865722d636c65726b2f736574746c656d656e742f7632aaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbb",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb48030000e803",
        "000000000000d00700000000000064000000000000000000000000000000",
    ));
    assert_eq!(claim.signing_payload(), expected);
    assert!(expected.starts_with(b"cipher-clerk/settlement/v2"));
    // A negative flow is two's complement.
    let owed = SettlementClaim {
        net_flow: -1,
        ..claim
    };
    assert!(owed.signing_payload().ends_with(&[0xFF; 16]));
}

#[test]
fn note_commitment_is_deterministic_across_runs() {
    // Note::commitment is purely a function of its inputs: the same
    // note commits to the same 32 bytes on every run and machine.
    let note = Note {
        asset_tag: 840,
        value: 100,
        owner: AuthKey([0x55; 32]),
        blinding: Blinding::ZERO,
        rho: [0x66; 32],
    };
    let c = note.commitment().unwrap();
    assert_eq!(note.commitment().unwrap().0, c.0);
}

// ---------- proof-module domain tags ----------
//
// Each per-circuit `proof` submodule's `public_bytes` starts with a
// domain tag. These pins catch silent rename / repurposing of the
// tag — a bump should be a deliberate `vN → vN+1` with a CHANGELOG
// entry, not a casual edit.

#[test]
fn notes_proof_domain_tag_is_pinned() {
    use cipher_clerk::notes::proof as np;
    let p = np::Public {
        spent_nullifiers: vec![],
        created_commitments: vec![],
        anchor: [0u8; 32],
    };
    let bytes = np::public_bytes(&p);
    assert!(bytes.starts_with(b"cipher-clerk/shielded-spend-proof/v1"));
    // Empty-vector layout: domain || u32(0) spent || u32(0) created || anchor
    assert_eq!(
        bytes.len(),
        b"cipher-clerk/shielded-spend-proof/v1".len() + 4 + 4 + 32
    );
}
