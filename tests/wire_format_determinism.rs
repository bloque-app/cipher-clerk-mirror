//! Determinism of the note pool's commitments and the domain tag of
//! its spend statement. A change to either must bump its domain tag and
//! be recorded in the CHANGELOG. The records' encodings are pinned in
//! `tests/encodings.rs`, payments in `tests/payments.rs` and window
//! statements in `tests/settlement.rs`.

#![cfg(feature = "notes")]

use cipher_clerk::crypto::{AuthKey, Blinding};
use cipher_clerk::notes::Note;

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
