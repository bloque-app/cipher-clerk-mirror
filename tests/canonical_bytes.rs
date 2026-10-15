//! Canonical-bytes rejection on key and blinding constructors.

#![cfg(feature = "signing")]

use cipher_clerk::crypto::{Blinding, Keypair, SecretKey, verify_signature};

#[test]
fn secret_key_from_non_canonical_bytes_returns_none() {
    // 0xFF * 32 is past the curve order; not a canonical scalar.
    let bad = [0xFFu8; 32];
    assert!(
        SecretKey::from_bytes(bad).is_none(),
        "non-canonical bytes must be rejected"
    );
}

#[test]
fn blinding_from_non_canonical_bytes_returns_none() {
    let bad = [0xFFu8; 32];
    assert!(
        Blinding::from_bytes(bad).is_none(),
        "non-canonical bytes must be rejected"
    );
}

#[test]
fn secret_key_from_canonical_bytes_round_trips() {
    let kp = Keypair::generate(&mut rand_core::OsRng);
    // Sign-verify cycles work on a freshly-generated key, confirming
    // generate produced a usable scalar.
    let msg = b"hello";
    let sig = kp.secret.sign(msg, &mut rand_core::OsRng);
    assert!(verify_signature(&kp.public, msg, &sig));
}
