//! The identity point verifies every Schnorr signature
//! (`s·G = R + e·0`), so no path may accept it as a key.

#![cfg(feature = "signing")]

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar;

use cipher_clerk::crypto::{AuthKey, SecretKey, Signature, verify_signature};

const IDENTITY: AuthKey = AuthKey([0u8; 32]);

/// `(R = s·G, s)`: valid under the identity key for every message.
fn forged_signature() -> Signature {
    let s = Scalar::from(7u64);
    Signature {
        r: (&s * RISTRETTO_BASEPOINT_TABLE).compress().to_bytes(),
        s: s.to_bytes(),
    }
}

#[test]
fn verify_signature_refuses_the_identity_key() {
    assert!(IDENTITY.is_identity());
    assert!(!verify_signature(
        &IDENTITY,
        b"any message",
        &forged_signature()
    ));
}

#[test]
fn zero_secret_keys_are_refused() {
    assert!(SecretKey::from_bytes([0u8; 32]).is_none());
    let mut one = [0u8; 32];
    one[0] = 1;
    assert!(SecretKey::from_bytes(one).is_some());
}

#[cfg(feature = "viewing-keys")]
#[test]
fn zero_spend_keys_are_refused() {
    use cipher_clerk::viewing_keys::SpendKey;
    assert!(SpendKey::from_bytes([0u8; 32]).is_none());
    let mut one = [0u8; 32];
    one[0] = 1;
    assert!(SpendKey::from_bytes(one).is_some());
}
