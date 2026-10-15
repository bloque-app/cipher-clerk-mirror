//! Schnorr nonces are hedged: a broken RNG must not repeat a nonce
//! across messages or leak the secret key.

#![cfg(feature = "signing")]

use curve25519_dalek::scalar::Scalar;
use rand_core::{CryptoRng, Error, RngCore};

use cipher_clerk::crypto::{Keypair, SCHNORR_DOMAIN, blake2b_512, sign, verify_signature};

/// An RNG that always returns zeros.
struct StuckRng;

impl RngCore for StuckRng {
    fn next_u32(&mut self) -> u32 {
        0
    }
    fn next_u64(&mut self) -> u64 {
        0
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.fill(0);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        dest.fill(0);
        Ok(())
    }
}

impl CryptoRng for StuckRng {}

#[test]
fn a_stuck_rng_neither_repeats_nonces_nor_leaks_the_key() {
    let kp = Keypair::generate(&mut rand_core::OsRng);
    let sk = Scalar::from_canonical_bytes(kp.secret.to_bytes()).unwrap();
    let mut rs = Vec::new();
    for msg in [b"first".as_slice(), b"second".as_slice()] {
        let sig = sign(&kp.secret, msg, &mut StuckRng);
        assert!(verify_signature(&kp.public, msg, &sig));
        // With `k = 0`, `s = e·sk` and the key is `s / e`.
        let e = Scalar::from_bytes_mod_order_wide(&blake2b_512(
            SCHNORR_DOMAIN,
            &[&sig.r, &kp.public.0, msg],
        ));
        let s = Scalar::from_canonical_bytes(sig.s).unwrap();
        assert_ne!(s * e.invert(), sk);
        rs.push(sig.r);
    }
    assert_ne!(rs[0], rs[1]);
}
