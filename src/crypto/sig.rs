use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::scalar::Scalar as DalekScalar;
use rkyv::{Archive, Deserialize, Serialize};

use crate::crypto::hash::blake2b_512;

/// Schnorr verification key (compressed Ristretto point).
#[derive(Archive, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
#[repr(transparent)]
pub struct AuthKey(pub [u8; 32]);

/// Schnorr-on-Ristretto signature with blake2b challenge derivation.
///
/// `r`: compressed Ristretto nonce point R = k·G.
/// `s`: scalar response s = k + e·sk mod ℓ where
///      e = blake2b_512(domain || R || pk || msg) mod ℓ.
/// Verification: s·G == R + e·pk.
#[derive(Archive, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
pub struct Signature {
    pub r: [u8; 32],
    pub s: [u8; 32],
}

impl Signature {
    pub const ZERO: Self = Self { r: [0u8; 32], s: [0u8; 32] };
}

pub const SCHNORR_DOMAIN: &[u8] = b"mini-clerk/schnorr/v1";

/// Verify a Schnorr signature. Returns `true` iff the signature is valid.
///
/// The challenge is derived as a wide hash reduced mod ℓ to avoid bias.
pub fn verify_schnorr(pk: &AuthKey, msg: &[u8], sig: &Signature) -> bool {
    let p = match CompressedRistretto::from_slice(&pk.0).ok().and_then(|c| c.decompress()) {
        Some(p) => p,
        None => return false,
    };
    let big_r = match CompressedRistretto::from_slice(&sig.r).ok().and_then(|c| c.decompress()) {
        Some(p) => p,
        None => return false,
    };
    let s = match DalekScalar::from_canonical_bytes(sig.s).into_option() {
        Some(s) => s,
        None => return false,
    };
    let e_wide = blake2b_512(SCHNORR_DOMAIN, &[&sig.r, &pk.0, msg]);
    let e = DalekScalar::from_bytes_mod_order_wide(&e_wide);

    // s·G == R + e·P
    let lhs = &s * RISTRETTO_BASEPOINT_TABLE;
    let rhs = big_r + e * p;
    lhs == rhs
}

/// Sign a message with a Schnorr secret key. Off-VM helper, gated behind
/// the `signing` feature.
#[cfg(feature = "signing")]
pub fn sign_schnorr<R: rand_core::RngCore + rand_core::CryptoRng>(
    sk: &DalekScalar,
    msg: &[u8],
    rng: &mut R,
) -> Signature {
    let mut nonce_bytes = [0u8; 64];
    rng.fill_bytes(&mut nonce_bytes);
    let k = DalekScalar::from_bytes_mod_order_wide(&nonce_bytes);
    let big_r = (&k * RISTRETTO_BASEPOINT_TABLE).compress();
    let pk = (sk * RISTRETTO_BASEPOINT_TABLE).compress();
    let e_wide = blake2b_512(SCHNORR_DOMAIN, &[big_r.as_bytes(), pk.as_bytes(), msg]);
    let e = DalekScalar::from_bytes_mod_order_wide(&e_wide);
    let s = k + e * sk;
    Signature { r: big_r.to_bytes(), s: s.to_bytes() }
}
