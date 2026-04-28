use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::scalar::Scalar as DalekScalar;
use rkyv::{Archive, Deserialize, Serialize};

use crate::crypto::hash::blake2b_512;

/// An authorization key. Used to verify that a transfer was approved
/// by the holder of the matching secret. 32 bytes on the wire.
#[derive(Archive, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
#[repr(transparent)]
pub struct AuthKey(pub [u8; 32]);

/// A 64-byte signature authorizing a transfer. The kernel checks one
/// of these per debited account on every transfer.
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

/// Verify a signature against an auth key and message. Returns `true`
/// iff the signature is valid.
pub fn verify_signature(auth_key: &AuthKey, msg: &[u8], sig: &Signature) -> bool {
    let p = match CompressedRistretto::from_slice(&auth_key.0).ok().and_then(|c| c.decompress()) {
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
    let e_wide = blake2b_512(SCHNORR_DOMAIN, &[&sig.r, &auth_key.0, msg]);
    let e = DalekScalar::from_bytes_mod_order_wide(&e_wide);

    let lhs = &s * RISTRETTO_BASEPOINT_TABLE;
    let rhs = big_r + e * p;
    lhs == rhs
}

/// Sign a message with a secret key. Off-VM helper, gated behind the
/// `signing` feature; production transfers are signed off-chain by
/// whichever wallet/keymanager owns the secret.
#[cfg(feature = "signing")]
pub fn sign<R: rand_core::RngCore + rand_core::CryptoRng>(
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
