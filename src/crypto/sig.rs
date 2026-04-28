use rkyv::{Archive, Deserialize, Serialize};

/// Schnorr verification key (compressed Ristretto point).
#[derive(Archive, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
#[repr(transparent)]
pub struct PubKey(pub [u8; 32]);

/// Schnorr-on-Ristretto signature with blake2b challenge derivation.
///
/// `r`: compressed Ristretto nonce point R = k·G.
/// `s`: scalar response s = k + e·sk where e = blake2b(R || pk || msg).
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
