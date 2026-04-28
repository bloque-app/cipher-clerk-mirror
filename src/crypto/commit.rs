use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use rkyv::{Archive, Deserialize, Serialize};

/// A Pedersen commitment `Com(v, r) = v·G + r·H` over Ristretto255,
/// stored on the wire as the 32-byte compressed point.
///
/// `G` is the standard Ristretto basepoint; `H` is a domain-separated
/// nothing-up-my-sleeve point derived from `blake2b("mini-clerk/H")` via
/// `RistrettoPoint::hash_from_bytes::<Blake2b512>`.
#[derive(Archive, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
#[repr(transparent)]
pub struct Commit(pub [u8; 32]);

pub const ARCHIVED_COMMIT_LEN: usize = 32;

impl Commit {
    pub const ZERO: Self = Self([0u8; 32]);

    pub fn is_zero(&self) -> bool { self.0 == [0u8; 32] }

    pub fn from_point(p: &RistrettoPoint) -> Self {
        Self(p.compress().to_bytes())
    }

    pub fn to_point(&self) -> Option<RistrettoPoint> {
        CompressedRistretto::from_slice(&self.0).ok()?.decompress()
    }
}
