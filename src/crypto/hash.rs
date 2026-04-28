use blake2::digest::consts::{U32, U64};
use blake2::{Blake2b, Digest};

pub type Blake2b256 = Blake2b<U32>;
pub type Blake2b512 = Blake2b<U64>;

/// Domain-separated 32-byte blake2b hash (for Merkle nodes, message digests).
pub fn blake2b_256(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2b256::new();
    h.update(domain);
    for p in parts {
        h.update(p);
    }
    let out = h.finalize();
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&out);
    buf
}

/// Domain-separated 64-byte blake2b hash (for Schnorr challenges and
/// hash-to-curve, where we want wide reduction to avoid scalar bias).
pub fn blake2b_512(domain: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Blake2b512::new();
    h.update(domain);
    for p in parts {
        h.update(p);
    }
    let out = h.finalize();
    let mut buf = [0u8; 64];
    buf.copy_from_slice(&out);
    buf
}

/// Trait letting downstream code swap the hash if a different precompile is wired.
pub trait Hasher {
    fn hash(domain: &[u8], parts: &[&[u8]]) -> [u8; 32];
}

pub struct Blake2bHasher;
impl Hasher for Blake2bHasher {
    fn hash(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        blake2b_256(domain, parts)
    }
}
