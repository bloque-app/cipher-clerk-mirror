use blake2::{Blake2b, Digest};
use blake2::digest::consts::U32;

pub type Blake2b256 = Blake2b<U32>;

/// Domain-separated 32-byte blake2b hash.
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
