use blake2::Blake2b;
#[cfg(not(feature = "pvm-precompile"))]
use blake2::Digest;
use blake2::digest::consts::{U32, U64};

pub type Blake2b256 = Blake2b<U32>;
pub type Blake2b512 = Blake2b<U64>;

/// Domain-separated 32-byte blake2b hash, over the domain tag and then
/// each part in order.
pub fn blake2b_256(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    #[cfg(feature = "pvm-precompile")]
    {
        zkpvm_precompiles::blake2b_hash::<32>(domain, parts)
    }
    #[cfg(not(feature = "pvm-precompile"))]
    {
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
}

/// Domain-separated 64-byte blake2b hash. Used internally for
/// challenge derivation and hash-to-curve where wide reduction matters;
/// exposed for users building compatible signing or commitment helpers.
pub fn blake2b_512(domain: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    #[cfg(feature = "pvm-precompile")]
    {
        zkpvm_precompiles::blake2b_hash::<64>(domain, parts)
    }
    #[cfg(not(feature = "pvm-precompile"))]
    {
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
}
