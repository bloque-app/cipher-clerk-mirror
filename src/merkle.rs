//! Deterministic Merkle root over a sorted list of leaves.
//!
//! Pairwise blake2b_256 with domain-separated leaf and internal nodes;
//! odd levels duplicate the last node into the next pair (Bitcoin
//! convention). Empty input → all-zeros root.
//!
//! This is the simplest Merkle shape that gives a stable per-state
//! commitment — used by [`crate::helpers::MemLedger::root`] to anchor
//! cross-clerk vouchers and disclosure proofs to a specific ledger
//! snapshot.
//!
//! Inclusion-proof support and sparse-tree variants land in v0.2 when
//! the zkVM integration needs them; the v0.1 root is sufficient for
//! anchoring claims that are verified by the trusted clerk's signature.

use alloc::vec::Vec;

use crate::crypto::blake2b_256;

/// Domain tag for leaf hashing — distinguishes leaf bytes from
/// internal node bytes so the tree is collision-resistant.
pub const MERKLE_LEAF: &[u8] = b"cipher-clerk/merkle/leaf/v1";
/// Domain tag for internal node hashing.
pub const MERKLE_NODE: &[u8] = b"cipher-clerk/merkle/node/v1";

/// Hash a leaf's content bytes into a tagged 32-byte digest.
pub fn leaf_hash(content: &[u8]) -> [u8; 32] {
    blake2b_256(MERKLE_LEAF, &[content])
}

/// Compute the Merkle root over a slice of leaves.
///
/// Caller is responsible for sorting/canonicalizing input so that
/// re-running on logically-equivalent state produces the same root.
/// (`MemLedger::root` sorts by leaf hash before calling this.)
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    if leaves.len() == 1 {
        return leaves[0];
    }
    let mut current: Vec<[u8; 32]> = leaves.to_vec();
    while current.len() > 1 {
        let mut next: Vec<[u8; 32]> = Vec::with_capacity(current.len().div_ceil(2));
        for chunk in current.chunks(2) {
            let a = &chunk[0];
            let b = if chunk.len() == 2 { &chunk[1] } else { &chunk[0] };
            next.push(blake2b_256(MERKLE_NODE, &[a, b]));
        }
        current = next;
    }
    current[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_root_is_zeroes() {
        assert_eq!(merkle_root(&[]), [0u8; 32]);
    }

    #[test]
    fn single_leaf_root_is_self() {
        let l = [7u8; 32];
        assert_eq!(merkle_root(&[l]), l);
    }

    #[test]
    fn order_changes_root() {
        let a = leaf_hash(b"alice");
        let b = leaf_hash(b"bob");
        assert_ne!(merkle_root(&[a, b]), merkle_root(&[b, a]));
    }

    #[test]
    fn three_leaves_duplicate_last() {
        let a = leaf_hash(b"a");
        let b = leaf_hash(b"b");
        let c = leaf_hash(b"c");
        // Manually compute: pair (a,b) and (c,c); then pair the two.
        let ab = blake2b_256(MERKLE_NODE, &[&a, &b]);
        let cc = blake2b_256(MERKLE_NODE, &[&c, &c]);
        let expected = blake2b_256(MERKLE_NODE, &[&ab, &cc]);
        assert_eq!(merkle_root(&[a, b, c]), expected);
    }
}
