//! A flat Merkle tree over a list of leaves: pairwise blake2b, the
//! last leaf of an odd level paired with itself. The note pool commits
//! to its commitments with [`merkle_root`] and proves membership with
//! [`prove_inclusion`]. Leaf and node hashes carry distinct domain
//! tags, so leaf bytes can't collide with internal-node bytes.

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
            let b = if chunk.len() == 2 {
                &chunk[1]
            } else {
                &chunk[0]
            };
            next.push(blake2b_256(MERKLE_NODE, &[a, b]));
        }
        current = next;
    }
    current[0]
}

/// Inclusion proof for a flat (list-of-leaves) Merkle tree of the
/// kind built by [`merkle_root`]. The proof bundles a leaf's index
/// in the original list with the chain of sibling hashes from leaf
/// up to the root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleInclusionProof {
    pub index: u64,
    pub siblings: Vec<[u8; 32]>,
}

impl MerkleInclusionProof {
    /// Recompute the root from `(leaf, siblings)` walking up by the
    /// bits of `index` and verify it matches `expected_root`.
    pub fn verify(&self, leaf: &[u8; 32], expected_root: &[u8; 32]) -> bool {
        let mut h = *leaf;
        let mut idx = self.index;
        for sib in &self.siblings {
            h = if idx & 1 == 1 {
                blake2b_256(MERKLE_NODE, &[sib, &h])
            } else {
                blake2b_256(MERKLE_NODE, &[&h, sib])
            };
            idx >>= 1;
        }
        &h == expected_root
    }
}

/// Build an inclusion proof for `leaves[index]` against the same tree
/// shape that [`merkle_root`] commits to. Returns `None` if `index`
/// is out of range.
pub fn prove_inclusion(leaves: &[[u8; 32]], index: usize) -> Option<MerkleInclusionProof> {
    if index >= leaves.len() {
        return None;
    }
    let mut current: Vec<[u8; 32]> = leaves.to_vec();
    let mut siblings: Vec<[u8; 32]> = Vec::new();
    let mut idx = index;
    while current.len() > 1 {
        let pair_idx = idx ^ 1;
        let sib = if pair_idx < current.len() {
            current[pair_idx]
        } else {
            // Odd-length level: the last leaf is paired with itself.
            current[idx]
        };
        siblings.push(sib);
        let mut next: Vec<[u8; 32]> = Vec::with_capacity(current.len().div_ceil(2));
        for chunk in current.chunks(2) {
            let a = &chunk[0];
            let b = if chunk.len() == 2 {
                &chunk[1]
            } else {
                &chunk[0]
            };
            next.push(blake2b_256(MERKLE_NODE, &[a, b]));
        }
        current = next;
        idx /= 2;
    }
    Some(MerkleInclusionProof {
        index: index as u64,
        siblings,
    })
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

    #[test]
    fn flat_inclusion_proof_round_trips() {
        let leaves: Vec<[u8; 32]> = (0..7u8)
            .map(|i| {
                let mut l = [0u8; 32];
                l[0] = i;
                l
            })
            .collect();
        let root = merkle_root(&leaves);
        for (i, leaf) in leaves.iter().enumerate() {
            let proof = prove_inclusion(&leaves, i).expect("in range");
            assert_eq!(proof.index, i as u64);
            assert!(proof.verify(leaf, &root), "leaf {i} should verify");
        }
    }

    #[test]
    fn flat_inclusion_proof_rejects_other_leaf() {
        let leaves: Vec<[u8; 32]> = (0..4u8)
            .map(|i| {
                let mut l = [0u8; 32];
                l[0] = i;
                l
            })
            .collect();
        let root = merkle_root(&leaves);
        let proof = prove_inclusion(&leaves, 1).unwrap();
        assert!(!proof.verify(&leaves[2], &root));
    }

    #[test]
    fn flat_inclusion_proof_rejects_tampered_root() {
        let leaves: Vec<[u8; 32]> = (0..4u8)
            .map(|i| {
                let mut l = [0u8; 32];
                l[0] = i;
                l
            })
            .collect();
        let mut root = merkle_root(&leaves);
        let proof = prove_inclusion(&leaves, 0).unwrap();
        root[0] ^= 1;
        assert!(!proof.verify(&leaves[0], &root));
    }

    #[test]
    fn flat_inclusion_proof_out_of_range_returns_none() {
        let leaves = alloc::vec![[0u8; 32]; 3];
        assert!(prove_inclusion(&leaves, 3).is_none());
        assert!(prove_inclusion(&leaves, 99).is_none());
    }

    #[test]
    fn flat_inclusion_proof_handles_odd_count() {
        // Odd-length leaves: last leaf pairs with itself per merkle_root.
        let leaves: Vec<[u8; 32]> = (0..5u8)
            .map(|i| {
                let mut l = [0u8; 32];
                l[0] = i;
                l
            })
            .collect();
        let root = merkle_root(&leaves);
        for (i, leaf) in leaves.iter().enumerate() {
            assert!(prove_inclusion(&leaves, i).unwrap().verify(leaf, &root));
        }
    }
}
