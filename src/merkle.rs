//! Two Merkle commitments:
//!
//! 1. [`merkle_root`] — pairwise blake2b over a sorted leaf list, the
//!    simplest shape for committing to a set of items. Used by
//!    [`crate::helpers::MemLedger::root`] for the lightweight per-state
//!    snapshot.
//!
//! 2. [`SparseMerkleTree`] — depth-128 SMT keyed by 16-byte ids
//!    (matching the kernel's `AccountId` / `TransferId` shape). Each
//!    leaf is a 32-byte content hash; non-existent leaves hash to
//!    [`SMT_EMPTY_LEAF`]. Supports inclusion + non-inclusion proofs
//!    via [`SparseMerkleTree::prove`], verifiable with
//!    [`SmtProof::verify`]. The path is exactly 128 sibling hashes;
//!    matches what a v0.2 zk circuit would re-derive.
//!
//! Both trees use blake2b_256 with domain-separated tags so leaf
//! bytes can't collide with internal-node bytes.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::crypto::blake2b_256;

/// Domain tag for leaf hashing — distinguishes leaf bytes from
/// internal node bytes so the tree is collision-resistant.
pub const MERKLE_LEAF: &[u8] = b"cipher-clerk/merkle/leaf/v1";
/// Domain tag for internal node hashing.
pub const MERKLE_NODE: &[u8] = b"cipher-clerk/merkle/node/v1";
/// Domain tag for SMT leaf hashing.
pub const SMT_LEAF: &[u8] = b"cipher-clerk/smt/leaf/v1";
/// Domain tag for SMT internal node hashing.
pub const SMT_NODE: &[u8] = b"cipher-clerk/smt/node/v1";

/// Hash representing an empty SMT leaf. All-zeros sentinel; precomputed
/// "empty subtree" hashes per level use [`empty_subtree_hash`].
pub const SMT_EMPTY_LEAF: [u8; 32] = [0u8; 32];

/// Bit depth of the SMT — keyed by the 16-byte id space the kernel
/// uses for `AccountId` / `TransferId` etc.
pub const SMT_DEPTH: usize = 128;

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
            let b = if chunk.len() == 2 { &chunk[1] } else { &chunk[0] };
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

/// Hash an SMT leaf: the value content with a domain tag, or the
/// empty-leaf sentinel for a key not in the tree.
pub fn smt_leaf_hash(content: &[u8]) -> [u8; 32] {
    blake2b_256(SMT_LEAF, &[content])
}

/// Hash an SMT internal node from its (left, right) children.
pub fn smt_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    blake2b_256(SMT_NODE, &[left, right])
}

/// Pre-computed hash of an all-empty subtree at a given depth from the
/// leaves. `empty_subtree_hash(0) == SMT_EMPTY_LEAF`, then each level
/// up doubles the empty-subtree hash with itself.
///
/// Convenience wrapper that builds the empty-chain on every call —
/// fine for one-off use. Hot-path callers (root computation,
/// inclusion-proof verification) should call [`build_empty_chain`]
/// once and reuse the resulting cache.
pub fn empty_subtree_hash(depth_from_leaf: usize) -> [u8; 32] {
    build_empty_chain()[depth_from_leaf.min(SMT_DEPTH)]
}

/// Build a stack-allocated cache of empty-subtree hashes for depths
/// `0..=SMT_DEPTH`. Threading this through recursive root computation
/// turns the per-empty-subtree cost from O(SMT_DEPTH × blake2b) to
/// O(1).
pub fn build_empty_chain() -> [[u8; 32]; SMT_DEPTH + 1] {
    let mut cache = [[0u8; 32]; SMT_DEPTH + 1];
    cache[0] = SMT_EMPTY_LEAF;
    let mut d = 1;
    while d <= SMT_DEPTH {
        cache[d] = smt_node_hash(&cache[d - 1], &cache[d - 1]);
        d += 1;
    }
    cache
}

/// Sparse Merkle Tree keyed by 16-byte ids (`SMT_DEPTH = 128`). The
/// "tree" is stored sparsely — only the populated leaves and the
/// minimum set of internal nodes needed to compute the root.
///
/// Insert is `O(SMT_DEPTH)` per key; root + proof generation walks
/// the path from root to leaf in `O(SMT_DEPTH)`.
#[derive(Clone, Debug, Default)]
pub struct SparseMerkleTree {
    leaves: BTreeMap<[u8; 16], [u8; 32]>,
}

impl SparseMerkleTree {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert (or overwrite) a leaf at `key` with content `content`.
    pub fn insert(&mut self, key: [u8; 16], content: &[u8]) {
        self.leaves.insert(key, smt_leaf_hash(content));
    }

    /// Remove a leaf — the key reverts to the empty-leaf sentinel.
    pub fn remove(&mut self, key: &[u8; 16]) {
        self.leaves.remove(key);
    }

    /// Look up a leaf hash; `None` if the key is not present.
    pub fn get(&self, key: &[u8; 16]) -> Option<[u8; 32]> {
        self.leaves.get(key).copied()
    }

    /// Compute the SMT root by recursing from the highest bit down.
    pub fn root(&self) -> [u8; 32] {
        let cache = build_empty_chain();
        compute_subtree_root(&self.leaves, 0, SMT_DEPTH, &cache)
    }

    /// Produce a proof for `key`. The proof has exactly [`SMT_DEPTH`]
    /// sibling hashes, ordered from leaf-level (depth 0) to root-level
    /// (depth SMT_DEPTH-1). For an empty leaf, the leaf hash is
    /// [`SMT_EMPTY_LEAF`].
    pub fn prove(&self, key: [u8; 16]) -> SmtProof {
        let cache = build_empty_chain();
        let mut siblings = Vec::with_capacity(SMT_DEPTH);
        for depth in (0..SMT_DEPTH).rev() {
            let bit = bit_at(&key, depth);
            // For each level from root, the siblings on the path are:
            // if bit is 0, the right subtree's root.
            // if bit is 1, the left subtree's root.
            // The current path branches into the matching subtree.
            let level_from_leaf = depth;
            let sibling_prefix_len = SMT_DEPTH - 1 - depth;
            let prefix = key_prefix(&key, sibling_prefix_len);
            let sibling_subtree = subtree_with_prefix(
                &self.leaves,
                &prefix,
                sibling_prefix_len,
                bit ^ true,
            );
            let sibling_hash = compute_subtree_root(
                &sibling_subtree,
                sibling_prefix_len + 1,
                level_from_leaf,
                &cache,
            );
            siblings.push(sibling_hash);
        }
        // Reverse so siblings[0] = sibling at leaf level.
        siblings.reverse();
        let leaf = self.leaves.get(&key).copied().unwrap_or(SMT_EMPTY_LEAF);
        SmtProof { key, leaf, siblings }
    }
}

/// An SMT inclusion-or-non-inclusion proof. `leaf == SMT_EMPTY_LEAF`
/// signals non-inclusion; otherwise it's the leaf hash of the
/// committed content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmtProof {
    pub key: [u8; 16],
    pub leaf: [u8; 32],
    pub siblings: Vec<[u8; 32]>,
}

impl SmtProof {
    /// Recompute the root from the proof and verify it matches
    /// `expected_root`.
    pub fn verify(&self, expected_root: &[u8; 32]) -> bool {
        if self.siblings.len() != SMT_DEPTH {
            return false;
        }
        let mut hash = self.leaf;
        for (depth, sibling) in self.siblings.iter().enumerate() {
            let bit = bit_at(&self.key, depth);
            hash = if bit {
                smt_node_hash(sibling, &hash)
            } else {
                smt_node_hash(&hash, sibling)
            };
        }
        &hash == expected_root
    }

    /// Convenience: returns whether the proof witnesses inclusion of a
    /// content (vs non-inclusion).
    pub fn is_inclusion(&self) -> bool {
        self.leaf != SMT_EMPTY_LEAF
    }
}

// ----- internal helpers -----

/// Test bit `depth` of `key`, where depth 0 is the LSB and
/// depth SMT_DEPTH-1 is the MSB of byte 0.
fn bit_at(key: &[u8; 16], depth: usize) -> bool {
    debug_assert!(depth < SMT_DEPTH);
    let bit_from_msb = SMT_DEPTH - 1 - depth;
    let byte_idx = bit_from_msb / 8;
    let bit_idx = 7 - (bit_from_msb % 8);
    (key[byte_idx] >> bit_idx) & 1 == 1
}

/// First `len` MSB-bits of `key` packed into a 16-byte buffer with
/// trailing zeros.
fn key_prefix(key: &[u8; 16], len: usize) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..len {
        let byte_idx = i / 8;
        let bit_idx = 7 - (i % 8);
        if (key[byte_idx] >> bit_idx) & 1 == 1 {
            out[byte_idx] |= 1 << bit_idx;
        }
    }
    out
}

/// Whether `key` matches `prefix` in its first `prefix_len` MSB bits
/// AND the next bit (at position `prefix_len`) equals `next_bit`.
fn key_in_subtree(
    key: &[u8; 16],
    prefix: &[u8; 16],
    prefix_len: usize,
    next_bit: bool,
) -> bool {
    for i in 0..prefix_len {
        let byte_idx = i / 8;
        let bit_idx = 7 - (i % 8);
        let kb = (key[byte_idx] >> bit_idx) & 1;
        let pb = (prefix[byte_idx] >> bit_idx) & 1;
        if kb != pb {
            return false;
        }
    }
    if prefix_len >= SMT_DEPTH {
        return true;
    }
    let byte_idx = prefix_len / 8;
    let bit_idx = 7 - (prefix_len % 8);
    let kb = (key[byte_idx] >> bit_idx) & 1 == 1;
    kb == next_bit
}

fn subtree_with_prefix(
    leaves: &BTreeMap<[u8; 16], [u8; 32]>,
    prefix: &[u8; 16],
    prefix_len: usize,
    next_bit: bool,
) -> BTreeMap<[u8; 16], [u8; 32]> {
    leaves
        .iter()
        .filter(|(k, _)| key_in_subtree(k, prefix, prefix_len, next_bit))
        .map(|(k, v)| (*k, *v))
        .collect()
}

/// Recursive subtree root computation. `depth_from_leaf` levels remain
/// below this node. `prefix_len_from_root` is the number of MSB bits
/// already determined by the path.
fn compute_subtree_root(
    leaves: &BTreeMap<[u8; 16], [u8; 32]>,
    prefix_len_from_root: usize,
    depth_from_leaf: usize,
    empty_cache: &[[u8; 32]; SMT_DEPTH + 1],
) -> [u8; 32] {
    if leaves.is_empty() {
        return empty_cache[depth_from_leaf];
    }
    if depth_from_leaf == 0 {
        // Single leaf at this position.
        return leaves.values().next().copied().unwrap_or(SMT_EMPTY_LEAF);
    }
    // Split by the next bit.
    let bit_pos_from_msb = prefix_len_from_root;
    let byte_idx = bit_pos_from_msb / 8;
    let bit_idx = 7 - (bit_pos_from_msb % 8);
    let mut left = BTreeMap::new();
    let mut right = BTreeMap::new();
    for (k, v) in leaves {
        let bit = (k[byte_idx] >> bit_idx) & 1 == 1;
        if bit {
            right.insert(*k, *v);
        } else {
            left.insert(*k, *v);
        }
    }
    let l = compute_subtree_root(&left, prefix_len_from_root + 1, depth_from_leaf - 1, empty_cache);
    let r = compute_subtree_root(&right, prefix_len_from_root + 1, depth_from_leaf - 1, empty_cache);
    smt_node_hash(&l, &r)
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

    // ----- SMT tests -----

    #[test]
    fn smt_empty_root_matches_subtree_zero_chain() {
        let smt = SparseMerkleTree::new();
        assert_eq!(smt.root(), empty_subtree_hash(SMT_DEPTH));
    }

    #[test]
    fn smt_inclusion_proof_round_trips() {
        let mut smt = SparseMerkleTree::new();
        let key = [0xABu8; 16];
        smt.insert(key, b"hello");
        let proof = smt.prove(key);
        assert!(proof.is_inclusion());
        assert!(proof.verify(&smt.root()));
    }

    #[test]
    fn smt_non_inclusion_proof_round_trips() {
        let smt = SparseMerkleTree::new();
        let key = [0x12u8; 16];
        let proof = smt.prove(key);
        assert!(!proof.is_inclusion());
        assert_eq!(proof.leaf, SMT_EMPTY_LEAF);
        assert!(proof.verify(&smt.root()));
    }

    #[test]
    fn smt_proof_is_root_specific() {
        let mut smt = SparseMerkleTree::new();
        let key = [0xCDu8; 16];
        smt.insert(key, b"v1");
        let proof = smt.prove(key);
        let root_v1 = smt.root();
        smt.insert(key, b"v2");
        let root_v2 = smt.root();
        assert_ne!(root_v1, root_v2);
        assert!(proof.verify(&root_v1));
        assert!(!proof.verify(&root_v2));
    }

    #[test]
    fn smt_two_distinct_leaves_change_root() {
        let mut smt = SparseMerkleTree::new();
        let r0 = smt.root();
        smt.insert([1u8; 16], b"first");
        let r1 = smt.root();
        smt.insert([2u8; 16], b"second");
        let r2 = smt.root();
        assert_ne!(r0, r1);
        assert_ne!(r1, r2);
        // Both leaves still verify against r2.
        assert!(smt.prove([1u8; 16]).verify(&r2));
        assert!(smt.prove([2u8; 16]).verify(&r2));
    }

    #[test]
    fn smt_remove_reverts_root() {
        let mut smt = SparseMerkleTree::new();
        let key = [9u8; 16];
        let r_empty = smt.root();
        smt.insert(key, b"x");
        assert_ne!(smt.root(), r_empty);
        smt.remove(&key);
        assert_eq!(smt.root(), r_empty);
    }

    #[test]
    fn smt_tampering_is_caught() {
        let mut smt = SparseMerkleTree::new();
        smt.insert([7u8; 16], b"truth");
        let mut proof = smt.prove([7u8; 16]);
        let root = smt.root();
        // Mutate one sibling — verification must fail.
        proof.siblings[0][0] ^= 1;
        assert!(!proof.verify(&root));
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
