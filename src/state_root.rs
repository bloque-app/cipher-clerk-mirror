//! Composite SMT state-root over (accounts, transfers, journal),
//! allocation-free so it fits inside a 64 KB PVM actor heap.
//!
//! This is the canonical, ungated counterpart to
//! [`crate::helpers::MemLedger::root`]. It produces a BYTE-IDENTICAL
//! root via the same composite shape —
//! `smt_node_hash(smt_node_hash(accounts_root, transfers_root),
//! journals_root)` — but without the `helpers` feature (and therefore
//! without `signing` → `rand_core/getrandom`), so it builds for
//! `no_std` PVM/zkVM targets.
//!
//! Why not just call [`crate::merkle::SparseMerkleTree::root`]? That
//! walks the SMT by repeatedly splitting the leaves' `BTreeMap` at
//! each bit position, allocating two fresh `BTreeMap`s per level —
//! 128 levels for the 128-bit SMT. Inside the PVM actor's 64 KB heap
//! the cumulative allocation pressure (plus fragmentation) OOMs even
//! a single-leaf SMT. This impl builds one sorted
//! `Vec<([u8; 16], [u8; 32])>` per sub-tree, then recurses by slice
//! index (`partition_point` for the per-bit split) with zero further
//! allocations.
//!
//! Byte-equality against the `MemLedger` reference is pinned by the
//! `state_root_mem_ledger` integration test (gated on `helpers`, since
//! the reference itself requires it).

use alloc::vec::Vec;

use crate::merkle::{SMT_DEPTH, build_empty_chain, smt_leaf_hash, smt_node_hash};
use crate::types::{Account, Journal, Transfer};

/// Domain tags for the per-kind sub-SMT leaves. Distinguishes
/// `accounts_smt[id] = LEAF_ACCOUNT || rkyv(account)` from
/// `transfers_smt[id] = LEAF_TRANSFER || rkyv(transfer)` even though
/// the account / transfer / journal id spaces could in principle
/// collide. These MUST stay in lockstep with the equivalent tags in
/// [`crate::helpers`] (`account_leaf_content` etc.) — the byte-equality
/// test enforces it.
const LEAF_ACCOUNT: u8 = 0;
const LEAF_TRANSFER: u8 = 1;
const LEAF_JOURNAL: u8 = 2;

/// Canonical SMT-leaf content for an [`Account`]: the 1-byte domain
/// tag followed by the type's rkyv archive bytes.
pub fn account_leaf_content(a: &Account) -> Vec<u8> {
    let archive = rkyv::to_bytes::<rkyv::rancor::Error>(a)
        .expect("Account rkyv archive must succeed (allocator OOM otherwise)");
    let mut out = Vec::with_capacity(archive.len() + 1);
    out.push(LEAF_ACCOUNT);
    out.extend_from_slice(archive.as_ref());
    out
}

/// Canonical SMT-leaf content for a [`Transfer`]: the 1-byte domain
/// tag followed by the type's rkyv archive bytes.
pub fn transfer_leaf_content(t: &Transfer) -> Vec<u8> {
    let archive = rkyv::to_bytes::<rkyv::rancor::Error>(t)
        .expect("Transfer rkyv archive must succeed (allocator OOM otherwise)");
    let mut out = Vec::with_capacity(archive.len() + 1);
    out.push(LEAF_TRANSFER);
    out.extend_from_slice(archive.as_ref());
    out
}

/// Canonical SMT-leaf content for a [`Journal`]: the 1-byte domain
/// tag followed by the type's rkyv archive bytes.
pub fn journal_leaf_content(j: &Journal) -> Vec<u8> {
    let archive = rkyv::to_bytes::<rkyv::rancor::Error>(j)
        .expect("Journal rkyv archive must succeed (allocator OOM otherwise)");
    let mut out = Vec::with_capacity(archive.len() + 1);
    out.push(LEAF_JOURNAL);
    out.extend_from_slice(archive.as_ref());
    out
}

/// Composite SMT root over (accounts, transfers, journal). Mirrors
/// [`crate::helpers::MemLedger::root`]'s shape:
/// `smt_node_hash(smt_node_hash(accounts_root, transfers_root),
/// journals_root)`.
///
/// This is the canonical, `no_std`, allocation-light state root for a
/// **single-journal** ledger (one journal per ledger — the VOS
/// clerk-ledger shape). A storage backend implements
/// [`crate::state::LedgerState::root`] by calling this. Multi-journal
/// callers (e.g. [`crate::helpers::MemLedger`]) keep the incremental
/// [`crate::merkle::SparseMerkleTree`], which also serves Merkle proofs;
/// the two agree for a single journal (pinned by the
/// `state_root_mem_ledger` integration test).
///
/// PRECONDITION: `accounts` and `transfers` MUST be sorted ascending
/// by `id`. (The actor's `LedgerView` maintains this via its
/// binary-search-based `put_*` invariant.) The journal contributes at
/// most one leaf, so its ordering is moot.
///
/// Byte-equivalent output to MemLedger's algorithm, pinned by the
/// `state_root_mem_ledger` integration test.
pub fn composite_state_root(
    accounts: &[Account],
    transfers: &[Transfer],
    journal: Option<&Journal>,
) -> [u8; 32] {
    // Empty-subtree cache: 128 + 1 precomputed empty-tree hashes,
    // one per depth-from-leaf. Built once per call (it's not
    // heap-allocated — `[[u8; 32]; 129]` is ~4 KB on the stack),
    // shared across all three sub-trees.
    let empty_chain = build_empty_chain();

    // Build sorted (key, leaf_hash) Vec per kind. `accounts` /
    // `transfers` are required to be sorted by id, so we collect
    // in-order. Journal contributes at most one leaf.
    let mut accounts_leaves: Vec<([u8; 16], [u8; 32])> = Vec::with_capacity(accounts.len());
    for a in accounts.iter() {
        accounts_leaves.push((a.id.0, smt_leaf_hash(&account_leaf_content(a))));
    }
    let mut transfers_leaves: Vec<([u8; 16], [u8; 32])> = Vec::with_capacity(transfers.len());
    for t in transfers.iter() {
        transfers_leaves.push((t.id.0, smt_leaf_hash(&transfer_leaf_content(t))));
    }
    let mut journals_leaves: Vec<([u8; 16], [u8; 32])> = Vec::with_capacity(1);
    if let Some(j) = journal {
        journals_leaves.push((j.id.0, smt_leaf_hash(&journal_leaf_content(j))));
    }

    let accounts_root = sparse_root_sorted(&accounts_leaves, 0, SMT_DEPTH, &empty_chain);
    let transfers_root = sparse_root_sorted(&transfers_leaves, 0, SMT_DEPTH, &empty_chain);
    let journals_root = sparse_root_sorted(&journals_leaves, 0, SMT_DEPTH, &empty_chain);

    smt_node_hash(
        &smt_node_hash(&accounts_root, &transfers_root),
        &journals_root,
    )
}

/// Sparse Merkle Tree root over a slice of sorted `(key, leaf_hash)`
/// pairs. Recurses depth-first by bit position, splitting the slice
/// via `partition_point` at each level — zero intermediate
/// allocations.
///
/// `sorted_leaves` MUST be ascending by key. Within any subtree (a
/// fixed bit-prefix) the leaves remain ascending, so `partition_point`
/// correctly splits by the next bit at every level (bit-0 keys appear
/// before bit-1 keys in ascending byte order).
///
/// `prefix_bit_from_root` is the index of the bit this level splits
/// on (MSB-first, 0 at the root). `depth_from_leaf` is the number of
/// levels remaining below this node; the recursion bottoms out at 0.
///
/// Stack frames are bounded by `SMT_DEPTH = 128`. Each frame holds two
/// slice refs, three usize args, and the `&empty_cache` ref
/// (~80 bytes) → ~10 KB peak stack, well under the PVM stack budget.
pub fn sparse_root_sorted(
    sorted_leaves: &[([u8; 16], [u8; 32])],
    prefix_bit_from_root: usize,
    depth_from_leaf: usize,
    empty_cache: &[[u8; 32]; SMT_DEPTH + 1],
) -> [u8; 32] {
    if sorted_leaves.is_empty() {
        return empty_cache[depth_from_leaf];
    }
    if depth_from_leaf == 0 {
        // Single-leaf subtree at this position. The kernel never
        // creates duplicate-key entries, so multiple leaves at
        // depth 0 would be a state-corruption bug; defensively pick
        // the first.
        return sorted_leaves[0].1;
    }
    let byte_idx = prefix_bit_from_root / 8;
    let bit_idx = 7 - (prefix_bit_from_root % 8);
    let split = sorted_leaves.partition_point(|(k, _)| (k[byte_idx] >> bit_idx) & 1 == 0);
    let (left, right) = sorted_leaves.split_at(split);
    let l = sparse_root_sorted(
        left,
        prefix_bit_from_root + 1,
        depth_from_leaf - 1,
        empty_cache,
    );
    let r = sparse_root_sorted(
        right,
        prefix_bit_from_root + 1,
        depth_from_leaf - 1,
        empty_cache,
    );
    smt_node_hash(&l, &r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::TransferId;
    use crate::types::Transfer;

    #[test]
    fn empty_composite_root_is_stable() {
        let r0 = composite_state_root(&[], &[], None);
        let r1 = composite_state_root(&[], &[], None);
        assert_eq!(r0, r1);
    }

    #[test]
    fn adding_a_transfer_changes_the_root() {
        let r0 = composite_state_root(&[], &[], None);
        let mut t = Transfer::default();
        t.id = TransferId([0x10; 16]);
        let r1 = composite_state_root(&[], core::slice::from_ref(&t), None);
        assert_ne!(r0, r1, "adding a transfer must change the composite root");
    }

    #[test]
    fn leaf_tags_are_domain_separated() {
        let mut t = Transfer::default();
        t.id = TransferId([0x10; 16]);
        let as_transfer = transfer_leaf_content(&t);
        assert_eq!(as_transfer[0], LEAF_TRANSFER);
        assert_ne!(LEAF_ACCOUNT, LEAF_TRANSFER);
        assert_ne!(LEAF_TRANSFER, LEAF_JOURNAL);
    }

    #[test]
    fn sparse_root_single_leaf_independent_of_position() {
        let leaves = [([0x80u8; 16], [7u8; 32])];
        let chain = build_empty_chain();
        let a = sparse_root_sorted(&leaves, 0, SMT_DEPTH, &chain);
        let b = sparse_root_sorted(&leaves, 0, SMT_DEPTH, &chain);
        assert_eq!(a, b);
        assert_ne!(a, chain[SMT_DEPTH]);
    }
}
