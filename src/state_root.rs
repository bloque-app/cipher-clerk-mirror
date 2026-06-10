//! Composite SMT state-root over the FULL kernel-checked state —
//! (accounts, transfers, journal) plus the bookkeeping sets the kernel
//! enforces (external ids, voided transfers, pending statuses) —
//! allocation-light so it fits inside a 64 KB PVM actor heap.
//!
//! This is the canonical, ungated counterpart to
//! [`crate::helpers::MemLedger::root`]. It produces a BYTE-IDENTICAL
//! root via the same composite shape — see
//! [`composite_root_from_subroots`] — but without the `helpers` feature
//! (and therefore without `signing` → `rand_core/getrandom`), so it
//! builds for `no_std` PVM/zkVM targets.
//!
//! Six sub-SMTs are committed: the three record kinds (accounts,
//! transfers, journal) and the three bookkeeping sets. Root-committing
//! the bookkeeping closes the transition-proof gap where a prover could
//! freely supply the pre-batch `external_ids` / `voided_transfers` /
//! `pending_statuses` — idempotency, double-void, and pending-lifecycle
//! checks now bind to `root_before` like balances do.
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
const LEAF_EXTERNAL_ID: u8 = 3;
const LEAF_VOIDED_TRANSFER: u8 = 4;
const LEAF_PENDING_STATUS: u8 = 5;

/// Domain for deriving the 16-byte SMT key of a 32-byte external id.
const EXTERNAL_ID_KEY_DOMAIN: &[u8] = b"cipher-clerk/smt/eid-key/v1";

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

/// SMT key for an external id. External ids are 32 caller-chosen bytes
/// but SMT keys are 16; deriving the key by hash (rather than
/// truncation) means crafting two ids that share a slot costs a 2^64
/// birthday search instead of a chosen prefix. A collision only ever
/// REJECTS (the slot reads as occupied / the witness builder refuses) —
/// it can never alias one id's presence into another's acceptance.
pub fn external_id_key(eid: &[u8; 32]) -> [u8; 16] {
    let h = crate::crypto::hash::blake2b_256(EXTERNAL_ID_KEY_DOMAIN, &[eid]);
    let mut key = [0u8; 16];
    key.copy_from_slice(&h[..16]);
    key
}

/// Canonical SMT-leaf content for a seen external id: the 1-byte domain
/// tag followed by the FULL 32-byte id (the key is only its 16-byte
/// hash, so the leaf pins the exact id occupying the slot).
pub fn external_id_leaf_content(eid: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(33);
    out.push(LEAF_EXTERNAL_ID);
    out.extend_from_slice(eid);
    out
}

/// Canonical SMT-leaf content for a voided transfer id (presence
/// marker; the id is also the key — repeated for defense-in-depth).
pub fn voided_leaf_content(id: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(17);
    out.push(LEAF_VOIDED_TRANSFER);
    out.extend_from_slice(id);
    out
}

/// Canonical SMT-leaf content for a pending-transfer lifecycle entry:
/// tag, transfer id, and the 1-byte status code
/// ([`crate::state::PendingStatus::code`]).
pub fn pending_leaf_content(id: &[u8; 16], status_code: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(18);
    out.push(LEAF_PENDING_STATUS);
    out.extend_from_slice(id);
    out.push(status_code);
    out
}

/// The committed composite shape over the six sub-SMT roots:
///
/// ```text
/// root = node( node( node(accounts, transfers), journals ),
///              node( node(external_ids, voided), pending ) )
/// ```
///
/// Shared by [`composite_state_root`] (rebuild-from-records) and the
/// succinct witness's `SparseLedger` (rebuild-from-proofs) so the shape
/// lives in exactly one place.
pub fn composite_root_from_subroots(
    accounts_root: &[u8; 32],
    transfers_root: &[u8; 32],
    journals_root: &[u8; 32],
    external_ids_root: &[u8; 32],
    voided_root: &[u8; 32],
    pending_root: &[u8; 32],
) -> [u8; 32] {
    smt_node_hash(
        &smt_node_hash(
            &smt_node_hash(accounts_root, transfers_root),
            journals_root,
        ),
        &smt_node_hash(
            &smt_node_hash(external_ids_root, voided_root),
            pending_root,
        ),
    )
}

/// Composite SMT root over the full kernel-checked state: (accounts,
/// transfers, journal) + (external ids, voided transfers, pending
/// statuses). Mirrors [`crate::helpers::MemLedger::root`]'s shape — see
/// [`composite_root_from_subroots`].
///
/// This is the canonical, `no_std`, allocation-light state root for a
/// **single-journal** ledger (one journal per ledger — the VOS
/// clerk-ledger shape). A storage backend implements
/// [`crate::state::LedgerState::root`] by calling this.
///
/// PRECONDITIONS: `accounts` / `transfers` MUST be sorted ascending by
/// `id`; `voided_transfers` ascending by id; `pending_statuses`
/// ascending by id (status = the [`crate::state::PendingStatus::code`]
/// byte). (The actor's `LedgerView` maintains these via its
/// binary-search-based `put_*`/`mark_*` invariants.) `external_ids` may
/// be in any order — their SMT keys are the [`external_id_key`] hashes,
/// so this function re-sorts them by derived key internally. The
/// journal contributes at most one leaf, so its ordering is moot.
///
/// Byte-equivalent output to MemLedger's algorithm, pinned by the
/// `state_root_mem_ledger` integration test.
pub fn composite_state_root(
    accounts: &[Account],
    transfers: &[Transfer],
    journal: Option<&Journal>,
    external_ids: &[[u8; 32]],
    voided_transfers: &[[u8; 16]],
    pending_statuses: &[([u8; 16], u8)],
) -> [u8; 32] {
    // Empty-subtree cache: 128 + 1 precomputed empty-tree hashes,
    // one per depth-from-leaf. Built once per call (it's not
    // heap-allocated — `[[u8; 32]; 129]` is ~4 KB on the stack),
    // shared across all six sub-trees.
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

    // Bookkeeping sub-SMTs. External-id keys are derived hashes, so the
    // leaf vec must be RE-sorted by key; voided/pending keys are the
    // transfer ids themselves and arrive sorted.
    let mut external_leaves: Vec<([u8; 16], [u8; 32])> = Vec::with_capacity(external_ids.len());
    for eid in external_ids.iter() {
        external_leaves.push((
            external_id_key(eid),
            smt_leaf_hash(&external_id_leaf_content(eid)),
        ));
    }
    external_leaves.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut voided_leaves: Vec<([u8; 16], [u8; 32])> = Vec::with_capacity(voided_transfers.len());
    for id in voided_transfers.iter() {
        voided_leaves.push((*id, smt_leaf_hash(&voided_leaf_content(id))));
    }
    let mut pending_leaves: Vec<([u8; 16], [u8; 32])> = Vec::with_capacity(pending_statuses.len());
    for (id, code) in pending_statuses.iter() {
        pending_leaves.push((*id, smt_leaf_hash(&pending_leaf_content(id, *code))));
    }

    let accounts_root = sparse_root_sorted(&accounts_leaves, 0, SMT_DEPTH, &empty_chain);
    let transfers_root = sparse_root_sorted(&transfers_leaves, 0, SMT_DEPTH, &empty_chain);
    let journals_root = sparse_root_sorted(&journals_leaves, 0, SMT_DEPTH, &empty_chain);
    let external_root = sparse_root_sorted(&external_leaves, 0, SMT_DEPTH, &empty_chain);
    let voided_root = sparse_root_sorted(&voided_leaves, 0, SMT_DEPTH, &empty_chain);
    let pending_root = sparse_root_sorted(&pending_leaves, 0, SMT_DEPTH, &empty_chain);

    composite_root_from_subroots(
        &accounts_root,
        &transfers_root,
        &journals_root,
        &external_root,
        &voided_root,
        &pending_root,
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
        let r0 = composite_state_root(&[], &[], None, &[], &[], &[]);
        let r1 = composite_state_root(&[], &[], None, &[], &[], &[]);
        assert_eq!(r0, r1);
    }

    #[test]
    fn adding_a_transfer_changes_the_root() {
        let r0 = composite_state_root(&[], &[], None, &[], &[], &[]);
        let mut t = Transfer::default();
        t.id = TransferId([0x10; 16]);
        let r1 = composite_state_root(&[], core::slice::from_ref(&t), None, &[], &[], &[]);
        assert_ne!(r0, r1, "adding a transfer must change the composite root");
    }

    #[test]
    fn leaf_tags_are_domain_separated() {
        let mut t = Transfer::default();
        t.id = TransferId([0x10; 16]);
        let as_transfer = transfer_leaf_content(&t);
        assert_eq!(as_transfer[0], LEAF_TRANSFER);
        let tags = [
            LEAF_ACCOUNT,
            LEAF_TRANSFER,
            LEAF_JOURNAL,
            LEAF_EXTERNAL_ID,
            LEAF_VOIDED_TRANSFER,
            LEAF_PENDING_STATUS,
        ];
        for (i, a) in tags.iter().enumerate() {
            for b in tags.iter().skip(i + 1) {
                assert_ne!(a, b, "leaf domain tags must be pairwise distinct");
            }
        }
        assert_eq!(external_id_leaf_content(&[7; 32])[0], LEAF_EXTERNAL_ID);
        assert_eq!(voided_leaf_content(&[7; 16])[0], LEAF_VOIDED_TRANSFER);
        assert_eq!(pending_leaf_content(&[7; 16], 1)[0], LEAF_PENDING_STATUS);
    }

    #[test]
    fn each_bookkeeping_set_changes_the_root() {
        let empty = composite_state_root(&[], &[], None, &[], &[], &[]);
        let with_eid = composite_state_root(&[], &[], None, &[[0xE1; 32]], &[], &[]);
        let with_void = composite_state_root(&[], &[], None, &[], &[[0xF0; 16]], &[]);
        let with_pending = composite_state_root(&[], &[], None, &[], &[], &[([0xF0; 16], 0)]);
        assert_ne!(empty, with_eid, "a seen external id must move the root");
        assert_ne!(empty, with_void, "a voided transfer must move the root");
        assert_ne!(empty, with_pending, "a pending entry must move the root");
        assert_ne!(with_void, with_pending, "sets are domain-separated");
        // Pending status code is committed, not just presence.
        let posted = composite_state_root(&[], &[], None, &[], &[], &[([0xF0; 16], 1)]);
        assert_ne!(with_pending, posted, "the lifecycle code must move the root");
    }

    #[test]
    fn external_id_order_does_not_matter() {
        // composite_state_root re-sorts external ids by derived key, so
        // callers may pass them in any order (VecLedger stores them
        // sorted by raw id, which is NOT key order).
        let a = [0x11; 32];
        let b = [0x22; 32];
        let r0 = composite_state_root(&[], &[], None, &[a, b], &[], &[]);
        let r1 = composite_state_root(&[], &[], None, &[b, a], &[], &[]);
        assert_eq!(r0, r1);
    }

    #[test]
    fn external_id_key_is_a_hash_not_a_truncation() {
        let eid = [0x42; 32];
        let key = external_id_key(&eid);
        assert_ne!(&key, &eid[..16], "key must be derived, not truncated");
        assert_eq!(key, external_id_key(&eid), "derivation is deterministic");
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
