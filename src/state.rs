//! Storage and witness abstractions.
//!
//! `LedgerState` is the host-supplied storage view. On the main VM it reads
//! and writes a real backing store; inside the zkVM prover it reads from a
//! pre-supplied witness and writes to a Merkle update accumulator. Either
//! way the kernel only sees the trait.
//!
//! `Witness` is the kernel's read-only port to the prover's private inputs:
//! commitment openings (value bits + blinding scalar), Merkle paths, and
//! freshly drawn blinding factors. On the main VM, `Witness` reads these
//! from the actor's own memory; inside the zkVM, from the prover's witness
//! oracle. Witness data is never written to public output.

use crate::crypto::Scalar;
use crate::ids::{AccountId, ExternalId, TransferId};
use crate::types::{Account, Transfer};

/// Bit decomposition of a 64-bit non-negative amount, supplied by the
/// witness oracle to discharge a range check on a `Commit`.
///
/// `bits[i]` must be 0 or 1; the recombination `Σ bits[i] · 2^i` must equal
/// the value, and `value·G + blinding·H` must equal the commitment point.
pub struct AmountOpening {
    pub bits: [u8; 64],
    pub blinding: Scalar,
}

/// A blake2b Merkle authentication path. The host's tree implementation
/// dictates the exact shape; the kernel only verifies it against a
/// commitment (root) it already trusts.
pub struct MerklePath {
    pub leaf: [u8; 32],
    pub siblings: alloc::vec::Vec<[u8; 32]>,
    pub directions: alloc::vec::Vec<bool>,
}

pub trait Witness {
    /// Open a commitment to its 64-bit value bits + blinding. The kernel
    /// asserts the opening is consistent with the public commitment point.
    fn open_amount(&mut self, c: &crate::crypto::Commit) -> AmountOpening;

    /// Produce a Merkle path the kernel will verify against a known root.
    fn merkle_path(&mut self, key: &[u8; 32]) -> MerklePath;

    /// Draw a fresh blinding scalar for a kernel-computed commitment
    /// (e.g. the new rolling balance). Distinctness across calls is a
    /// witness obligation.
    fn next_blinding(&mut self) -> Scalar;
}

pub trait LedgerState {
    /// Root commitment over the entire ledger state (typically a blake2b
    /// Merkle root over `Archived<Account>` and `Archived<Transfer>` leaves).
    fn root(&self) -> [u8; 32];

    fn get_account(&self, id: &AccountId, w: &mut dyn Witness) -> Option<Account>;
    fn put_account(&mut self, a: Account, w: &mut dyn Witness);

    fn get_transfer(&self, id: &TransferId, w: &mut dyn Witness) -> Option<Transfer>;
    fn put_transfer(&mut self, t: Transfer, w: &mut dyn Witness);

    /// Idempotency check: has this `external_id` been used in this journal
    /// before? Backed by a witness-supplied non-membership proof.
    fn external_id_seen(&self, eid: &ExternalId, w: &mut dyn Witness) -> bool;

    /// Record that an `external_id` has now been used. Called by the
    /// kernel after a successful transfer carrying one. Hosts back this
    /// with a Merkle insert (or whatever set structure they prefer).
    fn mark_external_id(&mut self, eid: &ExternalId, w: &mut dyn Witness);

    /// Has the referenced transfer already been voided? Used to prevent
    /// double-voids without mutating the original transfer record.
    fn transfer_voided(&self, id: &TransferId, w: &mut dyn Witness) -> bool;

    /// Mark a prior transfer as voided. Append-only: the original
    /// transfer record itself is not modified; the host stores the
    /// "voided" set as a separate index alongside the transfers.
    fn mark_transfer_voided(&mut self, id: &TransferId, w: &mut dyn Witness);
}
