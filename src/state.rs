//! Storage and oracle abstractions.
//!
//! `LedgerState` is the host-supplied storage view. Reads return the
//! current state; writes update it. The host owns the actual storage
//! (in-memory map, persistent KV, Merkle witness adapter) — the kernel
//! only sees the trait.
//!
//! `Oracle` is the kernel's read-only port to *private* inputs that
//! aren't on the wire: the integer value behind an `Amount`, the
//! Merkle path that proves a key's membership in state, and fresh
//! blinding factors for kernel-computed amounts. On the main VM the
//! oracle reads from the actor's local memory; inside a zkVM, from
//! the prover's witness.

use crate::crypto::{Amount, Blinding};
use crate::ids::{AccountId, ExternalId, JournalId, TransferId};
use crate::types::{Account, Journal, Transfer};

/// Status of a `PENDING` transfer's two-phase lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingStatus {
    /// Reservation is live; can be posted or voided.
    Pending,
    /// Reservation was finalized via POST_PENDING_TRANSFER.
    Posted,
    /// Reservation was cancelled via VOID_PENDING_TRANSFER.
    Voided,
}

/// What the oracle returns when the kernel asks "what's hidden behind
/// this amount?" Holds the integer value (so it must be in `[0, 2^64)`
/// — the type forces it) and the blinding that opens the commitment.
pub struct Reveal {
    pub value: u64,
    pub blinding: Blinding,
}

/// A blake2b Merkle authentication path. The host's tree implementation
/// dictates the shape; the kernel verifies it against a root it trusts.
pub struct MerklePath {
    pub leaf: [u8; 32],
    pub siblings: alloc::vec::Vec<[u8; 32]>,
    pub directions: alloc::vec::Vec<bool>,
}

pub trait Oracle {
    /// Reveal the integer value and blinding that produce this `Amount`.
    /// The kernel checks consistency: `value · G + blinding · H == amount`.
    fn reveal_amount(&mut self, amount: &Amount) -> Reveal;

    /// Produce a Merkle path the kernel will verify against a known root.
    fn merkle_path(&mut self, key: &[u8; 32]) -> MerklePath;

    /// Draw a fresh blinding scalar for an amount the kernel constructs
    /// (e.g. a new rolling balance). Each call must return a distinct
    /// value; that's an oracle obligation.
    fn next_blinding(&mut self) -> Blinding;
}

pub trait LedgerState {
    /// Root commitment over the entire ledger state.
    fn root(&self) -> [u8; 32];

    fn get_account(&self, id: &AccountId, o: &mut dyn Oracle) -> Option<Account>;
    fn put_account(&mut self, a: Account, o: &mut dyn Oracle);

    fn get_transfer(&self, id: &TransferId, o: &mut dyn Oracle) -> Option<Transfer>;
    fn put_transfer(&mut self, t: Transfer, o: &mut dyn Oracle);

    fn external_id_seen(&self, eid: &ExternalId, o: &mut dyn Oracle) -> bool;
    fn mark_external_id(&mut self, eid: &ExternalId, o: &mut dyn Oracle);

    fn transfer_voided(&self, id: &TransferId, o: &mut dyn Oracle) -> bool;
    fn mark_transfer_voided(&mut self, id: &TransferId, o: &mut dyn Oracle);

    /// Read a journal record. Journals are bootstrapped off-kernel —
    /// the host writes the first journal directly. `CreateAccount`
    /// events authorize against the journal's `registrar_auth_key`.
    fn get_journal(&self, id: &JournalId, o: &mut dyn Oracle) -> Option<Journal>;

    /// Persist a journal record. Off-kernel callers use this to
    /// bootstrap; `apply_account_creations` does not touch journals.
    fn put_journal(&mut self, j: Journal, o: &mut dyn Oracle);

    /// Two-phase pending status. Returns `None` if `id` is not a
    /// PENDING transfer; otherwise the lifecycle state.
    fn pending_status(&self, id: &TransferId, o: &mut dyn Oracle) -> Option<PendingStatus>;

    /// Record the lifecycle state of a PENDING transfer.
    fn mark_pending_status(
        &mut self,
        id: &TransferId,
        status: PendingStatus,
        o: &mut dyn Oracle,
    );
}
