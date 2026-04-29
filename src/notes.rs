//! Notes & nullifiers — L2 graph privacy.
//!
//! **Roadmap module — types and signatures are visible; bodies land in v0.3+.**
//!
//! L2 hides not just amounts but *the graph itself*: the clerk learns
//! that some notes were spent and others created, but not which user
//! is involved. Same model as Zcash, Penumbra, or Aztec.
//!
//! ## What changes vs. the account model
//!
//! In the L0/L1 account model the kernel sees: "account A debited X,
//! account B credited Y." In the note model the kernel sees a fixed
//! pair of operations:
//!
//! - **Spend** an unspent note → publish a *nullifier* (unlinkable to
//!   the original commitment, but unique per note so double-spends
//!   are detected).
//! - **Create** a new unspent note → publish a fresh *commitment* into
//!   an append-only Merkle tree.
//!
//! A "transfer" becomes: spend N old notes, create M new notes, and
//! produce a single zk proof asserting:
//!
//! 1. Each spent note's commitment was in the Merkle tree at the
//!    referenced root.
//! 2. Each spent note's nullifier was correctly derived.
//! 3. The spender knows each note's spend key.
//! 4. `Σ input values == Σ output values` per asset class.
//!
//! ## Coexistence with accounts
//!
//! A single clerk runs both pools side-by-side. Users move value
//! between them via [`seal`] (account → note) and [`open`] (note →
//! account). This mirrors Zcash's transparent ↔ shielded pool.

use crate::crypto::{Amount, AuthKey, Blinding};
use crate::ids::AccountId;
use crate::viewing_keys::SpendKey;

/// Opaque handle to a note-pool zk proof.
pub struct ShieldedProof {
    pub bytes: alloc::vec::Vec<u8>,
}

/// An unspent note — the equivalent of a coin/bill in this model.
///
/// `value` is hidden inside the Pedersen commitment derived in
/// [`Note::commitment`]. `rho` is a per-note nonce that makes
/// nullifiers distinct even across notes with identical
/// (asset, value, owner).
pub struct Note {
    pub asset_tag: u32,
    pub value: u64,
    pub owner: AuthKey,
    pub blinding: Blinding,
    pub rho: [u8; 32],
}

impl Note {
    /// Commitment to the note: a domain-separated Pedersen commit over
    /// `(asset_tag, value, owner, rho)` with `blinding`. This is what's
    /// published to the Merkle tree.
    pub fn commitment(&self) -> Amount {
        todo!("v0.3: domain-separated Pedersen commit")
    }

    /// Compute the nullifier — a deterministic, unlinkable tag derived
    /// from the spend key and `rho`. Publishing this consumes the note.
    pub fn nullifier(&self, _spend_key: &SpendKey) -> Nullifier {
        todo!("v0.3: blake2b(spend_key || rho) reduced mod ℓ")
    }
}

/// Tag published to mark a note as spent. Unlinkable to the note's
/// commitment without the spend key, but unique per note so the clerk
/// can detect double-spend.
pub struct Nullifier(pub [u8; 32]);

/// A note-pool transfer: spend some notes, create some notes, all
/// proven balanced and authorized in a single zk proof.
pub struct ShieldedTransfer {
    /// Nullifiers of consumed notes.
    pub spent: alloc::vec::Vec<Nullifier>,
    /// Commitments of newly-minted notes.
    pub created: alloc::vec::Vec<Amount>,
    /// Merkle root the membership proofs reference.
    pub anchor: [u8; 32],
    /// zk proof binding the above (membership + nullifier-derivation
    /// + spend-key knowledge + value balance).
    pub proof: ShieldedProof,
}

/// Move value from a transparent account into the note pool.
/// Debits the account and mints fresh notes summing to the same value.
pub fn seal(
    _from_account: AccountId,
    _amount: u64,
    _new_notes: &[Note],
) -> ShieldedTransfer {
    todo!("v0.3: account-debit + note-mint compound transfer")
}

/// Move value from the note pool into a transparent account.
/// Spends notes and credits the account with their summed value.
pub fn open(
    _spent_notes: &[Note],
    _to_account: AccountId,
) -> ShieldedTransfer {
    todo!("v0.3: note-spend + account-credit compound transfer")
}
