//! Cross-clerk vouchers — the wire format between independent clerks.
//!
//! **Roadmap module — types and signatures are visible; bodies land in v0.2.**
//!
//! When a payer at clerk `C1` wants to pay a payee at clerk `C2`, the
//! two clerks don't share a ledger — they each have their own. A
//! **voucher** is the message C1 sends C2 saying "I locally debited my
//! user; here's the proof you can credit yours."
//!
//! ## What's in a voucher
//!
//! - The **amount commitment** (a Pedersen commitment to the value) so
//!   the chain and intermediaries see only an opaque blob.
//! - The **encrypted blinding**, sealed to C2's per-clerk viewing key.
//!   C2 decrypts to recover the integer value internally.
//! - **State roots before and after** at C1, anchoring the voucher to
//!   a specific point in C1's history.
//! - A **zk proof** that running cipher-clerk's `apply_batch` over C1's
//!   pre-state with appropriate witness data yields the post-state,
//!   and that the net commitment to the "outgoing-to-C2" pseudo-account
//!   increased by exactly the amount commitment.
//! - A **signature** by C1's clerk key over the voucher body.
//!
//! ## Why this format is invariant across privacy levels
//!
//! The voucher carries no plaintext value, no participating-account
//! identifiers, and no graph data. It works identically whether C1 is
//! a regulated bank running L0 (clerk sees everything internally) or
//! a fully-shielded wallet running L3 (notes + FMD). What changes
//! between privacy levels is *what produces the proof inside C1*; the
//! wire shape stays put.
//!
//! See `docs/privacy-flows.md` for the full cross-clerk sequence.

use crate::crypto::{Amount, AuthKey, Signature};
use crate::viewing_keys::EncryptedEnvelope;

/// Opaque handle to a zkpvm proof. The verifier dispatches on a
/// circuit identifier inside the bytes; the kernel itself only checks
/// shape and public-input consistency.
pub struct ZkProof {
    pub bytes: alloc::vec::Vec<u8>,
}

/// A fully-formed cross-clerk voucher.
pub struct Voucher {
    /// Pedersen commitment to the value being transferred.
    pub amount_commit: Amount,
    /// Blinding sealed under C2's per-clerk viewing pubkey.
    pub envelope: EncryptedEnvelope,
    /// C1's ledger root before this debit.
    pub state_root_before: [u8; 32],
    /// C1's ledger root after this debit.
    pub state_root_after: [u8; 32],
    /// zk proof of the local debit transition at C1.
    pub proof: ZkProof,
    /// C1's clerk-key signature over the voucher body.
    pub signature: Signature,
}

impl Voucher {
    /// Verify the voucher *as far as the kernel can*: signature shape
    /// and proof / public-input consistency. Caller is responsible for
    /// invoking the zkVM verifier on `self.proof` separately.
    pub fn verify_shape(&self, _issuer_clerk_key: &AuthKey) -> Result<(), VoucherError> {
        todo!("v0.2: verify signature + cross-check public inputs")
    }

    /// Bytes the issuing clerk signs over to authorize this voucher.
    /// Equivalent to the rkyv archive of the voucher with an empty
    /// signature.
    pub fn signing_payload(&self) -> alloc::vec::Vec<u8> {
        todo!("v0.2: rkyv-archive voucher body sans signature")
    }
}

#[derive(Debug)]
pub enum VoucherError {
    BadSignature,
    PublicInputMismatch,
    MalformedProof,
    StateRootMismatch,
}
