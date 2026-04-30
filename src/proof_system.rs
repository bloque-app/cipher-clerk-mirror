//! Pluggable proof system abstraction.
//!
//! Today's `voucher` / `disclosure` / `settlement` / `notes` modules
//! produce *signatures* over canonical public-input bytes — see each
//! module's `prove_*` / `sign` / `verify_*` functions. v0.2 swaps in
//! zk-STARK proofs from the user's `zkpvm` crate at the same call
//! sites and same wire shapes. This module defines the abstract
//! surface so the swap is structural rather than a rewrite.
//!
//! ## What's pluggable
//!
//! Every claim shape ("balance ≥ N at root R", "transfer T exists at
//! root R", "settlement net flow is X", "shielded transfer balances")
//! has a fixed *public input* — the bytes a verifier checks against
//! — and a *witness* — the private data the prover supplies. The
//! proof *body* is whatever the backend produces (a signature, a
//! stwo proof) over those bytes.
//!
//! ## What stays invariant
//!
//! - Wire formats: voucher, disclosure proof, settlement claim, and
//!   shielded transfer all serialize the same way regardless of
//!   backend.
//! - Public inputs: same canonical bytes (domain tag + claim fields)
//!   under either backend.
//! - Verifier API: callers pass the same public inputs to the same
//!   `verify_*` function; only the verifying key type and the backend
//!   detection differ.
//!
//! ## What changes between backends
//!
//! - **Trust model**: signature backends require trusting the
//!   producing clerk's pubkey; stwo backends require trusting only
//!   the verifying-key (which is a public parameter), making proofs
//!   *third-party verifiable*.
//! - **Wire size**: signatures are 64 bytes; stwo proofs are
//!   kilobytes — but compress under recursion.
//! - **Proving cost**: signatures are microseconds; stwo proofs are
//!   100K-500K cycles in zkpvm depending on circuit complexity.

use alloc::vec::Vec;

/// Which proof backend produced the bytes inside a proof body.
///
/// The numeric tag is reserved for a future wire-format byte — the
/// v0.1 wire formats don't currently include a backend marker (every
/// proof is signing-style), but v0.2 will prepend the tag so a
/// receiver can dispatch without out-of-band coordination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ProofBackend {
    /// Schnorr-on-Ristretto signature over canonical public-input
    /// bytes. Trust model: receiver trusts the producing clerk's
    /// pubkey. Wire prefix tag (v0.2): `0x01`.
    Signing = 1,
    /// Stwo zk-STARK proof produced by the user's `zkpvm` crate.
    /// Trust model: cryptographic — anyone with the verifying key
    /// can check without trusting the prover. Wire prefix tag
    /// (v0.2): `0x02`. Currently not implemented; verifiers return
    /// `ProofError::BackendNotImplemented`.
    Stwo = 2,
}

impl ProofBackend {
    /// Wire-byte tag for the backend (v0.2 wire format).
    pub fn tag(self) -> u8 {
        self as u8
    }

    /// Reverse of `tag` — detect a backend from a byte. Returns
    /// `None` for unrecognized tags.
    pub fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Signing),
            2 => Some(Self::Stwo),
            _ => None,
        }
    }
}

/// Errors shared across proof backends.
#[derive(Debug, PartialEq, Eq)]
pub enum ProofError {
    /// The proof bytes don't begin with a known backend tag.
    UnknownBackend,
    /// The backend tag is recognized but the prover/verifier hasn't
    /// been wired yet (e.g. `Stwo` until v0.2).
    BackendNotImplemented,
    /// Verification failed — bad signature, bad stwo proof, or a
    /// claim whose public inputs don't match.
    VerificationFailed,
    /// Malformed proof body (bad length, bad encoding).
    Malformed,
}

/// Trait every proof-bearing type implements so callers can
/// introspect "what backend produced this?"
///
/// The four roadmap modules' proof-bearing types (`Voucher`,
/// `DisclosureProof`, `SettlementClaim`, `ShieldedTransfer`) all
/// return [`ProofBackend::Signing`] today.
pub trait HasProofBackend {
    fn backend(&self) -> ProofBackend;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_tag_round_trips() {
        for backend in [ProofBackend::Signing, ProofBackend::Stwo] {
            let tag = backend.tag();
            assert_eq!(ProofBackend::from_tag(tag), Some(backend));
        }
    }

    #[test]
    fn unknown_tag_rejected() {
        assert_eq!(ProofBackend::from_tag(0), None);
        assert_eq!(ProofBackend::from_tag(99), None);
    }
}
