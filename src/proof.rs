//! Proofs: how cipher-clerk says "yes, this voucher / disclosure /
//! settlement / shielded-spend was produced honestly."
//!
//! ## The pieces
//!
//! Each kind of proof has two halves:
//!
//! - A **public** part — what everyone can see (state roots,
//!   commitments, timestamps).
//! - A **secret** part — what only the issuer knows (private balances,
//!   blindings, spend keys).
//!
//! Each kind ships a **check** function — the rules linking the two
//! halves. Run it directly to sanity-test in normal Rust; run it
//! inside a privacy-preserving runtime (e.g. a zkVM) to produce a
//! verifier-friendly proof that hides the secret part.
//!
//! Today this module ships the [`voucher::proof`](crate::voucher::proof)
//! shape; disclosure / settlement / shielded-spend follow the same
//! pattern in subsequent releases.
//!
//! ## Two ways to make a proof
//!
//! 1. **[`Mode::Signature`]** (built-in). The clerk signs the public
//!    bytes. Verifying confirms it came from the expected clerk; the
//!    secret part isn't actually verified, just trusted. Useful for
//!    testing and as a default before wiring a privacy runtime.
//! 2. **[`Mode::External`]** (you bring the runtime). You run the
//!    `check` function inside a privacy-preserving runtime; the
//!    runtime emits opaque bytes; a separate verifier program checks
//!    those bytes against [`public_bytes`](crate::voucher::proof::public_bytes).
//!    The secret stays private.
//!
//! See `docs/src/reference/proofs.md` for an integration walkthrough.

use alloc::vec::Vec;

/// A proof carried on the wire, tagged with how it was made.
///
/// `bytes` are produced by either [`signature::sign`] (built-in
/// baseline) or by an external runtime. cipher-clerk doesn't inspect
/// `bytes` for `Mode::External` — verification dispatches to the
/// user's verifier.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Proof {
    pub mode: Mode,
    pub bytes: Vec<u8>,
}

/// How a proof was produced. The numeric tag is wire-stable: a
/// receiver inspects byte 0 of `bytes` to dispatch when needed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    /// Clerk-signed public bytes. Built-in baseline; no privacy.
    /// `bytes` = 64-byte signature (`r || s`).
    #[default]
    Signature = 1,
    /// Produced by a user-supplied external runtime (a
    /// privacy-preserving prover). `bytes` are opaque to cipher-clerk.
    External = 2,
}

impl Mode {
    pub const fn tag(self) -> u8 {
        self as u8
    }

    pub fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Signature),
            2 => Some(Self::External),
            _ => None,
        }
    }
}

/// Errors when verifying a proof.
#[derive(Debug, PartialEq, Eq)]
pub enum ProofError {
    /// Verification failed (bad signature, bad external proof, mismatch).
    BadSignature,
    /// Proof bytes are the wrong length / shape for their `mode`.
    Malformed,
    /// Wrong [`Mode`] for the verifier — e.g. handing an `External`
    /// proof to [`signature::verify`].
    WrongMode,
    /// The `External` runtime hasn't been wired by the user yet.
    /// cipher-clerk never returns this itself; it's available for
    /// user-side adapters that need a slot.
    ExternalNotWired,
}

/// Built-in baseline: produce / verify a proof by signing canonical
/// `public_bytes` with a clerk's secret key. No privacy — anyone with
/// the public bytes and the issuer's pubkey can verify.
#[cfg(feature = "signing")]
pub mod signature {
    use super::{Mode, Proof, ProofError};
    use crate::crypto::{verify_signature, AuthKey, SecretKey, Signature};
    use alloc::vec::Vec;

    /// Sign `public_bytes` with `signer`. Returns a [`Mode::Signature`]
    /// proof carrying the 64-byte signature (`r || s`).
    pub fn sign(public_bytes: &[u8], signer: &SecretKey) -> Proof {
        let sig = signer.sign(public_bytes, &mut rand_core::OsRng);
        let mut bytes = Vec::with_capacity(64);
        bytes.extend_from_slice(&sig.r);
        bytes.extend_from_slice(&sig.s);
        Proof {
            mode: Mode::Signature,
            bytes,
        }
    }

    /// Verify a [`Mode::Signature`] proof against `public_bytes` and
    /// the issuer's pubkey.
    pub fn verify(
        public_bytes: &[u8],
        issuer: &AuthKey,
        proof: &Proof,
    ) -> Result<(), ProofError> {
        if proof.mode != Mode::Signature {
            return Err(ProofError::WrongMode);
        }
        if proof.bytes.len() != 64 {
            return Err(ProofError::Malformed);
        }
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&proof.bytes[..32]);
        s.copy_from_slice(&proof.bytes[32..]);
        let sig = Signature { r, s };
        if verify_signature(issuer, public_bytes, &sig) {
            Ok(())
        } else {
            Err(ProofError::BadSignature)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_tag_round_trip() {
        for m in [Mode::Signature, Mode::External] {
            assert_eq!(Mode::from_tag(m.tag()), Some(m));
        }
        assert!(Mode::from_tag(0).is_none());
        assert!(Mode::from_tag(255).is_none());
    }

    #[cfg(feature = "signing")]
    mod sig_tests {
        use super::super::*;
        use crate::crypto::Keypair;

        #[test]
        fn signature_round_trip() {
            let kp = Keypair::generate();
            let payload = b"some canonical public bytes";
            let proof = signature::sign(payload, &kp.secret);
            assert_eq!(proof.mode, Mode::Signature);
            assert_eq!(proof.bytes.len(), 64);
            assert_eq!(signature::verify(payload, &kp.public, &proof), Ok(()));
        }

        #[test]
        fn rejects_other_pubkey() {
            let kp = Keypair::generate();
            let other = Keypair::generate();
            let proof = signature::sign(b"x", &kp.secret);
            assert_eq!(
                signature::verify(b"x", &other.public, &proof),
                Err(ProofError::BadSignature)
            );
        }

        #[test]
        fn rejects_tampered_message() {
            let kp = Keypair::generate();
            let proof = signature::sign(b"x", &kp.secret);
            assert_eq!(
                signature::verify(b"y", &kp.public, &proof),
                Err(ProofError::BadSignature)
            );
        }

        #[test]
        fn rejects_external_mode_in_signature_verifier() {
            let kp = Keypair::generate();
            let proof = Proof {
                mode: Mode::External,
                bytes: alloc::vec![0u8; 64],
            };
            assert_eq!(
                signature::verify(b"x", &kp.public, &proof),
                Err(ProofError::WrongMode)
            );
        }

        #[test]
        fn rejects_malformed_signature_bytes() {
            let kp = Keypair::generate();
            let proof = Proof {
                mode: Mode::Signature,
                bytes: alloc::vec![0u8; 32], // too short
            };
            assert_eq!(
                signature::verify(b"x", &kp.public, &proof),
                Err(ProofError::Malformed)
            );
        }
    }
}
