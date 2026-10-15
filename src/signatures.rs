//! Signatures at the edge: the standalone host's way to build an
//! [`Authority`] from Schnorr signatures. The kernel never calls this
//! module; under VOS the host builds authorities from origins instead.
//!
//! A [`Signed`] event carries `(key, signature)` pairs over its signing
//! payload: a domain tag followed by the event's canonical encoding.
//! [`Signed::authority`] verifies every pair and returns the authority
//! of the keys that signed; each key owns accounts by its bytes. Which
//! owners an event needs is the kernel's rule, checked when the event
//! is applied, so the signers need not follow any order.
//!
//! The payload is the event as submitted, timestamp included: zero for
//! a transfer the kernel stamps, the caller's own for an `IMPORTED`
//! one, which the signature thereby covers. To recompute a stored
//! transfer's payload, a verifier zeroes its timestamp unless it is
//! `IMPORTED`.

use alloc::vec::Vec;

use crate::codec::Codec;
use crate::crypto::{AuthKey, Signature, verify_signature};
use crate::kernel::{Account, Authority, Authorized, Transfer, ValueModel};

/// Domain tag of a transfer's signing payload.
pub const TRANSFER_DOMAIN: &[u8] = b"cipher-clerk/transfer/v2";
/// Domain tag of an account creation's signing payload.
pub const ACCOUNT_DOMAIN: &[u8] = b"cipher-clerk/account/v2";

/// An event whose signing payload is defined.
pub trait Signable {
    /// The bytes each signer signs.
    fn signing_payload(&self) -> Vec<u8>;
}

impl<V: ValueModel> Signable for Transfer<V> {
    /// The domain tag, then the transfer as submitted: a stored transfer
    /// signs with its timestamp zeroed unless `IMPORTED`.
    fn signing_payload(&self) -> Vec<u8> {
        let mut out = TRANSFER_DOMAIN.to_vec();
        self.encode(&mut out);
        out
    }
}

impl<V: ValueModel> Signable for Account<V> {
    /// The domain tag, then the account as submitted.
    fn signing_payload(&self) -> Vec<u8> {
        let mut out = ACCOUNT_DOMAIN.to_vec();
        self.encode(&mut out);
        out
    }
}

/// Why signatures yield no authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureError {
    /// The identity key verifies every signature, so it never signs.
    IdentityKey,
    /// A signature does not verify under its key.
    InvalidSignature { signer: AuthKey },
}

/// An event and the signatures over its payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed<T> {
    pub event: T,
    pub signatures: Vec<(AuthKey, Signature)>,
}

impl<T: Signable> Signed<T> {
    /// The keys that signed, once every signature verifies. Any bad
    /// signature refuses the whole event rather than dropping a signer.
    pub fn authority(&self) -> Result<Authority, SignatureError> {
        let payload = self.event.signing_payload();
        for (signer, signature) in &self.signatures {
            if signer.is_identity() {
                return Err(SignatureError::IdentityKey);
            }
            if !verify_signature(signer, &payload, signature) {
                return Err(SignatureError::InvalidSignature { signer: *signer });
            }
        }
        Ok(Authority::of(self.signatures.iter().map(|(k, _)| k.0)))
    }

    /// The event under the signers' authority, for a model whose
    /// witness is `()`.
    pub fn authorize(self) -> Result<Authorized<T>, SignatureError> {
        let authority = self.authority()?;
        Ok(Authorized::new(self.event, authority))
    }

    /// Signs `event` with each key, drawing nonces from `OsRng`.
    #[cfg(feature = "signing")]
    pub fn sign(event: T, keys: &[&crate::crypto::SecretKey]) -> Self {
        Self::sign_with(event, keys, &mut rand_core::OsRng)
    }

    /// `sign` with a caller-supplied RNG.
    #[cfg(feature = "signing")]
    pub fn sign_with<R: rand_core::RngCore + rand_core::CryptoRng>(
        event: T,
        keys: &[&crate::crypto::SecretKey],
        rng: &mut R,
    ) -> Self {
        let payload = event.signing_payload();
        let signatures = keys
            .iter()
            .map(|key| (key.public_key(), key.sign(&payload, rng)))
            .collect();
        Self { event, signatures }
    }
}
