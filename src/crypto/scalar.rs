use curve25519_dalek::scalar::Scalar as DalekScalar;
use rkyv::{Archive, Deserialize, Serialize};

/// A blinding factor used to hide an `Amount`. 32 bytes on the wire,
/// representing a canonical scalar mod ℓ on Curve25519.
///
/// The user supplies blindings when constructing amounts (`Amount::commit`)
/// and when revealing them (`Reveal { value, blinding }` returned from
/// the oracle). Two amounts that share a blinding compose easily;
/// otherwise blindings must be coordinated to make a transfer balance.
///
/// # Canonicality contract
///
/// **Always construct via [`Blinding::from_bytes`] (validating) or
/// [`Blinding::random`] (signing feature).** The inner `pub [u8; 32]`
/// is exposed for read access and rkyv serialization; constructing
/// `Blinding(arbitrary_bytes)` directly is *unchecked* — non-canonical
/// scalar bytes will cause `Amount::commit` and `Note::commitment` to
/// behave unsoundly:
///
/// - [`crate::crypto::Amount::commit`] panics on non-canonical input.
/// - [`crate::notes::Note::commitment`] returns `None`.
///
/// In `no_std` and zkVM contexts the panic is preferable to silent
/// corruption — non-canonical bytes are a host bug, not a runtime
/// condition. Off-chain code reading from disk / wire should use
/// `from_bytes` and propagate the `None`.
#[derive(Archive, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
#[repr(transparent)]
pub struct Blinding(pub [u8; 32]);

impl Blinding {
    pub const ZERO: Self = Self([0u8; 32]);

    /// Build a blinding from canonical bytes; returns `None` if the
    /// input is not a valid scalar.
    pub fn from_bytes(b: [u8; 32]) -> Option<Self> {
        DalekScalar::from_canonical_bytes(b).into_option().map(|_| Self(b))
    }

    pub(crate) fn to_dalek(&self) -> Option<DalekScalar> {
        DalekScalar::from_canonical_bytes(self.0).into_option()
    }

    #[cfg(feature = "signing")]
    pub fn random<R: rand_core::RngCore + rand_core::CryptoRng>(rng: &mut R) -> Self {
        let mut buf = [0u8; 64];
        rng.fill_bytes(&mut buf);
        let s = DalekScalar::from_bytes_mod_order_wide(&buf);
        Self(s.to_bytes())
    }
}
