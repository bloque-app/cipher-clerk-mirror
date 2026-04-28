use curve25519_dalek::scalar::Scalar as DalekScalar;
use rkyv::{Archive, Deserialize, Serialize};

/// Wire-form scalar: 32 bytes, canonical (reduced mod ℓ) on Curve25519.
///
/// Stored as bytes for rkyv stability. Convert to a `DalekScalar` only
/// inside the kernel for arithmetic; never persist the dalek form.
#[derive(Archive, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
#[repr(transparent)]
pub struct Scalar(pub [u8; 32]);

impl Scalar {
    pub const ZERO: Self = Self([0u8; 32]);

    pub fn from_bytes_canonical(b: [u8; 32]) -> Option<Self> {
        DalekScalar::from_canonical_bytes(b).into_option().map(|_| Self(b))
    }

    pub fn to_dalek(&self) -> Option<DalekScalar> {
        DalekScalar::from_canonical_bytes(self.0).into_option()
    }
}
