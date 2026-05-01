use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use rkyv::{Archive, Deserialize, Serialize};

/// A confidential amount: 32 bytes on the wire that hide the underlying
/// integer value. Two amounts can be added or subtracted as a single
/// group operation, which is what makes balanced double-entry compose
/// homomorphically.
///
/// (Internally a Pedersen commitment over Ristretto255, but you don't
/// need to know that to use the library — construct one with
/// `Amount::new` or `Amount::commit`, store/transfer it as bytes, and
/// the kernel handles the rest.)
#[derive(Archive, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
#[repr(transparent)]
pub struct Amount(pub [u8; 32]);

impl Amount {
    pub const ZERO: Self = Self([0u8; 32]);

    pub fn is_zero(&self) -> bool { self.0 == [0u8; 32] }

    /// Build an amount from an integer value and a blinding factor.
    /// Two amounts with the same value but different blindings are
    /// indistinguishable; same value AND same blinding produces
    /// identical bytes (useful for zero-sum entry construction).
    ///
    /// # Panics
    ///
    /// Panics if `blinding` was constructed with non-canonical bytes
    /// (i.e. not produced by `Blinding::from_bytes`, `Blinding::random`,
    /// or a known-canonical scalar's `to_bytes()`). Direct construction
    /// of `Blinding(arbitrary_bytes)` bypasses the canonical-form
    /// guarantee; prefer the validated constructors.
    pub fn commit(value: u64, blinding: &crate::crypto::Blinding) -> Self {
        use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
        use curve25519_dalek::scalar::Scalar as DalekScalar;
        let v = DalekScalar::from(value);
        let b = blinding.to_dalek().expect(
            "Blinding must be canonical — construct via Blinding::from_bytes \
             or Blinding::random, or use a Scalar::to_bytes() output",
        );
        let p = &v * RISTRETTO_BASEPOINT_TABLE + b * pedersen_h();
        Self::from_point(&p)
    }

    /// Lower-level constructor from a Ristretto point. Most users want
    /// `Amount::commit` instead — this is for advanced cases like
    /// composing kernel-derived commitments.
    pub fn from_point(p: &RistrettoPoint) -> Self {
        Self(p.compress().to_bytes())
    }

    /// Decompress to a Ristretto point. Returns `None` if the bytes
    /// don't represent a valid point.
    pub fn to_point(&self) -> Option<RistrettoPoint> {
        CompressedRistretto::from_slice(&self.0).ok()?.decompress()
    }
}

/// The fixed second Pedersen generator `H`, derived deterministically
/// from a domain-separated hash so it's a nothing-up-my-sleeve point.
/// Most users won't need this directly — use `Amount::commit` instead —
/// but it's exposed for users implementing custom oracles or tooling.
pub fn pedersen_h() -> RistrettoPoint {
    let wide = crate::crypto::hash::blake2b_512(b"cipher-clerk/pedersen/H/v1", &[]);
    RistrettoPoint::from_uniform_bytes(&wide)
}
