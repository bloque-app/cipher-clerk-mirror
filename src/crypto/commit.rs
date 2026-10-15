use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};

/// A confidential amount: 32 bytes on the wire that hide the underlying
/// integer value. Two amounts can be added or subtracted as a single
/// group operation, which is what makes balanced double-entry compose
/// homomorphically.
///
/// (Internally a Pedersen commitment over Ristretto255, but you don't
/// need to know that to use the library — construct one with
/// `Amount::new` or `Amount::commit`, store/transfer it as bytes, and
/// the kernel handles the rest.)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "transport",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize),
    rkyv(derive(Debug, PartialEq, Eq))
)]
#[repr(transparent)]
pub struct Amount(pub [u8; 32]);

impl Amount {
    pub const ZERO: Self = Self([0u8; 32]);

    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 32]
    }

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
        #[cfg(feature = "pvm-precompile")]
        {
            use zkpvm_precompiles::{RISTRETTO_BASEPOINT_TABLE, RistrettoPoint, Scalar};
            let v: Scalar = value.into();
            let b: Scalar = blinding
                .to_dalek()
                .expect(
                    "Blinding must be canonical — construct via Blinding::from_bytes \
                 or Blinding::random, or use a Scalar::to_bytes() output",
                )
                .into();
            // Take H directly from the precomputed compressed bytes —
            // skips the decompress + recompress round-trip that
            // `RistrettoPoint::from_dalek(pedersen_h())` would
            // trigger.  Output stays in compressed bytes too.
            let h = RistrettoPoint::from_bytes(PEDERSEN_H_COMPRESSED.to_bytes());
            let p = &v * &RISTRETTO_BASEPOINT_TABLE + &b * &h;
            return Self(p.to_bytes());
        }
        #[cfg(not(feature = "pvm-precompile"))]
        {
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
/// but it's exposed for interop tooling.
///
/// Under `pvm-precompile`, returns from a precomputed compressed-byte
/// constant so the on-PVM trace doesn't run Elligator2 + the post-
/// Elligator field arithmetic (~140K PVM steps per `Amount::commit`,
/// or ~60% of a tap-and-pay trace).  The bytes are pinned by the
/// `pedersen_h_constant_matches_dynamic` test below so divergence
/// from the dynamic derivation surfaces immediately at CI.
pub fn pedersen_h() -> RistrettoPoint {
    #[cfg(feature = "pvm-precompile")]
    {
        return PEDERSEN_H_COMPRESSED
            .decompress()
            .expect("PEDERSEN_H_COMPRESSED is a valid Ristretto encoding");
    }
    #[cfg(not(feature = "pvm-precompile"))]
    {
        let wide = crate::crypto::hash::blake2b_512(b"cipher-clerk/pedersen/H/v1", &[]);
        RistrettoPoint::from_uniform_bytes(&wide)
    }
}

/// Precomputed compressed encoding of `pedersen_h()`.  Pinned by the
/// `pedersen_h_constant_matches_dynamic` test in this module.
#[cfg(feature = "pvm-precompile")]
pub(crate) const PEDERSEN_H_COMPRESSED: curve25519_dalek::ristretto::CompressedRistretto =
    curve25519_dalek::ristretto::CompressedRistretto([
        0x84, 0xe7, 0x47, 0x63, 0x2a, 0x70, 0xd5, 0xdb, 0x5e, 0x32, 0x9e, 0x02, 0xee, 0xe7, 0xf5,
        0x6a, 0x87, 0x41, 0x70, 0xb1, 0xbe, 0xc3, 0x83, 0x86, 0x24, 0xbb, 0x55, 0xb0, 0xbe, 0x81,
        0x15, 0x75,
    ]);

#[cfg(all(test, feature = "pvm-precompile"))]
mod pedersen_h_const_pin {
    use super::*;
    #[test]
    fn pedersen_h_constant_matches_dynamic() {
        let wide = crate::crypto::hash::blake2b_512(b"cipher-clerk/pedersen/H/v1", &[]);
        let dynamic = RistrettoPoint::from_uniform_bytes(&wide);
        let dynamic_bytes = dynamic.compress().to_bytes();
        assert_eq!(
            dynamic_bytes,
            PEDERSEN_H_COMPRESSED.to_bytes(),
            "PEDERSEN_H_COMPRESSED const drifted from dynamic derivation"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Blinding;
    use crate::crypto::scalar::tests::non_canonical_with_bit_255_clear;

    #[test]
    #[should_panic(expected = "Blinding must be canonical")]
    fn commit_refuses_a_blinding_above_the_group_order() {
        let [_, above, _] = non_canonical_with_bit_255_clear();
        Amount::commit(5, &Blinding(above));
    }
}
