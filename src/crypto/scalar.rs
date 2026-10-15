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

/// The group order `ℓ = 2^252 + 27742317777372353535851937790883648493`,
/// little-endian.
pub(crate) const GROUP_ORDER_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

/// Whether `bytes` is a canonical scalar encoding, `bytes < ℓ` read
/// little-endian. Pure byte arithmetic with no early exit, so the host
/// and the `pvm-precompile` guest decide identically and in the same
/// time for every input.
pub(crate) fn is_canonical_scalar(bytes: &[u8; 32]) -> bool {
    // `bytes - ℓ` borrows out of the top byte exactly when `bytes < ℓ`.
    let mut borrow: i16 = 0;
    for (b, l) in bytes.iter().zip(GROUP_ORDER_LE.iter()) {
        borrow = (i16::from(*b) - i16::from(*l) + borrow) >> 8;
    }
    borrow != 0
}

impl Blinding {
    pub const ZERO: Self = Self([0u8; 32]);

    /// Build a blinding from canonical bytes; returns `None` if the
    /// input is not a valid scalar.
    pub fn from_bytes(b: [u8; 32]) -> Option<Self> {
        DalekScalar::from_canonical_bytes(b)
            .into_option()
            .map(|_| Self(b))
    }

    /// The blinding as a scalar, or `None` if its bytes are not below
    /// `ℓ`. The host and `pvm-precompile` builds share one check,
    /// [`is_canonical_scalar`], so both refuse the same blindings. The
    /// guest then skips dalek's montgomery canonicality check, which
    /// breaks a chip constraint on PVM.
    pub(crate) fn to_dalek(self) -> Option<DalekScalar> {
        if !is_canonical_scalar(&self.0) {
            return None;
        }
        #[cfg(feature = "pvm-precompile")]
        {
            return Some(zkpvm_precompiles::Scalar::from_canonical_bytes_unchecked(self.0).0);
        }
        #[cfg(not(feature = "pvm-precompile"))]
        {
            Some(DalekScalar::from_bytes_mod_order(self.0))
        }
    }

    #[cfg(feature = "signing")]
    pub fn random<R: rand_core::RngCore + rand_core::CryptoRng>(rng: &mut R) -> Self {
        let mut buf = [0u8; 64];
        rng.fill_bytes(&mut buf);
        #[cfg(feature = "pvm-precompile")]
        {
            // ECALL precompile: bytes-in (64) → bytes-out (32) without
            // running dalek's u64-backend `montgomery_mul/sub/pack` chain
            // as PVM instructions (~60% of an Amount::commit trace).
            let canonical = zkpvm_precompiles::scalar_from_bytes_mod_order_wide(&buf);
            return Self(canonical);
        }
        #[cfg(not(feature = "pvm-precompile"))]
        {
            let s = DalekScalar::from_bytes_mod_order_wide(&buf);
            Self(s.to_bytes())
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn agrees_with_dalek(bytes: [u8; 32]) {
        assert_eq!(
            is_canonical_scalar(&bytes),
            bool::from(DalekScalar::from_canonical_bytes(bytes).is_some()),
            "{bytes:02x?}"
        );
    }

    #[test]
    fn canonical_check_matches_dalek_at_the_boundary() {
        let mut below = GROUP_ORDER_LE;
        below[0] -= 1;
        let mut above = GROUP_ORDER_LE;
        above[0] += 1;
        let mut max_bit7_clear = [0xffu8; 32];
        max_bit7_clear[31] = 0x7f;
        for bytes in [
            [0u8; 32],
            below,
            GROUP_ORDER_LE,
            above,
            max_bit7_clear,
            [0xffu8; 32],
        ] {
            agrees_with_dalek(bytes);
        }
        assert!(is_canonical_scalar(&below));
        assert!(!is_canonical_scalar(&GROUP_ORDER_LE));
    }

    /// `ℓ`, `ℓ + 1` and `2^255 - 1`: bit 255 clear, none below `ℓ`.
    pub(crate) fn non_canonical_with_bit_255_clear() -> [[u8; 32]; 3] {
        let mut above = GROUP_ORDER_LE;
        above[0] += 1;
        let mut max_bit7_clear = [0xffu8; 32];
        max_bit7_clear[31] = 0x7f;
        [GROUP_ORDER_LE, above, max_bit7_clear]
    }

    #[test]
    fn to_dalek_refuses_blindings_at_or_above_the_group_order() {
        for bytes in non_canonical_with_bit_255_clear() {
            assert!(Blinding(bytes).to_dalek().is_none(), "{bytes:02x?}");
        }
        let mut below = GROUP_ORDER_LE;
        below[0] -= 1;
        assert!(Blinding(below).to_dalek().is_some());
        assert_eq!(Blinding::ZERO.to_dalek(), Some(DalekScalar::ZERO));
    }

    #[test]
    fn canonical_check_matches_dalek_near_the_order() {
        // Vary each byte of ℓ up and down so every borrow position is hit.
        for i in 0..32 {
            for delta in [1u8, 0x10, 0x80] {
                let mut up = GROUP_ORDER_LE;
                up[i] = up[i].wrapping_add(delta);
                agrees_with_dalek(up);
                let mut down = GROUP_ORDER_LE;
                down[i] = down[i].wrapping_sub(delta);
                agrees_with_dalek(down);
            }
        }
    }
}
