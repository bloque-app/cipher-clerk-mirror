//! Compact (32-byte) clue key — port of Penumbra's `decaf377-fmd2` onto
//! Ristretto255.
//!
//! **EXPERIMENTAL.** Same `fmd-experimental` gate as the rest of the
//! module. Construction is a direct port of `penumbra-zone/penumbra`'s
//! `decaf377-fmd2` crate (`crates/crypto/decaf377-fmd/`).
//!
//! ## Why
//!
//! The standard S-FMD2 scheme in [`super`] uses a γ_max-point clue key
//! (γ_max × 32 = 768 bytes at γ_max = 24). That doesn't fit in a stealth
//! payment address. Penumbra's deployed scheme uses a single 32-byte
//! clue key derived via BIP32-style hierarchical derivation, which DOES
//! fit (alongside `d` and `pk_d` for an 80-byte address).
//!
//! ## Construction
//!
//! Group `G` of prime order; basepoint `B`. Hashes `H_hkd`, `H_bit`,
//! `H_scalar` are domain-separated blake2b.
//!
//! - **KeyGen.** Pick `dtk ← Z_q`. Set `ck = [dtk] · B` (32 bytes).
//! - **Per-bit derivation** (BIP32-style HKD). Anyone holding `ck`
//!   computes the public per-bit point `X_i = ck + [H_hkd(ck || i)] · B`;
//!   the holder of `dtk` computes `x_i = dtk + H_hkd(ck || i)`. The
//!   identity `X_i = [x_i] · B` is preserved by construction. Knowing
//!   any one `x_i` recovers `dtk = x_i - H_hkd(ck || i)`, so the
//!   detection key is **all-or-nothing** — capability separation across
//!   precisions is given up versus the γ_max-independent-scalars scheme.
//! - **Flag** at precision `n ≤ MAX_PRECISION`. Same Schnorr-like shape
//!   as standard S-FMD2:
//!   - `r ← Z_q`, `z ← Z_q`. `P = [r]B`, `Q = [z]B`.
//!   - For each `i < n`: `k_i = H_bit(P, [r]X_i, Q)`; `c_i = k_i ⊕ 1`.
//!   - `m = H_scalar(P, n, c)`. `y = (z - m) · r⁻¹`.
//!   - Flag: `(P, y, n, c)`.
//! - **Test** at detection-key precision `n_d ≤ flag.precision`:
//!   - Reject if `P` non-canonical, `y == 0`, or precision mismatch.
//!   - `Q = [y]P + [m]B`.
//!   - For each `i < n_d`: `k_i = H_bit(P, [x_i]P, Q)`. Accept iff
//!     every `c_i ⊕ k_i == 1`.
//!
//! Because `[r] X_i = [r] [x_i] B = [x_i] [r] B = [x_i] P`, sender's
//! and receiver's `k_i` agree on a true-positive flag. Match correctness
//! is identical to standard S-FMD2.
//!
//! ## What this shares with the standard form
//!
//! The wire format of [`super::Flag`] is the same. The constants
//! `MAX_PRECISION`, `CIPHERTEXT_BYTES`, `FLAG_BYTES` are reused. So a
//! flag produced by [`CompactClueKey::flag`] interoperates byte-for-
//! byte with [`super::Flag::from_bytes`] / [`super::Flag::to_bytes`].
//! What differs is which scheme produces and consumes which flags —
//! flags are per-scheme; you cannot test a compact-scheme flag with a
//! standard-scheme detection key (or vice versa) because the per-bit
//! `X_i` are different.
//!
//! ## Domain tags
//!
//! Distinct from the standard form — flags from the two schemes
//! collide on wire bytes only by coincidence, and never on detection
//! semantics.
//!
//! - `cipher-clerk/fmd2/hkd/v1` — per-bit derivation
//! - `cipher-clerk/fmd2/bit/v1` — per-bit ciphertext hash
//! - `cipher-clerk/fmd2/scalar/v1` — challenge hash
//! - `cipher-clerk/fmd2/dtk-d/v1` — per-address detection-scalar PRF
//!   (used in [`crate::stealth::Address`] for `ck_d`)

use alloc::vec::Vec;

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use rand_core::RngCore;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{blake2b_256, blake2b_512};

use super::{CIPHERTEXT_BYTES, FLAG_BYTES, Flag, MAX_PRECISION, Precision};

/// Domain tag for the public/private hierarchical-key-derivation hash.
/// Inputs: `(ck_compressed[32], index_le[1])`. Output: scalar via wide
/// reduction.
const HKD_DOMAIN: &[u8] = b"cipher-clerk/fmd2/hkd/v1";

/// Domain tag for the per-bit ciphertext hash. Inputs: `(P[32],
/// shared_point[32], Q[32])`. Output: low bit of byte 0.
const BIT_DOMAIN: &[u8] = b"cipher-clerk/fmd2/bit/v1";

/// Domain tag prefixed onto serialized [`CompactDetectionKey`] bytes.
/// Disjoint from the standard-form [`super::DETECTION_KEY_DOMAIN`]
/// (`cipher-clerk/fmd/detection-key/v1`) so the two cannot be
/// accidentally swapped at the wire boundary.
const COMPACT_DETECTION_KEY_DOMAIN: &[u8] = b"cipher-clerk/fmd2/detection-key/v1";

/// Domain tag for the challenge-scalar hash. Inputs: `(P[32],
/// precision[1], ciphertext[CIPHERTEXT_BYTES])`. Output: scalar via
/// wide reduction.
const SCALAR_DOMAIN: &[u8] = b"cipher-clerk/fmd2/scalar/v1";

/// Wire-format size of a compact clue key (`ck = [dtk] · B`,
/// compressed). Used for the `ck_d` field in 80-byte stealth addresses.
pub const COMPACT_CLUE_KEY_BYTES: usize = 32;

/// Receiver-side master FMD secret. Holds the single scalar `dtk`
/// plus a pre-expanded array of `MAX_PRECISION` per-bit secret scalars
/// `xs[i] = dtk + H_hkd(ck || i)` for cache-fast detection.
///
/// Ownership of this object is detection authority for **every** flag
/// produced under the matching `[dtk] · B` clue key. Per the BIP32-HKD
/// shape, leaking any one `xs[i]` recovers `dtk` (and therefore the
/// whole subtree); treat as a single secret.
#[derive(Clone)]
pub struct CompactSecretKey {
    dtk: Scalar,
    /// Pre-expanded per-bit secret scalars at indices `0..MAX_PRECISION`.
    /// Cached because flag testing always derives them in the same
    /// order; keeping them precomputed avoids re-hashing per test.
    xs: [Scalar; MAX_PRECISION],
}

impl Drop for CompactSecretKey {
    fn drop(&mut self) {
        self.dtk.zeroize();
        self.xs.zeroize();
    }
}

impl ZeroizeOnDrop for CompactSecretKey {}

impl CompactSecretKey {
    /// Construct from a 32-byte master-secret seed. The seed is hashed
    /// once into a canonical scalar, then the `MAX_PRECISION` per-bit
    /// child scalars are derived deterministically via the public
    /// HKD identity.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let wide = blake2b_512(b"cipher-clerk/fmd2/master/v1", &[seed]);
        let dtk = Scalar::from_bytes_mod_order_wide(&wide);
        Self::from_scalar(dtk)
    }

    /// Construct directly from a Ristretto scalar. Used by
    /// [`crate::stealth::Address`]'s per-address `ck_d` derivation.
    pub fn from_scalar(dtk: Scalar) -> Self {
        let ck_pt = &dtk * RISTRETTO_BASEPOINT_TABLE;
        let ck_enc = ck_pt.compress();
        let mut xs = [Scalar::ZERO; MAX_PRECISION];
        for (i, slot) in xs.iter_mut().enumerate() {
            let h = hkd_scalar(&ck_enc, i as u8);
            *slot = dtk + h;
        }
        Self { dtk, xs }
    }

    /// The 32-byte master-scalar bytes. Round-trips through
    /// [`Self::from_scalar_bytes`]. This IS the secret — handle
    /// carefully.
    pub fn dtk_bytes(&self) -> [u8; 32] {
        self.dtk.to_bytes()
    }

    /// Construct from the canonical 32-byte scalar encoding. Returns
    /// `None` on a non-canonical scalar.
    pub fn from_scalar_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let dtk = Scalar::from_canonical_bytes(*bytes).into_option()?;
        Some(Self::from_scalar(dtk))
    }

    /// Public clue key — single 32-byte compressed Ristretto point
    /// `ck = [dtk] · B`. Embeddable into a stealth address.
    pub fn clue_key(&self) -> CompactClueKey {
        let ck_pt = &self.dtk * RISTRETTO_BASEPOINT_TABLE;
        CompactClueKey(ck_pt.compress())
    }

    /// Detection key at precision `γ ≤ MAX_PRECISION`. Lower γ → higher
    /// FP rate (`2^-γ`).
    pub fn detection_key(&self, precision: Precision) -> CompactDetectionKey {
        CompactDetectionKey {
            xs: self.xs[..precision.bits()].to_vec(),
            precision,
        }
    }
}

/// Public clue key (32 bytes). Bundle into addresses; senders use it
/// to flag messages without learning the detection key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactClueKey(pub CompressedRistretto);

impl CompactClueKey {
    /// Canonical 32-byte wire encoding.
    pub fn to_bytes(&self) -> [u8; COMPACT_CLUE_KEY_BYTES] {
        *self.0.as_bytes()
    }

    /// Parse from canonical 32 bytes. Returns `None` if the bytes do
    /// not decompress to a valid Ristretto point.
    pub fn from_bytes(bytes: &[u8; COMPACT_CLUE_KEY_BYTES]) -> Option<Self> {
        let comp = CompressedRistretto(*bytes);
        comp.decompress()?;
        Some(Self(comp))
    }

    /// Underlying compressed point bytes (no validation).
    pub fn as_compressed(&self) -> &CompressedRistretto {
        &self.0
    }

    /// Create a flag at precision `γ`. Wire format identical to
    /// [`super::Flag`] — the difference is the per-bit X_i derivation
    /// uses HKD on this compact key rather than per-bit independent
    /// secrets.
    ///
    /// Returns `None` if the clue key does not decompress (which is
    /// only possible if [`Self::from_bytes`] was bypassed).
    pub fn flag<R: RngCore>(&self, precision: Precision, rng: &mut R) -> Option<Flag> {
        let ck_pt = self.0.decompress()?;
        let n = precision.bits();

        // Step 1: r ← Z_q; P ← r · B.
        let mut r_buf = [0u8; 64];
        rng.fill_bytes(&mut r_buf);
        let mut r = Scalar::from_bytes_mod_order_wide(&r_buf);
        r_buf.zeroize();
        let p_point = &r * RISTRETTO_BASEPOINT_TABLE;
        let p_enc = p_point.compress();

        // Step 2: z ← Z_q; Q ← z · B.
        let mut z_buf = [0u8; 64];
        rng.fill_bytes(&mut z_buf);
        let mut z = Scalar::from_bytes_mod_order_wide(&z_buf);
        z_buf.zeroize();
        let q_point = &z * RISTRETTO_BASEPOINT_TABLE;
        let q_enc = q_point.compress();

        // Step 3: per-bit ciphertext, with X_i derived from ck via HKD.
        // X_i = ck + [H_hkd(ck || i)] · B, so [r] X_i = [r] ck + [r * h_i] · B.
        // We compute it directly as `r * (ck + h_i * B)` for clarity.
        let mut ciphertext = [0u8; CIPHERTEXT_BYTES];
        for i in 0..n {
            let h_i = hkd_scalar(&self.0, i as u8);
            let x_i_pt = ck_pt + (&h_i * RISTRETTO_BASEPOINT_TABLE);
            let r_xi = (r * x_i_pt).compress();
            let bit = h_bit(&p_enc, &r_xi, &q_enc);
            let ct_bit = bit ^ 1;
            ciphertext[i / 8] |= ct_bit << (i % 8);
        }

        // Step 4: m ← H_scalar(P, γ, ciphertext).
        let m = h_scalar(&p_enc, precision.as_u8(), &ciphertext);

        // Step 5: y ← (z − m) · r⁻¹.
        let y = (z - m) * r.invert();
        r.zeroize();
        z.zeroize();

        Some(Flag {
            p: p_enc,
            y,
            precision,
            ciphertext,
        })
    }
}

/// Receiver-side scanning key at some precision γ ≤ MAX_PRECISION.
/// Hand to a remote scanner; the scanner prefilters at FP rate
/// `2^-γ` without learning the underlying messages.
#[derive(Clone)]
pub struct CompactDetectionKey {
    xs: Vec<Scalar>,
    precision: Precision,
}

impl Drop for CompactDetectionKey {
    fn drop(&mut self) {
        self.xs.iter_mut().for_each(Zeroize::zeroize);
    }
}

impl ZeroizeOnDrop for CompactDetectionKey {}

impl CompactDetectionKey {
    pub fn precision(&self) -> Precision {
        self.precision
    }

    /// Canonical wire bytes: domain tag || precision (1) || precision
    /// × 32-byte canonical scalar bytes. Disjoint from
    /// [`super::DetectionKey::to_bytes`] by domain tag — the two
    /// schemes' detection keys cannot be confused at the wire
    /// boundary.
    pub fn to_bytes(&self) -> Vec<u8> {
        let n = self.precision.bits();
        let mut out = Vec::with_capacity(COMPACT_DETECTION_KEY_DOMAIN.len() + 1 + n * 32);
        out.extend_from_slice(COMPACT_DETECTION_KEY_DOMAIN);
        out.push(self.precision.as_u8());
        for s in &self.xs {
            out.extend_from_slice(&s.to_bytes());
        }
        out
    }

    /// Parse from canonical wire bytes. Returns `None` on domain
    /// mismatch, invalid precision, length mismatch, or any non-
    /// canonical scalar.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < COMPACT_DETECTION_KEY_DOMAIN.len() + 1 {
            return None;
        }
        if &bytes[..COMPACT_DETECTION_KEY_DOMAIN.len()] != COMPACT_DETECTION_KEY_DOMAIN {
            return None;
        }
        let mut p = COMPACT_DETECTION_KEY_DOMAIN.len();
        let precision = Precision::new(bytes[p])?;
        p += 1;
        let n = precision.bits();
        if bytes.len() != p + n * 32 {
            return None;
        }
        let mut xs = Vec::with_capacity(n);
        for _ in 0..n {
            let mut buf = [0u8; 32];
            buf.copy_from_slice(&bytes[p..p + 32]);
            xs.push(Scalar::from_canonical_bytes(buf).into_option()?);
            p += 32;
        }
        Some(Self { xs, precision })
    }

    /// Test a flag. Returns:
    /// - `true` for true positives.
    /// - `true` with probability `2^-precision` for unrelated flags
    ///   (the FP rate that gives FMD its privacy property).
    /// - `false` if the flag's precision is less than this detection
    ///   key's precision.
    /// - `false` on malformed `P` (zero, non-canonical, or fails to
    ///   decompress) or zero `y` — Penumbra's source notes these
    ///   guards close an attack where a malformed clue would match
    ///   any detection key.
    ///
    /// Per the standard S-FMD2 short-circuit comment in Penumbra's
    /// source, this loop early-exits on a zero per-bit message; that
    /// branch depends on the *ephemeral* key bit (random per flag),
    /// not on the long-term `xs[i]`, so it doesn't leak the detection
    /// key through timing.
    pub fn test(&self, flag: &Flag) -> bool {
        if flag.precision.bits() < self.precision.bits() {
            return false;
        }
        if flag.y == Scalar::ZERO {
            return false;
        }

        let Some(p_point) = flag.p.decompress() else {
            return false;
        };
        if p_point.is_identity() {
            return false;
        }

        let m = h_scalar(&flag.p, flag.precision.as_u8(), &flag.ciphertext);
        let q_point = flag.y * p_point + (&m * RISTRETTO_BASEPOINT_TABLE);
        let q_enc = q_point.compress();

        // Constant-time accumulator over the per-bit work, matching
        // the existing standard-FMD2 test() shape. We do NOT early-exit
        // — it's worth the extra work to keep the loop CT-uniform.
        let mut all_match = Choice::from(1u8);
        for i in 0..self.precision.bits() {
            let xi_p = (self.xs[i] * p_point).compress();
            let derived_bit = h_bit(&flag.p, &xi_p, &q_enc);
            let ct_bit = (flag.ciphertext[i / 8] >> (i % 8)) & 1;
            let decrypted = ct_bit ^ derived_bit;
            all_match &= decrypted.ct_eq(&1u8);
        }
        bool::from(all_match)
    }
}

// ---------- internal hash helpers ----------

/// HKD per-bit scalar derivation. Public input: `(ck, index)`. Output
/// uniform-looking scalar (random-oracle assumption on blake2b).
///
/// Both `derive_public` and `derive_private` (in Penumbra's `hkd.rs`)
/// reduce to this single call — same inputs, same output. The "split"
/// is in how the receiver and sender each combine `h` with their own
/// secret/public material.
fn hkd_scalar(ck: &CompressedRistretto, index: u8) -> Scalar {
    let wide = blake2b_512(HKD_DOMAIN, &[ck.as_bytes(), &[index]]);
    Scalar::from_bytes_mod_order_wide(&wide)
}

fn h_bit(p: &CompressedRistretto, r: &CompressedRistretto, q: &CompressedRistretto) -> u8 {
    let h = blake2b_256(BIT_DOMAIN, &[p.as_bytes(), r.as_bytes(), q.as_bytes()]);
    h[0] & 1
}

fn h_scalar(p: &CompressedRistretto, gamma: u8, ciphertext: &[u8; CIPHERTEXT_BYTES]) -> Scalar {
    let mut buf: Vec<u8> = Vec::with_capacity(32 + 1 + CIPHERTEXT_BYTES);
    buf.extend_from_slice(p.as_bytes());
    buf.push(gamma);
    buf.extend_from_slice(ciphertext);
    let wide = blake2b_512(SCALAR_DOMAIN, &[&buf]);
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// Re-export wire constant for callers that want explicit symmetry
/// with [`super::FLAG_BYTES`]. The wire format is shared with the
/// standard scheme.
pub const COMPACT_FLAG_BYTES: usize = FLAG_BYTES;

#[cfg(test)]
mod tests {
    use super::*;

    fn rng() -> impl RngCore {
        rand_core::OsRng
    }

    fn p(bits: u8) -> Precision {
        Precision::new(bits).expect("valid precision")
    }

    #[test]
    fn key_round_trips_through_seed() {
        let seed = [0x42u8; 32];
        let sk_a = CompactSecretKey::from_seed(&seed);
        let sk_b = CompactSecretKey::from_seed(&seed);
        assert_eq!(sk_a.dtk_bytes(), sk_b.dtk_bytes());
        assert_eq!(sk_a.clue_key(), sk_b.clue_key());
    }

    #[test]
    fn key_round_trips_through_scalar_bytes() {
        let seed = [0x77u8; 32];
        let sk = CompactSecretKey::from_seed(&seed);
        let bytes = sk.dtk_bytes();
        let sk2 = CompactSecretKey::from_scalar_bytes(&bytes).expect("canonical");
        assert_eq!(sk.dtk_bytes(), sk2.dtk_bytes());
    }

    #[test]
    fn ck_round_trips_through_bytes() {
        let sk = CompactSecretKey::from_seed(&[0xaau8; 32]);
        let ck = sk.clue_key();
        let bytes = ck.to_bytes();
        assert_eq!(bytes.len(), COMPACT_CLUE_KEY_BYTES);
        let parsed = CompactClueKey::from_bytes(&bytes).expect("round-trip");
        assert_eq!(parsed, ck);
    }

    #[test]
    fn ck_from_bytes_rejects_non_canonical() {
        // 32 bytes that don't decompress to a Ristretto point. Setting
        // every bit forces a canonical-encoding rejection.
        let bytes = [0xffu8; 32];
        assert!(CompactClueKey::from_bytes(&bytes).is_none());
    }

    #[test]
    fn honest_flag_passes_at_every_supported_precision() {
        let sk = CompactSecretKey::from_seed(&[0x01u8; 32]);
        let ck = sk.clue_key();
        for gamma in 1..=MAX_PRECISION as u8 {
            let prec = p(gamma);
            let dk = sk.detection_key(prec);
            for _ in 0..20 {
                let flag = ck.flag(prec, &mut rng()).expect("decompresses");
                assert!(dk.test(&flag), "γ={gamma}: legit flag must pass");
            }
        }
    }

    #[test]
    fn detection_at_lower_precision_passes_higher_precision_flag() {
        let sk = CompactSecretKey::from_seed(&[0x02u8; 32]);
        let ck = sk.clue_key();
        let dk_loose = sk.detection_key(p(4));
        let flag = ck.flag(p(8), &mut rng()).expect("decompresses");
        assert!(dk_loose.test(&flag));
    }

    #[test]
    fn detection_at_higher_precision_rejects_lower_precision_flag() {
        let sk = CompactSecretKey::from_seed(&[0x03u8; 32]);
        let ck = sk.clue_key();
        let dk_strict = sk.detection_key(p(8));
        let flag = ck.flag(p(4), &mut rng()).expect("decompresses");
        assert!(!dk_strict.test(&flag));
    }

    #[test]
    fn fp_rate_scales_with_precision() {
        // Same statistical shape as the standard-form test in [`super`].
        const K: usize = 500;
        let receiver = CompactSecretKey::from_seed(&[0xa1u8; 32]);
        let dk_4 = receiver.detection_key(p(4));
        let dk_8 = receiver.detection_key(p(8));

        let mut hits_4 = 0usize;
        let mut hits_8 = 0usize;
        for i in 0..K {
            let mut sender_seed = [0x10u8; 32];
            sender_seed[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let sender = CompactSecretKey::from_seed(&sender_seed);
            let ck = sender.clue_key();
            let flag = ck.flag(p(8), &mut rng()).expect("decompresses");
            if dk_4.test(&flag) {
                hits_4 += 1;
            }
            if dk_8.test(&flag) {
                hits_8 += 1;
            }
        }
        assert!(
            (10..=80).contains(&hits_4),
            "γ=4 hits {hits_4} outside [10, 80] for K={K}"
        );
        assert!(hits_8 <= 15, "γ=8 hits {hits_8} > 15 for K={K}");
    }

    #[test]
    fn distinct_keys_produce_distinct_flags() {
        let sk_a = CompactSecretKey::from_seed(&[0x10u8; 32]);
        let sk_b = CompactSecretKey::from_seed(&[0x11u8; 32]);
        let f_a = sk_a.clue_key().flag(p(8), &mut rng()).unwrap();
        let f_b = sk_b.clue_key().flag(p(8), &mut rng()).unwrap();
        assert_ne!(f_a, f_b);
    }

    #[test]
    fn cross_scheme_flags_do_not_match() {
        // A flag from the compact scheme should NOT match a detection
        // key from the standard scheme, even if they happen to share
        // the underlying scalar bytes — the per-bit derivation
        // differs, so X_i values diverge.
        let scalar_bytes = [0x55u8; 32];
        let compact_sk = CompactSecretKey::from_seed(&scalar_bytes);
        let compact_ck = compact_sk.clue_key();

        // A standard-form receiver under the same seed.
        let standard_root = super::super::RootKey::from_seed(&scalar_bytes);
        let standard_dk = standard_root.detection_key(p(8));

        // Flag from the compact-form sender, tested against standard
        // detector. Should fail (modulo the inherent 2^-8 FP rate).
        let mut accepted = 0usize;
        for _ in 0..50 {
            let flag = compact_ck.flag(p(8), &mut rng()).unwrap();
            if standard_dk.test(&flag) {
                accepted += 1;
            }
        }
        // Allow up to 3/50 by FP. A "match" beyond that means the
        // schemes interoperate, which they shouldn't.
        assert!(
            accepted <= 3,
            "compact flag matched standard detector {accepted}/50 times"
        );
    }

    #[test]
    fn flag_round_trips_through_super_bytes() {
        // The compact-scheme Flag uses the same wire format as the
        // standard form. Round-trip through Flag::to_bytes / from_bytes.
        let sk = CompactSecretKey::from_seed(&[0xc1u8; 32]);
        let ck = sk.clue_key();
        let dk = sk.detection_key(p(8));
        let flag = ck.flag(p(8), &mut rng()).unwrap();
        let bytes = flag.to_bytes();
        let parsed = Flag::from_bytes(&bytes).expect("round-trip");
        assert_eq!(parsed, flag);
        assert!(dk.test(&parsed));
    }

    fn tampering_acceptance_rate<F>(mutate: F) -> usize
    where
        F: Fn(Flag) -> Flag,
    {
        let sk = CompactSecretKey::from_seed(&[0xd1u8; 32]);
        let ck = sk.clue_key();
        let dk = sk.detection_key(p(8));
        let mut accepted = 0usize;
        for _ in 0..50 {
            let flag = ck.flag(p(8), &mut rng()).unwrap();
            let bad = mutate(flag);
            if dk.test(&bad) {
                accepted += 1;
            }
        }
        accepted
    }

    #[test]
    fn tampered_p_is_rejected() {
        let accepted = tampering_acceptance_rate(|mut f| {
            f.p.0[0] ^= 1;
            f
        });
        assert!(accepted <= 3, "{accepted}/50 tampered-P accepted");
    }

    #[test]
    fn tampered_y_is_rejected() {
        let accepted = tampering_acceptance_rate(|f| {
            let mut buf = [0u8; 64];
            rand_core::OsRng.fill_bytes(&mut buf);
            Flag {
                y: Scalar::from_bytes_mod_order_wide(&buf),
                ..f
            }
        });
        assert!(accepted <= 3, "{accepted}/50 tampered-y accepted");
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let accepted = tampering_acceptance_rate(|mut f| {
            f.ciphertext[0] ^= 1;
            f
        });
        assert!(accepted <= 3, "{accepted}/50 tampered-ct accepted");
    }

    #[test]
    fn zero_y_is_rejected() {
        let sk = CompactSecretKey::from_seed(&[0xe0u8; 32]);
        let ck = sk.clue_key();
        let dk = sk.detection_key(p(8));
        let flag = ck.flag(p(8), &mut rng()).unwrap();
        let bad = Flag {
            y: Scalar::ZERO,
            ..flag
        };
        assert!(!dk.test(&bad));
    }

    #[test]
    fn identity_p_is_rejected() {
        // P = identity (all-zeros compressed Ristretto encoding) is
        // explicitly rejected by the test guards.
        let sk = CompactSecretKey::from_seed(&[0xe1u8; 32]);
        let dk = sk.detection_key(p(8));
        let mut bad = sk.clue_key().flag(p(8), &mut rng()).unwrap();
        bad.p = CompressedRistretto([0u8; 32]); // identity in Ristretto
        assert!(!dk.test(&bad));
    }

    #[test]
    fn hkd_identity_holds() {
        // Pin the BIP32-HKD invariant: X_i = [x_i] · B for every i,
        // where X_i is the public-side derivation and x_i is the
        // private-side derivation. If this breaks, the scheme breaks.
        let sk = CompactSecretKey::from_seed(&[0xf0u8; 32]);
        let ck_enc = sk.clue_key().0;
        let ck_pt = ck_enc.decompress().unwrap();
        for i in 0..MAX_PRECISION {
            let h = hkd_scalar(&ck_enc, i as u8);
            let x_pub = ck_pt + (&h * RISTRETTO_BASEPOINT_TABLE);
            let x_priv = sk.xs[i];
            let x_priv_pub = &x_priv * RISTRETTO_BASEPOINT_TABLE;
            assert_eq!(x_pub, x_priv_pub, "HKD identity broken at i={i}");
        }
    }

    #[test]
    fn detection_key_round_trips_through_bytes() {
        let sk = CompactSecretKey::from_seed(&[0x99u8; 32]);
        let ck = sk.clue_key();
        for gamma in [1, 4, 8, MAX_PRECISION as u8] {
            let prec = p(gamma);
            let dk = sk.detection_key(prec);
            let bytes = dk.to_bytes();
            let parsed = CompactDetectionKey::from_bytes(&bytes).expect("round-trip");
            assert_eq!(parsed.precision().bits(), gamma as usize);
            // Recovered dk passes for the matching flag.
            let flag = ck.flag(prec, &mut rng()).unwrap();
            assert!(parsed.test(&flag));
        }
    }

    #[test]
    fn detection_key_from_bytes_rejects_wrong_domain() {
        // Bytes shaped like a STANDARD detection key (different domain)
        // must not parse as a compact detection key.
        let standard = super::super::RootKey::from_seed(&[0x80u8; 32]).detection_key(p(8));
        let bad = standard.to_bytes();
        assert!(CompactDetectionKey::from_bytes(&bad).is_none());
    }

    #[test]
    fn detection_key_from_bytes_rejects_invalid_precision() {
        let mut buf = Vec::new();
        buf.extend_from_slice(COMPACT_DETECTION_KEY_DOMAIN);
        buf.push(0);
        assert!(CompactDetectionKey::from_bytes(&buf).is_none());

        let mut buf2 = Vec::new();
        buf2.extend_from_slice(COMPACT_DETECTION_KEY_DOMAIN);
        buf2.push((MAX_PRECISION + 1) as u8);
        buf2.extend_from_slice(&[0u8; 32 * MAX_PRECISION]);
        assert!(CompactDetectionKey::from_bytes(&buf2).is_none());
    }

    #[test]
    fn detection_key_from_bytes_rejects_length_mismatch() {
        let mut buf = Vec::new();
        buf.extend_from_slice(COMPACT_DETECTION_KEY_DOMAIN);
        buf.push(8);
        buf.extend_from_slice(&[0u8; 32 * 7]);
        assert!(CompactDetectionKey::from_bytes(&buf).is_none());
    }

    #[test]
    fn hkd_per_index_is_distinct() {
        // Different indices must produce different per-bit scalars,
        // i.e. the index byte is actually wired into the hash input.
        let sk = CompactSecretKey::from_seed(&[0xf1u8; 32]);
        for i in 1..MAX_PRECISION {
            assert_ne!(
                sk.xs[0].to_bytes(),
                sk.xs[i].to_bytes(),
                "xs[0] == xs[{i}]: per-index byte missing or broken"
            );
        }
    }
}
