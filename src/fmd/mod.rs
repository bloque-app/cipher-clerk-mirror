//! Fuzzy Message Detection (FMD2 port to Ristretto255).
//!
//! **Not for value.** An unaudited port whose need depends on an
//! undecided note-discovery design.
//!
//! **EXPERIMENTAL.** Gated behind the `fmd-experimental` feature. The
//! construction is a direct port of the Beck/Len/Miers/Green S-FMD2
//! scheme (the variant Penumbra ships as `decaf377-fmd`) onto
//! Ristretto255. Both groups are prime-order, and the proof only
//! uses prime-order properties. **The implementation has not been
//! externally audited.** Do not deploy with real value until reviewed.
//!
//! See `docs/src/reference/fmd.md` for the full construction, line-by-line mapping
//! to the paper, and the implementation-discipline rules.
//!
//! ## Scheme: S-FMD2
//!
//! - **KeyGen** at maximum precision γ_max picks γ_max independent
//!   secret scalars `(x_1, …, x_γ_max)`. The clue key is
//!   `(X_1, …, X_γ_max)` with `X_i = x_i · B`.
//! - **Detection-key extraction** at runtime precision γ ≤ γ_max
//!   takes the first γ scalars `(x_1, …, x_γ)`.
//! - **Flag** at precision γ ≤ γ_max:
//!   - Pick random `r, z`; compute `P = r·B`, `Q = z·B`.
//!   - For `i < γ`, derive `k_i = H_bit(P, r·X_i, Q)` and store
//!     `ct_i = k_i ⊕ 1`.
//!   - Compute `m = H_scalar(P, γ, ct)`, then `y = (z − m) · r⁻¹`.
//! - **Test** with a detection key at precision γ_d ≤ flag's γ:
//!   - Recover `Q = y·P + m·B`.
//!   - For `i < γ_d`, derive `k_i = H_bit(P, x_i·P, Q)`; check that
//!     `(ct_i ⊕ k_i) == 1`.
//!   - Accept iff every checked bit lands on 1.
//!
//! False-positive rate at detection precision γ_d is `2^-γ_d`.

pub mod compact;

#[cfg(feature = "voucher")]
pub mod voucher;

pub use compact::{COMPACT_CLUE_KEY_BYTES, CompactClueKey, CompactDetectionKey, CompactSecretKey};

use alloc::vec::Vec;

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use rand_core::RngCore;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{blake2b_256, blake2b_512};

/// Maximum supported precision (bits). FP rate at full precision is
/// `2^-MAX_PRECISION` ≈ 1/16M at γ=24. Matches Penumbra's
/// `decaf377-fmd2::MAX_PRECISION = 24` so the compact form has the
/// same precision ceiling as its source-of-truth construction.
pub const MAX_PRECISION: usize = 24;

/// Bytes needed to hold up to `MAX_PRECISION` ciphertext bits.
pub const CIPHERTEXT_BYTES: usize = MAX_PRECISION.div_ceil(8);

/// Wire size of a [`Flag`]: P (32) + y (32) + precision (1) + ciphertext.
pub const FLAG_BYTES: usize = 32 + 32 + 1 + CIPHERTEXT_BYTES;

const BIT_DOMAIN: &[u8] = b"cipher-clerk/fmd/bit/v1";
const SCALAR_DOMAIN: &[u8] = b"cipher-clerk/fmd/scalar/v1";
const CLUE_KEY_DOMAIN: &[u8] = b"cipher-clerk/fmd/clue-key/v1";
const DETECTION_KEY_DOMAIN: &[u8] = b"cipher-clerk/fmd/detection-key/v1";

/// Wire size of a serialized [`ClueKey`]: domain tag + γ_max compressed
/// points.
pub const CLUE_KEY_BYTES: usize = 28 /* domain */ + MAX_PRECISION * 32;

/// Precision parameter — number of bits to flag and verify. Bounded
/// by [`MAX_PRECISION`]; the FP rate at this precision is `2^-γ`.
///
/// A flag at precision `γ_f` produces a `γ_f`-bit ciphertext. A
/// detection key at precision `γ_d ≤ γ_f` checks the first `γ_d`
/// bits. Mismatch (`γ_d > γ_f`) is rejected by [`DetectionKey::test`]
/// — there's no way to verify bits the sender didn't generate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Precision(u8);

impl Precision {
    /// Construct from `bits`. Returns `None` if `bits == 0` (vacuous,
    /// always accepts) or `bits > MAX_PRECISION`.
    ///
    /// **Divergence from Penumbra (audit F11):** Penumbra's
    /// `decaf377-fmd::Precision::new` accepts `bits = 0`. We reject
    /// it intentionally — a 0-bit clue matches every detection key
    /// and is a server-side broadcast vector with no defensible
    /// privacy interpretation in our system. Honest senders pick
    /// γ ≥ 1 anyway; the rejection closes a footgun without losing
    /// any practical use case.
    pub fn new(bits: u8) -> Option<Self> {
        if bits == 0 || (bits as usize) > MAX_PRECISION {
            None
        } else {
            Some(Self(bits))
        }
    }

    pub fn bits(self) -> usize {
        self.0 as usize
    }

    pub fn as_u8(self) -> u8 {
        self.0
    }
}

/// The FMD secret, stored as a 32-byte master seed. The `MAX_PRECISION`
/// scalars are derived deterministically from the seed via
/// `blake2b_512` with per-index domain bytes, so a backup of the seed
/// is all you need to reconstruct any clue/detection key.
///
/// Compact storage: 32 bytes vs. `MAX_PRECISION × 32` bytes (= 768
/// at γ_max = 24) if the scalars were stored directly. Easier to
/// back up, easier to hold in a small KV slot.
#[derive(Clone)]
pub struct RootKey {
    seed: [u8; 32],
    scalars: [Scalar; MAX_PRECISION],
}

impl Drop for RootKey {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.scalars.zeroize();
    }
}

impl ZeroizeOnDrop for RootKey {}

impl RootKey {
    /// Draw a fresh root key from a CSPRNG. The 32-byte seed is the
    /// only random material; scalars are derived deterministically
    /// from it.
    pub fn generate<R: RngCore>(rng: &mut R) -> Self {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        Self::from_seed(&seed)
    }

    /// Deterministically construct from a 32-byte seed. Used both
    /// internally by [`Self::generate`] and externally by
    /// [`crate::viewing_keys::SpendKey::fmd_root_key`] (which feeds
    /// the spend scalar's canonical bytes as the seed).
    ///
    /// Each of the `MAX_PRECISION` scalars comes from
    /// `blake2b_512(b"cipher-clerk/fmd/root-derive/v1", [seed, i_le])`
    /// reduced mod scalar order. Independent uniform scalars by
    /// random-oracle assumption on blake2b.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut scalars = [Scalar::ZERO; MAX_PRECISION];
        for (i, s) in scalars.iter_mut().enumerate() {
            let idx = (i as u8).to_le_bytes();
            let wide = blake2b_512(b"cipher-clerk/fmd/root-derive/v1", &[seed, &idx]);
            *s = Scalar::from_bytes_mod_order_wide(&wide);
        }
        Self {
            seed: *seed,
            scalars,
        }
    }

    /// The 32-byte master seed. Round-trips through [`Self::from_seed`].
    /// This IS the secret — handle carefully.
    pub fn seed_bytes(&self) -> [u8; 32] {
        self.seed
    }

    /// Public clue key — γ_max Ristretto points. Senders pick a
    /// per-flag precision `γ_f ≤ γ_max` at flag time.
    pub fn clue_key(&self) -> ClueKey {
        let mut points = [RistrettoPoint::default(); MAX_PRECISION];
        for (i, s) in self.scalars.iter().enumerate() {
            points[i] = s * RISTRETTO_BASEPOINT_TABLE;
        }
        ClueKey { points }
    }

    /// Detection key at precision `γ ≤ MAX_PRECISION`. Lower γ → higher
    /// FP rate → less work for the scanner per match, more privacy
    /// on what the scanner can selectively decrypt.
    pub fn detection_key(&self, precision: Precision) -> DetectionKey {
        let n = precision.bits();
        let mut scalars = Vec::with_capacity(n);
        scalars.extend_from_slice(&self.scalars[..n]);
        DetectionKey { scalars, precision }
    }
}

/// Sender-side public key. `MAX_PRECISION` points; flags pick a
/// precision at creation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClueKey {
    points: [RistrettoPoint; MAX_PRECISION],
}

impl ClueKey {
    /// Create a flag at precision `γ`. The flag's wire format
    /// reserves [`CIPHERTEXT_BYTES`] bytes for ciphertext bits;
    /// only the first `γ` bits are meaningful (positions ≥ γ are 0).
    pub fn flag<R: RngCore>(&self, precision: Precision, rng: &mut R) -> Flag {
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

        // Step 3: per-bit ciphertext.
        let mut ciphertext = [0u8; CIPHERTEXT_BYTES];
        for i in 0..n {
            let r_xi = (r * self.points[i]).compress();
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

        Flag {
            p: p_enc,
            y,
            precision,
            ciphertext,
        }
    }

    /// Canonical wire bytes: domain tag || γ_max × 32-byte compressed
    /// Ristretto points. Always [`CLUE_KEY_BYTES`] = 28 + γ_max·32
    /// (= 796 at MAX_PRECISION = 24).
    pub fn to_bytes(&self) -> [u8; CLUE_KEY_BYTES] {
        let mut out = [0u8; CLUE_KEY_BYTES];
        out[..CLUE_KEY_DOMAIN.len()].copy_from_slice(CLUE_KEY_DOMAIN);
        let mut p = CLUE_KEY_DOMAIN.len();
        for point in self.points.iter() {
            let comp = point.compress();
            out[p..p + 32].copy_from_slice(comp.as_bytes());
            p += 32;
        }
        out
    }

    /// Parse from canonical wire bytes. Returns `None` on domain
    /// mismatch or any point that doesn't decompress.
    pub fn from_bytes(bytes: &[u8; CLUE_KEY_BYTES]) -> Option<Self> {
        if &bytes[..CLUE_KEY_DOMAIN.len()] != CLUE_KEY_DOMAIN {
            return None;
        }
        let mut p = CLUE_KEY_DOMAIN.len();
        let mut points = [RistrettoPoint::default(); MAX_PRECISION];
        for slot in points.iter_mut() {
            let mut buf = [0u8; 32];
            buf.copy_from_slice(&bytes[p..p + 32]);
            *slot = CompressedRistretto(buf).decompress()?;
            p += 32;
        }
        Some(Self { points })
    }
}

/// Receiver-side scanning key at some precision γ ≤ MAX_PRECISION.
#[derive(Clone)]
pub struct DetectionKey {
    scalars: Vec<Scalar>,
    precision: Precision,
}

impl Drop for DetectionKey {
    fn drop(&mut self) {
        self.scalars.iter_mut().for_each(Zeroize::zeroize);
    }
}

impl ZeroizeOnDrop for DetectionKey {}

impl DetectionKey {
    pub fn precision(&self) -> Precision {
        self.precision
    }

    /// Test a flag at this detection key's precision. Returns:
    /// - `true` for true positives (the recipient's matching flags).
    /// - `true` with probability `2^-precision` for unrelated flags
    ///   (false positives — the whole point of FMD).
    /// - `false` if the flag's precision is less than this detection
    ///   key's precision (we'd be checking bits the sender didn't
    ///   generate).
    /// - `false` if `flag.p` doesn't decompress to a Ristretto point.
    /// - `false` on `flag.y == 0` or `P == identity`. Penumbra's
    ///   `decaf377-fmd` notes (citing the OpenPrivacy `fuzzytags`
    ///   advisory): with `P = 0` we have `[x_i] · P = 0` regardless
    ///   of `x_i`, and `Q = [y] · 0 + [m] · B = [m] · B`. The per-bit
    ///   hash `H_1(P, [x_i]P, Q)` then depends only on `m` (publicly
    ///   computable from the ciphertext) — a malicious sender can
    ///   pick the ciphertext bits to make the clue match every
    ///   detection key. Same logic for `y = 0`. Honest senders
    ///   essentially never produce these (random `r`, `z` from wide
    ///   reduction); the guards close the malicious-sender attack.
    ///
    /// Constant-time over the per-bit work: every call performs the
    /// same `precision` scalar-mults and per-bit hashes regardless
    /// of which bits match. The pre-loop guards leak that a flag is
    /// malformed but not the detection key.
    pub fn test(&self, flag: &Flag) -> bool {
        use curve25519_dalek::traits::IsIdentity;

        // Detector requires the flag carries enough bits.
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

        let mut all_match = Choice::from(1u8);
        for i in 0..self.precision.bits() {
            let xi_p = (self.scalars[i] * p_point).compress();
            let derived_bit = h_bit(&flag.p, &xi_p, &q_enc);
            let ct_bit = (flag.ciphertext[i / 8] >> (i % 8)) & 1;
            let decrypted = ct_bit ^ derived_bit;
            all_match &= decrypted.ct_eq(&1u8);
        }
        bool::from(all_match)
    }

    /// Canonical wire bytes: domain tag || precision (1) || precision
    /// × 32-byte canonical scalar bytes. Variable size depending on
    /// precision.
    pub fn to_bytes(&self) -> Vec<u8> {
        let n = self.precision.bits();
        let mut out = Vec::with_capacity(DETECTION_KEY_DOMAIN.len() + 1 + n * 32);
        out.extend_from_slice(DETECTION_KEY_DOMAIN);
        out.push(self.precision.as_u8());
        for s in &self.scalars {
            out.extend_from_slice(&s.to_bytes());
        }
        out
    }

    /// Parse from canonical wire bytes. Returns `None` on domain
    /// mismatch, invalid precision, length mismatch, or any
    /// non-canonical scalar.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < DETECTION_KEY_DOMAIN.len() + 1 {
            return None;
        }
        if &bytes[..DETECTION_KEY_DOMAIN.len()] != DETECTION_KEY_DOMAIN {
            return None;
        }
        let mut p = DETECTION_KEY_DOMAIN.len();
        let precision = Precision::new(bytes[p])?;
        p += 1;
        let n = precision.bits();
        if bytes.len() != p + n * 32 {
            return None;
        }
        let mut scalars = Vec::with_capacity(n);
        for _ in 0..n {
            let mut buf = [0u8; 32];
            buf.copy_from_slice(&bytes[p..p + 32]);
            scalars.push(Scalar::from_canonical_bytes(buf).into_option()?);
            p += 32;
        }
        Some(Self { scalars, precision })
    }
}

/// A flag (called "clue" in the paper). Wire format:
/// `P || y || precision || ciphertext_bits`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Flag {
    /// Sender commitment `P = r · B`. Compressed.
    pub p: CompressedRistretto,
    /// Schnorr-like response binding `(P, m, z)`.
    pub y: Scalar,
    /// Number of meaningful bits in `ciphertext`. Bits at positions
    /// ≥ `precision` are zero-padded.
    pub precision: Precision,
    /// `MAX_PRECISION`-bit ciphertext, LSB-first within each byte.
    pub ciphertext: [u8; CIPHERTEXT_BYTES],
}

impl Flag {
    /// Canonical wire bytes: `P (32) || y (32) || precision (1) ||
    /// ciphertext (CIPHERTEXT_BYTES)`.
    ///
    /// Note (audit F6): `from_bytes` validates `y` canonical and
    /// `precision ∈ 1..=MAX_PRECISION`, but does NOT validate that
    /// `P` decompresses. Penumbra's `decaf377-fmd::Clue` makes the
    /// same choice — `P` is validated lazily inside `examine` (our
    /// `test`), which returns `false` on decompress-fail. Functional
    /// equivalence: a malformed `P` cannot cause a match either way.
    /// Callers that hold a `Flag` and never call `test` cannot rely
    /// on `P` being a valid Ristretto encoding.
    pub fn to_bytes(&self) -> [u8; FLAG_BYTES] {
        let mut out = [0u8; FLAG_BYTES];
        out[..32].copy_from_slice(self.p.as_bytes());
        out[32..64].copy_from_slice(&self.y.to_bytes());
        out[64] = self.precision.as_u8();
        out[65..65 + CIPHERTEXT_BYTES].copy_from_slice(&self.ciphertext);
        out
    }

    pub fn from_bytes(bytes: &[u8; FLAG_BYTES]) -> Option<Self> {
        let mut p_bytes = [0u8; 32];
        p_bytes.copy_from_slice(&bytes[..32]);
        let mut y_bytes = [0u8; 32];
        y_bytes.copy_from_slice(&bytes[32..64]);
        let y = Scalar::from_canonical_bytes(y_bytes).into_option()?;
        let precision = Precision::new(bytes[64])?;
        let mut ciphertext = [0u8; CIPHERTEXT_BYTES];
        ciphertext.copy_from_slice(&bytes[65..65 + CIPHERTEXT_BYTES]);
        Some(Self {
            p: CompressedRistretto(p_bytes),
            y,
            precision,
            ciphertext,
        })
    }
}

// ---------- internal hash helpers ----------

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
    fn precision_bounds() {
        assert!(Precision::new(0).is_none());
        assert!(Precision::new(1).is_some());
        assert!(Precision::new(MAX_PRECISION as u8).is_some());
        assert!(Precision::new(MAX_PRECISION as u8 + 1).is_none());
        assert!(Precision::new(255).is_none());
    }

    #[test]
    fn honest_flag_passes_at_every_supported_precision() {
        let root = RootKey::generate(&mut rng());
        let ck = root.clue_key();
        for gamma in 1..=MAX_PRECISION as u8 {
            let prec = p(gamma);
            let dk = root.detection_key(prec);
            for _ in 0..20 {
                let flag = ck.flag(prec, &mut rng());
                assert!(dk.test(&flag), "γ={gamma}: legit flag must pass");
            }
        }
    }

    #[test]
    fn detection_at_lower_precision_passes_higher_precision_flag() {
        // Sender flags at γ=8; receiver detects at γ=4. The detector
        // checks first 4 bits. They all match (since they're a prefix
        // of the legit-recipient bits).
        let root = RootKey::generate(&mut rng());
        let ck = root.clue_key();
        let dk_loose = root.detection_key(p(4));
        let flag = ck.flag(p(8), &mut rng());
        assert!(dk_loose.test(&flag));
    }

    #[test]
    fn detection_at_higher_precision_rejects_lower_precision_flag() {
        // Sender flags at γ=4 (only 4 meaningful bits). Receiver at
        // γ=8 wants 8 bits — there's nothing to check beyond position
        // 4. Reject deterministically.
        let root = RootKey::generate(&mut rng());
        let ck = root.clue_key();
        let dk_strict = root.detection_key(p(8));
        let flag = ck.flag(p(4), &mut rng());
        assert!(!dk_strict.test(&flag));
    }

    #[test]
    fn fp_rate_scales_with_precision() {
        // For a fixed unrelated detection key, doubling γ should
        // halve the false-positive count (on average). Sample 500
        // flags from unrelated clue keys at γ=4 and γ=8, verify
        // γ=4 has ~16x more hits than γ=8 (within noise).
        const K: usize = 500;
        let receiver_root = RootKey::generate(&mut rng());
        let dk_4 = receiver_root.detection_key(p(4));
        let dk_8 = receiver_root.detection_key(p(8));

        let mut hits_4 = 0usize;
        let mut hits_8 = 0usize;
        for _ in 0..K {
            let sender = RootKey::generate(&mut rng());
            let ck = sender.clue_key();
            // Flag at the higher precision so both detectors can test.
            let flag = ck.flag(p(8), &mut rng());
            if dk_4.test(&flag) {
                hits_4 += 1;
            }
            if dk_8.test(&flag) {
                hits_8 += 1;
            }
        }
        // Expected: K/16 ≈ 31 at γ=4, K/256 ≈ 2 at γ=8.
        // γ=4: allow [10, 80].
        // γ=8: allow [0, 15].
        assert!(
            (10..=80).contains(&hits_4),
            "γ=4 hits {hits_4} outside [10, 80] for K={K}"
        );
        assert!(hits_8 <= 15, "γ=8 hits {hits_8} > 15 for K={K}");
        // The two should be in roughly the right ratio. Allow loose
        // bounds — small samples are noisy.
        if hits_8 > 0 {
            assert!(
                hits_4 > hits_8,
                "γ=4 ({hits_4}) should exceed γ=8 ({hits_8})"
            );
        }
    }

    #[test]
    fn flag_round_trips_through_bytes() {
        let root = RootKey::generate(&mut rng());
        let ck = root.clue_key();
        let dk = root.detection_key(p(8));
        let flag = ck.flag(p(8), &mut rng());
        let bytes = flag.to_bytes();
        assert_eq!(bytes.len(), FLAG_BYTES);
        let parsed = Flag::from_bytes(&bytes).expect("round-trip");
        assert_eq!(parsed, flag);
        assert!(dk.test(&parsed));
    }

    #[test]
    fn from_bytes_rejects_non_canonical_y() {
        let mut bytes = [0u8; FLAG_BYTES];
        for b in &mut bytes[32..64] {
            *b = 0xff;
        }
        bytes[64] = 8;
        assert!(Flag::from_bytes(&bytes).is_none());
    }

    #[test]
    fn from_bytes_rejects_zero_precision() {
        let mut bytes = [0u8; FLAG_BYTES];
        bytes[64] = 0;
        assert!(Flag::from_bytes(&bytes).is_none());
    }

    #[test]
    fn from_bytes_rejects_overlarge_precision() {
        let mut bytes = [0u8; FLAG_BYTES];
        bytes[64] = (MAX_PRECISION as u8) + 1;
        assert!(Flag::from_bytes(&bytes).is_none());
    }

    fn tampering_acceptance_rate<F>(mutate: F) -> usize
    where
        F: Fn(Flag) -> Flag,
    {
        let root = RootKey::generate(&mut rng());
        let ck = root.clue_key();
        let dk = root.detection_key(p(8));
        let mut accepted = 0usize;
        for _ in 0..50 {
            let flag = ck.flag(p(8), &mut rng());
            let bad = mutate(flag);
            if dk.test(&bad) {
                accepted += 1;
            }
        }
        accepted
    }

    #[test]
    fn zero_y_is_rejected() {
        // Audit F1: y = 0 collapses Q = [y]P + [m]B = [m]B, and the
        // per-bit hash becomes independent of the detection key — a
        // malicious sender could otherwise craft a clue matching every
        // detection key. Penumbra's decaf377-fmd rejects this; we now
        // do too.
        let root = RootKey::generate(&mut rng());
        let ck = root.clue_key();
        let dk = root.detection_key(p(8));
        let mut bad = ck.flag(p(8), &mut rng());
        bad.y = Scalar::ZERO;
        assert!(!dk.test(&bad), "y=0 must be rejected");
    }

    #[test]
    fn identity_p_is_rejected() {
        // Audit F1: P = identity ⇒ [x_i]P = 0 regardless of x_i, so
        // the per-bit hash becomes detection-key-independent. Same
        // class of attack as zero_y. Penumbra rejects, we now reject.
        let root = RootKey::generate(&mut rng());
        let dk = root.detection_key(p(8));
        let mut bad = root.clue_key().flag(p(8), &mut rng());
        bad.p = CompressedRistretto([0u8; 32]); // identity in Ristretto
        assert!(!dk.test(&bad), "P=identity must be rejected");
    }

    #[test]
    fn tampered_flag_p_is_rejected() {
        let accepted = tampering_acceptance_rate(|mut f| {
            f.p.0[0] ^= 1;
            f
        });
        assert!(accepted <= 3, "{accepted}/50 tampered-P accepted");
    }

    #[test]
    fn tampered_flag_y_is_rejected() {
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
            // Flip the first bit only — minimal but consequential.
            f.ciphertext[0] ^= 1;
            f
        });
        assert!(accepted <= 3, "{accepted}/50 tampered-ct accepted");
    }

    #[test]
    fn distinct_clue_keys_produce_distinct_flags() {
        let r1 = RootKey::generate(&mut rng());
        let r2 = RootKey::generate(&mut rng());
        let f1 = r1.clue_key().flag(p(8), &mut rng());
        let f2 = r2.clue_key().flag(p(8), &mut rng());
        assert_ne!(f1, f2);
    }

    #[test]
    fn h_bit_is_uniform_over_inputs() {
        let mut zeros = 0usize;
        let mut ones = 0usize;
        for i in 0..1000 {
            let mut a = [0u8; 32];
            a[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let p_pt = CompressedRistretto(a);
            let bit = h_bit(&p_pt, &p_pt, &p_pt);
            if bit == 0 {
                zeros += 1;
            } else {
                ones += 1;
            }
        }
        assert!(
            zeros > 400 && ones > 400,
            "h_bit appears biased: {zeros} zeros, {ones} ones"
        );
    }

    #[test]
    fn detection_key_inherits_precision() {
        let root = RootKey::generate(&mut rng());
        let dk = root.detection_key(p(7));
        assert_eq!(dk.precision().bits(), 7);
        assert_eq!(dk.scalars.len(), 7);
    }

    #[test]
    fn from_seed_is_deterministic() {
        let seed = [0x42u8; 32];
        let r1 = RootKey::from_seed(&seed);
        let r2 = RootKey::from_seed(&seed);
        // Same seed → identical scalars.
        for i in 0..MAX_PRECISION {
            assert_eq!(r1.scalars[i].to_bytes(), r2.scalars[i].to_bytes());
        }
    }

    #[test]
    fn from_seed_diverges_for_different_seeds() {
        let seed_a = [0x42u8; 32];
        let seed_b = [0x43u8; 32];
        let r_a = RootKey::from_seed(&seed_a);
        let r_b = RootKey::from_seed(&seed_b);
        let mut any_differ = false;
        for i in 0..MAX_PRECISION {
            if r_a.scalars[i].to_bytes() != r_b.scalars[i].to_bytes() {
                any_differ = true;
                break;
            }
        }
        assert!(any_differ, "different seeds must produce different roots");
    }

    #[test]
    fn from_seed_produces_independent_scalars() {
        // Each of the MAX_PRECISION scalars uses a distinct per-index
        // domain byte. Verify they're not all equal (which would
        // indicate the per-index byte was being ignored).
        let seed = [0x77u8; 32];
        let r = RootKey::from_seed(&seed);
        for i in 1..MAX_PRECISION {
            assert_ne!(
                r.scalars[0].to_bytes(),
                r.scalars[i].to_bytes(),
                "scalar 0 == scalar {i}: per-index domain absent or broken"
            );
        }
    }

    #[test]
    fn clue_key_round_trips_through_bytes() {
        let root = RootKey::generate(&mut rng());
        let ck = root.clue_key();
        let bytes = ck.to_bytes();
        assert_eq!(bytes.len(), CLUE_KEY_BYTES);
        let parsed = ClueKey::from_bytes(&bytes).expect("round-trip");
        assert_eq!(parsed, ck);
        // Recovered ck flags successfully through the matching dk.
        let dk = root.detection_key(p(8));
        let flag = parsed.flag(p(8), &mut rng());
        assert!(dk.test(&flag));
    }

    #[test]
    fn clue_key_from_bytes_rejects_wrong_domain() {
        let mut bytes = [0u8; CLUE_KEY_BYTES];
        bytes[..28].copy_from_slice(b"cipher-clerk/wrong-domain/v1");
        assert!(ClueKey::from_bytes(&bytes).is_none());
    }

    #[test]
    fn detection_key_round_trips_through_bytes() {
        let root = RootKey::generate(&mut rng());
        for gamma in [1, 4, 8, MAX_PRECISION as u8] {
            let prec = p(gamma);
            let dk = root.detection_key(prec);
            let bytes = dk.to_bytes();
            let parsed = DetectionKey::from_bytes(&bytes).expect("round-trip");
            assert_eq!(parsed.precision().bits(), gamma as usize);
            // Recovered dk tests positively against the matching flag.
            let flag = root.clue_key().flag(prec, &mut rng());
            assert!(parsed.test(&flag));
        }
    }

    #[test]
    fn detection_key_from_bytes_rejects_wrong_domain() {
        let bad = b"cipher-clerk/wrong/v1\x00\x08".to_vec();
        assert!(DetectionKey::from_bytes(&bad).is_none());
    }

    #[test]
    fn detection_key_from_bytes_rejects_invalid_precision() {
        let mut buf = Vec::new();
        buf.extend_from_slice(DETECTION_KEY_DOMAIN);
        buf.push(0); // precision 0 disallowed
        assert!(DetectionKey::from_bytes(&buf).is_none());

        let mut buf2 = Vec::new();
        buf2.extend_from_slice(DETECTION_KEY_DOMAIN);
        buf2.push((MAX_PRECISION + 1) as u8);
        buf2.extend_from_slice(&[0u8; 32 * MAX_PRECISION]);
        assert!(DetectionKey::from_bytes(&buf2).is_none());
    }

    #[test]
    fn detection_key_from_bytes_rejects_length_mismatch() {
        let mut buf = Vec::new();
        buf.extend_from_slice(DETECTION_KEY_DOMAIN);
        buf.push(8); // claims 8 scalars
        buf.extend_from_slice(&[0u8; 32 * 7]); // but only 7 supplied
        assert!(DetectionKey::from_bytes(&buf).is_none());
    }

    #[test]
    fn root_key_seed_round_trips() {
        let r1 = RootKey::generate(&mut rng());
        let seed = r1.seed_bytes();
        let r2 = RootKey::from_seed(&seed);
        // Same seed → same scalars → same clue_key + detection_key.
        let dk1 = r1.detection_key(p(8));
        let dk2 = r2.detection_key(p(8));
        let flag = r1.clue_key().flag(p(8), &mut rng());
        assert!(dk1.test(&flag));
        assert!(dk2.test(&flag));
        // The seed itself is exactly 32 bytes.
        assert_eq!(seed.len(), 32);
    }

    #[test]
    fn derived_root_completes_full_round_trip() {
        // End-to-end: derive a root from a spend-style seed, do the
        // full flag/test cycle. Confirms the derivation produces
        // canonical scalars that work in the scheme.
        let seed = [0xA5u8; 32];
        let root = RootKey::from_seed(&seed);
        let ck = root.clue_key();
        let dk = root.detection_key(p(8));
        let flag = ck.flag(p(8), &mut rng());
        assert!(dk.test(&flag));
    }
}
