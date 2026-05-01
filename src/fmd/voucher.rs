//! Bundled FMD-flagged shielded voucher.
//!
//! Pairs a [`crate::voucher::ShieldedVoucher`] with an FMD [`Flag`]
//! so a delegated scanner can prefilter at FP rate `2^-γ` before
//! AEAD-opening the envelope. This is a *wrapper*, not a wire-format
//! change to `ShieldedVoucher` — the inner voucher round-trips through
//! its own canonical bytes unmodified.
//!
//! ## Layout
//!
//! ```text
//! cipher-clerk/flagged-shielded-voucher/v1
//! || u64_le(voucher_bytes_len)
//! || voucher_bytes
//! || flag_bytes (FLAG_BYTES = 67)
//! ```
//!
//! The length-prefixed inner voucher lets a parser skip ahead to the
//! flag without parsing the voucher first — useful when the prefilter
//! is the only thing the scanner is allowed to do.
//!
//! ## Usage
//!
//! Sender (after building a `ShieldedVoucher` via `cross-send` or
//! `shielded-send` flow):
//!
//! ```rust,ignore
//! use cipher_clerk::fmd::{Precision, RootKey};
//! use cipher_clerk::fmd::voucher::FlaggedShieldedVoucher;
//!
//! let recipient_clue_key = /* obtained out of band */;
//! let prec = Precision::new(8).unwrap();
//! let flagged = FlaggedShieldedVoucher::new(
//!     voucher,
//!     &recipient_clue_key,
//!     prec,
//!     &mut rand_core::OsRng,
//! );
//! let wire = flagged.to_bytes();
//! ```
//!
//! Delegated scanner (only the prefilter):
//!
//! ```rust,ignore
//! let flagged = FlaggedShieldedVoucher::from_bytes(&wire)?;
//! if flagged.matches(&detection_key) {
//!     // Forward to wallet for full AEAD scan.
//! }
//! ```
//!
//! Wallet (after a positive prefilter):
//!
//! ```rust,ignore
//! let voucher = flagged.voucher();
//! voucher.scan(&issuer, &my_ivks, None)?;  // existing path
//! ```

use alloc::vec::Vec;

use rand_core::RngCore;

use super::{ClueKey, CompactClueKey, CompactDetectionKey, DetectionKey, Flag, Precision, FLAG_BYTES};
use crate::voucher::ShieldedVoucher;

/// Domain tag for `FlaggedShieldedVoucher` wire bytes.
pub const FLAGGED_SHIELDED_VOUCHER_DOMAIN: &[u8] =
    b"cipher-clerk/flagged-shielded-voucher/v1";

/// A `ShieldedVoucher` paired with an FMD [`Flag`] for delegated-
/// scanner prefiltering.
#[derive(Clone)]
pub struct FlaggedShieldedVoucher {
    voucher: ShieldedVoucher,
    flag: Flag,
}

impl FlaggedShieldedVoucher {
    /// Build by attaching a fresh flag (sealed to `clue_key` at
    /// `precision`) to an existing voucher. Standard-form clue key
    /// path — the receiver uses [`DetectionKey`] from
    /// [`super::RootKey::detection_key`].
    pub fn new<R: RngCore>(
        voucher: ShieldedVoucher,
        clue_key: &ClueKey,
        precision: Precision,
        rng: &mut R,
    ) -> Self {
        let flag = clue_key.flag(precision, rng);
        Self { voucher, flag }
    }

    /// Build with a compact-form clue key — the path used when the
    /// recipient was identified via a stealth [`crate::stealth::Address`]
    /// (which bundles a [`CompactClueKey`] as `ck_d`). Produces the
    /// same `Flag` wire shape as [`Self::new`], so receivers parse via
    /// the same [`Self::from_bytes`] regardless of which scheme made
    /// the flag — they need to use the matching detection scheme to
    /// test it.
    ///
    /// Returns `None` if `ck_d` does not decompress (only possible if
    /// it was constructed by bypassing `CompactClueKey::from_bytes`).
    pub fn new_compact<R: RngCore>(
        voucher: ShieldedVoucher,
        clue_key: &CompactClueKey,
        precision: Precision,
        rng: &mut R,
    ) -> Option<Self> {
        let flag = clue_key.flag(precision, rng)?;
        Some(Self { voucher, flag })
    }

    /// Compact-scheme prefilter test. Use when the flag was made via
    /// [`Self::new_compact`] and the scanner holds a
    /// [`CompactDetectionKey`].
    pub fn matches_compact(&self, dk: &CompactDetectionKey) -> bool {
        dk.test(&self.flag)
    }

    /// Direct constructor — for callers who already have a flag in
    /// hand (e.g. from a deterministic test fixture).
    pub fn from_parts(voucher: ShieldedVoucher, flag: Flag) -> Self {
        Self { voucher, flag }
    }

    pub fn voucher(&self) -> &ShieldedVoucher {
        &self.voucher
    }

    pub fn flag(&self) -> &Flag {
        &self.flag
    }

    /// Take the inner pieces. Use after a positive prefilter to
    /// drive the rest of the receive flow on the voucher.
    pub fn into_parts(self) -> (ShieldedVoucher, Flag) {
        (self.voucher, self.flag)
    }

    /// Prefilter test — run by a delegated scanner. Returns `true`
    /// for true positives (the matching recipient) and for random
    /// false positives at rate `2^-γ_d`.
    ///
    /// `false` doesn't mean "not for this recipient" with certainty
    /// (would be true at γ_d = 0, which is excluded by [`Precision`]'s
    /// minimum bound). It means "definitely not at this precision."
    pub fn matches(&self, dk: &DetectionKey) -> bool {
        dk.test(&self.flag)
    }

    /// Canonical wire bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let voucher_bytes = self.voucher.to_bytes();
        let mut out = Vec::with_capacity(
            FLAGGED_SHIELDED_VOUCHER_DOMAIN.len() + 8 + voucher_bytes.len() + FLAG_BYTES,
        );
        out.extend_from_slice(FLAGGED_SHIELDED_VOUCHER_DOMAIN);
        out.extend_from_slice(&(voucher_bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(&voucher_bytes);
        out.extend_from_slice(&self.flag.to_bytes());
        out
    }

    /// Parse from canonical wire bytes. Returns `None` on malformed
    /// input. Does NOT verify the voucher's signature or the flag's
    /// signature-equivalent — call [`Self::matches`] and the
    /// voucher's own verification helpers separately.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut p = 0;
        if bytes.len() < FLAGGED_SHIELDED_VOUCHER_DOMAIN.len() + 8 {
            return None;
        }
        if &bytes[..FLAGGED_SHIELDED_VOUCHER_DOMAIN.len()]
            != FLAGGED_SHIELDED_VOUCHER_DOMAIN
        {
            return None;
        }
        p += FLAGGED_SHIELDED_VOUCHER_DOMAIN.len();

        let mut len_bytes = [0u8; 8];
        len_bytes.copy_from_slice(&bytes[p..p + 8]);
        p += 8;
        let voucher_len = usize::try_from(u64::from_le_bytes(len_bytes)).ok()?;

        let voucher_end = p.checked_add(voucher_len)?;
        if bytes.len() != voucher_end + FLAG_BYTES {
            return None;
        }
        let voucher = ShieldedVoucher::from_bytes(&bytes[p..voucher_end])?;
        let mut flag_arr = [0u8; FLAG_BYTES];
        flag_arr.copy_from_slice(&bytes[voucher_end..]);
        let flag = Flag::from_bytes(&flag_arr)?;
        Some(Self { voucher, flag })
    }
}

#[cfg(test)]
#[cfg(feature = "signing")]
mod tests {
    use super::*;
    use crate::crypto::{Amount, Blinding, Keypair};
    use crate::fmd::RootKey;
    use crate::proof::Proof;
    use crate::viewing_keys::EncryptedNoteEnvelope;

    fn dummy_voucher(issuer: &Keypair) -> ShieldedVoucher {
        let amount = 100u64;
        let blinding = Blinding::random(&mut rand_core::OsRng);
        let amount_commit = Amount::commit(amount, &blinding);
        let recipient_kp = Keypair::generate();
        let envelope = EncryptedNoteEnvelope::seal_note(
            840,
            amount,
            &recipient_kp.public,
            &Blinding::random(&mut rand_core::OsRng),
            &[0u8; 32],
            &blinding,
            &recipient_kp.public,
        )
        .expect("seal");
        ShieldedVoucher::sign(
            amount_commit,
            amount_commit,
            envelope,
            [1u8; 32],
            [2u8; 32],
            Proof::default(),
            &issuer.secret,
        )
    }

    #[test]
    fn round_trip_through_bytes() {
        let issuer = Keypair::generate();
        let voucher = dummy_voucher(&issuer);
        let root = RootKey::generate(&mut rand_core::OsRng);
        let ck = root.clue_key();
        let prec = Precision::new(8).unwrap();
        let flagged = FlaggedShieldedVoucher::new(
            voucher.clone(),
            &ck,
            prec,
            &mut rand_core::OsRng,
        );

        let wire = flagged.to_bytes();
        let parsed = FlaggedShieldedVoucher::from_bytes(&wire).expect("round-trip");

        assert_eq!(parsed.voucher().amount_commit.0, voucher.amount_commit.0);
        assert_eq!(parsed.voucher().note_commit.0, voucher.note_commit.0);
        assert_eq!(parsed.flag(), flagged.flag());
    }

    #[test]
    fn matches_intended_recipient() {
        let issuer = Keypair::generate();
        let voucher = dummy_voucher(&issuer);
        let root = RootKey::generate(&mut rand_core::OsRng);
        let ck = root.clue_key();
        let prec = Precision::new(8).unwrap();
        let dk = root.detection_key(prec);

        let flagged = FlaggedShieldedVoucher::new(voucher, &ck, prec, &mut rand_core::OsRng);
        assert!(flagged.matches(&dk), "intended recipient must prefilter true");
    }

    #[test]
    fn unrelated_detection_key_mostly_rejects() {
        let issuer = Keypair::generate();
        let prec = Precision::new(8).unwrap();
        let stranger_dk = RootKey::generate(&mut rand_core::OsRng).detection_key(prec);

        let mut accepts = 0;
        for _ in 0..100 {
            let voucher = dummy_voucher(&issuer);
            let recipient_root = RootKey::generate(&mut rand_core::OsRng);
            let flagged = FlaggedShieldedVoucher::new(
                voucher,
                &recipient_root.clue_key(),
                prec,
                &mut rand_core::OsRng,
            );
            if flagged.matches(&stranger_dk) {
                accepts += 1;
            }
        }
        // Expected at γ=8: 100/256 ≈ 0.39. Allow up to 5 to absorb noise.
        assert!(
            accepts <= 5,
            "{accepts}/100 unrelated FlaggedShieldedVouchers prefiltered true"
        );
    }

    #[test]
    fn from_bytes_rejects_truncated_input() {
        let issuer = Keypair::generate();
        let voucher = dummy_voucher(&issuer);
        let root = RootKey::generate(&mut rand_core::OsRng);
        let prec = Precision::new(8).unwrap();
        let flagged = FlaggedShieldedVoucher::new(
            voucher,
            &root.clue_key(),
            prec,
            &mut rand_core::OsRng,
        );
        let wire = flagged.to_bytes();
        // Drop the last few bytes — flag is incomplete.
        let truncated = &wire[..wire.len() - 5];
        assert!(FlaggedShieldedVoucher::from_bytes(truncated).is_none());
    }

    #[test]
    fn from_bytes_rejects_wrong_domain() {
        let mut bad = b"cipher-clerk/wrong-domain/v1".to_vec();
        bad.extend_from_slice(&[0u8; 200]);
        assert!(FlaggedShieldedVoucher::from_bytes(&bad).is_none());
    }

    #[test]
    fn into_parts_recovers_originals() {
        let issuer = Keypair::generate();
        let voucher = dummy_voucher(&issuer);
        let root = RootKey::generate(&mut rand_core::OsRng);
        let prec = Precision::new(8).unwrap();
        let original_flag = root.clue_key().flag(prec, &mut rand_core::OsRng);
        let flagged = FlaggedShieldedVoucher::from_parts(voucher.clone(), original_flag.clone());
        let (recovered_voucher, recovered_flag) = flagged.into_parts();
        assert_eq!(recovered_voucher.amount_commit.0, voucher.amount_commit.0);
        assert_eq!(recovered_flag, original_flag);
    }

    #[test]
    fn compact_flag_matches_compact_detector() {
        use crate::fmd::CompactSecretKey;
        let issuer = Keypair::generate();
        let voucher = dummy_voucher(&issuer);
        let sk = CompactSecretKey::from_seed(&[0xa5u8; 32]);
        let ck = sk.clue_key();
        let prec = Precision::new(8).unwrap();
        let dk = sk.detection_key(prec);

        let flagged = FlaggedShieldedVoucher::new_compact(
            voucher,
            &ck,
            prec,
            &mut rand_core::OsRng,
        )
        .expect("ck_d decompresses");
        assert!(flagged.matches_compact(&dk));
    }

    #[test]
    fn compact_flag_round_trips_through_bytes() {
        use crate::fmd::CompactSecretKey;
        let issuer = Keypair::generate();
        let voucher = dummy_voucher(&issuer);
        let sk = CompactSecretKey::from_seed(&[0xb6u8; 32]);
        let prec = Precision::new(8).unwrap();
        let flagged = FlaggedShieldedVoucher::new_compact(
            voucher,
            &sk.clue_key(),
            prec,
            &mut rand_core::OsRng,
        )
        .unwrap();
        let wire = flagged.to_bytes();
        let parsed = FlaggedShieldedVoucher::from_bytes(&wire).expect("round-trip");
        let dk = sk.detection_key(prec);
        assert!(parsed.matches_compact(&dk));
    }
}
