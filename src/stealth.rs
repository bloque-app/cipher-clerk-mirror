//! Diversifier-based stealth addresses (Penumbra-compatible scheme,
//! ported to Ristretto255).
//!
//! **EXPERIMENTAL.** Gated behind the `stealth-experimental` feature.
//! Direct port of Penumbra's diversifier-based payment-address
//! construction from Decaf377 to Ristretto255. Both groups are
//! prime-order; the scheme's argument doesn't depend on anything
//! beyond that, so the curve substitution is a parameterization. The
//! implementation has **not** been externally audited.
//!
//! See `docs/stealth.md` for the full construction with line-by-line
//! mapping to the published Penumbra spec.
//!
//! ## What stealth addresses give you
//!
//! A single account holder publishes many *unlinkable* payment
//! addresses derived from one [`crate::viewing_keys::FullViewingKey`].
//! An observer cannot tell whether two addresses share the same
//! holder without the FVK. Combined with [FMD](crate::fmd) for
//! metadata privacy, this completes the L3 privacy ladder
//! (amount-private + graph-private + payee-private).
//!
//! ## Scheme
//!
//! - **Diversifier key** `dk`: 32 bytes derived from the holder's
//!   FVK or generated independently. Holder keeps it private.
//! - **Diversifier index** `i`: a 32-bit integer the holder picks
//!   per address. Each (`dk`, `i`) deterministically gives a fresh
//!   16-byte diversifier `d`.
//! - **Diversifier-to-basepoint hash**: `B_d = hash_to_group(d)` —
//!   a Ristretto point derived from `d` via blake2b-512 plus
//!   `RistrettoPoint::from_uniform_bytes`. Public function; anyone
//!   with `d` can compute `B_d`.
//! - **Transmission key** `pk_d = ivk * B_d`. Bound to the holder's
//!   `IncomingViewingKey` and the diversifier.
//! - **Address** = `(d, pk_d)` (48 bytes). Phase 2 extends to
//!   `(d, pk_d, ck_d)` for FMD-clue-key bundling.
//!
//! ## Why decryption is diversifier-independent
//!
//! A sender to `(d, pk_d)`:
//! 1. Recovers `B_d` from `d` (public).
//! 2. Picks ephemeral `r`; computes `epk = r * B_d`.
//! 3. Shared secret: `r * pk_d = r * ivk * B_d = ivk * (r * B_d) =
//!    ivk * epk`.
//! 4. Encrypts under shared, sends `(epk, ciphertext)`.
//!
//! The recipient's ECDH `shared = ivk * epk` recovers the same value
//! regardless of which `B_d` was used. So the holder scans every
//! incoming ciphertext with a single `ivk`, never iterating over
//! diversifiers. This is the load-bearing property — it's why
//! stealth addresses scale (one scan per recipient regardless of
//! address count).
//!
//! ## What's in phase 1
//!
//! Types, derivation, wire format. No envelope integration — that's
//! phase 2 (a stealth-tagged variant of `EncryptedNoteEnvelope`
//! using `B_d` as the ephemeral basepoint).

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use rand_core::RngCore;

use crate::crypto::{blake2b_256, blake2b_512, AuthKey};
use crate::viewing_keys::{IncomingViewingKey, SecretMaterial};

/// Domain tag for diversifier derivation (`(dk, i) → d`).
const DIVERSIFY_DOMAIN: &[u8] = b"cipher-clerk/stealth/diversify/v1";

/// Domain tag for the diversifier-to-basepoint hash (`d → B_d`).
const BASEPOINT_DOMAIN: &[u8] = b"cipher-clerk/stealth/basepoint/v1";

/// Domain tag for `DiversifierKey::derive_from_fvk` — extracts a
/// 32-byte symmetric secret from the FVK's incoming half.
const DK_FROM_FVK_DOMAIN: &[u8] = b"cipher-clerk/stealth/dk-derive/v1";

/// Wire size of [`Address`]: 16-byte diversifier + 32-byte
/// transmission key.
pub const ADDRESS_BYTES: usize = 16 + 32;

/// 16-byte diversifier — the public handle that distinguishes one
/// stealth address from another. Two addresses with different
/// diversifiers from the same holder are unlinkable to anyone
/// without the holder's FVK.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Diversifier(pub [u8; 16]);

impl Diversifier {
    /// Recover the diversified basepoint `B_d`. Public function: any
    /// observer with `d` can compute it. This is what makes the
    /// holder's per-address transmission key `pk_d = ivk * B_d` look
    /// random without `ivk`.
    ///
    /// Construction: `B_d = RistrettoPoint::from_uniform_bytes(
    /// blake2b_512(BASEPOINT_DOMAIN, d))`. The hash-to-group function
    /// is dalek's standard Elligator-2-style map; output is uniform
    /// over the prime-order group.
    pub fn basepoint(&self) -> RistrettoPoint {
        let wide = blake2b_512(BASEPOINT_DOMAIN, &[&self.0]);
        RistrettoPoint::from_uniform_bytes(&wide)
    }
}

/// 32-byte symmetric secret used to derive diversifiers from indices.
/// Holder keeps this private alongside their spend key. Two
/// diversifiers derived from the same `dk` with different indices
/// are unlinkable without `dk`.
///
/// Drop zeroizes via the [`SecretMaterial`] inner type.
#[derive(Clone)]
pub struct DiversifierKey(pub SecretMaterial);

impl DiversifierKey {
    /// Draw a fresh diversifier key from a CSPRNG. Use when a holder
    /// wants a stealth-address namespace independent of their
    /// spend authority.
    pub fn generate<R: RngCore>(rng: &mut R) -> Self {
        let mut buf = [0u8; 32];
        rng.fill_bytes(&mut buf);
        Self(SecretMaterial(buf))
    }

    /// Construct from canonical 32 bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SecretMaterial(bytes))
    }

    /// 32-byte canonical encoding.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0 .0
    }

    /// Derive from an [`crate::viewing_keys::IncomingViewingKey`].
    /// One-way: knowing `dk` doesn't reveal `ivk`.
    ///
    /// Pattern matches Penumbra's `prf_expand` derivation; here we
    /// use blake2b with a distinct domain tag.
    pub fn derive_from_ivk(ivk: &IncomingViewingKey) -> Self {
        let bytes = blake2b_256(DK_FROM_FVK_DOMAIN, &[&ivk.to_bytes()]);
        Self(SecretMaterial(bytes))
    }

    /// Derive a diversifier for a given index. Deterministic given
    /// `(dk, index)`; unlinkable across indices without `dk`.
    ///
    /// Construction: `d = blake2b_256(DIVERSIFY_DOMAIN,
    /// [dk_bytes, index_le4])[..16]`. Penumbra uses AES-128 for
    /// the same purpose; we use blake2b-truncated to keep the crypto
    /// stack simpler. Same security claim (PRF on (dk, index)).
    pub fn diversify(&self, index: u32) -> Diversifier {
        let h = blake2b_256(DIVERSIFY_DOMAIN, &[&self.0 .0, &index.to_le_bytes()]);
        let mut d = [0u8; 16];
        d.copy_from_slice(&h[..16]);
        Diversifier(d)
    }
}

/// A stealth payment address: `(d, pk_d)`. 48 bytes on the wire.
///
/// `pk_d = ivk * B_d` binds the address to the holder's
/// [`IncomingViewingKey`] and the diversifier. An observer with neither
/// `ivk` nor `dk` cannot tell which addresses belong to the same
/// holder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub d: Diversifier,
    pub pk_d: AuthKey,
}

impl Address {
    /// Build an address for `(ivk, dk, index)`.
    ///
    /// Steps:
    /// 1. `d = dk.diversify(index)`.
    /// 2. `B_d = d.basepoint()`.
    /// 3. `pk_d = (ivk.scalar * B_d).compress()`.
    pub fn new(ivk: &IncomingViewingKey, dk: &DiversifierKey, index: u32) -> Self {
        let d = dk.diversify(index);
        let b_d = d.basepoint();
        let pk_d_point = ivk.scalar * b_d;
        let pk_d = AuthKey(pk_d_point.compress().to_bytes());
        Self { d, pk_d }
    }

    /// Canonical wire bytes: `d (16) || pk_d (32)`.
    pub fn to_bytes(&self) -> [u8; ADDRESS_BYTES] {
        let mut out = [0u8; ADDRESS_BYTES];
        out[..16].copy_from_slice(&self.d.0);
        out[16..].copy_from_slice(&self.pk_d.0);
        out
    }

    /// Parse from canonical wire bytes.
    pub fn from_bytes(bytes: &[u8; ADDRESS_BYTES]) -> Self {
        let mut d = [0u8; 16];
        d.copy_from_slice(&bytes[..16]);
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&bytes[16..]);
        Self {
            d: Diversifier(d),
            pk_d: AuthKey(pk),
        }
    }

    /// Recover the diversified basepoint `B_d` (convenience for
    /// senders who need it during sealing).
    pub fn basepoint(&self) -> RistrettoPoint {
        self.d.basepoint()
    }

    /// Human-readable address encoding via Bech32m. The HRP (human-
    /// readable prefix) is `cclerk1` so encoded strings always start
    /// with `cclerk1...`. Wraps the 48 raw bytes — same data, just
    /// a checksummed string for human handoff.
    ///
    /// Bech32m's checksum catches single-character typos with
    /// ~99.97% probability and any 2-character substitution.
    pub fn to_bech32(&self) -> alloc::string::String {
        use bech32::{Bech32m, Hrp};
        let hrp = Hrp::parse(ADDRESS_HRP).expect("static HRP is valid");
        bech32::encode::<Bech32m>(hrp, &self.to_bytes())
            .expect("48-byte payload always encodes")
    }

    /// Decode a Bech32m-encoded address string. Returns `None` on
    /// HRP mismatch, checksum failure, or wrong payload length.
    pub fn from_bech32(s: &str) -> Option<Self> {
        let (hrp, data) = bech32::decode(s).ok()?;
        if hrp.as_str() != ADDRESS_HRP {
            return None;
        }
        if data.len() != ADDRESS_BYTES {
            return None;
        }
        let mut buf = [0u8; ADDRESS_BYTES];
        buf.copy_from_slice(&data);
        Some(Self::from_bytes(&buf))
    }
}

/// Human-readable prefix for Bech32m-encoded stealth addresses.
/// Encoded addresses always start with `cclerk1...` (Bech32m
/// separates HRP from data with `1`).
pub const ADDRESS_HRP: &str = "cclerk";

/// Sender's ECDH preparation for a stealth address. Picks a random
/// ephemeral scalar `r`, computes:
///
/// - `epk = r * B_d` — the ephemeral pubkey, on the DIVERSIFIED
///   basepoint (not the standard one). Sender publishes this in the
///   envelope.
/// - `shared = r * pk_d` — the AEAD-key-deriving secret. Sender
///   encrypts under this; recipient recomputes via `ivk * epk`.
///
/// Returned tuple: `(epk_compressed, shared_compressed)`. Caller is
/// responsible for feeding both into a domain-separated KDF.
pub fn sender_ecdh<R: RngCore>(address: &Address, rng: &mut R) -> Option<([u8; 32], [u8; 32])> {
    let mut buf = [0u8; 64];
    rng.fill_bytes(&mut buf);
    let r = Scalar::from_bytes_mod_order_wide(&buf);
    let b_d = address.basepoint();
    let pk_d_point = CompressedRistretto::from_slice(&address.pk_d.0)
        .ok()?
        .decompress()?;
    let epk = (r * b_d).compress().to_bytes();
    let shared = (r * pk_d_point).compress().to_bytes();
    Some((epk, shared))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::viewing_keys::SpendKey;

    fn rng() -> impl RngCore {
        rand_core::OsRng
    }

    #[test]
    fn diversifier_round_trips_through_index() {
        let dk = DiversifierKey::generate(&mut rng());
        let d_a = dk.diversify(0);
        let d_b = dk.diversify(0);
        assert_eq!(d_a, d_b, "same index → same diversifier");
        let d_c = dk.diversify(1);
        assert_ne!(d_a, d_c, "different indices → different diversifiers");
    }

    #[test]
    fn diversifier_keys_diverge() {
        let dk1 = DiversifierKey::generate(&mut rng());
        let dk2 = DiversifierKey::generate(&mut rng());
        assert_ne!(
            dk1.diversify(0),
            dk2.diversify(0),
            "different dks → different diversifiers at same index"
        );
    }

    #[test]
    fn diversifier_key_round_trips_through_bytes() {
        let dk = DiversifierKey::generate(&mut rng());
        let bytes = dk.to_bytes();
        let recovered = DiversifierKey::from_bytes(bytes);
        // Same diversification result.
        assert_eq!(dk.diversify(42), recovered.diversify(42));
    }

    #[test]
    fn diversify_is_pseudorandom_per_index() {
        // Statistical sanity: 1000 indices produce 1000 distinct
        // diversifiers (no collisions for our blake2b-truncated PRF).
        let dk = DiversifierKey::generate(&mut rng());
        let mut seen = alloc::collections::BTreeSet::new();
        for i in 0..1000u32 {
            let d = dk.diversify(i);
            assert!(seen.insert(d.0), "collision at index {i}");
        }
    }

    #[test]
    fn basepoint_is_deterministic() {
        let dk = DiversifierKey::generate(&mut rng());
        let d = dk.diversify(7);
        let b1 = d.basepoint();
        let b2 = d.basepoint();
        assert_eq!(b1.compress().to_bytes(), b2.compress().to_bytes());
    }

    #[test]
    fn distinct_diversifiers_yield_distinct_basepoints() {
        let dk = DiversifierKey::generate(&mut rng());
        let b_0 = dk.diversify(0).basepoint();
        let b_1 = dk.diversify(1).basepoint();
        assert_ne!(b_0.compress().to_bytes(), b_1.compress().to_bytes());
    }

    #[test]
    fn address_round_trips_through_bytes() {
        let sk = SpendKey::generate();
        let ivk = sk.incoming_viewing_key();
        let dk = DiversifierKey::derive_from_ivk(&ivk);
        let addr = Address::new(&ivk, &dk, 42);
        let bytes = addr.to_bytes();
        assert_eq!(bytes.len(), ADDRESS_BYTES);
        let parsed = Address::from_bytes(&bytes);
        assert_eq!(parsed, addr);
    }

    #[test]
    fn address_pk_d_decompresses() {
        // pk_d = ivk * B_d must always be a valid Ristretto point
        // (the multiplication is closed in the prime-order group).
        let sk = SpendKey::generate();
        let ivk = sk.incoming_viewing_key();
        let dk = DiversifierKey::derive_from_ivk(&ivk);
        for i in [0u32, 1, 100, u32::MAX] {
            let addr = Address::new(&ivk, &dk, i);
            let p = CompressedRistretto::from_slice(&addr.pk_d.0)
                .unwrap()
                .decompress();
            assert!(p.is_some(), "pk_d at index {i} must decompress");
        }
    }

    #[test]
    fn unlinkability_distinct_addresses_look_random() {
        // Two addresses from the same holder, at different indices,
        // share the FVK secret in their `pk_d` derivation but are
        // unlinkable without ivk: an observer sees random-looking d
        // and pk_d. We can only test that the bytes are distinct
        // (collision probability ≈ 2⁻¹²⁸ per byte string).
        let sk = SpendKey::generate();
        let ivk = sk.incoming_viewing_key();
        let dk = DiversifierKey::derive_from_ivk(&ivk);
        let a = Address::new(&ivk, &dk, 0);
        let b = Address::new(&ivk, &dk, 1);
        assert_ne!(a.d, b.d);
        assert_ne!(a.pk_d, b.pk_d);
    }

    #[test]
    fn ecdh_round_trip() {
        // Sender computes (epk, shared); receiver with ivk recomputes
        // shared = ivk * epk. They must agree.
        let sk = SpendKey::generate();
        let ivk = sk.incoming_viewing_key();
        let dk = DiversifierKey::derive_from_ivk(&ivk);
        let addr = Address::new(&ivk, &dk, 99);

        let (epk_bytes, sender_shared) =
            sender_ecdh(&addr, &mut rng()).expect("address pk_d decompresses");
        let epk_point = CompressedRistretto::from_slice(&epk_bytes)
            .unwrap()
            .decompress()
            .unwrap();
        let recv_shared = (ivk.scalar * epk_point).compress().to_bytes();

        assert_eq!(sender_shared, recv_shared);
    }

    #[test]
    fn address_round_trips_through_bech32() {
        let sk = SpendKey::generate();
        let ivk = sk.incoming_viewing_key();
        let dk = DiversifierKey::derive_from_ivk(&ivk);
        let addr = Address::new(&ivk, &dk, 17);
        let s = addr.to_bech32();
        // Always starts with the HRP + Bech32m separator.
        assert!(s.starts_with("cclerk1"), "got {s}");
        let parsed = Address::from_bech32(&s).expect("round-trip");
        assert_eq!(parsed, addr);
    }

    #[test]
    fn from_bech32_rejects_wrong_hrp() {
        let sk = SpendKey::generate();
        let ivk = sk.incoming_viewing_key();
        let dk = DiversifierKey::derive_from_ivk(&ivk);
        let addr = Address::new(&ivk, &dk, 0);
        let s = addr.to_bech32();
        // Mutate the HRP — should fail.
        let mangled = s.replacen("cclerk1", "wrong1", 1);
        assert!(Address::from_bech32(&mangled).is_none());
    }

    #[test]
    fn from_bech32_rejects_typo() {
        let sk = SpendKey::generate();
        let ivk = sk.incoming_viewing_key();
        let dk = DiversifierKey::derive_from_ivk(&ivk);
        let addr = Address::new(&ivk, &dk, 0);
        let s = addr.to_bech32();
        // Flip one character in the data section. Bech32m checksum
        // catches single-character typos with high probability.
        let mut chars: alloc::vec::Vec<char> = s.chars().collect();
        // Bech32 alphabet doesn't include 'b', '1', 'i', 'o' to avoid
        // ambiguity. Use a definitely-wrong char.
        let target_idx = chars.len() / 2;
        chars[target_idx] = match chars[target_idx] {
            'q' => 'p',
            _ => 'q',
        };
        let mangled: alloc::string::String = chars.iter().collect();
        assert!(Address::from_bech32(&mangled).is_none());
    }

    #[test]
    fn dk_derived_from_ivk_is_deterministic() {
        let sk = SpendKey::generate();
        let ivk = sk.incoming_viewing_key();
        let dk1 = DiversifierKey::derive_from_ivk(&ivk);
        let dk2 = DiversifierKey::derive_from_ivk(&ivk);
        assert_eq!(dk1.to_bytes(), dk2.to_bytes());
    }
}
