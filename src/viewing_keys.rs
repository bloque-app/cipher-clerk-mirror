//! Per-account viewing keys for selective disclosure.
//!
//! A *viewing key* is a "read-only password": it lets the holder decrypt
//! information about an account's transfers and balances without
//! granting any spending authority. Same idea as Zcash's `ivk`/`ovk`/`fvk`,
//! adapted to the cipher-clerk account model.
//!
//! ## What works today
//!
//! - `SpendKey::generate()` / `from_bytes()` and the `ovk` / `ivk` /
//!   `fvk` derivation chain.
//! - `EncryptedEnvelope::seal()` / `open()` and `EncryptedNoteEnvelope`
//!   using ECDH on Ristretto for the shared secret + blake2b for KDF
//!   + **ChaCha20-Poly1305** AEAD (RustCrypto's vetted impl).
//!
//! Wire-format domain tags are bumped from `…/v1` to `…/v2` for the
//! AEAD swap; v1 envelopes are no longer decryptable.
//!
//! ## What viewing keys unlock
//!
//! - **L1 amount privacy** — the user's wallet keeps its own copy of
//!   the blindings behind its account's balance commitments. A viewing
//!   key lets the wallet decrypt incoming-transfer envelopes the clerk
//!   can't read.
//! - **Auditor disclosure** — hand a viewing key to a regulator (on
//!   warrant or by policy). They get read-access to past activity
//!   without ever holding spend authority.
//! - **Cross-clerk vouchers** — the destination clerk uses its own
//!   viewing key to decrypt the blinding sealed inside an incoming
//!   voucher.
//!
//! ## The Zcash-style hierarchy
//!
//! [`SpendKey`] is the master key for an account. From it you derive:
//!
//! ```text
//! SpendKey ──┬─→ OutgoingViewingKey  (sees outgoing transfers)
//!            ├─→ IncomingViewingKey  (sees incoming transfers)
//!            └─→ FullViewingKey      (the union — give to auditors)
//! ```
//!
//! Derivation is one-way: from a viewing key you cannot recover the
//! spend key. From an `ivk` alone you cannot recover the `ovk`, and
//! vice-versa.

use alloc::vec::Vec;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::scalar::Scalar;

use crate::crypto::{AuthKey, Blinding, blake2b_256, blake2b_512};

/// Domain-separation tag for the sealed-envelope sub-protocol.
/// **v2** swapped the underlying AEAD from blake2b counter-mode to
/// ChaCha20-Poly1305 (RustCrypto). v1 envelopes are no longer
/// decryptable.
const ENVELOPE_DOMAIN: &[u8] = b"cipher-clerk/envelope/v2";
/// Domain-separation tag for ovk derivation. v1 (unchanged across
/// the AEAD swap; ovk is symmetric-secret material, not envelope).
const OVK_DOMAIN: &[u8] = b"cipher-clerk/ovk/v1";
/// Domain-separation tag for ivk derivation.
const IVK_DOMAIN: &[u8] = b"cipher-clerk/ivk/v1";

/// A 32-byte secret. Drop zeroizes the buffer.
#[derive(Clone)]
pub struct SecretMaterial(pub [u8; 32]);

impl Drop for SecretMaterial {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

/// Master key for an account. Authorizes signing transfers that debit it,
/// and is the root from which all viewing keys are derived.
#[derive(Clone)]
pub struct SpendKey {
    /// The Ristretto scalar that signs and is the parent of all
    /// derived keys.
    pub(crate) scalar: Scalar,
}

impl SpendKey {
    /// Draw a fresh spend key.
    #[cfg(feature = "signing")]
    pub fn generate() -> Self {
        use rand_core::RngCore;
        let mut buf = [0u8; 64];
        rand_core::OsRng.fill_bytes(&mut buf);
        Self {
            scalar: Scalar::from_bytes_mod_order_wide(&buf),
        }
    }

    /// Build from canonical 32 bytes; returns `None` if non-canonical
    /// or zero (whose public key is the identity).
    pub fn from_bytes(b: [u8; 32]) -> Option<Self> {
        Scalar::from_canonical_bytes(b)
            .into_option()
            .filter(|s| *s != Scalar::ZERO)
            .map(|scalar| Self { scalar })
    }

    /// Derive the outgoing viewing key — a 32-byte symmetric secret.
    /// Hand to a wallet that scans outgoing payments.
    pub fn outgoing_viewing_key(&self) -> OutgoingViewingKey {
        let bytes = blake2b_256(OVK_DOMAIN, &[&self.scalar.to_bytes()]);
        OutgoingViewingKey(SecretMaterial(bytes))
    }

    /// Derive the incoming viewing key — a Ristretto scalar usable for
    /// ECDH. Its public form (`ivk_pk = ivk * G`) is what senders
    /// encrypt to.
    pub fn incoming_viewing_key(&self) -> IncomingViewingKey {
        let bytes = blake2b_512(IVK_DOMAIN, &[&self.scalar.to_bytes()]);
        IncomingViewingKey {
            scalar: Scalar::from_bytes_mod_order_wide(&bytes),
        }
    }

    /// Derive the full (incoming + outgoing) viewing key. Audit-grade.
    pub fn full_viewing_key(&self) -> FullViewingKey {
        FullViewingKey {
            ovk: self.outgoing_viewing_key(),
            ivk: self.incoming_viewing_key(),
        }
    }

    /// Derive an FMD root key from this spend key. Stretches the
    /// spend scalar to `MAX_PRECISION` independent FMD scalars via
    /// blake2b-512 with per-index domain separation, so the FMD
    /// scalars are uniformly distributed and uncorrelated with the
    /// spend authority.
    ///
    /// Pattern matches ovk/ivk/fvk derivation: one-way, deterministic,
    /// no information leak from the FMD root back to the spend key.
    /// An attacker who learns the FMD root cannot recover the spend
    /// scalar (preimage resistance of blake2b).
    #[cfg(feature = "fmd-experimental")]
    pub fn fmd_root_key(&self) -> crate::fmd::RootKey {
        crate::fmd::RootKey::from_seed(&self.scalar.to_bytes())
    }

    /// The matching public key — same value as the account's `auth_key`.
    pub fn public(&self) -> AuthKey {
        let p = (&self.scalar * RISTRETTO_BASEPOINT_TABLE).compress();
        AuthKey(p.to_bytes())
    }
}

/// Read-only key for *outgoing* transfers. 32-byte symmetric secret;
/// not used for ECDH (only the recipient holds the ECDH key).
pub struct OutgoingViewingKey(pub SecretMaterial);

/// Read-only key for *incoming* transfers — a Ristretto scalar usable
/// as the recipient half of ECDH against a sender's ephemeral pubkey.
pub struct IncomingViewingKey {
    pub(crate) scalar: Scalar,
}

impl IncomingViewingKey {
    /// Public form (`ivk * G`). Senders sealing an envelope to this
    /// account encrypt under this point.
    pub fn public(&self) -> AuthKey {
        let p = (&self.scalar * RISTRETTO_BASEPOINT_TABLE).compress();
        AuthKey(p.to_bytes())
    }

    /// Canonical 32-byte encoding (the underlying scalar bytes).
    /// Pair with [`Self::from_bytes`] for round-trips through wire
    /// formats (e.g. an audit handoff).
    pub fn to_bytes(&self) -> [u8; 32] {
        self.scalar.to_bytes()
    }

    /// Reconstruct from canonical 32-byte form. Returns `None` if the
    /// bytes don't decode to a canonical Ristretto scalar.
    pub fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        Scalar::from_canonical_bytes(*bytes)
            .into_option()
            .map(|scalar| Self { scalar })
    }

    /// Per-address compact FMD secret. Derives `dtk_d` from the
    /// holder's `ivk` and the public diversifier `d`, matching
    /// Penumbra's `payment_address` flow:
    ///
    /// `dtk_d = scalar_from_wide(blake2b_512(domain, [ivk_bytes,
    /// d.0]))`
    ///
    /// The result is the FMD detection scalar bound to one stealth
    /// address. Its public form is the address's `ck_d`, bundled into
    /// the 80-byte payment address. The holder uses `dtk_d` to scan
    /// flags for that specific address; revealing `dtk_d` to a remote
    /// scanner gives detection authority for that address only,
    /// without revealing `ivk` or other addresses' detection keys.
    #[cfg(all(feature = "fmd-experimental", feature = "stealth-experimental"))]
    pub fn compact_fmd_secret(
        &self,
        d: &crate::stealth::Diversifier,
    ) -> crate::fmd::CompactSecretKey {
        let wide = blake2b_512(
            b"cipher-clerk/fmd2/dtk-d/v1",
            &[&self.scalar.to_bytes(), &d.0],
        );
        let dtk = Scalar::from_bytes_mod_order_wide(&wide);
        crate::fmd::CompactSecretKey::from_scalar(dtk)
    }
}

impl OutgoingViewingKey {
    /// Canonical 32-byte encoding.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.0
    }

    /// Reconstruct from canonical 32 bytes.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(SecretMaterial(*bytes))
    }
}

/// Combined incoming + outgoing viewing key. Audit-grade.
pub struct FullViewingKey {
    pub ovk: OutgoingViewingKey,
    pub ivk: IncomingViewingKey,
}

impl FullViewingKey {
    /// Canonical 64-byte encoding: `ovk_bytes || ivk_bytes`. The
    /// shape an account holder hands to a regulator for audit
    /// purposes — sufficient to scan all incoming notes and (with
    /// outgoing-tagged envelopes, when added) outgoing notes, but
    /// NOT to sign anything.
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&self.ovk.to_bytes());
        out[32..].copy_from_slice(&self.ivk.to_bytes());
        out
    }

    /// Reconstruct from canonical 64-byte form. Returns `None` if the
    /// `ivk` half doesn't decode to a canonical scalar.
    pub fn from_bytes(bytes: &[u8; 64]) -> Option<Self> {
        let mut ovk_bytes = [0u8; 32];
        let mut ivk_bytes = [0u8; 32];
        ovk_bytes.copy_from_slice(&bytes[..32]);
        ivk_bytes.copy_from_slice(&bytes[32..]);
        Some(Self {
            ovk: OutgoingViewingKey::from_bytes(&ovk_bytes),
            ivk: IncomingViewingKey::from_bytes(&ivk_bytes)?,
        })
    }

    /// Scan a [`crate::voucher::ShieldedVoucher`] using this fvk's
    /// incoming half. Convenience for audit callers; equivalent to
    /// `voucher.scan(issuer, [&self.ivk], None)`.
    #[cfg(all(feature = "voucher", feature = "notes"))]
    pub fn scan_voucher(
        &self,
        voucher: &crate::voucher::ShieldedVoucher,
        issuer: &AuthKey,
    ) -> Result<crate::voucher::DecryptedShieldedVoucher, crate::voucher::VoucherError> {
        voucher.scan(issuer, [&self.ivk], None)
    }
}

/// An ephemeral payload accompanying a transfer that carries its
/// per-amount openings, encrypted to a recipient viewing pubkey.
///
/// Wire shape: payload `(value: u64-le || blinding: 32 bytes) = 40 bytes`
/// XOR'd with a blake2b-derived keystream, then a blake2b MAC. ECDH
/// over Ristretto produces the shared secret. The whole construction
/// is *demo-grade* — see the module docs.
#[derive(Clone)]
pub struct EncryptedEnvelope {
    pub ephemeral_pub: AuthKey,
    /// `payload XOR keystream || mac` — 40 + 32 = 72 bytes for the
    /// canonical (u64 value + Blinding) opening.
    pub ciphertext: Vec<u8>,
}

const PAYLOAD_LEN: usize = 8 + 32;
/// AEAD overhead for ChaCha20-Poly1305 (16-byte authentication tag).
const AEAD_TAG_LEN: usize = 16;

impl EncryptedEnvelope {
    /// Seal an opening (`value`, `blinding`) under a recipient ivk
    /// pubkey. Picks a fresh ephemeral key.
    #[cfg(feature = "signing")]
    pub fn seal(value: u64, blinding: &Blinding, recipient_ivk_pk: &AuthKey) -> Option<Self> {
        use rand_core::RngCore;
        let recipient_point = CompressedRistretto::from_slice(&recipient_ivk_pk.0)
            .ok()?
            .decompress()?;
        let mut buf = [0u8; 64];
        rand_core::OsRng.fill_bytes(&mut buf);
        let e_sk = Scalar::from_bytes_mod_order_wide(&buf);
        let e_pk = (&e_sk * RISTRETTO_BASEPOINT_TABLE).compress().to_bytes();
        let shared = (e_sk * recipient_point).compress().to_bytes();

        let mut payload = [0u8; PAYLOAD_LEN];
        payload[..8].copy_from_slice(&value.to_le_bytes());
        payload[8..].copy_from_slice(&blinding.0);

        let ciphertext = aead_seal(&shared, &e_pk, &payload)?;
        Some(Self {
            ephemeral_pub: AuthKey(e_pk),
            ciphertext,
        })
    }

    /// Open with the matching viewing secret, recovering
    /// `(value, blinding)`. Returns `None` on tag-verification failure
    /// or any decoding error.
    pub fn open(&self, ivk: &IncomingViewingKey) -> Option<(u64, Blinding)> {
        if self.ciphertext.len() != PAYLOAD_LEN + AEAD_TAG_LEN {
            return None;
        }
        let e_pk_point = CompressedRistretto::from_slice(&self.ephemeral_pub.0)
            .ok()?
            .decompress()?;
        let shared = (ivk.scalar * e_pk_point).compress().to_bytes();

        let plaintext_buf = aead_open(&shared, &self.ephemeral_pub.0, &self.ciphertext)?;
        if plaintext_buf.len() != PAYLOAD_LEN {
            return None;
        }
        let mut value_bytes = [0u8; 8];
        value_bytes.copy_from_slice(&plaintext_buf[..8]);
        let value = u64::from_le_bytes(value_bytes);
        let mut blinding_bytes = [0u8; 32];
        blinding_bytes.copy_from_slice(&plaintext_buf[8..]);
        Blinding::from_bytes(blinding_bytes).map(|b| (value, b))
    }
}

/// Derive the 32-byte ChaCha20-Poly1305 key from the ECDH-shared
/// secret + the ephemeral pubkey, domain-separated.
fn derive_aead_key(shared: &[u8; 32], e_pk: &[u8; 32]) -> [u8; 32] {
    blake2b_256(ENVELOPE_DOMAIN, &[shared, e_pk])
}

/// Derive the 12-byte nonce from the ephemeral pubkey alone — the
/// ephemeral_pub is unique per envelope (fresh ECDH ephemeral) so the
/// nonce is unique for the matching key.
fn derive_aead_nonce(e_pk: &[u8; 32]) -> [u8; 12] {
    let h = blake2b_256(ENVELOPE_DOMAIN, &[b"nonce", e_pk]);
    let mut n = [0u8; 12];
    n.copy_from_slice(&h[..12]);
    n
}

#[cfg(feature = "signing")]
fn aead_seal(shared: &[u8; 32], e_pk: &[u8; 32], plaintext: &[u8]) -> Option<Vec<u8>> {
    let key = derive_aead_key(shared, e_pk);
    let nonce = derive_aead_nonce(e_pk);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    cipher.encrypt(Nonce::from_slice(&nonce), plaintext).ok()
}

fn aead_open(shared: &[u8; 32], e_pk: &[u8; 32], ciphertext: &[u8]) -> Option<Vec<u8>> {
    let key = derive_aead_key(shared, e_pk);
    let nonce = derive_aead_nonce(e_pk);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    cipher.decrypt(Nonce::from_slice(&nonce), ciphertext).ok()
}

/// An encrypted shielded note — the wider sibling of [`EncryptedEnvelope`].
/// Encrypts the full `Note` body (asset_tag + value + owner + blinding +
/// rho = 108 bytes) using the same ECDH + blake2b counter-mode + MAC
/// construction. Shipped inside a `ShieldedVoucher` for cross-clerk
/// L2 transfers.
#[derive(Clone)]
pub struct EncryptedNoteEnvelope {
    pub ephemeral_pub: AuthKey,
    pub ciphertext: Vec<u8>,
}

const NOTE_PAYLOAD_LEN: usize = 4 + 8 + 32 + 32 + 32 + 32; // + transfer_blinding
// (NOTE_MAC_LEN removed — AEAD_TAG_LEN is the unified overhead.)

impl EncryptedNoteEnvelope {
    /// Seal a Note's contents PLUS the cross-clerk transfer's blinding
    /// (which the receiver needs to open the kernel-transfer
    /// `amount_commit`) under a recipient ivk pubkey.
    #[cfg(feature = "signing")]
    pub fn seal_note(
        asset_tag: u32,
        value: u64,
        owner: &AuthKey,
        note_blinding: &Blinding,
        rho: &[u8; 32],
        transfer_blinding: &Blinding,
        recipient_ivk_pk: &AuthKey,
    ) -> Option<Self> {
        use rand_core::RngCore;
        let recipient_point = CompressedRistretto::from_slice(&recipient_ivk_pk.0)
            .ok()?
            .decompress()?;
        let mut buf = [0u8; 64];
        rand_core::OsRng.fill_bytes(&mut buf);
        let e_sk = Scalar::from_bytes_mod_order_wide(&buf);
        let e_pk = (&e_sk * RISTRETTO_BASEPOINT_TABLE).compress().to_bytes();
        let shared = (e_sk * recipient_point).compress().to_bytes();

        let mut payload = [0u8; NOTE_PAYLOAD_LEN];
        let mut p = 0;
        payload[p..p + 4].copy_from_slice(&asset_tag.to_le_bytes());
        p += 4;
        payload[p..p + 8].copy_from_slice(&value.to_le_bytes());
        p += 8;
        payload[p..p + 32].copy_from_slice(&owner.0);
        p += 32;
        payload[p..p + 32].copy_from_slice(&note_blinding.0);
        p += 32;
        payload[p..p + 32].copy_from_slice(rho);
        p += 32;
        payload[p..p + 32].copy_from_slice(&transfer_blinding.0);
        let _ = p;

        let ciphertext = aead_seal(&shared, &e_pk, &payload)?;
        Some(Self {
            ephemeral_pub: AuthKey(e_pk),
            ciphertext,
        })
    }

    /// Seal a note to a stealth [`crate::stealth::Address`].
    ///
    /// Identical wire format to [`Self::seal_note`] — the difference
    /// is sender-side: the ephemeral keypair lives on the address's
    /// diversified basepoint `B_d` instead of the standard Ristretto
    /// generator. The recipient's [`Self::open_note`] is unchanged
    /// because ECDH is `ivk * epk` regardless of which basepoint
    /// `epk` lies on (the math collapses to `r * pk_d` either way).
    ///
    /// The note's `owner` is set automatically to `address.pk_d` —
    /// enforcing the convention that lets a recipient look up which
    /// of their addresses received the note by matching `owner`
    /// against their pre-derived `(index → pk_d)` table.
    ///
    /// EXPERIMENTAL — gated behind both `viewing-keys` and
    /// `stealth-experimental`.
    #[cfg(all(feature = "signing", feature = "stealth-experimental"))]
    pub fn seal_note_to_address(
        asset_tag: u32,
        value: u64,
        note_blinding: &Blinding,
        rho: &[u8; 32],
        transfer_blinding: &Blinding,
        address: &crate::stealth::Address,
    ) -> Option<Self> {
        let owner = &address.pk_d;
        use rand_core::RngCore;
        let mut buf = [0u8; 64];
        rand_core::OsRng.fill_bytes(&mut buf);
        let e_sk = Scalar::from_bytes_mod_order_wide(&buf);
        let b_d = address.basepoint();
        let pk_d_point = CompressedRistretto::from_slice(&address.pk_d.0)
            .ok()?
            .decompress()?;
        // Ephemeral on diversified basepoint, NOT standard generator.
        let e_pk = (e_sk * b_d).compress().to_bytes();
        // Shared on the recipient's pk_d.
        let shared = (e_sk * pk_d_point).compress().to_bytes();

        let mut payload = [0u8; NOTE_PAYLOAD_LEN];
        let mut p = 0;
        payload[p..p + 4].copy_from_slice(&asset_tag.to_le_bytes());
        p += 4;
        payload[p..p + 8].copy_from_slice(&value.to_le_bytes());
        p += 8;
        payload[p..p + 32].copy_from_slice(&owner.0);
        p += 32;
        payload[p..p + 32].copy_from_slice(&note_blinding.0);
        p += 32;
        payload[p..p + 32].copy_from_slice(rho);
        p += 32;
        payload[p..p + 32].copy_from_slice(&transfer_blinding.0);
        let _ = p;

        let ciphertext = aead_seal(&shared, &e_pk, &payload)?;
        Some(Self {
            ephemeral_pub: AuthKey(e_pk),
            ciphertext,
        })
    }

    /// Open with the matching viewing secret. Returns the unpacked
    /// note fields plus the transfer blinding, or `None` on
    /// tag-verification / decoding failure.
    pub fn open_note(
        &self,
        ivk: &IncomingViewingKey,
    ) -> Option<(u32, u64, AuthKey, Blinding, [u8; 32], Blinding)> {
        if self.ciphertext.len() != NOTE_PAYLOAD_LEN + AEAD_TAG_LEN {
            return None;
        }
        let e_pk_point = CompressedRistretto::from_slice(&self.ephemeral_pub.0)
            .ok()?
            .decompress()?;
        let shared = (ivk.scalar * e_pk_point).compress().to_bytes();
        let plaintext = aead_open(&shared, &self.ephemeral_pub.0, &self.ciphertext)?;
        if plaintext.len() != NOTE_PAYLOAD_LEN {
            return None;
        }

        let mut p = 0;
        let mut at = [0u8; 4];
        at.copy_from_slice(&plaintext[p..p + 4]);
        p += 4;
        let asset_tag = u32::from_le_bytes(at);
        let mut vb = [0u8; 8];
        vb.copy_from_slice(&plaintext[p..p + 8]);
        p += 8;
        let value = u64::from_le_bytes(vb);
        let mut owner = [0u8; 32];
        owner.copy_from_slice(&plaintext[p..p + 32]);
        p += 32;
        let mut nb = [0u8; 32];
        nb.copy_from_slice(&plaintext[p..p + 32]);
        p += 32;
        let mut rho = [0u8; 32];
        rho.copy_from_slice(&plaintext[p..p + 32]);
        p += 32;
        let mut tb = [0u8; 32];
        tb.copy_from_slice(&plaintext[p..p + 32]);
        let note_blinding = Blinding::from_bytes(nb)?;
        let transfer_blinding = Blinding::from_bytes(tb)?;
        Some((
            asset_tag,
            value,
            AuthKey(owner),
            note_blinding,
            rho,
            transfer_blinding,
        ))
    }
}

#[cfg(all(test, feature = "signing"))]
mod tests {
    use super::*;

    #[test]
    fn spend_key_round_trips() {
        let sk = SpendKey::generate();
        let bytes = sk.scalar.to_bytes();
        let sk2 = SpendKey::from_bytes(bytes).unwrap();
        assert_eq!(sk.scalar, sk2.scalar);
        assert_eq!(sk.public().0, sk2.public().0);
    }

    #[test]
    fn ivk_ovk_derivations_are_deterministic_and_distinct() {
        let sk = SpendKey::generate();
        let ivk1 = sk.incoming_viewing_key();
        let ivk2 = sk.incoming_viewing_key();
        assert_eq!(ivk1.scalar, ivk2.scalar);
        let ovk1 = sk.outgoing_viewing_key();
        let ovk2 = sk.outgoing_viewing_key();
        assert_eq!(ovk1.0.0, ovk2.0.0);
        // ivk-derived bytes and ovk bytes are distinct.
        assert_ne!(ivk1.scalar.to_bytes(), ovk1.0.0);
    }

    #[test]
    fn envelope_round_trip() {
        let sk = SpendKey::generate();
        let ivk = sk.incoming_viewing_key();
        let ivk_pk = ivk.public();
        let blinding = Blinding::random(&mut rand_core::OsRng);
        let env = EncryptedEnvelope::seal(12345, &blinding, &ivk_pk).unwrap();
        let (value, blinding_back) = env.open(&ivk).unwrap();
        assert_eq!(value, 12345);
        assert_eq!(blinding_back.0, blinding.0);
    }

    #[test]
    fn envelope_rejects_other_recipient() {
        let sk1 = SpendKey::generate();
        let sk2 = SpendKey::generate();
        let blinding = Blinding::random(&mut rand_core::OsRng);
        let env =
            EncryptedEnvelope::seal(42, &blinding, &sk1.incoming_viewing_key().public()).unwrap();
        // sk2's ivk derives a different ECDH shared secret → MAC fails.
        assert!(env.open(&sk2.incoming_viewing_key()).is_none());
    }

    #[test]
    fn envelope_tampering_invalidates_mac() {
        let sk = SpendKey::generate();
        let ivk = sk.incoming_viewing_key();
        let blinding = Blinding::random(&mut rand_core::OsRng);
        let mut env = EncryptedEnvelope::seal(7, &blinding, &ivk.public()).unwrap();
        env.ciphertext[0] ^= 1;
        assert!(env.open(&ivk).is_none());
    }

    #[test]
    fn ivk_round_trips_through_bytes() {
        let sk = SpendKey::generate();
        let ivk = sk.incoming_viewing_key();
        let bytes = ivk.to_bytes();
        let recovered = IncomingViewingKey::from_bytes(&bytes).expect("canonical");
        // Same scalar → same public point.
        assert_eq!(recovered.public().0, ivk.public().0);
    }

    #[test]
    fn ivk_from_bytes_rejects_non_canonical() {
        // Largest u8 array → larger than the curve order → not canonical.
        let bad = [0xffu8; 32];
        assert!(IncomingViewingKey::from_bytes(&bad).is_none());
    }

    #[test]
    fn ovk_round_trips_through_bytes() {
        let sk = SpendKey::generate();
        let ovk = sk.outgoing_viewing_key();
        let bytes = ovk.to_bytes();
        let recovered = OutgoingViewingKey::from_bytes(&bytes);
        assert_eq!(recovered.to_bytes(), bytes);
    }

    #[test]
    fn fvk_round_trips_through_64_bytes() {
        let sk = SpendKey::generate();
        let fvk = sk.full_viewing_key();
        let bytes = fvk.to_bytes();
        assert_eq!(bytes.len(), 64);
        let recovered = FullViewingKey::from_bytes(&bytes).expect("canonical");
        // Re-serialized bytes are stable.
        assert_eq!(recovered.to_bytes(), bytes);
        // The recovered ivk produces the same pubkey.
        assert_eq!(recovered.ivk.public().0, fvk.ivk.public().0);
    }

    #[test]
    fn fvk_from_bytes_rejects_non_canonical_ivk_half() {
        let mut bytes = [0u8; 64];
        // Canonical OVK half (any 32 bytes), non-canonical IVK half.
        bytes[32..].copy_from_slice(&[0xffu8; 32]);
        assert!(FullViewingKey::from_bytes(&bytes).is_none());
    }

    #[cfg(feature = "stealth-experimental")]
    #[test]
    fn seal_note_to_address_round_trips_via_open_note() {
        // End-to-end: sender derives a stealth Address for the holder,
        // seals a note to it via the diversified basepoint, then the
        // holder opens it with their plain ivk. Decryption is
        // diversifier-INDEPENDENT.
        use crate::stealth::{Address, DiversifierKey};
        let sk = SpendKey::generate();
        let ivk = sk.incoming_viewing_key();
        let dk = DiversifierKey::derive_from_ivk(&ivk);
        let addr = Address::new(&ivk, &dk, 7);

        let note_blinding = Blinding::random(&mut rand_core::OsRng);
        let transfer_blinding = Blinding::random(&mut rand_core::OsRng);
        let rho = [0x11u8; 32];
        let asset_tag = 840u32;
        let value = 250u64;

        let env = EncryptedNoteEnvelope::seal_note_to_address(
            asset_tag,
            value,
            &note_blinding,
            rho.as_ref().try_into().unwrap(),
            &transfer_blinding,
            &addr,
        )
        .expect("seal");

        // Recipient decrypts with plain ivk — no diversifier needed.
        let opened = env.open_note(&ivk).expect("open");
        let (rx_asset, rx_value, rx_owner, rx_note_blinding, rx_rho, rx_transfer_blinding) = opened;
        assert_eq!(rx_asset, asset_tag);
        assert_eq!(rx_value, value);
        assert_eq!(rx_owner, addr.pk_d);
        assert_eq!(rx_note_blinding.0, note_blinding.0);
        assert_eq!(rx_rho, rho);
        assert_eq!(rx_transfer_blinding.0, transfer_blinding.0);
    }

    #[cfg(feature = "stealth-experimental")]
    #[test]
    fn seal_to_one_address_doesnt_open_with_other_holder() {
        // Holder A's address; sender seals; Holder B (different ivk)
        // tries to open — must fail.
        use crate::stealth::{Address, DiversifierKey};
        let sk_a = SpendKey::generate();
        let sk_b = SpendKey::generate();
        let ivk_a = sk_a.incoming_viewing_key();
        let ivk_b = sk_b.incoming_viewing_key();
        let dk_a = DiversifierKey::derive_from_ivk(&ivk_a);
        let addr_a = Address::new(&ivk_a, &dk_a, 0);

        let env = EncryptedNoteEnvelope::seal_note_to_address(
            1,
            10,
            &Blinding::random(&mut rand_core::OsRng),
            &[0u8; 32],
            &Blinding::random(&mut rand_core::OsRng),
            &addr_a,
        )
        .expect("seal");

        // Holder A opens fine.
        assert!(env.open_note(&ivk_a).is_some());
        // Holder B can't.
        assert!(env.open_note(&ivk_b).is_none());
    }

    #[cfg(feature = "fmd-experimental")]
    #[test]
    fn fmd_root_key_derived_from_spend_works_end_to_end() {
        use crate::fmd::Precision;
        let sk = SpendKey::generate();
        let root = sk.fmd_root_key();
        let ck = root.clue_key();
        let prec = Precision::new(8).unwrap();
        let dk = root.detection_key(prec);
        let flag = ck.flag(prec, &mut rand_core::OsRng);
        assert!(dk.test(&flag), "derived FMD root must round-trip");

        // Re-deriving from the same SpendKey produces the same root
        // (same scalars → same clue key → same flag tests succeed).
        let root2 = sk.fmd_root_key();
        let dk2 = root2.detection_key(prec);
        assert!(dk2.test(&flag), "derivation must be deterministic");
    }

    #[cfg(feature = "fmd-experimental")]
    #[test]
    fn fmd_root_key_diverges_per_account() {
        use crate::fmd::Precision;
        // Two SpendKeys yield two unrelated FMD roots — the FP rate
        // between them should be the standard 2^-γ.
        let sk_a = SpendKey::generate();
        let sk_b = SpendKey::generate();
        let prec = Precision::new(8).unwrap();
        let dk_b = sk_b.fmd_root_key().detection_key(prec);
        let flag_a = sk_a
            .fmd_root_key()
            .clue_key()
            .flag(prec, &mut rand_core::OsRng);
        // sk_b's detection key tests sk_a's flag — should mostly
        // reject. Single-trial test is flaky at 0.4%; just confirm
        // it doesn't deterministically pass.
        let mut accepts = 0;
        for _ in 0..50 {
            let f = sk_a
                .fmd_root_key()
                .clue_key()
                .flag(prec, &mut rand_core::OsRng);
            if dk_b.test(&f) {
                accepts += 1;
            }
        }
        let _ = flag_a;
        // Expected ~0.2 accepts; allow up to 5.
        assert!(
            accepts <= 5,
            "{accepts}/50 cross-account flags wrongly accepted"
        );
    }

    #[cfg(all(feature = "voucher", feature = "notes"))]
    #[test]
    fn fvk_scan_voucher_finds_recipient() {
        use crate::crypto::{Amount, Keypair};
        use crate::notes::Note;
        use crate::proof::Proof;
        use crate::voucher::ShieldedVoucher;

        let issuer = Keypair::generate();
        let target_sk = SpendKey::generate();
        let fvk = target_sk.full_viewing_key();

        // Build a voucher sealed to target_sk's ivk.
        let owner_kp = Keypair::generate();
        let note_blinding = Blinding::random(&mut rand_core::OsRng);
        let transfer_blinding = Blinding::random(&mut rand_core::OsRng);
        use rand_core::RngCore;
        let mut rho = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut rho);
        let note = Note {
            asset_tag: 840,
            value: 777,
            owner: owner_kp.public,
            blinding: note_blinding,
            rho,
        };
        let note_commit = note.commitment().expect("canonical");
        let envelope = EncryptedNoteEnvelope::seal_note(
            note.asset_tag,
            note.value,
            &note.owner,
            &note.blinding,
            &note.rho,
            &transfer_blinding,
            &fvk.ivk.public(),
        )
        .unwrap();
        let amount_commit = Amount::commit(note.value, &transfer_blinding);
        let voucher = ShieldedVoucher::sign(
            amount_commit,
            note_commit,
            envelope,
            [1u8; 32],
            [2u8; 32],
            Proof::default(),
            &issuer.secret,
        );

        // Audit-grade scan via fvk.
        let decrypted = fvk
            .scan_voucher(&voucher, &issuer.public)
            .expect("fvk should decrypt");
        assert_eq!(decrypted.note.value, 777);

        // Round-trip the fvk through bytes — same scan result.
        let bytes = fvk.to_bytes();
        let recovered = FullViewingKey::from_bytes(&bytes).unwrap();
        let decrypted2 = recovered
            .scan_voucher(&voucher, &issuer.public)
            .expect("recovered fvk also decrypts");
        assert_eq!(decrypted2.note.value, 777);
    }
}
