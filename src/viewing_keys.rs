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
//! - `EncryptedEnvelope::seal()` / `open()` using ECDH + a blake2b
//!   keystream + blake2b MAC over Ristretto255. **Demo-grade
//!   AEAD-like** — fine for showcase / property tests, but a v0.2
//!   release should swap in a vetted AEAD (XChaCha20-Poly1305 or
//!   ChaCha20-Poly1305) before any production use.
//!
//! Stable on the wire and forward-compatible: a future swap of the
//! sealing primitive bumps the domain-separation tag; old envelopes
//! become unreadable, new ones use the upgraded primitive.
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

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::scalar::Scalar;

use crate::crypto::{blake2b_256, blake2b_512, AuthKey, Blinding};

/// Domain-separation tag for the sealed-envelope sub-protocol.
const ENVELOPE_DOMAIN: &[u8] = b"cipher-clerk/envelope/v1";
/// Domain-separation tag for ovk derivation.
const OVK_DOMAIN: &[u8] = b"cipher-clerk/ovk/v1";
/// Domain-separation tag for ivk derivation.
const IVK_DOMAIN: &[u8] = b"cipher-clerk/ivk/v1";
/// Domain-separation tag for the envelope MAC.
const MAC_DOMAIN: &[u8] = b"cipher-clerk/envelope-mac/v1";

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
        Self { scalar: Scalar::from_bytes_mod_order_wide(&buf) }
    }

    /// Build from canonical 32 bytes; returns `None` if non-canonical.
    pub fn from_bytes(b: [u8; 32]) -> Option<Self> {
        Scalar::from_canonical_bytes(b).into_option().map(|scalar| Self { scalar })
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
        IncomingViewingKey { scalar: Scalar::from_bytes_mod_order_wide(&bytes) }
    }

    /// Derive the full (incoming + outgoing) viewing key. Audit-grade.
    pub fn full_viewing_key(&self) -> FullViewingKey {
        FullViewingKey {
            ovk: self.outgoing_viewing_key(),
            ivk: self.incoming_viewing_key(),
        }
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
}

/// Combined incoming + outgoing viewing key. Audit-grade.
pub struct FullViewingKey {
    pub ovk: OutgoingViewingKey,
    pub ivk: IncomingViewingKey,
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
const MAC_LEN: usize = 32;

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

        let mut ciphertext = Self::keystream_xor(&shared, &e_pk, &payload);
        let mac = Self::mac(&shared, &e_pk, &ciphertext);
        ciphertext.extend_from_slice(&mac);

        Some(Self { ephemeral_pub: AuthKey(e_pk), ciphertext })
    }

    /// Open with the matching viewing secret, recovering
    /// `(value, blinding)`. Returns `None` on tag-verification failure
    /// or any decoding error.
    pub fn open(&self, ivk: &IncomingViewingKey) -> Option<(u64, Blinding)> {
        if self.ciphertext.len() != PAYLOAD_LEN + MAC_LEN {
            return None;
        }
        let e_pk_point = CompressedRistretto::from_slice(&self.ephemeral_pub.0)
            .ok()?
            .decompress()?;
        let shared = (ivk.scalar * e_pk_point).compress().to_bytes();

        let (ct, tag) = self.ciphertext.split_at(PAYLOAD_LEN);
        let mac = Self::mac(&shared, &self.ephemeral_pub.0, ct);
        // Tag comparison: OR-fold across both arrays is constant-time
        // for fixed-len inputs. The early-return on length mismatch
        // above leaks length only — payload size is fixed at
        // PAYLOAD_LEN + MAC_LEN, so an attacker observing length-
        // dependent timing learns nothing. blake2b itself is *not*
        // constant-time across platforms, which is acceptable for
        // demo-grade AEAD but a real deployment should swap in a
        // vetted AEAD (XChaCha20-Poly1305).
        // — and the inputs aren't secret-by-themselves at this point.
        let mut ok: u8 = 0;
        for (a, b) in mac.iter().zip(tag.iter()) {
            ok |= a ^ b;
        }
        if ok != 0 {
            return None;
        }
        let plaintext_buf = Self::keystream_xor(&shared, &self.ephemeral_pub.0, ct);
        let mut value_bytes = [0u8; 8];
        value_bytes.copy_from_slice(&plaintext_buf[..8]);
        let value = u64::from_le_bytes(value_bytes);
        let mut blinding_bytes = [0u8; 32];
        blinding_bytes.copy_from_slice(&plaintext_buf[8..]);
        Blinding::from_bytes(blinding_bytes).map(|b| (value, b))
    }

    fn keystream_xor(shared: &[u8; 32], e_pk: &[u8; 32], data: &[u8]) -> Vec<u8> {
        keystream_xor_unbounded(shared, e_pk, data)
    }

    fn mac(shared: &[u8; 32], e_pk: &[u8; 32], ciphertext: &[u8]) -> [u8; 32] {
        blake2b_256(MAC_DOMAIN, &[shared, e_pk, ciphertext])
    }
}

/// Counter-mode keystream over arbitrary length: each 64-byte block is
/// `blake2b_512(domain, shared, e_pk, counter_le)`. XOR'd against the
/// plaintext.
fn keystream_xor_unbounded(shared: &[u8; 32], e_pk: &[u8; 32], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut counter: u64 = 0;
    while out.len() < data.len() {
        let counter_bytes = counter.to_le_bytes();
        let block = blake2b_512(ENVELOPE_DOMAIN, &[shared, e_pk, &counter_bytes]);
        for (i, b) in block.iter().enumerate() {
            let idx = out.len();
            if idx >= data.len() { break; }
            out.push(data[idx] ^ b);
            let _ = i;
        }
        counter += 1;
    }
    out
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
const NOTE_MAC_LEN: usize = 32;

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
        payload[p..p + 4].copy_from_slice(&asset_tag.to_le_bytes()); p += 4;
        payload[p..p + 8].copy_from_slice(&value.to_le_bytes()); p += 8;
        payload[p..p + 32].copy_from_slice(&owner.0); p += 32;
        payload[p..p + 32].copy_from_slice(&note_blinding.0); p += 32;
        payload[p..p + 32].copy_from_slice(rho); p += 32;
        payload[p..p + 32].copy_from_slice(&transfer_blinding.0); let _ = p;

        let mut ciphertext = keystream_xor_unbounded(&shared, &e_pk, &payload);
        let mac = blake2b_256(MAC_DOMAIN, &[&shared, &e_pk, &ciphertext]);
        ciphertext.extend_from_slice(&mac);

        Some(Self { ephemeral_pub: AuthKey(e_pk), ciphertext })
    }

    /// Open with the matching viewing secret. Returns the unpacked
    /// note fields plus the transfer blinding, or `None` on
    /// tag-verification / decoding failure.
    pub fn open_note(
        &self,
        ivk: &IncomingViewingKey,
    ) -> Option<(u32, u64, AuthKey, Blinding, [u8; 32], Blinding)> {
        if self.ciphertext.len() != NOTE_PAYLOAD_LEN + NOTE_MAC_LEN {
            return None;
        }
        let e_pk_point = CompressedRistretto::from_slice(&self.ephemeral_pub.0)
            .ok()?
            .decompress()?;
        let shared = (ivk.scalar * e_pk_point).compress().to_bytes();
        let (ct, tag) = self.ciphertext.split_at(NOTE_PAYLOAD_LEN);
        let mac = blake2b_256(MAC_DOMAIN, &[&shared, &self.ephemeral_pub.0, ct]);
        let mut ok: u8 = 0;
        for (a, b) in mac.iter().zip(tag.iter()) {
            ok |= a ^ b;
        }
        if ok != 0 {
            return None;
        }
        let plaintext = keystream_xor_unbounded(&shared, &self.ephemeral_pub.0, ct);

        let mut p = 0;
        let mut at = [0u8; 4];
        at.copy_from_slice(&plaintext[p..p + 4]); p += 4;
        let asset_tag = u32::from_le_bytes(at);
        let mut vb = [0u8; 8];
        vb.copy_from_slice(&plaintext[p..p + 8]); p += 8;
        let value = u64::from_le_bytes(vb);
        let mut owner = [0u8; 32];
        owner.copy_from_slice(&plaintext[p..p + 32]); p += 32;
        let mut nb = [0u8; 32];
        nb.copy_from_slice(&plaintext[p..p + 32]); p += 32;
        let mut rho = [0u8; 32];
        rho.copy_from_slice(&plaintext[p..p + 32]); p += 32;
        let mut tb = [0u8; 32];
        tb.copy_from_slice(&plaintext[p..p + 32]);
        let note_blinding = Blinding::from_bytes(nb)?;
        let transfer_blinding = Blinding::from_bytes(tb)?;
        Some((asset_tag, value, AuthKey(owner), note_blinding, rho, transfer_blinding))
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
        assert_eq!(ovk1.0 .0, ovk2.0 .0);
        // ivk-derived bytes and ovk bytes are distinct.
        assert_ne!(ivk1.scalar.to_bytes(), ovk1.0 .0);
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
}
