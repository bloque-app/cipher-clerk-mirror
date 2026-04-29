//! Per-account viewing keys for selective disclosure.
//!
//! **Roadmap module — types and signatures are visible; bodies land in v0.2.**
//!
//! A *viewing key* is a "read-only password": it lets the holder decrypt
//! information about an account's transfers and balances without
//! granting any spending authority. Same idea as Zcash's `ivk`/`ovk`/`fvk`,
//! adapted to the cipher-clerk account model.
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

use crate::crypto::{AuthKey, Blinding};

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
pub struct SpendKey(pub SecretMaterial);

impl SpendKey {
    /// Derive the outgoing viewing key. Hand to a wallet that scans
    /// outgoing payments (e.g. transaction-history viewers).
    pub fn outgoing_viewing_key(&self) -> OutgoingViewingKey {
        todo!("v0.2: ovk = blake2b(SpendKey || \"ovk\")")
    }

    /// Derive the incoming viewing key. Hand to a service that needs
    /// to detect incoming payments (e.g. notification daemons).
    pub fn incoming_viewing_key(&self) -> IncomingViewingKey {
        todo!("v0.2: ivk = blake2b(SpendKey || \"ivk\")")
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
        todo!("v0.2: derive Ristretto pubkey from spend secret")
    }
}

/// Read-only key for *outgoing* transfers from this account.
///
/// Knows enough to identify and decrypt transfers this account
/// authored. Cannot detect incoming payments.
pub struct OutgoingViewingKey(pub SecretMaterial);

/// Read-only key for *incoming* transfers to this account.
///
/// Knows enough to detect that a transfer credits this account and
/// to decrypt the amount. Cannot see outgoing payments and cannot sign.
pub struct IncomingViewingKey(pub SecretMaterial);

/// Combined incoming + outgoing viewing key. Audit-grade.
///
/// Hand this to a regulator (or a wallet operator who manages multiple
/// accounts) to grant read-access across all activity.
pub struct FullViewingKey {
    pub ovk: OutgoingViewingKey,
    pub ivk: IncomingViewingKey,
}

/// An ephemeral payload accompanying a transfer that carries its
/// per-amount openings, encrypted to a recipient viewing pubkey.
///
/// Wire shape: `XChaCha20-Poly1305` over `(value || blinding)` with the
/// key derived via ECDH between a fresh ephemeral keypair and the
/// recipient's viewing pubkey. The clerk decrypts on receipt and never
/// persists the plaintext.
#[derive(Clone)]
pub struct EncryptedEnvelope {
    pub ephemeral_pub: AuthKey,
    pub ciphertext: alloc::vec::Vec<u8>,
}

impl EncryptedEnvelope {
    /// Seal an opening (`value`, `blinding`) under a recipient viewing
    /// pubkey. Picks a fresh ephemeral key.
    pub fn seal(_value: u64, _blinding: &Blinding, _recipient: &AuthKey) -> Self {
        todo!("v0.2: ECDH + XChaCha20-Poly1305 seal")
    }

    /// Open with the matching viewing secret, recovering
    /// `(value, blinding)`. Returns `None` on tag-verification failure.
    pub fn open(&self, _ivk: &IncomingViewingKey) -> Option<(u64, Blinding)> {
        todo!("v0.2: ECDH + XChaCha20-Poly1305 open")
    }
}
