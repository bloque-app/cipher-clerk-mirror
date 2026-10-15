//! Cross-clerk vouchers — the wire format between independent clerks.
//!
//! **Not for value.** The statement names no recipient and no sequence,
//! so one debit can back vouchers to several peers and a clerk can fork
//! its history; every `verify_*` means only that the issuer signed.
//!
//! When a payer at clerk `C1` wants to pay a payee at clerk `C2`, the
//! two clerks don't share a ledger — they each have their own. A
//! **voucher** is the message C1 sends C2 saying "I locally debited my
//! user; here's the proof you can credit yours."
//!
//! ## What's in a voucher
//!
//! - The **amount commitment** (a Pedersen commitment to the value) so
//!   the chain and intermediaries see only an opaque blob.
//! - The **encrypted blinding**, sealed to C2's per-clerk viewing key.
//!   C2 decrypts to recover the integer value internally.
//! - **State roots before and after** at C1, anchoring the voucher to
//!   a specific point in C1's history.
//! - A **zk proof** that running cipher-clerk's `apply_batch` over C1's
//!   pre-state with appropriate witness data yields the post-state,
//!   and that the net commitment to the "outgoing-to-C2" pseudo-account
//!   increased by exactly the amount commitment. **Stubbed pending zkVM
//!   integration in v0.2** — produced by `zkpvm::prove(...)` once the
//!   prover is wired up.
//! - A **signature** by C1's clerk key over the voucher body.
//!
//! ## What works today
//!
//! - `Voucher::sign(...)` packages a voucher body and Schnorr-signs it
//!   with the issuing clerk's secret key.
//! - `Voucher::verify_signature(...)` checks the signature against the
//!   issuer's public key.
//! - `Voucher::signing_payload()` produces the canonical bytes the
//!   signature covers.
//!
//! What's still stubbed: the `proof` field is opaque bytes — no zkVM
//! prover/verifier integration yet. Until v0.2, treat the voucher
//! protocol as "two clerks who trust each other's signatures."
//!
//! ## Why this format is invariant across privacy levels
//!
//! The voucher carries no plaintext value, no participating-account
//! identifiers, and no graph data. It works identically whether C1 is
//! a regulated bank running L0 (clerk sees everything internally) or
//! a fully-shielded wallet running L3 (notes + FMD). What changes
//! between privacy levels is *what produces the proof inside C1*; the
//! wire shape stays put.
//!
//! See `docs/src/reference/privacy-flows.md` for the full cross-clerk sequence.

use alloc::vec::Vec;

use crate::crypto::{Amount, AuthKey, Signature, verify_signature};
use crate::viewing_keys::{EncryptedEnvelope, EncryptedNoteEnvelope};

pub mod proof;

/// A fully-formed cross-clerk voucher.
#[derive(Clone)]
pub struct Voucher {
    /// Pedersen commitment to the value being transferred.
    pub amount_commit: Amount,
    /// Blinding sealed under C2's per-clerk viewing pubkey.
    pub envelope: EncryptedEnvelope,
    /// C1's ledger root before this debit.
    pub state_root_before: [u8; 32],
    /// C1's ledger root after this debit.
    pub state_root_after: [u8; 32],
    /// Proof of the local debit transition at C1. The `mode` field
    /// distinguishes [`crate::proof::Mode::Signature`] (built-in
    /// baseline) from [`crate::proof::Mode::External`] (user-supplied
    /// privacy-preserving runtime). Wire-format v2.
    pub proof: crate::proof::Proof,
    /// C1's clerk-key signature over the voucher body.
    pub signature: Signature,
}

/// Domain-separation tag for voucher signatures. Bumped to `v2` when
/// the wire format added a `Mode` tag byte before the proof bytes;
/// `v1` files no longer round-trip through `from_bytes`.
pub const VOUCHER_DOMAIN: &[u8] = b"cipher-clerk/voucher/v2";

/// Domain-separation tag for the cross-clerk voucher redemption /
/// dedup key (see [`Voucher::redemption_key`]). The string deliberately
/// says `clerk-bridge` (not `cipher-clerk`) because this value is
/// consumed on the wire by the vos `clerk-bridge` actor's replay set and
/// is mirrored into the ledger inflow's `external_id`. It MUST NOT
/// change: the federation e2e and on-wire dedup depend on byte-stable
/// keys across versions.
pub const VOUCHER_REDEMPTION_DOMAIN: &[u8] = b"clerk-bridge/voucher-redemption/v1";

impl Voucher {
    /// Associated data a voucher's [`EncryptedEnvelope`] is sealed and
    /// opened with: [`VOUCHER_DOMAIN`] followed by the amount commitment
    /// the envelope opens. Binds the envelope to that commitment, so it
    /// cannot be lifted into a voucher for another amount.
    pub fn envelope_aad(amount_commit: &Amount) -> Vec<u8> {
        let mut aad = Vec::with_capacity(VOUCHER_DOMAIN.len() + 32);
        aad.extend_from_slice(VOUCHER_DOMAIN);
        aad.extend_from_slice(&amount_commit.0);
        aad
    }

    /// Build and sign a voucher with the issuing clerk's secret key.
    /// `proof` may be a stub today; the signature still covers the
    /// proof bytes so a real proof can be plugged in later without
    /// invalidating already-signed vouchers (the signature would be
    /// regenerated alongside the proof).
    #[cfg(feature = "signing")]
    pub fn sign(
        amount_commit: Amount,
        envelope: EncryptedEnvelope,
        state_root_before: [u8; 32],
        state_root_after: [u8; 32],
        proof: crate::proof::Proof,
        issuer_secret: &crate::crypto::SecretKey,
    ) -> Self {
        let mut v = Self {
            amount_commit,
            envelope,
            state_root_before,
            state_root_after,
            proof,
            signature: Signature::ZERO,
        };
        let payload = v.signing_payload();
        v.signature = issuer_secret.sign(&payload, &mut rand_core::OsRng);
        v
    }

    /// Verify the voucher's signature against the issuing clerk's
    /// public key. Returns `Ok(())` on success. Does *not* verify
    /// `self.proof` — that's the zkVM verifier's job.
    pub fn verify_signature(&self, issuer_clerk_key: &AuthKey) -> Result<(), VoucherError> {
        let payload = self.signing_payload();
        if verify_signature(issuer_clerk_key, &payload, &self.signature) {
            Ok(())
        } else {
            Err(VoucherError::BadSignature)
        }
    }

    /// Stronger verify: signature check PLUS state-root anchoring.
    /// `expected_root_before` is the root the receiver knows the
    /// sender was supposed to be at when issuing (e.g. observed via
    /// a previous voucher's `state_root_after`, or via an
    /// out-of-band attestation). If `Some`, mismatch fails the
    /// verification; passing `None` skips the anchor check.
    pub fn verify_against(
        &self,
        issuer_clerk_key: &AuthKey,
        expected_root_before: Option<[u8; 32]>,
    ) -> Result<(), VoucherError> {
        self.verify_signature(issuer_clerk_key)?;
        if let Some(expected) = expected_root_before
            && self.state_root_before != expected
        {
            return Err(VoucherError::StateRootMismatch);
        }
        Ok(())
    }

    /// Canonical bytes the issuing clerk signs over. Domain-separated
    /// by [`VOUCHER_DOMAIN`] so transfer signatures cannot be replayed
    /// as voucher signatures. Length-prefixes variable-length fields
    /// (envelope ciphertext, proof bytes) so the encoding is unique.
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            VOUCHER_DOMAIN.len()
                + 32
                + 32
                + 32
                + 32
                + 8
                + self.envelope.ciphertext.len()
                + 1
                + 8
                + self.proof.bytes.len(),
        );
        out.extend_from_slice(VOUCHER_DOMAIN);
        out.extend_from_slice(&self.amount_commit.0);
        out.extend_from_slice(&self.envelope.ephemeral_pub.0);
        out.extend_from_slice(&(self.envelope.ciphertext.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.envelope.ciphertext);
        out.extend_from_slice(&self.state_root_before);
        out.extend_from_slice(&self.state_root_after);
        // Wire v2 — Mode tag byte before the proof length.
        out.push(self.proof.mode.tag());
        out.extend_from_slice(&(self.proof.bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.proof.bytes);
        out
    }

    /// Canonical wire bytes: [signing_payload || signature]. Round-trips
    /// via [`Self::from_bytes`].
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.signing_payload();
        out.extend_from_slice(&self.signature.r);
        out.extend_from_slice(&self.signature.s);
        out
    }

    /// Parse a voucher from its canonical wire bytes. Returns `None`
    /// on any malformed input. Does NOT verify the signature — call
    /// [`Self::verify_signature`] separately.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut p = 0;
        if !read_match(bytes, &mut p, VOUCHER_DOMAIN) {
            return None;
        }
        let amount_bytes = read_array_32(bytes, &mut p)?;
        let ephemeral = read_array_32(bytes, &mut p)?;
        let ct_len = read_u64_as_usize(bytes, &mut p)?;
        let ct = read_vec(bytes, &mut p, ct_len)?;
        let root_before = read_array_32(bytes, &mut p)?;
        let root_after = read_array_32(bytes, &mut p)?;
        let mode = read_u8(bytes, &mut p).and_then(crate::proof::Mode::from_tag)?;
        let proof_len = read_u64_as_usize(bytes, &mut p)?;
        let proof_bytes = read_vec(bytes, &mut p, proof_len)?;
        let r = read_array_32(bytes, &mut p)?;
        let s = read_array_32(bytes, &mut p)?;
        if p != bytes.len() {
            return None;
        }
        Some(Self {
            amount_commit: Amount(amount_bytes),
            envelope: EncryptedEnvelope {
                ephemeral_pub: AuthKey(ephemeral),
                ciphertext: ct,
            },
            state_root_before: root_before,
            state_root_after: root_after,
            proof: crate::proof::Proof {
                mode,
                bytes: proof_bytes,
            },
            signature: Signature { r, s },
        })
    }

    /// Stable 32-byte redemption / dedup key for this voucher.
    ///
    /// Derived as `blake2b_256(VOUCHER_REDEMPTION_DOMAIN, [amount_commit,
    /// state_root_before, state_root_after])`. A redeeming clerk uses it
    /// both as its replay-set entry AND as the value an inflow `Transfer`
    /// must carry in its `external_id` to be accepted as the credit leg
    /// of this voucher (see [`Self::validate_inflow`]).
    ///
    /// It binds only the voucher *triple*, not the proof or signature, so
    /// it is stable across the issuer re-signing or re-sealing the
    /// envelope: two vouchers carrying the same amount commitment and the
    /// same before/after roots are the same redemption. The value is
    /// on-wire load-bearing — do not change the domain or the field order.
    pub fn redemption_key(&self) -> [u8; 32] {
        crate::crypto::blake2b_256(
            VOUCHER_REDEMPTION_DOMAIN,
            &[
                &self.amount_commit.0,
                &self.state_root_before,
                &self.state_root_after,
            ],
        )
    }

    /// Enforce the voucher-link shape on a candidate inflow `Transfer`
    /// (the local credit leg a redeeming clerk hands to its ledger).
    ///
    /// The kernel's zero-sum check would catch a multi-entry inflow that
    /// nets out, but a redeeming bridge could let a malicious operator
    /// slip phantom entries past if it only validated the first one.
    /// Tighter rule = less attack surface; a legitimate cross-bank inflow
    /// is always this 1-debit-1-credit shape (the voucher carries exactly
    /// one `Amount`).
    ///
    /// Checks, in order:
    /// 1. `inflow.external_id == Some(ExternalId(self.redemption_key()))`,
    /// 2. exactly 2 entries,
    /// 3. exactly 1 debit + 1 credit,
    /// 4. both the debit and the credit amount equal `self.amount_commit`.
    pub fn validate_inflow(&self, inflow: &crate::types::Transfer) -> Result<(), InflowError> {
        let expected_eid = crate::ids::ExternalId(self.redemption_key());
        if inflow.external_id != Some(expected_eid) {
            return Err(InflowError::ExternalIdMismatch);
        }
        if inflow.entries.len() != 2 {
            return Err(InflowError::EntryCount);
        }
        let (debits, credits): (Vec<_>, Vec<_>) = inflow
            .entries
            .iter()
            .partition(|e| matches!(e.direction, crate::types::Direction::Debit));
        if debits.len() != 1 || credits.len() != 1 {
            return Err(InflowError::Shape);
        }
        if debits[0].amount != self.amount_commit || credits[0].amount != self.amount_commit {
            return Err(InflowError::AmountMismatch);
        }
        Ok(())
    }

    /// The proof [`Public`](crate::proof::Public) this voucher attests to
    /// — i.e. the public inputs an External-mode proof was produced over
    /// and must verify against.
    ///
    /// `issuer` is the **verifying** clerk's pubkey: the field the voucher
    /// signature covers and the producer proved over. The voucher body
    /// itself does not carry the issuer (the receiver already knows which
    /// peer it's checking against), so the caller supplies it — pass the
    /// peer clerk pubkey you resolved the voucher to. The remaining three
    /// fields are copied verbatim from the voucher body.
    ///
    /// The field set and order are exactly what a proving guest binds, so
    /// `proof::public_bytes(&voucher.proof_public(issuer))` reproduces the
    /// `public` half of the zk io-hash byte-for-byte.
    pub fn proof_public(&self, issuer: &AuthKey) -> proof::Public {
        proof::Public {
            issuer: *issuer,
            amount_commit: self.amount_commit,
            state_root_before: self.state_root_before,
            state_root_after: self.state_root_after,
        }
    }

    /// Consumer-facing acceptance check: "is this voucher acceptable from
    /// this issuer?" Bundles the signature check with an optional
    /// state-root anchor — the two pieces an ingress front-end always
    /// needs before it acts on a voucher. This is the named entry point
    /// for consumers; it is exactly [`Self::verify_against`] and carries
    /// no extra logic of its own. Pass `None` for `expected_root_before`
    /// when the receiver has no anchor (then it reduces to
    /// [`Self::verify_signature`]); pass `Some(root)` to additionally pin
    /// the issuer to a known pre-state.
    ///
    /// The proof dispatch (external zk verification) and any replay/dedup
    /// bookkeeping are deliberately NOT part of this method — they are
    /// integration-layer concerns (prover wiring and per-consumer state),
    /// not properties of the voucher itself.
    pub fn verify(
        &self,
        issuer_clerk_key: &AuthKey,
        expected_root_before: Option<[u8; 32]>,
    ) -> Result<(), VoucherError> {
        self.verify_against(issuer_clerk_key, expected_root_before)
    }
}

// ----- bounded byte-stream readers -----
//
// Length fields are wire-format `u64` but we only have `usize` storage.
// On 32-bit targets a naive `as usize` truncates a 64-bit length past
// the bound check; `usize::try_from` rejects overflow cleanly.
// `checked_add` prevents pointer arithmetic from wrapping.

fn read_u8(bytes: &[u8], p: &mut usize) -> Option<u8> {
    let end = p.checked_add(1)?;
    if end > bytes.len() {
        return None;
    }
    let b = bytes[*p];
    *p = end;
    Some(b)
}

fn read_array_32(bytes: &[u8], p: &mut usize) -> Option<[u8; 32]> {
    let end = p.checked_add(32)?;
    if end > bytes.len() {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes[*p..end]);
    *p = end;
    Some(out)
}

fn read_u64_as_usize(bytes: &[u8], p: &mut usize) -> Option<usize> {
    let end = p.checked_add(8)?;
    if end > bytes.len() {
        return None;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&bytes[*p..end]);
    *p = end;
    usize::try_from(u64::from_le_bytes(buf)).ok()
}

fn read_vec(bytes: &[u8], p: &mut usize, len: usize) -> Option<alloc::vec::Vec<u8>> {
    let end = p.checked_add(len)?;
    if end > bytes.len() {
        return None;
    }
    let v = bytes[*p..end].to_vec();
    *p = end;
    Some(v)
}

fn read_match(bytes: &[u8], p: &mut usize, expected: &[u8]) -> bool {
    let end = match p.checked_add(expected.len()) {
        Some(e) => e,
        None => return false,
    };
    if end > bytes.len() || &bytes[*p..end] != expected {
        return false;
    }
    *p = end;
    true
}

#[derive(Debug, PartialEq, Eq)]
pub enum VoucherError {
    BadSignature,
    PublicInputMismatch,
    MalformedProof,
    StateRootMismatch,
}

/// Why an inflow `Transfer` failed [`Voucher::validate_inflow`]. The
/// consumer (a redeeming bridge) collapses all variants to a single wire
/// status; the distinct variants exist for tests and diagnostics.
#[derive(Debug, PartialEq, Eq)]
pub enum InflowError {
    /// `external_id` is absent or != the voucher's `redemption_key()`.
    ExternalIdMismatch,
    /// The inflow does not have exactly 2 entries.
    EntryCount,
    /// The 2 entries are not exactly 1 debit + 1 credit.
    Shape,
    /// The debit or credit amount != `voucher.amount_commit`.
    AmountMismatch,
}

/// Successful return of [`ShieldedVoucher::verify_with_envelope`]:
/// the decrypted note plus the transfer blinding the receiver needs
/// to open the kernel-transfer's `amount_commit`.
#[cfg(feature = "notes")]
#[derive(Clone, Debug)]
pub struct DecryptedShieldedVoucher {
    pub note: crate::notes::Note,
    pub transfer_blinding: crate::crypto::Blinding,
    pub value: u64,
}

/// Domain-separation tag for shielded-voucher signatures.
pub const SHIELDED_VOUCHER_DOMAIN: &[u8] = b"cipher-clerk/shielded-voucher/v2";

/// A cross-clerk voucher that delivers an L2 *note* instead of a
/// transparent credit. The kernel's cross-clerk debit/credit
/// accounting still happens (just like a regular `Voucher`), but the
/// recipient also inserts the note's commitment into its local note
/// pool. The encrypted envelope carries the FULL note body
/// (asset_tag + value + owner + blinding + rho) so the receiver can
/// later let its owner spend the note.
#[derive(Clone)]
pub struct ShieldedVoucher {
    /// Pedersen commitment to the kernel-transfer value (the
    /// outgoing amount on the sender side and the incoming amount on
    /// the receiver side). Distinct from the note's own commitment.
    pub amount_commit: Amount,
    /// The note's commitment as added to the receiver's pool tree.
    /// Receiver re-derives this from the decrypted note and verifies
    /// it matches.
    pub note_commit: Amount,
    /// Encrypted Note record.
    pub envelope: EncryptedNoteEnvelope,
    pub state_root_before: [u8; 32],
    pub state_root_after: [u8; 32],
    pub proof: crate::proof::Proof,
    pub signature: Signature,
}

impl ShieldedVoucher {
    /// Associated data a shielded voucher's [`EncryptedNoteEnvelope`] is
    /// sealed and opened with: [`SHIELDED_VOUCHER_DOMAIN`] followed by
    /// the amount commitment and the note commitment the envelope opens.
    /// [`Self::verify_with_envelope`] and [`Self::scan`] open with it.
    pub fn envelope_aad(amount_commit: &Amount, note_commit: &Amount) -> Vec<u8> {
        let mut aad = Vec::with_capacity(SHIELDED_VOUCHER_DOMAIN.len() + 64);
        aad.extend_from_slice(SHIELDED_VOUCHER_DOMAIN);
        aad.extend_from_slice(&amount_commit.0);
        aad.extend_from_slice(&note_commit.0);
        aad
    }

    pub fn signing_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            SHIELDED_VOUCHER_DOMAIN.len()
                + 32
                + 32
                + 32
                + 32
                + 32
                + 8
                + self.envelope.ciphertext.len()
                + 1
                + 8
                + self.proof.bytes.len(),
        );
        out.extend_from_slice(SHIELDED_VOUCHER_DOMAIN);
        out.extend_from_slice(&self.amount_commit.0);
        out.extend_from_slice(&self.note_commit.0);
        out.extend_from_slice(&self.envelope.ephemeral_pub.0);
        out.extend_from_slice(&(self.envelope.ciphertext.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.envelope.ciphertext);
        out.extend_from_slice(&self.state_root_before);
        out.extend_from_slice(&self.state_root_after);
        // Wire v2 — Mode tag byte before the proof length.
        out.push(self.proof.mode.tag());
        out.extend_from_slice(&(self.proof.bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.proof.bytes);
        out
    }

    #[cfg(feature = "signing")]
    pub fn sign(
        amount_commit: Amount,
        note_commit: Amount,
        envelope: EncryptedNoteEnvelope,
        state_root_before: [u8; 32],
        state_root_after: [u8; 32],
        proof: crate::proof::Proof,
        issuer_secret: &crate::crypto::SecretKey,
    ) -> Self {
        let mut v = Self {
            amount_commit,
            note_commit,
            envelope,
            state_root_before,
            state_root_after,
            proof,
            signature: Signature::ZERO,
        };
        let payload = v.signing_payload();
        v.signature = issuer_secret.sign(&payload, &mut rand_core::OsRng);
        v
    }

    pub fn verify_signature(&self, issuer_clerk_key: &AuthKey) -> Result<(), VoucherError> {
        let payload = self.signing_payload();
        if verify_signature(issuer_clerk_key, &payload, &self.signature) {
            Ok(())
        } else {
            Err(VoucherError::BadSignature)
        }
    }

    pub fn verify_against(
        &self,
        issuer_clerk_key: &AuthKey,
        expected_root_before: Option<[u8; 32]>,
    ) -> Result<(), VoucherError> {
        self.verify_signature(issuer_clerk_key)?;
        if let Some(expected) = expected_root_before
            && self.state_root_before != expected
        {
            return Err(VoucherError::StateRootMismatch);
        }
        Ok(())
    }

    /// Signature + state-root anchoring + the binding of both
    /// commitments to the decrypted envelope: `note_commit` must be the
    /// decrypted note's commitment, and `amount_commit` must open to the
    /// note's value under the decrypted transfer blinding. Returns the
    /// decrypted note's value + blindings on success so callers can
    /// post the local credit and insert the note into the pool.
    ///
    /// Without the note binding, a malicious sender could ship a
    /// voucher whose `note_commit` field was substituted to point at
    /// some other (presumably already-spent) note while the
    /// signature verifies. Without the amount binding, a sender could
    /// commit one value and seal another, and the receiver's kernel
    /// credit would fail after the voucher was already accepted.
    #[cfg(feature = "notes")]
    pub fn verify_with_envelope(
        &self,
        issuer_clerk_key: &AuthKey,
        recipient_ivk: &crate::viewing_keys::IncomingViewingKey,
        expected_root_before: Option<[u8; 32]>,
    ) -> Result<DecryptedShieldedVoucher, VoucherError> {
        self.verify_signature(issuer_clerk_key)?;
        if let Some(expected) = expected_root_before
            && self.state_root_before != expected
        {
            return Err(VoucherError::StateRootMismatch);
        }
        let aad = Self::envelope_aad(&self.amount_commit, &self.note_commit);
        let (asset_tag, value, owner, note_blinding, rho, transfer_blinding) = self
            .envelope
            .open_note(recipient_ivk, &aad)
            .ok_or(VoucherError::PublicInputMismatch)?;
        let candidate = crate::notes::Note {
            asset_tag,
            value,
            owner,
            blinding: note_blinding,
            rho,
        };
        let candidate_commit = candidate
            .commitment()
            .ok_or(VoucherError::PublicInputMismatch)?;
        if candidate_commit.0 != self.note_commit.0 {
            return Err(VoucherError::PublicInputMismatch);
        }
        if Amount::commit(value, &transfer_blinding) != self.amount_commit {
            return Err(VoucherError::PublicInputMismatch);
        }
        Ok(DecryptedShieldedVoucher {
            note: candidate,
            transfer_blinding,
            value,
        })
    }

    /// Wallet-side note scanning: verify a [`ShieldedVoucher`] against
    /// a *set* of candidate incoming viewing keys, returning the
    /// matching decrypted note (or `Err(VoucherError::PublicInputMismatch)`
    /// if none match).
    ///
    /// Same semantics as [`Self::verify_with_envelope`] but parameterized
    /// over an iterator of IVKs — the natural primitive a wallet uses
    /// to ask "did this voucher belong to any of my accounts?" without
    /// revealing which one matched on the wire (the iteration is local).
    ///
    /// First IVK that produces a successful AEAD open, a matching
    /// `note_commit` and an `amount_commit` that opens to the note's
    /// value wins; later IVKs are not consulted.
    /// AEAD failures are not distinguishable from `PublicInputMismatch`
    /// by callers, by design.
    #[cfg(feature = "notes")]
    pub fn scan<'a, I>(
        &self,
        issuer_clerk_key: &AuthKey,
        recipient_ivks: I,
        expected_root_before: Option<[u8; 32]>,
    ) -> Result<DecryptedShieldedVoucher, VoucherError>
    where
        I: IntoIterator<Item = &'a crate::viewing_keys::IncomingViewingKey>,
    {
        self.verify_signature(issuer_clerk_key)?;
        if let Some(expected) = expected_root_before
            && self.state_root_before != expected
        {
            return Err(VoucherError::StateRootMismatch);
        }
        let aad = Self::envelope_aad(&self.amount_commit, &self.note_commit);
        for ivk in recipient_ivks {
            let Some((asset_tag, value, owner, note_blinding, rho, transfer_blinding)) =
                self.envelope.open_note(ivk, &aad)
            else {
                continue;
            };
            let candidate = crate::notes::Note {
                asset_tag,
                value,
                owner,
                blinding: note_blinding,
                rho,
            };
            let Some(candidate_commit) = candidate.commitment() else {
                continue;
            };
            if candidate_commit.0 != self.note_commit.0
                || Amount::commit(value, &transfer_blinding) != self.amount_commit
            {
                continue;
            }
            return Ok(DecryptedShieldedVoucher {
                note: candidate,
                transfer_blinding,
                value,
            });
        }
        Err(VoucherError::PublicInputMismatch)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.signing_payload();
        out.extend_from_slice(&self.signature.r);
        out.extend_from_slice(&self.signature.s);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut p = 0;
        if !read_match(bytes, &mut p, SHIELDED_VOUCHER_DOMAIN) {
            return None;
        }
        let amount = read_array_32(bytes, &mut p)?;
        let note_commit = read_array_32(bytes, &mut p)?;
        let ephemeral = read_array_32(bytes, &mut p)?;
        let ct_len = read_u64_as_usize(bytes, &mut p)?;
        let ct = read_vec(bytes, &mut p, ct_len)?;
        let root_before = read_array_32(bytes, &mut p)?;
        let root_after = read_array_32(bytes, &mut p)?;
        let mode = read_u8(bytes, &mut p).and_then(crate::proof::Mode::from_tag)?;
        let proof_len = read_u64_as_usize(bytes, &mut p)?;
        let proof_bytes = read_vec(bytes, &mut p, proof_len)?;
        let r = read_array_32(bytes, &mut p)?;
        let s = read_array_32(bytes, &mut p)?;
        if p != bytes.len() {
            return None;
        }
        Some(Self {
            amount_commit: Amount(amount),
            note_commit: Amount(note_commit),
            envelope: EncryptedNoteEnvelope {
                ephemeral_pub: AuthKey(ephemeral),
                ciphertext: ct,
            },
            state_root_before: root_before,
            state_root_after: root_after,
            proof: crate::proof::Proof {
                mode,
                bytes: proof_bytes,
            },
            signature: Signature { r, s },
        })
    }
}

#[cfg(all(test, feature = "signing"))]
mod tests {
    use super::*;
    use crate::crypto::{Blinding, Keypair};

    fn dummy_envelope() -> EncryptedEnvelope {
        EncryptedEnvelope {
            ephemeral_pub: AuthKey([7u8; 32]),
            ciphertext: alloc::vec![1, 2, 3, 4],
        }
    }

    // ── Extraction tests (E2 redemption_key / E3 validate_inflow /
    //    E4 proof_public / E5 verify) ──────────────────────────────

    /// A signed voucher carrying `amount_commit`. The internal issuer is
    /// throwaway — these tests don't check the signature (E5 does, with
    /// a known issuer).
    fn voucher_with(amount_commit: Amount) -> Voucher {
        let issuer = Keypair::generate();
        Voucher::sign(
            amount_commit,
            dummy_envelope(),
            [1u8; 32],
            [2u8; 32],
            crate::proof::Proof::default(),
            &issuer.secret,
        )
    }

    /// A 1-debit + 1-credit inflow whose external_id and amounts can be
    /// overridden by the caller.
    fn inflow(
        external_id: Option<crate::ids::ExternalId>,
        debit_amt: Amount,
        credit_amt: Amount,
    ) -> crate::types::Transfer {
        use crate::ids::{AccountId, EntryId, JournalId, TransferId};
        use crate::types::entry::Entry;
        use crate::types::{Layer, Transfer};
        let jid = JournalId::ZERO;
        let tid = TransferId::ZERO;
        let debit = Entry::debit(
            EntryId::ZERO,
            tid,
            jid,
            AccountId::ZERO,
            Layer::Settled,
            debit_amt,
            0,
            0,
        );
        let credit = Entry::credit(
            EntryId([1u8; 16]),
            tid,
            jid,
            AccountId([2u8; 16]),
            Layer::Settled,
            credit_amt,
            0,
            0,
        );
        let mut t = Transfer::draft(tid, jid, alloc::vec![debit, credit]);
        t.external_id = external_id;
        t
    }

    #[test]
    fn redemption_key_matches_inline_actor_derivation() {
        // Byte-identity guard against the vos clerk-bridge actor's
        // historical inline derivation. If the domain or field order
        // changes, on-wire dedup + the federation e2e break.
        let v = voucher_with(Amount([0x33; 32]));
        let expected = crate::crypto::blake2b_256(
            b"clerk-bridge/voucher-redemption/v1",
            &[
                &v.amount_commit.0,
                &v.state_root_before,
                &v.state_root_after,
            ],
        );
        assert_eq!(v.redemption_key(), expected);
        // Deterministic + survives a wire round-trip (binds only the triple).
        assert_eq!(v.redemption_key(), v.redemption_key());
        let v2 = Voucher::from_bytes(&v.to_bytes()).expect("round-trip");
        assert_eq!(v.redemption_key(), v2.redemption_key());
    }

    #[test]
    fn redemption_key_is_sensitive_to_each_triple_field_only() {
        let base = voucher_with(Amount([0x01; 32]));
        let base_key = base.redemption_key();

        let mut diff_amount = base.clone();
        diff_amount.amount_commit = Amount([0xAA; 32]);
        assert_ne!(diff_amount.redemption_key(), base_key);

        let mut diff_before = base.clone();
        diff_before.state_root_before = [0xBB; 32];
        assert_ne!(diff_before.redemption_key(), base_key);

        let mut diff_after = base.clone();
        diff_after.state_root_after = [0xCC; 32];
        assert_ne!(diff_after.redemption_key(), base_key);

        // Binds ONLY the triple: changing the proof must NOT change the key.
        let mut diff_proof = base.clone();
        diff_proof.proof = crate::proof::Proof {
            mode: crate::proof::Mode::Signature,
            bytes: alloc::vec![0xFF; 8],
        };
        assert_eq!(diff_proof.redemption_key(), base_key);

        // before/after are order-sensitive (not interchangeable).
        let mut swapped = base.clone();
        swapped.state_root_before = base.state_root_after;
        swapped.state_root_after = base.state_root_before;
        assert_ne!(swapped.redemption_key(), base_key);
    }

    #[test]
    fn validate_inflow_accepts_well_formed() {
        let amt = Amount([9u8; 32]);
        let v = voucher_with(amt);
        let eid = crate::ids::ExternalId(v.redemption_key());
        assert_eq!(v.validate_inflow(&inflow(Some(eid), amt, amt)), Ok(()));
    }

    #[test]
    fn validate_inflow_rejects_each_rule() {
        use crate::ids::{AccountId, EntryId, ExternalId, JournalId, TransferId};
        use crate::types::entry::Entry;
        use crate::types::{Layer, Transfer};

        let amt = Amount([9u8; 32]);
        let other = Amount([8u8; 32]);
        let v = voucher_with(amt);
        let eid = ExternalId(v.redemption_key());

        // 1. wrong external_id (and None).
        assert_eq!(
            v.validate_inflow(&inflow(Some(ExternalId([0xAA; 32])), amt, amt)),
            Err(InflowError::ExternalIdMismatch)
        );
        assert_eq!(
            v.validate_inflow(&inflow(None, amt, amt)),
            Err(InflowError::ExternalIdMismatch)
        );

        // 2. wrong entry count.
        let mut t1 = inflow(Some(eid), amt, amt);
        t1.entries.truncate(1);
        assert_eq!(v.validate_inflow(&t1), Err(InflowError::EntryCount));

        // 3. not exactly 1 debit + 1 credit (two debits).
        let jid = JournalId::ZERO;
        let tid = TransferId::ZERO;
        let d1 = Entry::debit(
            EntryId::ZERO,
            tid,
            jid,
            AccountId::ZERO,
            Layer::Settled,
            amt,
            0,
            0,
        );
        let d2 = Entry::debit(
            EntryId([1u8; 16]),
            tid,
            jid,
            AccountId([2u8; 16]),
            Layer::Settled,
            amt,
            0,
            0,
        );
        let mut t2 = Transfer::draft(tid, jid, alloc::vec![d1, d2]);
        t2.external_id = Some(eid);
        assert_eq!(v.validate_inflow(&t2), Err(InflowError::Shape));

        // 4. amount mismatch (debit then credit).
        assert_eq!(
            v.validate_inflow(&inflow(Some(eid), other, amt)),
            Err(InflowError::AmountMismatch)
        );
        assert_eq!(
            v.validate_inflow(&inflow(Some(eid), amt, other)),
            Err(InflowError::AmountMismatch)
        );
    }

    #[test]
    fn proof_public_maps_fields_and_public_bytes_rebinds() {
        let v = voucher_with(Amount([0x44; 32]));
        let verifier = Keypair::generate();
        let p = v.proof_public(&verifier.public);
        // issuer is caller-supplied; the other three copied from the body.
        assert_eq!(p.issuer, verifier.public);
        assert_eq!(p.amount_commit.0, v.amount_commit.0);
        assert_eq!(p.state_root_before, v.state_root_before);
        assert_eq!(p.state_root_after, v.state_root_after);
        // The caller-supplied issuer flows into THE canonical proof-input
        // encoding, so a different issuer rebinds `public_bytes` (the half
        // the zk io-hash binds and the Signature-mode proof signs).
        let p2 = v.proof_public(&Keypair::generate().public);
        assert_ne!(proof::public_bytes(&p), proof::public_bytes(&p2));
    }

    #[test]
    fn verify_is_byte_for_byte_verify_against() {
        let issuer = Keypair::generate();
        let other = Keypair::generate();
        let amount_commit = Amount::commit(100, &Blinding::random(&mut rand_core::OsRng));
        let v = Voucher::sign(
            amount_commit,
            dummy_envelope(),
            [42u8; 32],
            [99u8; 32],
            crate::proof::Proof::default(),
            &issuer.secret,
        );
        for key in [&issuer.public, &other.public] {
            for anchor in [None, Some([42u8; 32]), Some([7u8; 32])] {
                assert_eq!(v.verify(key, anchor), v.verify_against(key, anchor));
            }
        }
        // verify(.., None) is the signature-only path the bridge uses.
        assert_eq!(
            v.verify(&issuer.public, None),
            v.verify_signature(&issuer.public)
        );
        assert_eq!(v.verify(&issuer.public, None), Ok(()));
        assert_eq!(
            v.verify(&other.public, None),
            Err(VoucherError::BadSignature)
        );
    }

    #[test]
    fn signed_voucher_round_trips() {
        let issuer = Keypair::generate();
        let amount_commit = Amount::commit(100, &Blinding::random(&mut rand_core::OsRng));
        let v = Voucher::sign(
            amount_commit,
            dummy_envelope(),
            [1u8; 32],
            [2u8; 32],
            crate::proof::Proof {
                mode: crate::proof::Mode::Signature,
                bytes: alloc::vec![9; 16],
            },
            &issuer.secret,
        );
        assert_eq!(v.verify_signature(&issuer.public), Ok(()));
    }

    #[test]
    fn signature_rejects_other_issuer() {
        let issuer = Keypair::generate();
        let other = Keypair::generate();
        let amount_commit = Amount::commit(100, &Blinding::random(&mut rand_core::OsRng));
        let v = Voucher::sign(
            amount_commit,
            dummy_envelope(),
            [1u8; 32],
            [2u8; 32],
            crate::proof::Proof::default(),
            &issuer.secret,
        );
        assert_eq!(
            v.verify_signature(&other.public),
            Err(VoucherError::BadSignature)
        );
    }

    #[test]
    fn from_bytes_rejects_oversized_length_field() {
        // Build a minimal but malformed voucher payload claiming a
        // ciphertext length of u64::MAX. On 32-bit targets a naive
        // `u64 as usize` would truncate; the safe parser must reject.
        let mut buf = Vec::with_capacity(VOUCHER_DOMAIN.len() + 32 + 32 + 8);
        buf.extend_from_slice(VOUCHER_DOMAIN);
        buf.extend_from_slice(&[0u8; 32]); // amount_commit
        buf.extend_from_slice(&[0u8; 32]); // ephemeral_pub
        buf.extend_from_slice(&u64::MAX.to_le_bytes()); // bogus ct_len
        // No more bytes → out of bounds even if usize were huge.
        assert!(Voucher::from_bytes(&buf).is_none());

        // Same shape on the shielded variant.
        let mut sbuf = Vec::with_capacity(SHIELDED_VOUCHER_DOMAIN.len() + 32 * 3 + 8);
        sbuf.extend_from_slice(SHIELDED_VOUCHER_DOMAIN);
        sbuf.extend_from_slice(&[0u8; 32]); // amount_commit
        sbuf.extend_from_slice(&[0u8; 32]); // note_commit
        sbuf.extend_from_slice(&[0u8; 32]); // ephemeral_pub
        sbuf.extend_from_slice(&u64::MAX.to_le_bytes());
        assert!(ShieldedVoucher::from_bytes(&sbuf).is_none());
    }

    #[test]
    fn voucher_bytes_round_trip() {
        let issuer = Keypair::generate();
        let amount_commit = Amount::commit(100, &Blinding::random(&mut rand_core::OsRng));
        let v = Voucher::sign(
            amount_commit,
            dummy_envelope(),
            [1u8; 32],
            [2u8; 32],
            crate::proof::Proof {
                mode: crate::proof::Mode::Signature,
                bytes: alloc::vec![9; 16],
            },
            &issuer.secret,
        );
        let bytes = v.to_bytes();
        let v2 = Voucher::from_bytes(&bytes).expect("round-trip");
        assert_eq!(v.amount_commit.0, v2.amount_commit.0);
        assert_eq!(v.envelope.ephemeral_pub.0, v2.envelope.ephemeral_pub.0);
        assert_eq!(v.envelope.ciphertext, v2.envelope.ciphertext);
        assert_eq!(v.state_root_before, v2.state_root_before);
        assert_eq!(v.state_root_after, v2.state_root_after);
        assert_eq!(v.proof.bytes, v2.proof.bytes);
        assert_eq!(v.signature, v2.signature);
        assert_eq!(v2.verify_signature(&issuer.public), Ok(()));
    }

    #[test]
    fn verify_against_anchors_state_root_before() {
        let issuer = Keypair::generate();
        let amount_commit = Amount::commit(100, &Blinding::random(&mut rand_core::OsRng));
        let v = Voucher::sign(
            amount_commit,
            dummy_envelope(),
            [42u8; 32],
            [99u8; 32],
            crate::proof::Proof::default(),
            &issuer.secret,
        );
        // No expected root → equivalent to verify_signature.
        assert_eq!(v.verify_against(&issuer.public, None), Ok(()));
        // Matching expected root.
        assert_eq!(v.verify_against(&issuer.public, Some([42u8; 32])), Ok(()));
        // Mismatched expected root → StateRootMismatch.
        assert_eq!(
            v.verify_against(&issuer.public, Some([7u8; 32])),
            Err(VoucherError::StateRootMismatch)
        );
        // Bad signature beats root mismatch (signature checked first).
        let other = Keypair::generate();
        assert_eq!(
            v.verify_against(&other.public, Some([42u8; 32])),
            Err(VoucherError::BadSignature)
        );
    }

    #[test]
    fn tampering_with_amount_invalidates_signature() {
        let issuer = Keypair::generate();
        let amount = Amount::commit(100, &Blinding::random(&mut rand_core::OsRng));
        let mut v = Voucher::sign(
            amount,
            dummy_envelope(),
            [1u8; 32],
            [2u8; 32],
            crate::proof::Proof::default(),
            &issuer.secret,
        );
        // Mutate the amount commit; signature must no longer verify.
        v.amount_commit = Amount::commit(101, &Blinding::random(&mut rand_core::OsRng));
        assert_eq!(
            v.verify_signature(&issuer.public),
            Err(VoucherError::BadSignature)
        );
    }

    #[cfg(feature = "notes")]
    mod scan_tests {
        use super::*;
        use crate::notes::Note;
        use crate::viewing_keys::{EncryptedNoteEnvelope, IncomingViewingKey, SpendKey};

        fn build_for_recipient(
            recipient_ivk_pk: &AuthKey,
            issuer: &Keypair,
        ) -> (ShieldedVoucher, Note, Blinding) {
            // Construct a Note + matching ShieldedVoucher whose
            // envelope is sealed to `recipient_ivk_pk`.
            let owner_kp = Keypair::generate();
            let note_blinding = Blinding::random(&mut rand_core::OsRng);
            let transfer_blinding = Blinding::random(&mut rand_core::OsRng);
            let mut rho = [0u8; 32];
            use rand_core::RngCore;
            rand_core::OsRng.fill_bytes(&mut rho);
            let note = Note {
                asset_tag: 840,
                value: 999,
                owner: owner_kp.public,
                blinding: note_blinding,
                rho,
            };
            let note_commit = note.commitment().expect("canonical");
            let amount_commit = Amount::commit(note.value, &transfer_blinding);
            let envelope = EncryptedNoteEnvelope::seal_note(
                note.asset_tag,
                note.value,
                &note.owner,
                &note.blinding,
                &note.rho,
                &transfer_blinding,
                recipient_ivk_pk,
                &ShieldedVoucher::envelope_aad(&amount_commit, &note_commit),
            )
            .expect("seal");
            let v = ShieldedVoucher::sign(
                amount_commit,
                note_commit,
                envelope,
                [1u8; 32],
                [2u8; 32],
                crate::proof::Proof::default(),
                &issuer.secret,
            );
            (v, note, transfer_blinding)
        }

        /// A voucher whose envelope seals one transfer blinding while its
        /// `amount_commit` uses another, so the commitment does not open
        /// to the value the receiver would credit.
        fn with_unopenable_amount(recipient_ivk_pk: &AuthKey, issuer: &Keypair) -> ShieldedVoucher {
            let (v, _, _) = build_for_recipient(recipient_ivk_pk, issuer);
            let other = Amount::commit(999, &Blinding::random(&mut rand_core::OsRng));
            ShieldedVoucher::sign(
                other,
                v.note_commit,
                v.envelope,
                v.state_root_before,
                v.state_root_after,
                v.proof,
                &issuer.secret,
            )
        }

        #[test]
        fn verify_with_envelope_refuses_an_amount_commit_that_does_not_open() {
            let issuer = Keypair::generate();
            let target = SpendKey::generate();
            let ivk = target.incoming_viewing_key();
            let v = with_unopenable_amount(&ivk.public(), &issuer);
            assert!(matches!(
                v.verify_with_envelope(&issuer.public, &ivk, None),
                Err(VoucherError::PublicInputMismatch)
            ));
        }

        #[test]
        fn scan_refuses_an_amount_commit_that_does_not_open() {
            let issuer = Keypair::generate();
            let target = SpendKey::generate();
            let ivk = target.incoming_viewing_key();
            let v = with_unopenable_amount(&ivk.public(), &issuer);
            assert!(matches!(
                v.scan(&issuer.public, [&ivk], None),
                Err(VoucherError::PublicInputMismatch)
            ));
        }

        #[test]
        fn verify_with_envelope_refuses_an_envelope_sealed_for_another_record() {
            let issuer = Keypair::generate();
            let target = SpendKey::generate();
            let ivk = target.incoming_viewing_key();
            let (v, note, tb) = build_for_recipient(&ivk.public(), &issuer);
            // The same contents, sealed without the voucher's commitments.
            let unbound = EncryptedNoteEnvelope::seal_note(
                note.asset_tag,
                note.value,
                &note.owner,
                &note.blinding,
                &note.rho,
                &tb,
                &ivk.public(),
                &[],
            )
            .expect("seal");
            let lifted = ShieldedVoucher::sign(
                v.amount_commit,
                v.note_commit,
                unbound,
                v.state_root_before,
                v.state_root_after,
                v.proof,
                &issuer.secret,
            );
            assert!(matches!(
                lifted.verify_with_envelope(&issuer.public, &ivk, None),
                Err(VoucherError::PublicInputMismatch)
            ));
        }

        #[test]
        fn verify_with_envelope_accepts_a_consistent_voucher() {
            let issuer = Keypair::generate();
            let target = SpendKey::generate();
            let ivk = target.incoming_viewing_key();
            let (v, note, tb) = build_for_recipient(&ivk.public(), &issuer);
            let d = v
                .verify_with_envelope(&issuer.public, &ivk, None)
                .expect("consistent voucher verifies");
            assert_eq!(d.value, note.value);
            assert_eq!(d.transfer_blinding.0, tb.0);
        }

        #[test]
        fn scan_finds_matching_ivk() {
            let issuer = Keypair::generate();
            let sk_a = SpendKey::generate();
            let sk_b = SpendKey::generate();
            let sk_c = SpendKey::generate();
            let ivk_a = sk_a.incoming_viewing_key();
            let ivk_b = sk_b.incoming_viewing_key();
            let ivk_c = sk_c.incoming_viewing_key();
            // Voucher targets sk_b — scan should still find it among
            // (a, b, c).
            let (v, note, tb) = build_for_recipient(&ivk_b.public(), &issuer);

            let ivks: alloc::vec::Vec<&IncomingViewingKey> = alloc::vec![&ivk_a, &ivk_b, &ivk_c];
            let decrypted = v
                .scan(&issuer.public, ivks.into_iter(), None)
                .expect("scan must find sk_b's ivk");
            assert_eq!(decrypted.note.asset_tag, note.asset_tag);
            assert_eq!(decrypted.note.value, note.value);
            assert_eq!(decrypted.transfer_blinding.0, tb.0);
        }

        #[test]
        fn scan_returns_mismatch_when_no_ivk_matches() {
            let issuer = Keypair::generate();
            let target = SpendKey::generate();
            let (v, _, _) = build_for_recipient(&target.incoming_viewing_key().public(), &issuer);
            let stranger1 = SpendKey::generate().incoming_viewing_key();
            let stranger2 = SpendKey::generate().incoming_viewing_key();
            assert!(matches!(
                v.scan(
                    &issuer.public,
                    alloc::vec![&stranger1, &stranger2].into_iter(),
                    None
                ),
                Err(VoucherError::PublicInputMismatch)
            ));
        }

        #[test]
        fn scan_propagates_signature_failure() {
            let issuer = Keypair::generate();
            let other = Keypair::generate();
            let target = SpendKey::generate();
            let (v, _, _) = build_for_recipient(&target.incoming_viewing_key().public(), &issuer);
            let ivk = target.incoming_viewing_key();
            assert!(matches!(
                v.scan(&other.public, alloc::vec![&ivk].into_iter(), None),
                Err(VoucherError::BadSignature)
            ));
        }

        #[test]
        fn scan_propagates_state_root_mismatch() {
            let issuer = Keypair::generate();
            let target = SpendKey::generate();
            let (v, _, _) = build_for_recipient(&target.incoming_viewing_key().public(), &issuer);
            let ivk = target.incoming_viewing_key();
            assert!(matches!(
                v.scan(
                    &issuer.public,
                    alloc::vec![&ivk].into_iter(),
                    Some([9u8; 32])
                ),
                Err(VoucherError::StateRootMismatch)
            ));
        }

        #[test]
        fn scan_with_empty_ivk_set_returns_mismatch() {
            let issuer = Keypair::generate();
            let target = SpendKey::generate();
            let (v, _, _) = build_for_recipient(&target.incoming_viewing_key().public(), &issuer);
            let empty: alloc::vec::Vec<&IncomingViewingKey> = alloc::vec![];
            assert!(matches!(
                v.scan(&issuer.public, empty.into_iter(), None),
                Err(VoucherError::PublicInputMismatch)
            ));
        }
    }
}
