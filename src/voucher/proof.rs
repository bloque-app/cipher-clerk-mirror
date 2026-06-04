//! Voucher integrity rules — the "what's true if this voucher is honest"
//! check. Pair this with [`crate::proof`] to produce a proof.
//!
//! See the top-level [`crate::proof`] module for how the public/secret
//! split and the two proof modes (signature, external) work; here we
//! just declare the per-voucher inputs and rules.
//!
//! ## Public — what everyone sees
//!
//! - **`issuer`** — the clerk pubkey claiming responsibility.
//! - **`amount_commit`** — Pedersen commitment to the value being moved.
//! - **`state_root_before` / `state_root_after`** — the issuing
//!   clerk's ledger root immediately before and after the local debit.
//!
//! ## Secret — what only the issuer has
//!
//! - **`amount`** — the cleartext value (a `u64`).
//! - **`amount_blinding`** — the Pedersen blinding for `amount_commit`.
//! - **`sender_balance_before`** — the user's balance at
//!   `state_root_before`, used to prove the debit doesn't go negative.
//!
//! ## Check
//!
//! [`check`] runs the integrity rules. Inside a privacy-preserving
//! runtime, a panic is "the proof won't verify". Outside, it's a fast
//! sanity test you can call directly in unit tests.
//!
//! Today's `check` covers the rules that are local to one voucher:
//!
//! - `amount_commit == Pedersen(amount, amount_blinding)`,
//! - `sender_balance_before >= amount` (no underflow on the debit).
//!
//! What it intentionally does NOT cover yet:
//!
//! - The `state_root_before -> state_root_after` transition is
//!   consistent with applying this debit to ledger state — that needs
//!   Merkle membership proofs threading through the kernel, which
//!   lives behind `apply_batch_refine` and is the subject of a
//!   future `state_transition` circuit.
//!
//! Until that circuit lands, the [`Mode::Signature`](crate::proof::Mode)
//! baseline trusts the issuing clerk for the state-root half; an
//! [`Mode::External`](crate::proof::Mode) runtime can add it.
//!
//! ## Public bytes
//!
//! [`public_bytes`] produces the canonical, domain-separated byte
//! sequence that a verifier checks the proof against. Same bytes on
//! both sides — they're what the prover commits and the verifier
//! reconstructs.

use alloc::vec::Vec;

use crate::crypto::{Amount, AuthKey, Blinding};

/// Domain-separation tag for voucher proof public-input bytes.
/// Distinct from [`super::VOUCHER_DOMAIN`] (the wire-format signature
/// payload) so a wire-format signature can never be replayed as a
/// proof and vice versa.
pub const VOUCHER_PROOF_DOMAIN: &[u8] = b"cipher-clerk/voucher-proof/v1";

/// What everyone sees about a voucher.
///
/// rkyv-archivable so external proof runtimes can take it as an
/// argument over a wire ABI (zkVM guest message, Worker invoke,
/// etc.). The on-wire format matches the in-memory shape:
/// `(AuthKey, Amount, [u8;32], [u8;32])` — all four fields are
/// already `Archive`able from `crate::crypto`.
#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Public {
    pub issuer: AuthKey,
    pub amount_commit: Amount,
    pub state_root_before: [u8; 32],
    pub state_root_after: [u8; 32],
}

/// What only the voucher's issuer knows.
///
/// rkyv-archivable for symmetry with `Public` (see its docs). On the
/// wire `Secret` only ever travels TO a privacy-preserving runtime
/// (e.g. a zkVM guest); a verifier never sees it.
#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Clone, Debug)]
pub struct Secret {
    pub amount: u64,
    pub amount_blinding: Blinding,
    pub sender_balance_before: u64,
}

/// Run the voucher's integrity rules. Panics on any rule violation.
///
/// - Inside a privacy-preserving runtime, a panic translates to "the
///   proof won't verify".
/// - Outside (regular Rust), this is a fast sanity check — call it
///   directly in tests to catch logic mistakes before reaching the
///   prover.
pub fn check(public: &Public, secret: &Secret) {
    let recomputed = Amount::commit(secret.amount, &secret.amount_blinding);
    assert_eq!(
        recomputed.0, public.amount_commit.0,
        "amount_commit must equal Pedersen(amount, amount_blinding)"
    );
    assert!(
        secret.sender_balance_before >= secret.amount,
        "sender_balance_before < amount (debit would go negative)"
    );
    // state_root transition consistency lives in a future circuit
    // (see module docs).
    let _ = public.state_root_before;
    let _ = public.state_root_after;
}

impl Public {
    /// Canonical rkyv encoding of this `Public`.
    ///
    /// This is `rkyv::to_bytes::<rkyv::rancor::Error>(self)` — the SAME
    /// byte sequence a consumer using rkyv 0.8 produces (e.g. VOS's
    /// `Encode::encode`, which is a blanket `rkyv::to_bytes` over the
    /// identical rkyv config). It is the encoding bound into the VOS zk
    /// actor-IO hash (`compute_io_hash`): the External-mode verifier
    /// hands the prover `canonical_bytes(&public)` as the `public_bytes`
    /// half, byte-identical to what the proving guest bound via
    /// `bind_io(&public, ..)`.
    ///
    /// NB: this is **distinct** from [`public_bytes`], the hand-rolled
    /// domain-separated Signature-mode encoding. The two serializations
    /// of one struct are the dual-encoding wart tracked as D1; do not
    /// conflate them. `canonical_bytes` is the rkyv/External one.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        rkyv::to_bytes::<rkyv::rancor::Error>(self)
            .expect("Public is infallibly rkyv-serializable")
            .to_vec()
    }
}

/// Canonical, domain-separated public-input bytes for this voucher.
/// What the verifier checks the proof against.
pub fn public_bytes(public: &Public) -> Vec<u8> {
    let mut out = Vec::with_capacity(VOUCHER_PROOF_DOMAIN.len() + 32 * 4);
    out.extend_from_slice(VOUCHER_PROOF_DOMAIN);
    out.extend_from_slice(&public.issuer.0);
    out.extend_from_slice(&public.amount_commit.0);
    out.extend_from_slice(&public.state_root_before);
    out.extend_from_slice(&public.state_root_after);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Blinding, Keypair};

    fn sample() -> (Public, Secret) {
        let kp = Keypair::generate();
        let amount: u64 = 42;
        let blinding = Blinding::random(&mut rand_core::OsRng);
        let amount_commit = Amount::commit(amount, &blinding);
        (
            Public {
                issuer: kp.public,
                amount_commit,
                state_root_before: [1u8; 32],
                state_root_after: [2u8; 32],
            },
            Secret {
                amount,
                amount_blinding: blinding,
                sender_balance_before: 100,
            },
        )
    }

    #[test]
    fn check_passes_on_consistent_inputs() {
        let (p, s) = sample();
        check(&p, &s); // does not panic
    }

    #[test]
    #[should_panic(expected = "amount_commit must equal Pedersen")]
    fn check_panics_on_amount_commit_mismatch() {
        let (mut p, s) = sample();
        // Replace amount_commit with one for a different amount.
        p.amount_commit = Amount::commit(s.amount + 1, &s.amount_blinding);
        check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "amount_commit must equal Pedersen")]
    fn check_panics_on_blinding_mismatch() {
        let (p, mut s) = sample();
        s.amount_blinding = Blinding::random(&mut rand_core::OsRng);
        check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "sender_balance_before < amount")]
    fn check_panics_on_underflow() {
        let (p, mut s) = sample();
        s.sender_balance_before = s.amount - 1;
        check(&p, &s);
    }

    #[test]
    fn public_bytes_starts_with_domain() {
        let (p, _) = sample();
        let b = public_bytes(&p);
        assert!(b.starts_with(VOUCHER_PROOF_DOMAIN));
        assert_eq!(b.len(), VOUCHER_PROOF_DOMAIN.len() + 32 * 4);
    }

    #[test]
    fn public_bytes_changes_with_each_field() {
        let (p, _) = sample();
        let baseline = public_bytes(&p);

        let mut p2 = p.clone();
        p2.issuer = Keypair::generate().public;
        assert_ne!(baseline, public_bytes(&p2));

        let mut p3 = p.clone();
        p3.state_root_before = [9u8; 32];
        assert_ne!(baseline, public_bytes(&p3));

        let mut p4 = p.clone();
        p4.state_root_after = [9u8; 32];
        assert_ne!(baseline, public_bytes(&p4));
    }

    #[cfg(feature = "signing")]
    #[test]
    fn end_to_end_signature_mode() {
        // Full flow: build Public/Secret, run check (sanity), sign
        // public_bytes, verify.
        let (public, secret) = sample();
        check(&public, &secret);

        // Need the issuer's secret key to sign — re-generate and
        // rebuild Public so its issuer field matches.
        let kp = Keypair::generate();
        let public = Public {
            issuer: kp.public,
            ..public
        };
        let bytes = public_bytes(&public);
        let proof = crate::proof::signature::sign(&bytes, &kp.secret);
        assert_eq!(
            crate::proof::signature::verify(&bytes, &public.issuer, &proof),
            Ok(())
        );
    }
}
