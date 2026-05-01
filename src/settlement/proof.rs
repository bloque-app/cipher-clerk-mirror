//! Settlement-claim integrity rules.
//!
//! See [`crate::proof`] for the public/secret model and the two proof
//! modes. Here we declare what's true if a [`super::SettlementClaim`]
//! was honestly produced.
//!
//! ## Public
//!
//! - `claimant` / `peer` — the two clerks party to the settlement.
//! - `currency` / `window_start` / `window_end` — the bilateral scope.
//! - `net_flow_commit` — the Pedersen commitment to the net flow.
//!
//! ## Secret
//!
//! - `net_flow_value` — cleartext magnitude of the net flow (u64).
//! - `claimant_owes` — sign: `true` = claimant owes peer (positive),
//!   `false` = peer owes claimant (point-negated).
//! - `net_flow_blinding` — Pedersen blinding.
//!
//! ## Check
//!
//! [`check`] verifies `net_flow_commit == ±Pedersen(net_flow_value,
//! net_flow_blinding)` per the sign in `claimant_owes`. A future
//! circuit will additionally prove the commitment correctly aggregates
//! the underlying outgoing/incoming pseudo-account state at a state
//! root — that lives alongside the kernel-side state-transition
//! circuit.

use alloc::vec::Vec;

use crate::crypto::{Amount, AuthKey, Blinding};

/// Domain-separation tag for settlement-proof public-input bytes.
/// Distinct from [`super::SETTLEMENT_DOMAIN`] (the wire-format
/// signature payload).
pub const SETTLEMENT_PROOF_DOMAIN: &[u8] = b"cipher-clerk/settlement-proof/v1";

/// What everyone sees about a settlement claim's net flow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Public {
    pub claimant: AuthKey,
    pub peer: AuthKey,
    pub currency: u32,
    pub window_start: u64,
    pub window_end: u64,
    pub net_flow_commit: Amount,
}

/// What only the claimant knows.
#[derive(Clone, Debug)]
pub struct Secret {
    /// Magnitude of net flow.
    pub net_flow_value: u64,
    /// Sign of the net flow: `true` = claimant owes peer, `false` =
    /// peer owes claimant.
    pub claimant_owes: bool,
    /// Pedersen blinding for `net_flow_commit`.
    pub net_flow_blinding: Blinding,
}

/// Run the settlement claim's integrity rules. Panics on violation.
pub fn check(public: &Public, secret: &Secret) {
    let positive = Amount::commit(secret.net_flow_value, &secret.net_flow_blinding);
    let expected = if secret.claimant_owes {
        positive
    } else {
        let p = positive
            .to_point()
            .expect("Pedersen point decompresses by construction");
        Amount::from_point(&(-p))
    };
    assert_eq!(
        expected.0, public.net_flow_commit.0,
        "net_flow_commit must equal ±Pedersen(net_flow_value, blinding)"
    );
}

/// Canonical public-input bytes the verifier checks the proof against.
pub fn public_bytes(public: &Public) -> Vec<u8> {
    let mut out = Vec::with_capacity(SETTLEMENT_PROOF_DOMAIN.len() + body_len());
    out.extend_from_slice(SETTLEMENT_PROOF_DOMAIN);
    write_body(&mut out, public);
    out
}

/// Field-set length of the body (everything after a domain tag).
pub(crate) const fn body_len() -> usize {
    32 + 32 + 4 + 8 + 8 + 32
}

/// Append the body field-set to `out`. Shared between
/// [`public_bytes`] and [`super::SettlementClaim::signing_payload`]
/// so the two cannot drift on field count, order, or encoding.
pub(crate) fn write_body(out: &mut Vec<u8>, public: &Public) {
    out.extend_from_slice(&public.claimant.0);
    out.extend_from_slice(&public.peer.0);
    out.extend_from_slice(&public.currency.to_le_bytes());
    out.extend_from_slice(&public.window_start.to_le_bytes());
    out.extend_from_slice(&public.window_end.to_le_bytes());
    out.extend_from_slice(&public.net_flow_commit.0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Keypair;

    fn sample(claimant_owes: bool) -> (Public, Secret) {
        let claimant = Keypair::generate();
        let peer = Keypair::generate();
        let value: u64 = 100;
        let blinding = Blinding::random(&mut rand_core::OsRng);
        let pos = Amount::commit(value, &blinding);
        let net_flow_commit = if claimant_owes {
            pos
        } else {
            Amount::from_point(&(-pos.to_point().unwrap()))
        };
        (
            Public {
                claimant: claimant.public,
                peer: peer.public,
                currency: 840,
                window_start: 1,
                window_end: 2,
                net_flow_commit,
            },
            Secret {
                net_flow_value: value,
                claimant_owes,
                net_flow_blinding: blinding,
            },
        )
    }

    #[test]
    fn check_passes_when_claimant_owes() {
        let (p, s) = sample(true);
        check(&p, &s);
    }

    #[test]
    fn check_passes_when_peer_owes() {
        let (p, s) = sample(false);
        check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "net_flow_commit must equal")]
    fn check_panics_on_value_mismatch() {
        let (p, mut s) = sample(true);
        s.net_flow_value += 1;
        check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "net_flow_commit must equal")]
    fn check_panics_on_sign_flip() {
        let (p, mut s) = sample(true);
        s.claimant_owes = false; // public commit is positive; secret claims negative
        check(&p, &s);
    }

    #[test]
    fn public_bytes_starts_with_domain() {
        let (p, _) = sample(true);
        let b = public_bytes(&p);
        assert!(b.starts_with(SETTLEMENT_PROOF_DOMAIN));
        assert_eq!(
            b.len(),
            SETTLEMENT_PROOF_DOMAIN.len() + 32 + 32 + 4 + 8 + 8 + 32
        );
    }

    #[test]
    fn public_bytes_changes_with_each_field() {
        let (p, _) = sample(true);
        let baseline = public_bytes(&p);
        let mut p2 = p.clone();
        p2.currency = 978;
        assert_ne!(baseline, public_bytes(&p2));
        let mut p3 = p.clone();
        p3.window_start = 99;
        assert_ne!(baseline, public_bytes(&p3));
    }
}
