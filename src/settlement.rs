//! Settlement aggregation: per-peer net-flow claims.
//!
//! At the end of a window (e.g. once a day), each clerk produces a
//! [`SettlementClaim`] for every peer it has done cross-clerk
//! business with. The claim collapses all that period's vouchers
//! into a single Pedersen-commitment: the net flow from the
//! claiming clerk to the peer.
//!
//! ## What's in a claim
//!
//! - The **claimant clerk's pubkey** and the **peer clerk's pubkey**
//!   it nets against (bilateral).
//! - The **currency** (`u32` ledger id).
//! - A **window** (`window_start..=window_end` in clerk-stamped
//!   timestamps).
//! - The **net-flow commitment** — a Pedersen point committing to
//!   the signed integer "I owe you N" (positive = claimant owes peer).
//! - A **signature** by the claimant's clerk key over everything above.
//!
//! ## How two clerks reconcile
//!
//! When clerk1 owes clerk2 100, clerk1's claim's `net_flow` opens to
//! `(+100, b1)` and clerk2's claim's `net_flow` opens to `(-100, b2)`.
//! Their commitments sum to a commitment of zero (same value
//! up-to-sign cancels; blindings sum to b1+b2). Chain or settlement
//! service checks that pairwise sum is identity.
//!
//! ## What's stubbed
//!
//! Real settlement on a public chain would also produce a zk proof
//! tying the claim to the clerk's actual outgoing/incoming-pseudo
//! account state at the named state roots. Today's claim is just a
//! signed assertion; the zk proof slot is left for v0.2.

use alloc::vec::Vec;

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::traits::Identity;

use crate::crypto::{verify_signature, Amount, AuthKey, Signature};
use crate::proof_system::{HasProofBackend, ProofBackend};

/// Domain-separation tag for settlement-claim signatures. Distinct
/// from voucher and transfer signing.
pub const SETTLEMENT_DOMAIN: &[u8] = b"cipher-clerk/settlement/v1";

/// A bilateral settlement claim from `claimant_clerk` against
/// `peer_clerk` for one currency over a time window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementClaim {
    pub claimant_clerk: AuthKey,
    pub peer_clerk: AuthKey,
    pub currency: u32,
    pub window_start: u64,
    pub window_end: u64,
    /// Pedersen commitment to the net flow from claimant to peer.
    /// Positive value = claimant owes peer; negative = peer owes claimant.
    pub net_flow: Amount,
    pub signature: Signature,
}

impl SettlementClaim {
    /// Canonical bytes covered by the signature.
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SETTLEMENT_DOMAIN.len() + 32 + 32 + 4 + 8 + 8 + 32);
        out.extend_from_slice(SETTLEMENT_DOMAIN);
        out.extend_from_slice(&self.claimant_clerk.0);
        out.extend_from_slice(&self.peer_clerk.0);
        out.extend_from_slice(&self.currency.to_le_bytes());
        out.extend_from_slice(&self.window_start.to_le_bytes());
        out.extend_from_slice(&self.window_end.to_le_bytes());
        out.extend_from_slice(&self.net_flow.0);
        out
    }

    /// Build and sign a settlement claim with the claimant's secret key.
    #[cfg(feature = "signing")]
    pub fn sign(
        claimant_clerk: AuthKey,
        peer_clerk: AuthKey,
        currency: u32,
        window_start: u64,
        window_end: u64,
        net_flow: Amount,
        claimant_secret: &crate::crypto::SecretKey,
    ) -> Self {
        let mut c = Self {
            claimant_clerk,
            peer_clerk,
            currency,
            window_start,
            window_end,
            net_flow,
            signature: Signature::ZERO,
        };
        let payload = c.signing_payload();
        c.signature = claimant_secret.sign(&payload, &mut rand_core::OsRng);
        c
    }

    /// Verify the signature against the claimant's pubkey embedded in
    /// the claim. (`claimant_clerk` field must equal the verifying
    /// pubkey; that's the load-bearing identity, not a side-channel.)
    pub fn verify_signature(&self) -> Result<(), SettlementError> {
        let payload = self.signing_payload();
        if verify_signature(&self.claimant_clerk, &payload, &self.signature) {
            Ok(())
        } else {
            Err(SettlementError::BadSignature)
        }
    }

    /// Canonical wire bytes [signing_payload || signature].
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.signing_payload();
        out.extend_from_slice(&self.signature.r);
        out.extend_from_slice(&self.signature.s);
        out
    }

    /// Parse from canonical wire bytes. Returns `None` on malformed
    /// input. Does NOT verify the signature.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let header_len = SETTLEMENT_DOMAIN.len() + 32 + 32 + 4 + 8 + 8 + 32;
        if bytes.len() != header_len + 64 {
            return None;
        }
        if &bytes[..SETTLEMENT_DOMAIN.len()] != SETTLEMENT_DOMAIN {
            return None;
        }
        let mut p = SETTLEMENT_DOMAIN.len();
        let mut claimant = [0u8; 32];
        claimant.copy_from_slice(&bytes[p..p + 32]);
        p += 32;
        let mut peer = [0u8; 32];
        peer.copy_from_slice(&bytes[p..p + 32]);
        p += 32;
        let mut cur_bytes = [0u8; 4];
        cur_bytes.copy_from_slice(&bytes[p..p + 4]);
        p += 4;
        let mut win_start = [0u8; 8];
        win_start.copy_from_slice(&bytes[p..p + 8]);
        p += 8;
        let mut win_end = [0u8; 8];
        win_end.copy_from_slice(&bytes[p..p + 8]);
        p += 8;
        let mut net = [0u8; 32];
        net.copy_from_slice(&bytes[p..p + 32]);
        p += 32;
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&bytes[p..p + 32]);
        s.copy_from_slice(&bytes[p + 32..p + 64]);
        Some(Self {
            claimant_clerk: AuthKey(claimant),
            peer_clerk: AuthKey(peer),
            currency: u32::from_le_bytes(cur_bytes),
            window_start: u64::from_le_bytes(win_start),
            window_end: u64::from_le_bytes(win_end),
            net_flow: Amount(net),
            signature: Signature { r, s },
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum SettlementError {
    BadSignature,
    PeerMismatch,
    CurrencyMismatch,
    WindowMismatch,
    NetFlowDoesNotCancel,
}

impl HasProofBackend for SettlementClaim {
    fn backend(&self) -> ProofBackend {
        ProofBackend::Signing
    }
}

/// Bilateral reconciliation: two settlement claims against each other.
/// Verifies both signatures, asserts the peer pair / currency / window
/// match, and asserts `sum_commits(a.net_flow, b.net_flow) == identity`
/// (i.e. the two net-flow commitments cancel). The cancellation check
/// is the cryptographic core of bilateral settlement: when both
/// clerks compute their net flow from the same voucher commitments,
/// blindings line up automatically and the sum opens to identity.
///
/// Returns:
/// - `Err(BadSignature)` if either signature fails.
/// - `Err(PeerMismatch)` if the claimant/peer pair doesn't pair up.
/// - `Err(CurrencyMismatch)` / `Err(WindowMismatch)` for shape
///   disagreement.
/// - `Err(NetFlowDoesNotCancel)` if the commitment sum is non-identity.
///
/// In v0.2 each claim will additionally carry a zk proof that
/// `net_flow` correctly aggregates the underlying outgoing/incoming
/// pseudo-account state at `state_root`; until then, this check
/// ensures the two clerks are at least mutually consistent.
pub fn reconcile(
    a: &SettlementClaim,
    b: &SettlementClaim,
) -> Result<(), SettlementError> {
    a.verify_signature()?;
    b.verify_signature()?;
    if a.claimant_clerk != b.peer_clerk || a.peer_clerk != b.claimant_clerk {
        return Err(SettlementError::PeerMismatch);
    }
    if a.currency != b.currency {
        return Err(SettlementError::CurrencyMismatch);
    }
    if a.window_start != b.window_start || a.window_end != b.window_end {
        return Err(SettlementError::WindowMismatch);
    }
    let sum = sum_commits(&a.net_flow, &b.net_flow);
    if !sum.is_zero() {
        return Err(SettlementError::NetFlowDoesNotCancel);
    }
    Ok(())
}

/// Sum two Pedersen commitments. Convenience for downstream tooling
/// that wants to check `claim_a.net_flow + claim_b.net_flow == 0`
/// (with coordinated blindings) on chain.
pub fn sum_commits(a: &Amount, b: &Amount) -> Amount {
    let pa = a.to_point().unwrap_or_else(RistrettoPoint::identity);
    let pb = b.to_point().unwrap_or_else(RistrettoPoint::identity);
    Amount::from_point(&(pa + pb))
}

#[cfg(all(test, feature = "signing"))]
mod tests {
    use super::*;
    use crate::crypto::{Blinding, Keypair};

    #[test]
    fn settlement_claim_round_trip() {
        let claimant = Keypair::generate();
        let peer = Keypair::generate();
        let net = Amount::commit(100, &Blinding::random(&mut rand_core::OsRng));
        let claim = SettlementClaim::sign(
            claimant.public,
            peer.public,
            840,
            1000,
            2000,
            net,
            &claimant.secret,
        );
        assert_eq!(claim.verify_signature(), Ok(()));
        let bytes = claim.to_bytes();
        let parsed = SettlementClaim::from_bytes(&bytes).expect("round-trip");
        assert_eq!(parsed, claim);
        assert_eq!(parsed.verify_signature(), Ok(()));
    }

    #[test]
    fn reconcile_pairs_two_claims() {
        // Bilateral cancellation: c1's net_flow = +commit, c2's net_flow
        // = -commit (the negated point). Their sum is identity.
        let clerk1 = Keypair::generate();
        let clerk2 = Keypair::generate();
        let net = Amount::commit(100, &Blinding::random(&mut rand_core::OsRng));
        let net_neg = Amount::from_point(&-net.to_point().unwrap());
        let c1 = SettlementClaim::sign(
            clerk1.public,
            clerk2.public,
            840,
            1000,
            2000,
            net,
            &clerk1.secret,
        );
        let c2 = SettlementClaim::sign(
            clerk2.public,
            clerk1.public,
            840,
            1000,
            2000,
            net_neg,
            &clerk2.secret,
        );
        assert_eq!(reconcile(&c1, &c2), Ok(()));
    }

    #[test]
    fn reconcile_rejects_non_canceling_net_flow() {
        let clerk1 = Keypair::generate();
        let clerk2 = Keypair::generate();
        let net = Amount::commit(100, &Blinding::random(&mut rand_core::OsRng));
        // Both sides claim +100 (same commit) — books don't cancel.
        let c1 = SettlementClaim::sign(
            clerk1.public,
            clerk2.public,
            840,
            1000,
            2000,
            net,
            &clerk1.secret,
        );
        let c2 = SettlementClaim::sign(
            clerk2.public,
            clerk1.public,
            840,
            1000,
            2000,
            net,
            &clerk2.secret,
        );
        assert_eq!(
            reconcile(&c1, &c2),
            Err(SettlementError::NetFlowDoesNotCancel)
        );
    }

    #[test]
    fn reconcile_rejects_mismatched_pair() {
        let clerk1 = Keypair::generate();
        let clerk2 = Keypair::generate();
        let imposter = Keypair::generate();
        let net = Amount::commit(50, &Blinding::random(&mut rand_core::OsRng));
        let c1 = SettlementClaim::sign(
            clerk1.public,
            clerk2.public,
            840,
            1,
            2,
            net,
            &clerk1.secret,
        );
        let c2 = SettlementClaim::sign(
            imposter.public,
            clerk1.public,
            840,
            1,
            2,
            net,
            &imposter.secret,
        );
        assert_eq!(reconcile(&c1, &c2), Err(SettlementError::PeerMismatch));
    }
}
