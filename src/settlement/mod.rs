//! Settlement aggregation: per-peer net-flow claims.
//!
//! **Not for value.** A claim's net flow is a self-reported commitment
//! tied to no voucher, pseudo-account or ledger state, and claims carry
//! no sequence against replay.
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

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::traits::Identity;

use crate::crypto::{Amount, AuthKey, Signature, verify_signature};

pub mod proof;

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
    ///
    /// Body fields are serialized via [`proof::write_body`] — the same
    /// helper [`proof::public_bytes`] uses — so the two payloads
    /// cannot drift on field set, order, or encoding. They differ
    /// only in the domain tag.
    pub fn signing_payload(&self) -> Vec<u8> {
        let public = proof::Public {
            claimant: self.claimant_clerk,
            peer: self.peer_clerk,
            currency: self.currency,
            window_start: self.window_start,
            window_end: self.window_end,
            net_flow_commit: self.net_flow,
        };
        let mut out = Vec::with_capacity(SETTLEMENT_DOMAIN.len() + proof::body_len());
        out.extend_from_slice(SETTLEMENT_DOMAIN);
        proof::write_body(&mut out, &public);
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
pub fn reconcile(a: &SettlementClaim, b: &SettlementClaim) -> Result<(), SettlementError> {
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

/// Per-currency aggregate produced by [`reconcile_multi_peer`]:
/// keyed by currency, value is the Pedersen sum of the claimant's
/// `net_flow` commitments across all peers in that currency.
pub type AggregatedNetFlow = BTreeMap<u32, Amount>;

/// Reconcile a batch of bilateral claim pairs from one claimant
/// against N peers and return per-currency aggregate net-flow
/// commitments (claimant's perspective: positive = claimant owes the
/// bundle).
///
/// Each pair is verified via [`reconcile`] (signatures, peer pairing,
/// currency match, window match, `sum_commits == identity`). All
/// `mine` claims must additionally:
///
/// - share `claimant_clerk == claimant` (one claimant against many
///   peers, not many claimants);
/// - share the same `(window_start, window_end)` (one settlement
///   window per call).
///
/// Currency may differ across pairs — the aggregate is segregated
/// per-currency. Cross-currency netting requires an FX layer and is
/// out of scope for the kernel.
///
/// The aggregate is what chain settlement actually needs: the
/// claimant's *total* outflow per currency this window. Match it
/// against the claimant's pseudo-account treasury delta to confirm
/// the bundle correctly accounts for every peer.
///
/// Returns the first error encountered. Empty input is valid and
/// returns an empty map. A v0.2 variant pairs each aggregate with a
/// zk proof that it correctly aggregates the underlying
/// outgoing/incoming pseudo-account state at the claimant's
/// `state_root`.
pub fn reconcile_multi_peer<'a>(
    claimant: &AuthKey,
    pairs: impl IntoIterator<Item = (&'a SettlementClaim, &'a SettlementClaim)>,
) -> Result<AggregatedNetFlow, SettlementError> {
    let mut sums: BTreeMap<u32, RistrettoPoint> = BTreeMap::new();
    let mut window: Option<(u64, u64)> = None;
    for (mine, peer) in pairs {
        if &mine.claimant_clerk != claimant {
            return Err(SettlementError::PeerMismatch);
        }
        match window {
            None => window = Some((mine.window_start, mine.window_end)),
            Some((s, e)) if s != mine.window_start || e != mine.window_end => {
                return Err(SettlementError::WindowMismatch);
            }
            _ => {}
        }
        reconcile(mine, peer)?;
        let pt = mine
            .net_flow
            .to_point()
            .unwrap_or_else(RistrettoPoint::identity);
        sums.entry(mine.currency)
            .and_modify(|p| *p += pt)
            .or_insert(pt);
    }
    Ok(sums
        .into_iter()
        .map(|(c, p)| (c, Amount::from_point(&p)))
        .collect())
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

    fn signed_pair(
        me: &Keypair,
        peer: &Keypair,
        currency: u32,
        window: (u64, u64),
        my_net: Amount,
    ) -> (SettlementClaim, SettlementClaim) {
        let peer_net = Amount::from_point(&-my_net.to_point().unwrap());
        let mine = SettlementClaim::sign(
            me.public,
            peer.public,
            currency,
            window.0,
            window.1,
            my_net,
            &me.secret,
        );
        let theirs = SettlementClaim::sign(
            peer.public,
            me.public,
            currency,
            window.0,
            window.1,
            peer_net,
            &peer.secret,
        );
        (mine, theirs)
    }

    #[test]
    fn reconcile_multi_peer_aggregates_per_currency() {
        let me = Keypair::generate();
        let p1 = Keypair::generate();
        let p2 = Keypair::generate();
        let p3 = Keypair::generate();

        let n1 = Amount::commit(100, &Blinding::random(&mut rand_core::OsRng));
        let n2 = Amount::commit(50, &Blinding::random(&mut rand_core::OsRng));
        let n3 = Amount::commit(30, &Blinding::random(&mut rand_core::OsRng));
        let (m1, t1) = signed_pair(&me, &p1, 840, (1, 2), n1);
        let (m2, t2) = signed_pair(&me, &p2, 840, (1, 2), n2);
        let (m3, t3) = signed_pair(&me, &p3, 840, (1, 2), n3);

        let agg = reconcile_multi_peer(&me.public, [(&m1, &t1), (&m2, &t2), (&m3, &t3)])
            .expect("all three pairs reconcile");

        assert_eq!(agg.len(), 1, "single currency in this batch");
        let total = agg.get(&840).expect("USD entry");
        let expected = sum_commits(&sum_commits(&n1, &n2), &n3);
        assert_eq!(*total, expected);
    }

    #[test]
    fn reconcile_multi_peer_segregates_by_currency() {
        let me = Keypair::generate();
        let p1 = Keypair::generate();
        let p2 = Keypair::generate();

        let usd_amt = Amount::commit(100, &Blinding::random(&mut rand_core::OsRng));
        let eur_amt = Amount::commit(80, &Blinding::random(&mut rand_core::OsRng));
        let (m_usd, t_usd) = signed_pair(&me, &p1, 840, (1, 2), usd_amt);
        let (m_eur, t_eur) = signed_pair(&me, &p2, 978, (1, 2), eur_amt);

        let agg = reconcile_multi_peer(&me.public, [(&m_usd, &t_usd), (&m_eur, &t_eur)])
            .expect("multi-currency reconciles");

        assert_eq!(agg.len(), 2);
        assert_eq!(*agg.get(&840).unwrap(), usd_amt);
        assert_eq!(*agg.get(&978).unwrap(), eur_amt);
    }

    #[test]
    fn reconcile_multi_peer_rejects_mismatched_window() {
        let me = Keypair::generate();
        let p1 = Keypair::generate();
        let p2 = Keypair::generate();
        let n1 = Amount::commit(10, &Blinding::random(&mut rand_core::OsRng));
        let n2 = Amount::commit(20, &Blinding::random(&mut rand_core::OsRng));
        let (m1, t1) = signed_pair(&me, &p1, 840, (1, 2), n1);
        let (m2, t2) = signed_pair(&me, &p2, 840, (3, 4), n2); // different window
        assert_eq!(
            reconcile_multi_peer(&me.public, [(&m1, &t1), (&m2, &t2)]),
            Err(SettlementError::WindowMismatch)
        );
    }

    #[test]
    fn reconcile_multi_peer_rejects_foreign_claimant() {
        let me = Keypair::generate();
        let stranger = Keypair::generate();
        let p = Keypair::generate();
        let n = Amount::commit(10, &Blinding::random(&mut rand_core::OsRng));
        let (m_stranger, t_stranger) = signed_pair(&stranger, &p, 840, (1, 2), n);
        // We pass `me.public` as the bundle claimant, but the pair was
        // signed by `stranger`.
        assert_eq!(
            reconcile_multi_peer(&me.public, [(&m_stranger, &t_stranger)]),
            Err(SettlementError::PeerMismatch)
        );
    }

    #[test]
    fn reconcile_multi_peer_propagates_pair_failure() {
        let me = Keypair::generate();
        let p1 = Keypair::generate();
        let n1 = Amount::commit(10, &Blinding::random(&mut rand_core::OsRng));
        // Both sides claim the same value (positive) — net flows don't cancel.
        let m1 = SettlementClaim::sign(me.public, p1.public, 840, 1, 2, n1, &me.secret);
        let t1 = SettlementClaim::sign(p1.public, me.public, 840, 1, 2, n1, &p1.secret);
        assert_eq!(
            reconcile_multi_peer(&me.public, [(&m1, &t1)]),
            Err(SettlementError::NetFlowDoesNotCancel)
        );
    }

    #[test]
    fn reconcile_multi_peer_empty_is_ok() {
        let me = Keypair::generate();
        let agg = reconcile_multi_peer(&me.public, core::iter::empty())
            .expect("empty bundle is trivially valid");
        assert!(agg.is_empty());
    }

    #[test]
    fn reconcile_rejects_mismatched_pair() {
        let clerk1 = Keypair::generate();
        let clerk2 = Keypair::generate();
        let imposter = Keypair::generate();
        let net = Amount::commit(50, &Blinding::random(&mut rand_core::OsRng));
        let c1 =
            SettlementClaim::sign(clerk1.public, clerk2.public, 840, 1, 2, net, &clerk1.secret);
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
