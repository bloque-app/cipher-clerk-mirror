//! Settlement aggregation: per-peer net-flow claims.
//!
//! **Not for value.** A claim's net flow is a number the claiming clerk
//! states: nothing ties it to the clerk's pseudo-account rows, and
//! claims carry no sequence against replay. D5 replaces it with a
//! window statement computed from those rows.
//!
//! At the end of a window (e.g. once a day), each clerk produces a
//! [`SettlementClaim`] for every peer it has done cross-clerk business
//! with: the net flow from the claiming clerk to the peer over that
//! window, in one currency's smallest unit.
//!
//! ## What's in a claim
//!
//! - The **claimant clerk's pubkey** and the **peer clerk's pubkey**
//!   it nets against (bilateral).
//! - The **currency** (`u32` ledger id).
//! - A **window** (`window_start..=window_end` in clerk-stamped
//!   timestamps).
//! - The **net flow**, a signed integer: positive when the claimant
//!   owes the peer.
//! - A **signature** by the claimant's clerk key over everything above.
//!
//! ## How two clerks reconcile
//!
//! When clerk 1 owes clerk 2 100, clerk 1 claims `+100` and clerk 2
//! claims `−100`: the two net flows sum to zero.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::crypto::{AuthKey, Signature, verify_signature};

/// Domain-separation tag for settlement-claim signatures. Distinct
/// from transfer and account signing.
pub const SETTLEMENT_DOMAIN: &[u8] = b"cipher-clerk/settlement/v2";

/// The signing payload's length: the tag, claimant, peer, currency,
/// window and net flow.
const PAYLOAD_LEN: usize = SETTLEMENT_DOMAIN.len() + 32 + 32 + 4 + 8 + 8 + 16;

/// A bilateral settlement claim from `claimant_clerk` against
/// `peer_clerk` for one currency over a time window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementClaim {
    pub claimant_clerk: AuthKey,
    pub peer_clerk: AuthKey,
    pub currency: u32,
    pub window_start: u64,
    pub window_end: u64,
    /// Positive when the claimant owes the peer, negative when the peer
    /// owes the claimant.
    pub net_flow: i128,
    pub signature: Signature,
}

impl SettlementClaim {
    /// Canonical bytes covered by the signature: the domain tag, then
    /// claimant, peer, currency, window and net flow, integers
    /// little-endian.
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PAYLOAD_LEN);
        out.extend_from_slice(SETTLEMENT_DOMAIN);
        out.extend_from_slice(&self.claimant_clerk.0);
        out.extend_from_slice(&self.peer_clerk.0);
        out.extend_from_slice(&self.currency.to_le_bytes());
        out.extend_from_slice(&self.window_start.to_le_bytes());
        out.extend_from_slice(&self.window_end.to_le_bytes());
        out.extend_from_slice(&self.net_flow.to_le_bytes());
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
        net_flow: i128,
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
        let rest = bytes.strip_prefix(SETTLEMENT_DOMAIN)?;
        if bytes.len() != PAYLOAD_LEN + 64 {
            return None;
        }
        let mut input = rest;
        use crate::codec::take;
        let claimant_clerk = AuthKey(take(&mut input)?);
        let peer_clerk = AuthKey(take(&mut input)?);
        let currency = u32::from_le_bytes(take(&mut input)?);
        let window_start = u64::from_le_bytes(take(&mut input)?);
        let window_end = u64::from_le_bytes(take(&mut input)?);
        let net_flow = i128::from_le_bytes(take(&mut input)?);
        let signature = Signature {
            r: take(&mut input)?,
            s: take(&mut input)?,
        };
        Some(Self {
            claimant_clerk,
            peer_clerk,
            currency,
            window_start,
            window_end,
            net_flow,
            signature,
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
    /// A per-currency total leaves `i128`.
    NetFlowOverflows,
}

/// Bilateral reconciliation: two settlement claims against each other.
/// Verifies both signatures, asserts the peer pair, currency and
/// window match, and that the two net flows sum to zero.
///
/// This shows only that the two clerks agree with each other, not that
/// either net flow matches its pseudo-account rows.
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
    if a.net_flow.checked_add(b.net_flow) != Some(0) {
        return Err(SettlementError::NetFlowDoesNotCancel);
    }
    Ok(())
}

/// Per-currency totals produced by [`reconcile_multi_peer`]: the
/// claimant's net flow across all peers in each currency.
pub type AggregatedNetFlow = BTreeMap<u32, i128>;

/// Reconcile a batch of bilateral claim pairs from one claimant
/// against N peers and return the claimant's total net flow per
/// currency (positive when the claimant owes the bundle).
///
/// Each pair is checked by [`reconcile`]. All `mine` claims must
/// additionally share `claimant_clerk == claimant` and one
/// `(window_start, window_end)`. Currency may differ across pairs: the
/// totals are kept per currency, since netting across currencies needs
/// an exchange rate.
///
/// Returns the first error encountered. Empty input is valid and
/// returns an empty map.
pub fn reconcile_multi_peer<'a>(
    claimant: &AuthKey,
    pairs: impl IntoIterator<Item = (&'a SettlementClaim, &'a SettlementClaim)>,
) -> Result<AggregatedNetFlow, SettlementError> {
    let mut sums = AggregatedNetFlow::new();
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
        let total = sums.entry(mine.currency).or_insert(0);
        *total = total
            .checked_add(mine.net_flow)
            .ok_or(SettlementError::NetFlowOverflows)?;
    }
    Ok(sums)
}

#[cfg(all(test, feature = "signing"))]
mod tests {
    use super::*;
    use crate::crypto::Keypair;

    #[test]
    fn settlement_claim_round_trip() {
        let claimant = Keypair::generate();
        let peer = Keypair::generate();
        let claim = SettlementClaim::sign(
            claimant.public,
            peer.public,
            840,
            1000,
            2000,
            100,
            &claimant.secret,
        );
        assert_eq!(claim.verify_signature(), Ok(()));
        let bytes = claim.to_bytes();
        let parsed = SettlementClaim::from_bytes(&bytes).expect("round-trip");
        assert_eq!(parsed, claim);
        assert_eq!(parsed.verify_signature(), Ok(()));
        assert_eq!(SettlementClaim::from_bytes(&bytes[1..]), None);
        assert_eq!(SettlementClaim::from_bytes(&bytes[..bytes.len() - 1]), None);
    }

    #[test]
    fn reconcile_pairs_two_claims() {
        // Clerk 1 owes 100; clerk 2 is owed 100.
        let clerk1 = Keypair::generate();
        let clerk2 = Keypair::generate();
        let c1 = SettlementClaim::sign(
            clerk1.public,
            clerk2.public,
            840,
            1000,
            2000,
            100,
            &clerk1.secret,
        );
        let c2 = SettlementClaim::sign(
            clerk2.public,
            clerk1.public,
            840,
            1000,
            2000,
            -100,
            &clerk2.secret,
        );
        assert_eq!(reconcile(&c1, &c2), Ok(()));
    }

    #[test]
    fn reconcile_rejects_non_canceling_net_flow() {
        let clerk1 = Keypair::generate();
        let clerk2 = Keypair::generate();
        // Both sides claim +100: the books don't cancel.
        let c1 = SettlementClaim::sign(
            clerk1.public,
            clerk2.public,
            840,
            1000,
            2000,
            100,
            &clerk1.secret,
        );
        let c2 = SettlementClaim::sign(
            clerk2.public,
            clerk1.public,
            840,
            1000,
            2000,
            100,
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
        my_net: i128,
    ) -> (SettlementClaim, SettlementClaim) {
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
            -my_net,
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
        let (m1, t1) = signed_pair(&me, &p1, 840, (1, 2), 100);
        let (m2, t2) = signed_pair(&me, &p2, 840, (1, 2), 50);
        let (m3, t3) = signed_pair(&me, &p3, 840, (1, 2), -30);

        let agg = reconcile_multi_peer(&me.public, [(&m1, &t1), (&m2, &t2), (&m3, &t3)])
            .expect("all three pairs reconcile");

        assert_eq!(agg.len(), 1, "single currency in this batch");
        assert_eq!(agg[&840], 120);
    }

    #[test]
    fn reconcile_multi_peer_segregates_by_currency() {
        let me = Keypair::generate();
        let p1 = Keypair::generate();
        let p2 = Keypair::generate();
        let (m_usd, t_usd) = signed_pair(&me, &p1, 840, (1, 2), 100);
        let (m_eur, t_eur) = signed_pair(&me, &p2, 978, (1, 2), 80);

        let agg = reconcile_multi_peer(&me.public, [(&m_usd, &t_usd), (&m_eur, &t_eur)])
            .expect("multi-currency reconciles");

        assert_eq!(agg.len(), 2);
        assert_eq!(agg[&840], 100);
        assert_eq!(agg[&978], 80);
    }

    #[test]
    fn reconcile_multi_peer_rejects_mismatched_window() {
        let me = Keypair::generate();
        let p1 = Keypair::generate();
        let p2 = Keypair::generate();
        let (m1, t1) = signed_pair(&me, &p1, 840, (1, 2), 10);
        let (m2, t2) = signed_pair(&me, &p2, 840, (3, 4), 20); // different window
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
        let (m_stranger, t_stranger) = signed_pair(&stranger, &p, 840, (1, 2), 10);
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
        // Both sides claim the same positive value: the flows don't
        // cancel.
        let m1 = SettlementClaim::sign(me.public, p1.public, 840, 1, 2, 10, &me.secret);
        let t1 = SettlementClaim::sign(p1.public, me.public, 840, 1, 2, 10, &p1.secret);
        assert_eq!(
            reconcile_multi_peer(&me.public, [(&m1, &t1)]),
            Err(SettlementError::NetFlowDoesNotCancel)
        );
    }

    #[test]
    fn reconcile_multi_peer_refuses_a_total_past_i128() {
        let me = Keypair::generate();
        let p1 = Keypair::generate();
        let p2 = Keypair::generate();
        let (m1, t1) = signed_pair(&me, &p1, 840, (1, 2), i128::MAX);
        let (m2, t2) = signed_pair(&me, &p2, 840, (1, 2), 1);
        assert_eq!(
            reconcile_multi_peer(&me.public, [(&m1, &t1), (&m2, &t2)]),
            Err(SettlementError::NetFlowOverflows)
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
        let c1 = SettlementClaim::sign(clerk1.public, clerk2.public, 840, 1, 2, 50, &clerk1.secret);
        let c2 = SettlementClaim::sign(
            imposter.public,
            clerk1.public,
            840,
            1,
            2,
            -50,
            &imposter.secret,
        );
        assert_eq!(reconcile(&c1, &c2), Err(SettlementError::PeerMismatch));
    }
}
