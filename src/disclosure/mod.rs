//! Disclosure-proof helpers — small "yes/no" claims about ledger state.
//!
//! Each helper packages a single bit-of-truth a clerk can attest to
//! without revealing additional state. Today's bodies are *signed
//! assertions* by the clerk's key — useful when the verifier trusts
//! the clerk's signature. v0.2 swaps the signature for a zk proof
//! (same wire shape, same `verify_*` API), so callers don't change.
//!
//! ## The three claim shapes
//!
//! - [`prove_balance_at_least`] — "this account's balance is ≥ V."
//!   Used by a payee to gate before accepting a payment.
//! - [`prove_transfer_existed`] — "transfer with this id is in the
//!   ledger as of this state root." Useful for receipts.
//! - [`prove_aggregate_in_window`] — "the sum of transfers matching
//!   a filter, in time window [t1, t2], satisfies a public claim."
//!   Used for compliance-style aggregate disclosures.

use alloc::vec::Vec;

use crate::crypto::{verify_signature, Amount, AuthKey, Signature};
use crate::ids::{AccountId, JournalId, TransferId};
use crate::types::{Direction, Layer};

pub mod proof;

const DOMAIN_BAL: &[u8] = b"cipher-clerk/disclosure/balance-at-least/v1";
const DOMAIN_TX: &[u8] = b"cipher-clerk/disclosure/transfer-existed/v1";
const DOMAIN_AGG: &[u8] = b"cipher-clerk/disclosure/aggregate/v1";
const DOMAIN_TX_AMT: &[u8] = b"cipher-clerk/disclosure/transfer-amount-equals/v2";

/// Opaque handle to a disclosure proof. Stable wire shape:
/// `domain tag || serialized claim public inputs || 64-byte signature`
/// (today) or external-runtime proof (`Mode::External`). Verifiers
/// parse the public inputs and call `verify_*`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisclosureProof {
    pub bytes: Vec<u8>,
}

/// Prove an account's balance on a given layer is ≥ a public threshold.
///
/// Today's body is a signed assertion: the clerk attests via its
/// secret key that the claim holds at `state_root`. The verifier
/// checks the signature against the clerk's known pubkey.
#[cfg(feature = "signing")]
pub fn prove_balance_at_least(
    account: AccountId,
    layer: Layer,
    threshold: u64,
    state_root: [u8; 32],
    clerk_secret: &crate::crypto::SecretKey,
) -> DisclosureProof {
    let mut header = Vec::with_capacity(DOMAIN_BAL.len() + 16 + 1 + 8 + 32);
    header.extend_from_slice(DOMAIN_BAL);
    header.extend_from_slice(&account.0);
    header.push(layer.as_byte());
    header.extend_from_slice(&threshold.to_le_bytes());
    header.extend_from_slice(&state_root);
    let sig = clerk_secret.sign(&header, &mut rand_core::OsRng);
    let mut bytes = header;
    bytes.extend_from_slice(&sig.r);
    bytes.extend_from_slice(&sig.s);
    DisclosureProof { bytes }
}

/// Verify a balance-at-least proof. `clerk_key` is the asserting
/// clerk's known public key.
pub fn verify_balance_at_least(
    proof: &DisclosureProof,
    account: AccountId,
    layer: Layer,
    threshold: u64,
    state_root: [u8; 32],
    clerk_key: &AuthKey,
) -> bool {
    let header_len = DOMAIN_BAL.len() + 16 + 1 + 8 + 32;
    if proof.bytes.len() != header_len + 64 {
        return false;
    }
    let mut header = Vec::with_capacity(header_len);
    header.extend_from_slice(DOMAIN_BAL);
    header.extend_from_slice(&account.0);
    header.push(layer.as_byte());
    header.extend_from_slice(&threshold.to_le_bytes());
    header.extend_from_slice(&state_root);
    if proof.bytes[..header_len] != header[..] {
        return false;
    }
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&proof.bytes[header_len..header_len + 32]);
    s.copy_from_slice(&proof.bytes[header_len + 32..]);
    verify_signature(clerk_key, &header, &Signature { r, s })
}

/// Prove a transfer with a given id exists at a given state root.
#[cfg(feature = "signing")]
pub fn prove_transfer_existed(
    transfer_id: TransferId,
    state_root: [u8; 32],
    clerk_secret: &crate::crypto::SecretKey,
) -> DisclosureProof {
    let mut header = Vec::with_capacity(DOMAIN_TX.len() + 16 + 32);
    header.extend_from_slice(DOMAIN_TX);
    header.extend_from_slice(&transfer_id.0);
    header.extend_from_slice(&state_root);
    let sig = clerk_secret.sign(&header, &mut rand_core::OsRng);
    let mut bytes = header;
    bytes.extend_from_slice(&sig.r);
    bytes.extend_from_slice(&sig.s);
    DisclosureProof { bytes }
}

/// Verify a transfer-existed proof.
pub fn verify_transfer_existed(
    proof: &DisclosureProof,
    transfer_id: TransferId,
    state_root: [u8; 32],
    clerk_key: &AuthKey,
) -> bool {
    let header_len = DOMAIN_TX.len() + 16 + 32;
    if proof.bytes.len() != header_len + 64 {
        return false;
    }
    let mut header = Vec::with_capacity(header_len);
    header.extend_from_slice(DOMAIN_TX);
    header.extend_from_slice(&transfer_id.0);
    header.extend_from_slice(&state_root);
    if proof.bytes[..header_len] != header[..] {
        return false;
    }
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&proof.bytes[header_len..header_len + 32]);
    s.copy_from_slice(&proof.bytes[header_len + 32..]);
    verify_signature(clerk_key, &header, &Signature { r, s })
}

/// Prove that a specific transfer's underlying value equals a public
/// `value`. Useful when a payee wants attestation of a specific amount
/// changing hands without revealing other transfer details.
///
/// Wire-format v2: includes the on-chain `amount_commit` Pedersen
/// point in the public-input bytes so the verifier can check the
/// `Pedersen(value, blinding) == amount_commit` binding without
/// needing chain-state lookups. v1 files are not accepted.
#[cfg(feature = "signing")]
pub fn prove_transfer_amount_equals(
    transfer_id: TransferId,
    value: u64,
    amount_commit: Amount,
    state_root: [u8; 32],
    clerk_secret: &crate::crypto::SecretKey,
) -> DisclosureProof {
    let mut header = Vec::with_capacity(DOMAIN_TX_AMT.len() + 16 + 8 + 32 + 32);
    header.extend_from_slice(DOMAIN_TX_AMT);
    header.extend_from_slice(&transfer_id.0);
    header.extend_from_slice(&value.to_le_bytes());
    header.extend_from_slice(&amount_commit.0);
    header.extend_from_slice(&state_root);
    let sig = clerk_secret.sign(&header, &mut rand_core::OsRng);
    let mut bytes = header;
    bytes.extend_from_slice(&sig.r);
    bytes.extend_from_slice(&sig.s);
    DisclosureProof { bytes }
}

/// Verify a transfer-amount-equals proof.
pub fn verify_transfer_amount_equals(
    proof: &DisclosureProof,
    transfer_id: TransferId,
    value: u64,
    amount_commit: Amount,
    state_root: [u8; 32],
    clerk_key: &AuthKey,
) -> bool {
    let header_len = DOMAIN_TX_AMT.len() + 16 + 8 + 32 + 32;
    if proof.bytes.len() != header_len + 64 {
        return false;
    }
    let mut header = Vec::with_capacity(header_len);
    header.extend_from_slice(DOMAIN_TX_AMT);
    header.extend_from_slice(&transfer_id.0);
    header.extend_from_slice(&value.to_le_bytes());
    header.extend_from_slice(&amount_commit.0);
    header.extend_from_slice(&state_root);
    if proof.bytes[..header_len] != header[..] {
        return false;
    }
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&proof.bytes[header_len..header_len + 32]);
    s.copy_from_slice(&proof.bytes[header_len + 32..]);
    verify_signature(clerk_key, &header, &Signature { r, s })
}

/// Prove an aggregate claim over transfers in a time window.
#[cfg(feature = "signing")]
pub fn prove_aggregate_in_window(
    filter: AggregateFilter,
    t_lo: u64,
    t_hi: u64,
    claim: AggregateClaim,
    state_root: [u8; 32],
    clerk_secret: &crate::crypto::SecretKey,
) -> DisclosureProof {
    let mut header = Vec::with_capacity(DOMAIN_AGG.len() + 64);
    header.extend_from_slice(DOMAIN_AGG);
    serialize_filter(&mut header, &filter);
    header.extend_from_slice(&t_lo.to_le_bytes());
    header.extend_from_slice(&t_hi.to_le_bytes());
    serialize_claim(&mut header, &claim);
    header.extend_from_slice(&state_root);
    let sig = clerk_secret.sign(&header, &mut rand_core::OsRng);
    let mut bytes = header;
    bytes.extend_from_slice(&sig.r);
    bytes.extend_from_slice(&sig.s);
    DisclosureProof { bytes }
}

/// Verify an aggregate-in-window proof.
pub fn verify_aggregate_in_window(
    proof: &DisclosureProof,
    filter: AggregateFilter,
    t_lo: u64,
    t_hi: u64,
    claim: AggregateClaim,
    state_root: [u8; 32],
    clerk_key: &AuthKey,
) -> bool {
    let mut header: Vec<u8> = Vec::new();
    header.extend_from_slice(DOMAIN_AGG);
    serialize_filter(&mut header, &filter);
    header.extend_from_slice(&t_lo.to_le_bytes());
    header.extend_from_slice(&t_hi.to_le_bytes());
    serialize_claim(&mut header, &claim);
    header.extend_from_slice(&state_root);
    if proof.bytes.len() != header.len() + 64 {
        return false;
    }
    if proof.bytes[..header.len()] != header[..] {
        return false;
    }
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&proof.bytes[header.len()..header.len() + 32]);
    s.copy_from_slice(&proof.bytes[header.len() + 32..]);
    verify_signature(clerk_key, &header, &Signature { r, s })
}

/// Self-describing parse helpers — extract a proof's public inputs
/// from its byte representation so verifiers can introspect a
/// received proof file before deciding which `verify_*` to call.
impl DisclosureProof {
    /// Returns the proof's domain tag (the leading bytes), useful
    /// for dispatch.
    pub fn kind(&self) -> Option<DisclosureKind> {
        if self.bytes.starts_with(DOMAIN_BAL) {
            return Some(DisclosureKind::BalanceAtLeast);
        }
        // DOMAIN_TX_AMT is a prefix-superset of DOMAIN_TX (both start
        // with `cipher-clerk/disclosure/transfer-`), so check the
        // longer one first.
        if self.bytes.starts_with(DOMAIN_TX_AMT) {
            return Some(DisclosureKind::TransferAmountEquals);
        }
        if self.bytes.starts_with(DOMAIN_TX) {
            return Some(DisclosureKind::TransferExisted);
        }
        if self.bytes.starts_with(DOMAIN_AGG) {
            return Some(DisclosureKind::AggregateInWindow);
        }
        None
    }

    /// Extract the public inputs of a transfer-amount-equals proof
    /// (v2: returns `(transfer_id, value, amount_commit, state_root)`).
    pub fn parse_transfer_amount_equals(
        &self,
    ) -> Option<(TransferId, u64, Amount, [u8; 32])> {
        let header_len = DOMAIN_TX_AMT.len() + 16 + 8 + 32 + 32;
        if self.bytes.len() != header_len + 64 {
            return None;
        }
        if !self.bytes.starts_with(DOMAIN_TX_AMT) {
            return None;
        }
        let mut p = DOMAIN_TX_AMT.len();
        let mut tid = [0u8; 16];
        tid.copy_from_slice(&self.bytes[p..p + 16]);
        p += 16;
        let mut vbytes = [0u8; 8];
        vbytes.copy_from_slice(&self.bytes[p..p + 8]);
        let value = u64::from_le_bytes(vbytes);
        p += 8;
        let mut commit = [0u8; 32];
        commit.copy_from_slice(&self.bytes[p..p + 32]);
        p += 32;
        let mut root = [0u8; 32];
        root.copy_from_slice(&self.bytes[p..p + 32]);
        Some((TransferId(tid), value, Amount(commit), root))
    }

    /// Extract the public inputs of a balance-at-least proof. Returns
    /// `None` if the proof is a different kind or malformed.
    pub fn parse_balance_at_least(&self) -> Option<(AccountId, Layer, u64, [u8; 32])> {
        let header_len = DOMAIN_BAL.len() + 16 + 1 + 8 + 32;
        if self.bytes.len() != header_len + 64 {
            return None;
        }
        if !self.bytes.starts_with(DOMAIN_BAL) {
            return None;
        }
        let mut p = DOMAIN_BAL.len();
        let mut acct = [0u8; 16];
        acct.copy_from_slice(&self.bytes[p..p + 16]);
        p += 16;
        let layer = match self.bytes[p] {
            0 => Layer::Settled,
            1 => Layer::Pending,
            2 => Layer::Encumbrance,
            _ => return None,
        };
        p += 1;
        let mut tbytes = [0u8; 8];
        tbytes.copy_from_slice(&self.bytes[p..p + 8]);
        let threshold = u64::from_le_bytes(tbytes);
        p += 8;
        let mut root = [0u8; 32];
        root.copy_from_slice(&self.bytes[p..p + 32]);
        Some((AccountId(acct), layer, threshold, root))
    }

    /// Extract the public inputs of a transfer-existed proof.
    pub fn parse_transfer_existed(&self) -> Option<(TransferId, [u8; 32])> {
        let header_len = DOMAIN_TX.len() + 16 + 32;
        if self.bytes.len() != header_len + 64 {
            return None;
        }
        if !self.bytes.starts_with(DOMAIN_TX) {
            return None;
        }
        let mut p = DOMAIN_TX.len();
        let mut tid = [0u8; 16];
        tid.copy_from_slice(&self.bytes[p..p + 16]);
        p += 16;
        let mut root = [0u8; 32];
        root.copy_from_slice(&self.bytes[p..p + 32]);
        Some((TransferId(tid), root))
    }
}

/// What kind of claim a [`DisclosureProof`] holds. Returned by
/// [`DisclosureProof::kind`] so verifiers can dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisclosureKind {
    BalanceAtLeast,
    TransferExisted,
    AggregateInWindow,
    TransferAmountEquals,
}

/// Filter selecting which transfers to aggregate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AggregateFilter {
    pub journal: Option<JournalId>,
    pub account: Option<AccountId>,
    pub direction: Option<Direction>,
}

/// Public assertion about the aggregate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AggregateClaim {
    /// "The aggregate is at least this commitment's value."
    AtLeast(Amount),
    /// "The aggregate is at most this commitment's value."
    AtMost(Amount),
    /// "The aggregate equals this commitment exactly."
    Equals(Amount),
}

fn serialize_filter(out: &mut Vec<u8>, f: &AggregateFilter) {
    match &f.journal {
        Some(j) => { out.push(1); out.extend_from_slice(&j.0); }
        None => out.push(0),
    }
    match &f.account {
        Some(a) => { out.push(1); out.extend_from_slice(&a.0); }
        None => out.push(0),
    }
    match &f.direction {
        Some(Direction::Debit)  => out.push(1),
        Some(Direction::Credit) => out.push(2),
        None => out.push(0),
    }
}

fn serialize_claim(out: &mut Vec<u8>, c: &AggregateClaim) {
    match c {
        AggregateClaim::AtLeast(a) => { out.push(1); out.extend_from_slice(&a.0); }
        AggregateClaim::AtMost(a)  => { out.push(2); out.extend_from_slice(&a.0); }
        AggregateClaim::Equals(a)  => { out.push(3); out.extend_from_slice(&a.0); }
    }
}

#[cfg(all(test, feature = "signing"))]
mod tests {
    use super::*;
    use crate::crypto::{Blinding, Keypair};

    #[test]
    fn domain_tags_are_pairwise_non_prefixes() {
        // The `kind()` dispatch checks `bytes.starts_with(DOMAIN_*)`,
        // ordered to handle DOMAIN_TX_AMT before DOMAIN_TX. This test
        // asserts the set is *fully* prefix-free in both directions —
        // adding a new tag that's a prefix-superset of an existing one
        // requires updating `kind()` and re-running this test.
        let tags: &[&[u8]] = &[DOMAIN_BAL, DOMAIN_TX, DOMAIN_AGG, DOMAIN_TX_AMT];
        for (i, &a) in tags.iter().enumerate() {
            for (j, &b) in tags.iter().enumerate() {
                if i == j { continue; }
                assert!(
                    !b.starts_with(a) || a.len() == b.len(),
                    "domain tag {a:?} is a strict prefix of {b:?} — \
                     update DisclosureProof::kind() to dispatch correctly"
                );
            }
        }
    }

    #[test]
    fn balance_proof_round_trips() {
        let clerk = Keypair::generate();
        let acct = AccountId::random();
        let proof = prove_balance_at_least(acct, Layer::Settled, 100, [42u8; 32], &clerk.secret);
        assert!(verify_balance_at_least(
            &proof, acct, Layer::Settled, 100, [42u8; 32], &clerk.public,
        ));
    }

    #[test]
    fn balance_proof_rejects_changed_inputs() {
        let clerk = Keypair::generate();
        let acct = AccountId::random();
        let proof = prove_balance_at_least(acct, Layer::Settled, 100, [42u8; 32], &clerk.secret);
        // Different threshold rejects.
        assert!(!verify_balance_at_least(
            &proof, acct, Layer::Settled, 200, [42u8; 32], &clerk.public,
        ));
        // Different account rejects.
        let other = AccountId::random();
        assert!(!verify_balance_at_least(
            &proof, other, Layer::Settled, 100, [42u8; 32], &clerk.public,
        ));
        // Wrong clerk pubkey rejects.
        let imposter = Keypair::generate();
        assert!(!verify_balance_at_least(
            &proof, acct, Layer::Settled, 100, [42u8; 32], &imposter.public,
        ));
    }

    #[test]
    fn transfer_existed_round_trips() {
        let clerk = Keypair::generate();
        let tid = TransferId::random();
        let proof = prove_transfer_existed(tid, [9u8; 32], &clerk.secret);
        assert!(verify_transfer_existed(&proof, tid, [9u8; 32], &clerk.public));
        // Wrong root rejects.
        assert!(!verify_transfer_existed(&proof, tid, [10u8; 32], &clerk.public));
    }

    #[test]
    fn transfer_amount_equals_round_trips() {
        let clerk = Keypair::generate();
        let tid = TransferId::random();
        let blinding = crate::crypto::Blinding::random(&mut rand_core::OsRng);
        let amt = Amount::commit(250, &blinding);
        let other_amt = Amount::commit(250, &crate::crypto::Blinding::random(&mut rand_core::OsRng));
        let proof = prove_transfer_amount_equals(tid, 250, amt, [11u8; 32], &clerk.secret);
        assert!(verify_transfer_amount_equals(&proof, tid, 250, amt, [11u8; 32], &clerk.public));
        // Different value rejects.
        assert!(!verify_transfer_amount_equals(&proof, tid, 251, amt, [11u8; 32], &clerk.public));
        // Different amount_commit rejects (different blinding).
        assert!(!verify_transfer_amount_equals(&proof, tid, 250, other_amt, [11u8; 32], &clerk.public));
        // Different transfer rejects.
        assert!(!verify_transfer_amount_equals(&proof, TransferId::random(), 250, amt, [11u8; 32], &clerk.public));
        // kind() identifies it.
        assert_eq!(proof.kind(), Some(DisclosureKind::TransferAmountEquals));
        let (parsed_tid, parsed_v, parsed_amt, parsed_root) =
            proof.parse_transfer_amount_equals().unwrap();
        assert_eq!(parsed_tid.0, tid.0);
        assert_eq!(parsed_v, 250);
        assert_eq!(parsed_amt.0, amt.0);
        assert_eq!(parsed_root, [11u8; 32]);
    }

    #[test]
    fn aggregate_round_trips() {
        let clerk = Keypair::generate();
        let amt = Amount::commit(500, &Blinding::random(&mut rand_core::OsRng));
        let filter = AggregateFilter {
            journal: Some(JournalId::random()),
            account: None,
            direction: Some(Direction::Debit),
        };
        let claim = AggregateClaim::AtMost(amt);
        let proof = prove_aggregate_in_window(
            filter.clone(), 1000, 2000, claim.clone(), [3u8; 32], &clerk.secret,
        );
        assert!(verify_aggregate_in_window(
            &proof, filter.clone(), 1000, 2000, claim.clone(), [3u8; 32], &clerk.public,
        ));
        // Different time window rejects.
        assert!(!verify_aggregate_in_window(
            &proof, filter, 1000, 3000, claim, [3u8; 32], &clerk.public,
        ));
    }
}
