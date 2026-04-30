//! Disclosure-proof integrity rules — one sub-module per claim shape.
//!
//! See [`crate::proof`] for the public/secret model and proof modes.
//! Disclosure has four claim shapes; each is its own sub-module with
//! a `Public`, a `Secret`, a `check`, and a `public_bytes`.
//!
//! - [`balance_at_least`] — "this account has ≥ N at this state root."
//! - [`transfer_existed`] — "transfer with this id is in the ledger
//!   at this state root." (Merkle membership; `check` is a no-op
//!   today, becoming the membership rule when the matching circuit
//!   lands.)
//! - [`transfer_amount_equals`] — "this transfer's hidden value is N."
//!   `check` enforces that the on-chain `amount_commit` opens to
//!   `(value, blinding)` per the secret.
//! - [`aggregate_in_window`] — "the sum of transfers matching this
//!   filter, in this window, satisfies this claim (≥ / ≤ / ==)."
//!
//! Each sub-module's `public_bytes` uses the SAME domain tag as the
//! corresponding legacy [`super::prove_*`] / [`super::verify_*`]
//! header. This is intentional: a `DisclosureProof` produced by the
//! legacy path is exactly `[public_bytes(public) || 64-byte signature]`,
//! so a CLI verifier can route through
//! [`crate::proof::signature::verify`] using the new
//! `public_bytes` helpers without changing the wire format. The
//! domain tags are still pairwise non-prefix-equal so a balance proof
//! can't be replayed as a transfer proof.

pub mod balance_at_least {
    //! "Account has at least `threshold` at `state_root`."

    use alloc::vec::Vec;

    use crate::ids::AccountId;
    use crate::types::Layer;

    pub const DOMAIN: &[u8] = b"cipher-clerk/disclosure/balance-at-least/v1";

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Public {
        pub account: AccountId,
        pub layer: Layer,
        pub threshold: u64,
        pub state_root: [u8; 32],
    }

    #[derive(Clone, Debug)]
    pub struct Secret {
        /// The account's actual balance at `state_root`.
        pub actual_balance: u64,
    }

    pub fn check(public: &Public, secret: &Secret) {
        assert!(
            secret.actual_balance >= public.threshold,
            "actual_balance < threshold"
        );
    }

    pub fn public_bytes(public: &Public) -> Vec<u8> {
        let mut out = Vec::with_capacity(DOMAIN.len() + 16 + 1 + 8 + 32);
        out.extend_from_slice(DOMAIN);
        out.extend_from_slice(&public.account.0);
        out.push(public.layer.as_byte());
        out.extend_from_slice(&public.threshold.to_le_bytes());
        out.extend_from_slice(&public.state_root);
        out
    }
}

pub mod transfer_existed {
    //! "Transfer with this id is in the ledger at `state_root`."
    //!
    //! Today `check` is a no-op: v0.1 baseline trusts the clerk's
    //! signature. The real rule — Merkle inclusion of `transfer_id`
    //! in the transfer-SMT at `state_root` — needs Merkle witnesses
    //! in the secret and lands alongside the kernel-side state-root
    //! transition circuit.

    use alloc::vec::Vec;

    use crate::ids::TransferId;

    pub const DOMAIN: &[u8] = b"cipher-clerk/disclosure/transfer-existed/v1";

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Public {
        pub transfer_id: TransferId,
        pub state_root: [u8; 32],
    }

    /// Empty for v0.1. A future Merkle-witness field lands when the
    /// state-root transition circuit ships.
    #[derive(Clone, Debug, Default)]
    pub struct Secret {}

    pub fn check(_public: &Public, _secret: &Secret) {
        // v0.1: no local rules. Membership goes here when ready.
    }

    pub fn public_bytes(public: &Public) -> Vec<u8> {
        let mut out = Vec::with_capacity(DOMAIN.len() + 16 + 32);
        out.extend_from_slice(DOMAIN);
        out.extend_from_slice(&public.transfer_id.0);
        out.extend_from_slice(&public.state_root);
        out
    }
}

pub mod transfer_amount_equals {
    //! "Transfer with this id has cleartext value `value`."
    //!
    //! `check` enforces `amount_commit == Pedersen(value, blinding)` —
    //! i.e. the Pedersen commit on the chain-recorded transfer opens
    //! to the claimed cleartext value under a known blinding. The
    //! verifier sees `amount_commit` (it's chain-public) and `value`
    //! (the claim); the prover supplies `blinding`.

    use alloc::vec::Vec;

    use crate::crypto::{Amount, Blinding};
    use crate::ids::TransferId;

    pub const DOMAIN: &[u8] = b"cipher-clerk/disclosure/transfer-amount-equals/v1";

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Public {
        pub transfer_id: TransferId,
        pub value: u64,
        /// The Pedersen commit on the transfer (chain-public).
        pub amount_commit: Amount,
        pub state_root: [u8; 32],
    }

    #[derive(Clone, Debug)]
    pub struct Secret {
        /// Pedersen blinding that opens `amount_commit` to `value`.
        pub blinding: Blinding,
    }

    pub fn check(public: &Public, secret: &Secret) {
        let recomputed = Amount::commit(public.value, &secret.blinding);
        assert_eq!(
            recomputed.0, public.amount_commit.0,
            "amount_commit must equal Pedersen(value, blinding)"
        );
    }

    pub fn public_bytes(public: &Public) -> Vec<u8> {
        let mut out = Vec::with_capacity(DOMAIN.len() + 16 + 8 + 32 + 32);
        out.extend_from_slice(DOMAIN);
        out.extend_from_slice(&public.transfer_id.0);
        out.extend_from_slice(&public.value.to_le_bytes());
        out.extend_from_slice(&public.amount_commit.0);
        out.extend_from_slice(&public.state_root);
        out
    }
}

pub mod aggregate_in_window {
    //! "The sum of transfers matching `filter` in `[t_lo, t_hi]`
    //! satisfies `claim`."
    //!
    //! `check` enforces that:
    //! 1. The Pedersen commit inside `claim` opens to
    //!    `Pedersen(claimed_value, claim_blinding)`.
    //! 2. The actual aggregate satisfies the claim's relation:
    //!    `≥ claimed_value`, `≤ claimed_value`, or `== claimed_value`.

    use alloc::vec::Vec;

    use crate::crypto::{Amount, Blinding};
    use crate::ids::{AccountId, JournalId};
    use crate::types::Direction;

    pub const DOMAIN: &[u8] = b"cipher-clerk/disclosure/aggregate/v1";

    /// Filter selecting which transfers to aggregate.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Filter {
        pub journal: Option<JournalId>,
        pub account: Option<AccountId>,
        pub direction: Option<Direction>,
    }

    /// What's claimed about the aggregate.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Claim {
        AtLeast(Amount),
        AtMost(Amount),
        Equals(Amount),
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Public {
        pub filter: Filter,
        pub t_lo: u64,
        pub t_hi: u64,
        pub claim: Claim,
        pub state_root: [u8; 32],
    }

    #[derive(Clone, Debug)]
    pub struct Secret {
        /// The actual aggregate value over the filter+window.
        pub actual_aggregate: u64,
        /// The cleartext value the public `claim` commits to.
        pub claimed_value: u64,
        /// Blinding that opens the public `claim`'s commitment.
        pub claim_blinding: Blinding,
    }

    pub fn check(public: &Public, secret: &Secret) {
        let claim_commit = match &public.claim {
            Claim::AtLeast(c) | Claim::AtMost(c) | Claim::Equals(c) => c,
        };
        let recomputed = Amount::commit(secret.claimed_value, &secret.claim_blinding);
        assert_eq!(
            recomputed.0, claim_commit.0,
            "claim commit must equal Pedersen(claimed_value, claim_blinding)"
        );
        match public.claim {
            Claim::AtLeast(_) => assert!(
                secret.actual_aggregate >= secret.claimed_value,
                "actual < claimed_value (AtLeast violated)"
            ),
            Claim::AtMost(_) => assert!(
                secret.actual_aggregate <= secret.claimed_value,
                "actual > claimed_value (AtMost violated)"
            ),
            Claim::Equals(_) => assert_eq!(
                secret.actual_aggregate, secret.claimed_value,
                "actual != claimed_value (Equals violated)"
            ),
        }
    }

    pub fn public_bytes(public: &Public) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(DOMAIN);
        serialize_filter(&mut out, &public.filter);
        out.extend_from_slice(&public.t_lo.to_le_bytes());
        out.extend_from_slice(&public.t_hi.to_le_bytes());
        serialize_claim(&mut out, &public.claim);
        out.extend_from_slice(&public.state_root);
        out
    }

    fn serialize_filter(out: &mut Vec<u8>, f: &Filter) {
        match &f.journal {
            Some(j) => {
                out.push(1);
                out.extend_from_slice(&j.0);
            }
            None => out.push(0),
        }
        match &f.account {
            Some(a) => {
                out.push(1);
                out.extend_from_slice(&a.0);
            }
            None => out.push(0),
        }
        match &f.direction {
            Some(Direction::Debit) => out.push(1),
            Some(Direction::Credit) => out.push(2),
            None => out.push(0),
        }
    }

    fn serialize_claim(out: &mut Vec<u8>, c: &Claim) {
        match c {
            Claim::AtLeast(a) => {
                out.push(1);
                out.extend_from_slice(&a.0);
            }
            Claim::AtMost(a) => {
                out.push(2);
                out.extend_from_slice(&a.0);
            }
            Claim::Equals(a) => {
                out.push(3);
                out.extend_from_slice(&a.0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Amount, Blinding};
    use crate::ids::{AccountId, JournalId, TransferId};
    use crate::types::{Direction, Layer};

    // ---- balance_at_least ----

    #[test]
    fn balance_check_passes_at_threshold() {
        let p = balance_at_least::Public {
            account: AccountId([1u8; 16]),
            layer: Layer::Settled,
            threshold: 100,
            state_root: [9u8; 32],
        };
        let s = balance_at_least::Secret { actual_balance: 100 };
        balance_at_least::check(&p, &s);
    }

    #[test]
    fn balance_check_passes_above_threshold() {
        let p = balance_at_least::Public {
            account: AccountId([1u8; 16]),
            layer: Layer::Settled,
            threshold: 100,
            state_root: [9u8; 32],
        };
        let s = balance_at_least::Secret { actual_balance: 250 };
        balance_at_least::check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "actual_balance < threshold")]
    fn balance_check_panics_below_threshold() {
        let p = balance_at_least::Public {
            account: AccountId([1u8; 16]),
            layer: Layer::Settled,
            threshold: 100,
            state_root: [9u8; 32],
        };
        let s = balance_at_least::Secret { actual_balance: 99 };
        balance_at_least::check(&p, &s);
    }

    #[test]
    fn balance_public_bytes_changes_with_threshold() {
        let p1 = balance_at_least::Public {
            account: AccountId([1u8; 16]),
            layer: Layer::Settled,
            threshold: 100,
            state_root: [9u8; 32],
        };
        let mut p2 = p1.clone();
        p2.threshold = 101;
        assert_ne!(
            balance_at_least::public_bytes(&p1),
            balance_at_least::public_bytes(&p2)
        );
    }

    // ---- transfer_existed ----

    #[test]
    fn transfer_existed_check_is_noop() {
        let p = transfer_existed::Public {
            transfer_id: TransferId([2u8; 16]),
            state_root: [3u8; 32],
        };
        let s = transfer_existed::Secret::default();
        transfer_existed::check(&p, &s); // does not panic
    }

    #[test]
    fn transfer_existed_bytes_starts_with_domain() {
        let p = transfer_existed::Public {
            transfer_id: TransferId([2u8; 16]),
            state_root: [3u8; 32],
        };
        assert!(transfer_existed::public_bytes(&p).starts_with(transfer_existed::DOMAIN));
    }

    // ---- transfer_amount_equals ----

    #[test]
    fn transfer_amount_equals_check_passes() {
        let value: u64 = 250;
        let blinding = Blinding::random(&mut rand_core::OsRng);
        let amount_commit = Amount::commit(value, &blinding);
        let p = transfer_amount_equals::Public {
            transfer_id: TransferId([5u8; 16]),
            value,
            amount_commit,
            state_root: [3u8; 32],
        };
        let s = transfer_amount_equals::Secret { blinding };
        transfer_amount_equals::check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "amount_commit must equal")]
    fn transfer_amount_equals_check_panics_on_value_mismatch() {
        let blinding = Blinding::random(&mut rand_core::OsRng);
        let amount_commit = Amount::commit(250, &blinding);
        let p = transfer_amount_equals::Public {
            transfer_id: TransferId([5u8; 16]),
            value: 251, // wrong value
            amount_commit,
            state_root: [3u8; 32],
        };
        let s = transfer_amount_equals::Secret { blinding };
        transfer_amount_equals::check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "amount_commit must equal")]
    fn transfer_amount_equals_check_panics_on_blinding_mismatch() {
        let blinding = Blinding::random(&mut rand_core::OsRng);
        let amount_commit = Amount::commit(250, &blinding);
        let p = transfer_amount_equals::Public {
            transfer_id: TransferId([5u8; 16]),
            value: 250,
            amount_commit,
            state_root: [3u8; 32],
        };
        let s = transfer_amount_equals::Secret {
            blinding: Blinding::random(&mut rand_core::OsRng), // wrong
        };
        transfer_amount_equals::check(&p, &s);
    }

    // ---- aggregate_in_window ----

    fn agg_sample(claim_value: u64, actual: u64, kind: u8) -> (
        aggregate_in_window::Public,
        aggregate_in_window::Secret,
    ) {
        let blinding = Blinding::random(&mut rand_core::OsRng);
        let claimed_commit = Amount::commit(claim_value, &blinding);
        let claim = match kind {
            0 => aggregate_in_window::Claim::AtLeast(claimed_commit),
            1 => aggregate_in_window::Claim::AtMost(claimed_commit),
            _ => aggregate_in_window::Claim::Equals(claimed_commit),
        };
        let public = aggregate_in_window::Public {
            filter: aggregate_in_window::Filter {
                journal: Some(JournalId([7u8; 16])),
                account: None,
                direction: Some(Direction::Debit),
            },
            t_lo: 0,
            t_hi: 1000,
            claim,
            state_root: [3u8; 32],
        };
        let secret = aggregate_in_window::Secret {
            actual_aggregate: actual,
            claimed_value: claim_value,
            claim_blinding: blinding,
        };
        (public, secret)
    }

    #[test]
    fn aggregate_at_least_passes_when_actual_geq() {
        let (p, s) = agg_sample(100, 150, 0);
        aggregate_in_window::check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "AtLeast violated")]
    fn aggregate_at_least_panics_when_actual_less() {
        let (p, s) = agg_sample(100, 99, 0);
        aggregate_in_window::check(&p, &s);
    }

    #[test]
    fn aggregate_at_most_passes_when_actual_leq() {
        let (p, s) = agg_sample(100, 80, 1);
        aggregate_in_window::check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "AtMost violated")]
    fn aggregate_at_most_panics_when_actual_more() {
        let (p, s) = agg_sample(100, 101, 1);
        aggregate_in_window::check(&p, &s);
    }

    #[test]
    fn aggregate_equals_passes_when_match() {
        let (p, s) = agg_sample(100, 100, 2);
        aggregate_in_window::check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "Equals violated")]
    fn aggregate_equals_panics_when_mismatch() {
        let (p, s) = agg_sample(100, 99, 2);
        aggregate_in_window::check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "claim commit must equal")]
    fn aggregate_check_panics_on_claim_blinding_mismatch() {
        let (p, mut s) = agg_sample(100, 150, 0);
        s.claim_blinding = Blinding::random(&mut rand_core::OsRng); // wrong blinding
        aggregate_in_window::check(&p, &s);
    }

    #[test]
    fn all_domains_are_pairwise_non_prefixes() {
        let domains = [
            balance_at_least::DOMAIN,
            transfer_existed::DOMAIN,
            transfer_amount_equals::DOMAIN,
            aggregate_in_window::DOMAIN,
        ];
        for (i, a) in domains.iter().enumerate() {
            for (j, b) in domains.iter().enumerate() {
                if i == j {
                    continue;
                }
                assert!(!a.starts_with(b), "{:?} starts with {:?}", a, b);
                assert!(!b.starts_with(a), "{:?} starts with {:?}", b, a);
            }
        }
    }
}
