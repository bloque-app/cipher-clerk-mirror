//! Kernel state-transition integrity rules — what's true if a batch
//! of transfers was honestly applied.
//!
//! See [`crate::proof`] for the public/secret model and proof modes.
//!
//! ## What this circuit closes
//!
//! Voucher / settlement / disclosure / notes proofs each leave a gap:
//! the *state-root transition* itself is asserted, not proven. That
//! gap closes here. A proof of [`check`] passing is a proof that
//! `apply_batch_refine` would deterministically take the secret
//! `snapshot` from `root_before` to `root_after` when fed `events`,
//! producing the per-event statuses summarized by `event_results_digest`.
//!
//! Once a verifier is convinced of the kernel-level transition, the
//! per-circuit proofs can anchor against the same `root_before` /
//! `root_after` and trust them.
//!
//! ## Public — what everyone sees
//!
//! - `root_before` / `root_after` — kernel SMT roots before and after
//!   applying the batch.
//! - `events_digest` — `blake2b_256` over the canonical signing
//!   payload of each [`Transfer`] in the batch (in order).
//! - `event_results_digest` — `blake2b_256` over the canonical
//!   `(timestamp, status)` of each per-event result (in order).
//! - `batch_seed_timestamp` — the kernel's deterministic timestamp
//!   anchor.
//!
//! ## Secret — what only the prover has
//!
//! - `snapshot` — a [`crate::state::LedgerState`] at `root_before`.
//!   For v0.1 this is the full ledger; future witness-shrinking work
//!   can swap to per-touched-leaf Merkle witnesses without changing
//!   the `Public` shape.
//! - `oracle` — an [`crate::state::Oracle`] with pre-recorded answers
//!   for the batch's commitment openings.
//! - `events` — the batch of transfers being applied.
//!
//! ## Check
//!
//! [`check`] runs the kernel via [`apply_batch_refine`] + replay,
//! verifying:
//!
//! 1. `snapshot.root() == root_before`.
//! 2. The blake2b digest of `events.signing_payload()` matches
//!    `events_digest`.
//! 3. After running `apply_batch_refine` and replaying its
//!    `StateDelta` against a snapshot copy, the resulting root equals
//!    `root_after`.
//! 4. The blake2b digest of the per-event results matches
//!    `event_results_digest`.

use alloc::vec::Vec;

use crate::crypto::blake2b_256;
use crate::error::EventResult;
use crate::refine::apply_batch_refine;
use crate::state::{LedgerState, Oracle};
use crate::types::Transfer;

/// Domain-separation tag for kernel-proof public-input bytes.
pub const KERNEL_PROOF_DOMAIN: &[u8] = b"cipher-clerk/kernel-proof/v1";

/// What the verifier sees about the batch transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Public {
    pub root_before: [u8; 32],
    pub root_after: [u8; 32],
    pub events_digest: [u8; 32],
    pub event_results_digest: [u8; 32],
    pub batch_seed_timestamp: u64,
}

/// What only the prover knows: the snapshot, the oracle, and the
/// actual transfer batch. Generic over `S: LedgerState + Clone` and
/// `O: Oracle + Clone` so any user-provided storage backend slots in
/// — not just `MemLedger`/`MemOracle`. `Secret` does not derive
/// `Debug` because `oracle` may carry blinding factors.
#[derive(Clone)]
pub struct Secret<S, O>
where
    S: LedgerState + Clone,
    O: Oracle + Clone,
{
    pub snapshot: S,
    pub oracle: O,
    pub events: Vec<Transfer>,
}

/// Run the kernel state-transition rules. Panics on any rule violation.
pub fn check<S, O>(public: &Public, secret: &Secret<S, O>)
where
    S: LedgerState + Clone,
    O: Oracle + Clone,
{
    assert_eq!(
        secret.snapshot.root(),
        public.root_before,
        "snapshot.root() != root_before"
    );

    let computed_events_digest = digest_events(&secret.events);
    assert_eq!(
        computed_events_digest, public.events_digest,
        "blake2b digest of events does not match events_digest"
    );

    let mut refine_oracle = secret.oracle.clone();
    let refined = apply_batch_refine(
        &secret.snapshot,
        &secret.events,
        &mut refine_oracle,
        public.batch_seed_timestamp,
    );

    let mut applied = secret.snapshot.clone();
    let mut accumulate_oracle = secret.oracle.clone();
    refined.delta.apply(&mut applied, &mut accumulate_oracle);
    assert_eq!(
        applied.root(),
        public.root_after,
        "post-apply root != root_after"
    );

    let computed_results_digest = digest_event_results(&refined.results);
    assert_eq!(
        computed_results_digest, public.event_results_digest,
        "blake2b digest of event results does not match event_results_digest"
    );
}

/// Canonical, domain-separated public-input bytes the verifier checks
/// the proof against.
pub fn public_bytes(public: &Public) -> Vec<u8> {
    let mut out = Vec::with_capacity(KERNEL_PROOF_DOMAIN.len() + 32 * 4 + 8);
    out.extend_from_slice(KERNEL_PROOF_DOMAIN);
    out.extend_from_slice(&public.root_before);
    out.extend_from_slice(&public.root_after);
    out.extend_from_slice(&public.events_digest);
    out.extend_from_slice(&public.event_results_digest);
    out.extend_from_slice(&public.batch_seed_timestamp.to_le_bytes());
    out
}

/// Compute the canonical events digest used by [`check`] / [`Public`].
/// Concatenates each transfer's `signing_payload()` (length-prefixed)
/// and hashes via blake2b-256 with a domain-separated tag. Constructing
/// `Public` in production usually goes through this helper.
pub fn digest_events(events: &[Transfer]) -> [u8; 32] {
    const EVENTS_TAG: &[u8] = b"cipher-clerk/kernel-proof/events/v1";
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(&(events.len() as u32).to_le_bytes());
    for e in events {
        let payload = e.signing_payload();
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&payload);
    }
    blake2b_256(EVENTS_TAG, &[&buf])
}

/// Compute the canonical event-results digest. Concatenates each
/// result's `(timestamp_le_8, status_u32_le_4)` pair and hashes via
/// blake2b-256 with a domain-separated tag.
pub fn digest_event_results(results: &[EventResult]) -> [u8; 32] {
    const RESULTS_TAG: &[u8] = b"cipher-clerk/kernel-proof/results/v1";
    let mut buf: Vec<u8> = Vec::with_capacity(4 + results.len() * 12);
    buf.extend_from_slice(&(results.len() as u32).to_le_bytes());
    for r in results {
        buf.extend_from_slice(&r.timestamp.to_le_bytes());
        buf.extend_from_slice(&(r.status as u32).to_le_bytes());
    }
    blake2b_256(RESULTS_TAG, &[&buf])
}

#[cfg(test)]
#[cfg(all(feature = "signing", feature = "helpers"))]
mod tests {
    use super::*;
    use crate::error::EventStatus;
    use crate::helpers::{MemLedger, MemOracle};
    use crate::prelude::*;

    fn build_sample() -> (Public, Secret<MemLedger, MemOracle>) {
        let mut ledger = MemLedger::new();
        let mut oracle = MemOracle::new();
        let registrar = Keypair::generate();
        let journal = ledger.bootstrap_journal(registrar.public, 1);

        let alice_kp = Keypair::generate();
        let bob_kp = Keypair::generate();
        let alice = Account::open(
            AccountKind::Asset,
            journal,
            alice_kp.public,
            Iso4217::USD,
            BankCode::Vault,
        );
        let bob = Account::open(
            AccountKind::Liability,
            journal,
            bob_kp.public,
            Iso4217::USD,
            BankCode::Checking,
        );
        let creates = crate::apply_account_creations(
            &mut ledger,
            &[
                CreateAccount::signed(alice.clone(), &registrar.secret),
                CreateAccount::signed(bob.clone(), &registrar.secret),
            ],
            &mut oracle,
            500_000,
        );
        for r in &creates {
            assert_eq!(r.status, EventStatus::Created);
        }

        let amt = oracle.commit(100);
        let t = Transfer::builder(journal)
            .debit(&alice, Layer::Settled, amt)
            .credit(&bob, Layer::Settled, amt)
            .signed_with(&[(&alice, &alice_kp.secret)]);

        let snapshot = ledger.clone();
        let snapshot_oracle = oracle.clone();
        let events = alloc::vec![t];
        let batch_seed_timestamp = 600_000_u64;

        // Compute what root_after will be by replaying.
        let mut probe = ledger.clone();
        let mut probe_oracle = oracle.clone();
        let results = crate::apply_batch(
            &mut probe,
            &events,
            &mut probe_oracle,
            batch_seed_timestamp,
        );
        let root_after = probe.root();
        let event_results_digest = digest_event_results(&results);
        let events_digest = digest_events(&events);

        let public = Public {
            root_before: snapshot.root(),
            root_after,
            events_digest,
            event_results_digest,
            batch_seed_timestamp,
        };
        let secret = Secret {
            snapshot,
            oracle: snapshot_oracle,
            events,
        };
        (public, secret)
    }

    #[test]
    fn check_passes_on_honest_transition() {
        let (p, s) = build_sample();
        check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "snapshot.root() != root_before")]
    fn check_panics_on_root_before_mismatch() {
        let (mut p, s) = build_sample();
        p.root_before = [0xff; 32];
        check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "post-apply root != root_after")]
    fn check_panics_on_root_after_mismatch() {
        let (mut p, s) = build_sample();
        p.root_after = [0xff; 32];
        check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "events_digest")]
    fn check_panics_on_events_digest_mismatch() {
        let (mut p, s) = build_sample();
        p.events_digest = [0xff; 32];
        check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "event_results_digest")]
    fn check_panics_on_results_digest_mismatch() {
        let (mut p, s) = build_sample();
        p.event_results_digest = [0xff; 32];
        check(&p, &s);
    }

    #[test]
    fn empty_batch_is_a_valid_transition() {
        let mut ledger = MemLedger::new();
        let oracle = MemOracle::new();
        let registrar = Keypair::generate();
        let _journal = ledger.bootstrap_journal(registrar.public, 1);
        let snapshot = ledger.clone();
        let events: Vec<Transfer> = alloc::vec![];
        let public = Public {
            root_before: snapshot.root(),
            root_after: snapshot.root(),
            events_digest: digest_events(&events),
            event_results_digest: digest_event_results(&[]),
            batch_seed_timestamp: 1_000,
        };
        let secret = Secret {
            snapshot,
            oracle,
            events,
        };
        check(&public, &secret);
    }

    #[test]
    fn public_bytes_layout_is_pinned() {
        let (p, _) = build_sample();
        let b = public_bytes(&p);
        assert!(b.starts_with(KERNEL_PROOF_DOMAIN));
        assert_eq!(b.len(), KERNEL_PROOF_DOMAIN.len() + 32 * 4 + 8);
    }

    #[test]
    fn public_bytes_changes_with_root_after() {
        let (p, _) = build_sample();
        let baseline = public_bytes(&p);
        let mut p2 = p.clone();
        p2.root_after = [9u8; 32];
        assert_ne!(baseline, public_bytes(&p2));
    }

    #[test]
    fn digest_events_is_deterministic() {
        // Same events → same digest.
        let (p, s) = build_sample();
        assert_eq!(digest_events(&s.events), p.events_digest);
        // Re-running the helper on the same input is stable.
        let again = digest_events(&s.events);
        assert_eq!(again, p.events_digest);
    }

    #[test]
    fn digest_events_changes_when_events_change() {
        let (_, s) = build_sample();
        let baseline = digest_events(&s.events);
        let mut twice = s.events.clone();
        twice.extend(s.events.iter().cloned());
        assert_ne!(baseline, digest_events(&twice));
    }
}
