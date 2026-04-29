//! Disclosure-proof helpers — small "yes/no" claims about ledger state.
//!
//! **Roadmap module — types and signatures are visible; bodies land in v0.2.**
//!
//! When a third party asks "does account X have at least V?" or "did
//! transfer T happen?", the clerk can answer with a *disclosure proof*:
//! a zk proof of a single bit-of-truth, with no other state revealed.
//!
//! Each helper here is a thin wrapper around cipher-clerk's existing
//! kernel primitives. They package a verification routine as a
//! zkpvm-target program. The clerk runs the program inside zkpvm with
//! the relevant oracle data; the asker verifies the produced proof.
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

use crate::crypto::Amount;
use crate::ids::{AccountId, JournalId, TransferId};
use crate::types::{Direction, Layer};

/// Opaque handle to a disclosure proof. Same wire shape as
/// [`crate::voucher::ZkProof`] when the `voucher` feature is on; kept
/// independent here so `disclosure` can be enabled in isolation.
pub struct DisclosureProof {
    pub bytes: alloc::vec::Vec<u8>,
}

/// Prove an account's balance on a given layer is ≥ a public threshold.
///
/// `state_root` pins the answer to a specific ledger snapshot. The
/// proof reveals exactly one bit: the threshold check passes.
pub fn prove_balance_at_least(
    _account: AccountId,
    _layer: Layer,
    _threshold: u64,
    _state_root: [u8; 32],
) -> DisclosureProof {
    todo!("v0.2: balance-read + range-check program; trace + prove")
}

/// Prove a transfer with a given id exists at a given state root.
pub fn prove_transfer_existed(
    _transfer_id: TransferId,
    _state_root: [u8; 32],
) -> DisclosureProof {
    todo!("v0.2: Merkle-membership proof in transfer index")
}

/// Prove an aggregate claim over transfers in a time window.
///
/// `claim` is a public assertion the verifier checks (e.g. "sum ≤ V");
/// the prover witnesses the matching transfers' commitments and
/// homomorphically sums them.
pub fn prove_aggregate_in_window(
    _filter: AggregateFilter,
    _t_lo: u64,
    _t_hi: u64,
    _claim: AggregateClaim,
    _state_root: [u8; 32],
) -> DisclosureProof {
    todo!("v0.2: filtered range scan + homomorphic sum + claim check")
}

/// Filter selecting which transfers to aggregate.
pub struct AggregateFilter {
    pub journal: Option<JournalId>,
    pub account: Option<AccountId>,
    pub direction: Option<Direction>,
}

/// Public assertion about the aggregate.
pub enum AggregateClaim {
    /// "The aggregate is at least this commitment's value."
    AtLeast(Amount),
    /// "The aggregate is at most this commitment's value."
    AtMost(Amount),
    /// "The aggregate equals this commitment exactly."
    Equals(Amount),
}
