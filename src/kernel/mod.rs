//! The state-transition kernel.
//!
//! `apply_batch` consumes a slice of `Transfer`s, verifies each one's
//! crypto + invariants against the current `LedgerState` (with private
//! inputs supplied by the `Oracle`), applies state updates, and returns
//! a parallel slice of `EventResult`s.
//!
//! The kernel is the unit of program that runs in BOTH the main VM and
//! the zkVM prover — its purity (no I/O, no clock, no allocation beyond
//! `alloc::vec::Vec`, no float, no nondeterminism) is what makes
//! re-execution proofs sound.

pub mod apply;
pub mod create_account;
pub mod invariants;
#[cfg(feature = "helpers")]
pub mod proof;
pub(crate) mod staged;
pub mod verify;

pub use apply::apply_batch;
pub use create_account::{apply_account_creations, CreateAccount};
