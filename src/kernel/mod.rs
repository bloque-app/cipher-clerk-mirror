//! The state-transition kernel.
//!
//! `apply_batch` consumes a slice of `Transfer`s, verifies each one's
//! crypto + invariants against the current `LedgerState` (with private
//! inputs supplied by the `Oracle`), applies state updates, and returns
//! a parallel slice of `EventResult`s.
//!
//! The kernel is pure: no I/O, no clock, no float, no nondeterminism,
//! so every replica that runs a batch reaches the same state.

pub mod apply;
pub mod create_account;
pub mod invariants;
pub(crate) mod staged;
pub mod verify;

pub use apply::apply_batch;
pub use create_account::{CreateAccount, apply_account_creations};
