//! The state-transition kernel.
//!
//! [`apply_batch`] takes transfers, each with the [`Authority`] the host
//! proved it acts under and the witness its value model needs, checks
//! every rule against a [`LedgerState`], applies what passes, and
//! returns one [`EventResult`] per event. [`apply_account_creations`]
//! does the same for accounts under a journal's registrar.
//!
//! The kernel is a pure function of its state, its events and the
//! host's timestamp: no I/O, clock, randomness, signature checks, curve
//! arithmetic or hashing, and only point reads and writes. Amounts are
//! touched only through the [`ValueModel`] seam; the model shipped is
//! the plain [`Value`].

mod apply;
mod authority;
mod create_account;
pub mod error;
#[cfg(feature = "helpers")]
pub mod helpers;
mod invariants;
mod staged;
pub mod state;
pub mod types;
mod value;

pub use apply::apply_batch;
pub use authority::{Authority, Authorized, TransferEvent, needs_owner};
pub use create_account::apply_account_creations;
pub use error::{EventResult, EventStatus};
pub use state::{LedgerState, PendingStatus};
pub use types::{
    Account, AccountFlags, BalancePair, Direction, Entry, Journal, Layer, Transfer,
    TransferBuilder, TransferFlags,
};
pub use value::{Net, NetKind, Value, ValueModel};
