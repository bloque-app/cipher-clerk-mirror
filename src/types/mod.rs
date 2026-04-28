//! Value types: `Account`, `Transfer`, `Entry`, plus their flag enums.
//!
//! All types derive `Archive` so the wire/Merkle/canonical-bytes form is
//! the rkyv-archived layout. The kernel reads `&Archived<T>` views; only
//! constructors and host-side code touch the unarchived form directly.

pub mod account;
pub mod entry;
pub mod flags;
pub mod journal;
pub mod transfer;

pub use account::{Account, BalancePair};
pub use entry::Entry;
pub use flags::{AccountFlags, Direction, Layer, TransferFlags};
pub use journal::Journal;
pub use transfer::Transfer;
