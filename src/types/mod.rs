//! The ledger's records, generic over the value model: `Account`,
//! `Transfer`, `Entry`, `Journal`, and the flag types they carry.
//!
//! Each record has one canonical encoding, its `Codec`. The rkyv
//! derives serve transports that already speak rkyv.

pub mod account;
pub mod entry;
pub mod flags;
pub mod journal;
pub mod transfer;

pub use account::{Account, BalancePair};
pub use entry::Entry;
pub use flags::{AccountFlags, Direction, Layer, TransferFlags};
pub use journal::Journal;
pub use transfer::{Transfer, TransferBuilder};
