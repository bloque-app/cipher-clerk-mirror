#![no_std]

extern crate alloc;

pub mod batch;
pub mod conventions;
pub mod crypto;
pub mod error;
pub mod ids;
pub mod kernel;
pub mod merkle;
pub mod proof;
pub mod refine;
pub mod state;
pub mod types;

#[cfg(feature = "helpers")]
pub mod helpers;

// === Roadmap modules ===
// Skeletons with documented signatures; bodies land in subsequent releases.
// Visible only with the matching feature so default builds stay clean.
#[cfg(feature = "viewing-keys")]
pub mod viewing_keys;

#[cfg(feature = "voucher")]
pub mod voucher;

#[cfg(feature = "disclosure")]
pub mod disclosure;

#[cfg(feature = "settlement")]
pub mod settlement;

#[cfg(feature = "notes")]
pub mod notes;

#[cfg(feature = "fmd-experimental")]
pub mod fmd;

#[cfg(feature = "stealth-experimental")]
pub mod stealth;

pub mod prelude;

pub use kernel::{apply_account_creations, apply_batch};

pub use error::{Error, EventResult, EventStatus};
pub use ids::{AccountId, EntryId, JournalId, TransferId};
pub use state::{LedgerState, Oracle};
pub use types::{
    Account, AccountFlags, BalancePair, Direction, Entry, Journal, Layer, Transfer, TransferFlags,
};
