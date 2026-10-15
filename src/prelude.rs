//! Common imports for users of cipher-clerk.
//!
//! ```
//! use cipher_clerk::prelude::*;
//! ```
//!
//! Brings in the records, ids, the kernel's authority and value types,
//! the `LedgerState` trait, the `EventStatus` taxonomy, and payments
//! between spaces with their pseudo-accounts; with
//! `signing`, `Keypair` and `SecretKey`; with `signatures`, `Signed`.
//! The in-memory store is `cipher_clerk::helpers::MemLedger`.
//!
//! With roadmap features, the most-used types of each module:
//! - `viewing-keys`: `SpendKey`, `IncomingViewingKey`, `EncryptedEnvelope`.
//! - `notes`: `Note`, `Nullifier`, `NotePool`.
//! - `settlement`: `NetFlow`, `Anchor`.

pub use crate::batch::TransferBatch;
pub use crate::conventions::{
    AccountCode, AccountKind, BankCode, Currency, Flow, Holder, Iso4217, PseudoAccount,
};
pub use crate::crypto::{AuthKey, Signature};
pub use crate::error::{EventResult, EventStatus};
pub use crate::ids::{AccountId, ExternalId, JournalId, Owner, SpaceId, TransferId, TxTemplateId};
pub use crate::kernel::{Authority, Authorized, TransferEvent, Value, ValueModel};
pub use crate::payment::{Payment, PaymentError};
pub use crate::state::{LedgerState, PendingStatus};
pub use crate::types::{
    Account, AccountFlags, BalancePair, Direction, Entry, Journal, Layer, Transfer,
    TransferBuilder, TransferFlags,
};

#[cfg(feature = "signing")]
pub use crate::crypto::{Keypair, SecretKey};

#[cfg(feature = "signatures")]
pub use crate::signatures::{SignatureError, Signed};

// ----- roadmap-module re-exports -----

#[cfg(feature = "viewing-keys")]
pub use crate::viewing_keys::{EncryptedEnvelope, IncomingViewingKey, SpendKey};

#[cfg(feature = "notes")]
pub use crate::notes::{Note, NotePool, Nullifier};

#[cfg(feature = "settlement")]
pub use crate::settlement::{Anchor, NetFlow};
