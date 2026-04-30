//! Common imports for users of cipher-clerk.
//!
//! ```rust,ignore
//! use cipher_clerk::prelude::*;
//! ```
//!
//! Brings in the value types, IDs, the `LedgerState` and `Oracle`
//! traits, the `EventStatus` taxonomy, and (with `signing` feature)
//! `Keypair` / `SecretKey`. Use `cipher_clerk::helpers::{MemLedger,
//! MemOracle}` separately if you want the in-memory backends.
//!
//! When roadmap features are enabled, this prelude also re-exports
//! the most-used types from each module (gated behind their feature):
//! - `viewing-keys`: `SpendKey`, `IncomingViewingKey`, `EncryptedEnvelope`.
//! - `voucher`: `Voucher`, `ZkProof`, `VoucherError`.
//! - `notes`: `Note`, `Nullifier`, `NotePool`.
//! - `settlement`: `SettlementClaim`.
//!
//! The proof envelope (`Proof`, `ProofMode`, `ProofError`) is always
//! re-exported. See [`crate::proof`] for the full pattern.

pub use crate::batch::TransferBatch;
pub use crate::conventions::{AccountCode, AccountKind, BankCode, Currency, Iso4217};
pub use crate::proof::{Mode as ProofMode, Proof, ProofError};
pub use crate::error::{EventResult, EventStatus};
pub use crate::ids::{AccountId, EntryId, ExternalId, JournalId, TransferId, TxTemplateId};
pub use crate::state::{LedgerState, Oracle, SnapshotLedger};
pub use crate::types::{
    Account, AccountFlags, BalancePair, Direction, Entry, Journal, Layer, Transfer, TransferFlags,
};
pub use crate::crypto::{Amount, AuthKey, Blinding, Signature};
pub use crate::kernel::CreateAccount;

#[cfg(feature = "signing")]
pub use crate::crypto::{Keypair, SecretKey};

#[cfg(feature = "signing")]
pub use crate::types::transfer::TransferBuilder;

// ----- roadmap-module re-exports -----

#[cfg(feature = "viewing-keys")]
pub use crate::viewing_keys::{EncryptedEnvelope, IncomingViewingKey, SpendKey};

#[cfg(feature = "voucher")]
pub use crate::voucher::{Voucher, VoucherError, ZkProof};

#[cfg(feature = "notes")]
pub use crate::notes::{Note, NotePool, Nullifier};

#[cfg(feature = "settlement")]
pub use crate::settlement::SettlementClaim;
