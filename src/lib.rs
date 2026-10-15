//! # CipherClerk
//!
//! A `no_std + alloc` double-entry ledger kernel, meant to run inside a
//! VOS agent as is. The default build is the operator-readable ledger:
//! plain amounts, authority from the host, point reads and writes, and
//! explicit encodings. The private tier's modules are opt-in and not
//! for value.
//!
//! ## The kernel
//!
//! - [`kernel::apply_batch`] applies transfers, each with the
//!   [`kernel::Authority`] the host proved it acts under, against a
//!   [`state::LedgerState`], and returns one [`EventResult`] per event.
//!   [`kernel::apply_account_creations`] does the same for accounts.
//! - Amounts go through the [`kernel::ValueModel`] seam; the model
//!   shipped is the plain [`kernel::Value`].
//! - The kernel checks no signature and does no curve arithmetic,
//!   hashing or randomness. `docs/kernel-v2.md` states the surface and
//!   its rules.
//! - Every record has one [`codec::Codec`] encoding, led by its version
//!   byte; what is signed is a domain tag, then the record.
//!
//! ## Between spaces
//!
//! - [`conventions::PseudoAccount`]: what a space owes each peer and
//!   what each peer owes it, per currency.
//! - [`payment`]: the [`payment::Payment`] message and the transfers of
//!   both its halves, deduplicated by the external-id set.
//!
//! ## Statements about one account
//!
//! - [`predicates`]: `balance_at_least` and its kin, pure functions of
//!   an account row over its available balance.
//!
//! ## Features
//!
//! - `transport`: rkyv derives on the records, for transports that
//!   speak rkyv. Off by default; nothing hashed, signed or stored uses
//!   them.
//! - `signatures`: `signatures::Signed`, which turns Schnorr-signed
//!   events into authorities for a standalone host.
//! - `signing`: key generation, signing and sealing, for off-VM
//!   tooling, each drawing from an rng its caller passes.
//! - `helpers`: `helpers::MemLedger`, the in-memory reference store, and
//!   the only conveniences that read the OS random source
//!   (`AccountId::from_os_rng()` and its kin, `Keypair::from_os_rng()`).
//! - `settlement`: the window statement over a space's pseudo-accounts
//!   and the bilateral check of two spaces' statements.
//! - `viewing-keys`, `notes`, `fmd-experimental`,
//!   `stealth-experimental`: the private tier, with viewing keys, the
//!   note pool, fuzzy message detection and stealth addresses. Not for
//!   value; their schemes are unaudited.
//!
//! ## Design constraints
//!
//! - **`no_std`.** The kernel builds for `riscv32imac-unknown-none-elf`
//!   and allocates through `alloc`.
//! - **Determinism.** No clock reads, no randomness, no I/O inside the
//!   kernel: inputs come through [`state::LedgerState`] and each
//!   event's authority, outputs are return values, so every replica
//!   reaches the same state.
//! - **Randomness is a parameter.** Ids are the caller's, and every key,
//!   nonce and ephemeral secret comes from an rng the caller passes.
//!   Nothing in the library reads the OS random source unless the
//!   caller passes it or uses a `helpers` convenience (`from_os_rng`):
//!   built without `helpers`, it does not link `getrandom`.
//! - **No rolling our own crypto.** Curve arithmetic via
//!   `curve25519-dalek`, hashes via `blake2`, AEAD via
//!   `chacha20poly1305`. The private-tier modules port published
//!   schemes (FMD: Beck/Len/Miers/Green's S-FMD2 and Penumbra's
//!   `decaf377-fmd2`; stealth addresses: Penumbra's diversifiers).
//!
//! ## Where to start reading
//!
//! 1. [`types`]: [`Account`], [`Transfer`], [`Entry`], [`Layer`],
//!    [`Direction`].
//! 2. [`kernel`]: the rules and their entry points.
//! 3. [`state::LedgerState`]: the storage boundary a host implements.

#![no_std]

extern crate alloc;

pub mod batch;
pub mod codec;
pub mod conventions;
pub mod crypto;
pub mod error;
pub mod ids;
pub mod kernel;
pub mod payment;
pub mod predicates;
pub mod state;
pub mod types;

#[cfg(feature = "helpers")]
pub mod helpers;

#[cfg(feature = "signatures")]
pub mod signatures;

#[cfg(feature = "viewing-keys")]
pub mod viewing_keys;

#[cfg(feature = "settlement")]
pub mod settlement;

#[cfg(feature = "notes")]
pub mod merkle;

#[cfg(feature = "notes")]
pub mod notes;

#[cfg(feature = "fmd-experimental")]
pub mod fmd;

#[cfg(feature = "stealth-experimental")]
pub mod stealth;

pub mod prelude;

pub use kernel::{
    Authority, Authorized, TransferEvent, Value, ValueModel, apply_account_creations, apply_batch,
};

pub use error::{EventResult, EventStatus};
pub use ids::{AccountId, JournalId, Owner, SpaceId, TransferId};
pub use state::{LedgerState, Marker, PendingStatus};
pub use types::{
    Account, AccountFlags, BalancePair, Direction, Entry, Journal, Layer, Transfer, TransferFlags,
};
