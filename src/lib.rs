//! # CipherClerk
//!
//! `no_std + alloc` confidential double-entry ledger. Targets a
//! `riscv32imac` VM and a separate zkVM. The library is purposely
//! split into a small **kernel** (the only part that has to run
//! inside a prover) and a stack of **opt-in privacy modules** layered
//! on top. Default builds ship the kernel only.
//!
//! ## Privacy ladder
//!
//! Each layer is a separate cargo feature; you only pay for what you
//! enable. Higher layers depend on lower ones.
//!
//! | Layer | What's hidden | Feature(s) | Module |
//! |---|---|---|---|
//! | L0 | Nothing — public accounts and amounts | (always on) | [`kernel`], [`types`] |
//! | L1 | Amount values | `viewing-keys` + `voucher` | [`crypto::Amount`], [`viewing_keys`], [`voucher`] |
//! | L2 | Sender ↔ recipient graph | `notes` | [`notes`] |
//! | L3 metadata | Whether *anything* arrived for an account | `fmd-experimental` | [`fmd`] |
//! | L3 payee | Which address belongs to which holder | `stealth-experimental` | [`stealth`] |
//!
//! Cross-cutting:
//!
//! - `signing` — adds [`crypto::sign`] / [`crypto::Keypair`] /
//!   [`crypto::SecretKey`] for off-chain helpers. The kernel only
//!   verifies; signing is host-side.
//! - `helpers` — in-memory [`helpers::MemLedger`] and
//!   [`helpers::MemOracle`]. Tests and showcase only — production
//!   deployments implement [`LedgerState`] / [`Oracle`] against their
//!   own storage.
//! - `disclosure`, `settlement` — selective-disclosure proofs and
//!   bilateral net-flow reconciliation; orthogonal to the L1–L3
//!   ladder.
//!
//! ## Design constraints
//!
//! - **`no_std`.** The kernel runs in a zkVM; the host bridge runs on
//!   bare-metal `riscv32imac`. Heap allocation is via `extern crate
//!   alloc`; everything that can be stack-allocated is.
//! - **Determinism.** No clock reads, no fresh randomness, no I/O
//!   inside the kernel. Public/secret inputs come in through
//!   [`LedgerState`] / [`Oracle`]; outputs are explicit return
//!   values. This is what makes re-execution proofs sound.
//! - **No rolling our own crypto.** Curve arithmetic via
//!   `curve25519-dalek`, hashes via `blake2`, AEAD via
//!   `chacha20poly1305`. Privacy modules port specific published
//!   schemes line-by-line (FMD: Beck/Len/Miers/Green's S-FMD2 +
//!   Penumbra's `decaf377-fmd2` BIP32 variant; stealth addresses:
//!   Penumbra's diversifier scheme).
//!
//! ## Where to start reading
//!
//! Newcomer to the codebase:
//!
//! 1. [`types`] — the data model: [`Account`], [`Transfer`],
//!    [`Entry`], [`Layer`], [`Direction`].
//! 2. [`kernel::apply_batch`] — the one function the zkVM has to run.
//!    Everything else is built around it.
//! 3. [`state::LedgerState`] / [`state::Oracle`] — the storage and
//!    witness boundary. Implement these for your backend.
//! 4. [`proof`] — how integrity proofs are wired (Signature mode is
//!    the built-in baseline; External mode is for plugging in a
//!    privacy-preserving runtime).
//!
//! Adding a privacy layer:
//!
//! - L1 amount privacy: read [`crypto::Amount`] then
//!   [`viewing_keys`] then [`voucher`].
//! - L2 graph privacy: read [`notes`] (note commitments + nullifiers
//!   + pool).
//! - L3 metadata + payee privacy: read [`fmd`] then [`stealth`].
//!
//! ## Documentation
//!
//! - [`docs/src/reference/proofs.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/src/reference/proofs.md)
//!   — proof envelope and per-circuit `Public`/`Secret`/`check`
//!   pattern.
//! - [`docs/src/reference/fmd.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/src/reference/fmd.md)
//!   — FMD construction (standard + compact).
//! - [`docs/src/reference/stealth.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/src/reference/stealth.md)
//!   — stealth-address construction.
//! - [`docs/src/reference/vos-integration.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/src/reference/vos-integration.md)
//!   — host bridge / VOS-actor integration.
//! - [`docs/src/reference/self-audit.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/src/reference/self-audit.md)
//!   — internal-audit findings (no external auditor engaged yet).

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
pub mod snapshot;
pub mod state;
pub mod state_root;
pub mod succinct;
pub mod types;

#[cfg(feature = "helpers")]
pub mod helpers;

#[cfg(test)]
mod kernel_v2;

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
pub use snapshot::{OpeningsOracle, VecLedger};
pub use state::{LedgerState, Oracle};
pub use types::{
    Account, AccountFlags, BalancePair, Direction, Entry, Journal, Layer, Transfer, TransferFlags,
};
