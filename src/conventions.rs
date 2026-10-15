//! Application-level taxonomy on top of the kernel's raw fields.
//!
//! The kernel stores `Account.ledger: u32`, `Account.code: u16`, and
//! `Account.normal_balance: Direction { Debit, Credit }`. None of those
//! mean anything to the kernel beyond their wire-level shape. This
//! module provides the conventional names application code expects:
//!
//! - [`AccountKind`] — the 5-way Asset / Liability / Equity / Revenue
//!   / Expense classification, mapped down to the kernel's 2-valued
//!   `Direction`.
//! - [`Currency`] + [`Iso4217`] — typed currency tags. Implement the
//!   trait on your own enum to refer to currencies by name; the
//!   trait's blanket `impl for u32` keeps numeric literals working.
//! - [`AccountCode`] + [`BankCode`] — same pattern for the `u16`
//!   account-type tag.
//! - [`Holder`] — who may own which kind of account on a ledger that
//!   holds deposits.
//!
//! Bring your own currency enum for crypto / multi-asset deployments:
//!
//! ```
//! use cipher_clerk::prelude::*;
//!
//! #[derive(Clone, Copy)]
//! pub enum MyAssets { Usd, Usdc, EthMainnet, CustomToken(u16) }
//!
//! impl Currency for MyAssets {
//!     fn as_ledger_id(self) -> u32 {
//!         match self {
//!             MyAssets::Usd        => 840,
//!             MyAssets::Usdc       => 200_840,
//!             MyAssets::EthMainnet => 200_001,
//!             MyAssets::CustomToken(n) => 1_000_000 + n as u32,
//!         }
//!     }
//! }
//!
//! let (journal, alice) = (JournalId([1; 16]), [0xA1; 32]);
//! let kind = AccountKind::Liability;
//! assert!(Holder::User(alice).may_hold(kind));
//! let acct = Account::<Value>::new(
//!     AccountId([2; 16]), journal, alice, MyAssets::Usdc, BankCode::Checking, kind.normal_balance(),
//! );
//! assert_eq!(acct.ledger, 200_840);
//! ```
//!
//! The `u32` lives in the wire format; two accounts with different
//! `ledger` ids cannot transact directly, regardless of which enum
//! produced the id. Pick a stable allocation per deployment.

use crate::ids::Owner;
use crate::types::Direction;

/// Application taxonomy of account kinds. Five values mapping down to
/// the kernel's two `Direction`s for `normal_balance`.
///
/// - **Asset** / **Expense** → debit-normal (balance grows on debit).
/// - **Liability** / **Equity** / **Revenue** → credit-normal (balance
///   grows on credit).
///
/// The kernel only sees the resulting `Direction`; the 5-way
/// distinction is yours to organize your chart-of-accounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountKind {
    Asset,
    Liability,
    Equity,
    Revenue,
    Expense,
}

impl AccountKind {
    pub fn normal_balance(self) -> Direction {
        match self {
            AccountKind::Asset | AccountKind::Expense => Direction::Debit,
            AccountKind::Liability | AccountKind::Equity | AccountKind::Revenue => {
                Direction::Credit
            }
        }
    }
}

/// Who holds an account on a ledger that holds deposits.
///
/// The authority rule trusts a debit-normal account's owner to vouch
/// that its asset grew: debiting it needs no one else. So only a party
/// trusted with that, the operator or a custodian, may own one. A user
/// owns what the ledger owes them, which is credit-normal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holder {
    /// The operator or a custodian, trusted to vouch for assets.
    Operator(Owner),
    /// A customer of the ledger.
    User(Owner),
}

impl Holder {
    pub fn owner(self) -> Owner {
        match self {
            Holder::Operator(owner) | Holder::User(owner) => owner,
        }
    }

    /// Whether this holder may own an account of `kind`.
    pub fn may_hold(self, kind: AccountKind) -> bool {
        matches!(self, Holder::Operator(_)) || kind.normal_balance() == Direction::Credit
    }
}

/// A user was to own a debit-normal account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserMayNotHold(pub AccountKind);

/// Conversion to the kernel's 32-bit currency tag stored in
/// `Account.ledger`.
///
/// Two accounts can only transact when their `ledger` ids match — the
/// kernel enforces that on the underlying `u32`, regardless of which
/// type produced it.
pub trait Currency: Copy {
    fn as_ledger_id(self) -> u32;
}

impl Currency for u32 {
    fn as_ledger_id(self) -> u32 {
        self
    }
}

/// Built-in fiat currency conventions following ISO 4217 (codes < 1000).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Iso4217 {
    USD,
    EUR,
    GBP,
    JPY,
    CHF,
    CAD,
}

impl Currency for Iso4217 {
    fn as_ledger_id(self) -> u32 {
        match self {
            Iso4217::USD => 840,
            Iso4217::EUR => 978,
            Iso4217::GBP => 826,
            Iso4217::JPY => 392,
            Iso4217::CHF => 756,
            Iso4217::CAD => 124,
        }
    }
}

impl Iso4217 {
    /// Reverse lookup: pretty-print a stored `ledger` id when it
    /// happens to be ISO 4217. Returns `None` for non-fiat ids.
    pub fn from_ledger_id(id: u32) -> Option<Self> {
        Some(match id {
            840 => Self::USD,
            978 => Self::EUR,
            826 => Self::GBP,
            392 => Self::JPY,
            756 => Self::CHF,
            124 => Self::CAD,
            _ => return None,
        })
    }
}

/// Conversion to the kernel's 16-bit account-type tag stored in
/// `Account.code`. The kernel does not interpret the `u16` — this is
/// purely application-defined classification.
pub trait AccountCode: Copy {
    fn as_code(self) -> u16;
}

impl AccountCode for u16 {
    fn as_code(self) -> u16 {
        self
    }
}

/// Common bank-style account codes; provided as a starting point.
/// Numeric values mirror double-entry chart-of-accounts conventions
/// (1-99: vault/equity, 100-199: customer assets, 200-299: payables,
/// 300-399: revenue, 400-499: expenses).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[repr(u16)]
pub enum BankCode {
    Vault = 1,
    Equity = 50,
    Checking = 100,
    Savings = 101,
    AccountsPayable = 200,
    AccountsReceivable = 201,
    Revenue = 300,
    Expense = 400,
}

impl AccountCode for BankCode {
    fn as_code(self) -> u16 {
        self as u16
    }
}
