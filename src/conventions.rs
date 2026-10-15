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
//! - [`PseudoAccount`] — the accounts that carry payments between
//!   spaces: what this space owes a peer, and what the peer owes it.
//! - [`client_external_id`] — the namespace of client idempotency
//!   keys, apart from the payments' own.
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

use crate::crypto::blake2b_256;
use crate::ids::{AccountId, ExternalId, JournalId, Owner, SpaceId};
use crate::kernel::ValueModel;
use crate::types::{Account, AccountFlags, Direction};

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
/// 300-399: revenue, 400-499: expenses). 500 and 501 are the
/// pseudo-accounts' ([`OUTGOING`], [`INCOMING`]).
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

/// The account code of an `outgoing_to(peer)` pseudo-account.
pub const OUTGOING: u16 = 500;
/// The account code of an `incoming_from(peer)` pseudo-account.
pub const INCOMING: u16 = 501;

/// Domain tag of a pseudo-account's id.
pub const PSEUDO_ACCOUNT_ID_DOMAIN: &[u8] = b"cipher-clerk/pseudo-account-id";
/// Domain tag of a client's external id.
pub const CLIENT_EXTERNAL_ID_DOMAIN: &[u8] = b"cipher-clerk/external-id/client";

/// Which way a pseudo-account carries value between this space and a
/// peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    /// What this space owes the peer, credited when someone here pays
    /// someone there: a liability, credit-normal.
    Outgoing,
    /// What the peer owes this space, debited when someone there pays
    /// someone here: an asset, debit-normal.
    Incoming,
}

impl Flow {
    /// The account code that marks it.
    pub const fn code(self) -> u16 {
        match self {
            Flow::Outgoing => OUTGOING,
            Flow::Incoming => INCOMING,
        }
    }

    /// The flow an account code marks, if any.
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            OUTGOING => Some(Flow::Outgoing),
            INCOMING => Some(Flow::Incoming),
            _ => None,
        }
    }

    pub const fn normal_balance(self) -> Direction {
        match self {
            Flow::Outgoing => Direction::Credit,
            Flow::Incoming => Direction::Debit,
        }
    }
}

/// A pseudo-account: one space's running balance with a peer space in
/// one currency, in one direction, in one journal. Its row carries its
/// flow in `code`, the peer's id in `user_data` and the currency in
/// `ledger`, and its id is derived from the four, so a host reads it by
/// key and a statement over it can refuse a decoy.
///
/// **It belongs to the space's operator.** `incoming_from` is
/// debit-normal, which the ownership convention gives only to a party
/// trusted to vouch that an asset arrived: the agent debits it on the
/// operator's authority when a payment message arrives. `outgoing_to`
/// is what the space owes a peer, the operator's obligation, and it
/// refuses pushes (`CREDITS_NEED_OWNER`), so the agent credits it only
/// beside a payment message. A space keeps one of each per peer and
/// currency in every journal whose accounts pay or are paid across
/// spaces; its window with the peer sums them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PseudoAccount {
    pub flow: Flow,
    pub journal: JournalId,
    pub peer: SpaceId,
    pub currency: u32,
}

impl PseudoAccount {
    /// What this space owes `peer` in `currency`, in `journal`.
    pub fn outgoing_to(journal: JournalId, peer: SpaceId, currency: impl Currency) -> Self {
        Self {
            flow: Flow::Outgoing,
            journal,
            peer,
            currency: currency.as_ledger_id(),
        }
    }

    /// What `peer` owes this space in `currency`, in `journal`.
    pub fn incoming_from(journal: JournalId, peer: SpaceId, currency: impl Currency) -> Self {
        Self {
            flow: Flow::Incoming,
            journal,
            peer,
            currency: currency.as_ledger_id(),
        }
    }

    /// Its account id: the first 16 bytes of a hash of its flow's code,
    /// its journal, its peer and its currency.
    pub fn id(&self) -> AccountId {
        let hash = blake2b_256(
            PSEUDO_ACCOUNT_ID_DOMAIN,
            &[
                &self.flow.code().to_le_bytes(),
                &self.journal.0,
                &self.peer,
                &self.currency.to_le_bytes(),
            ],
        );
        let mut id = [0; 16];
        id.copy_from_slice(&hash[..16]);
        AccountId(id)
    }

    /// The account to create, owned by the operator and flagged
    /// `CREDITS_NEED_OWNER`: only the operator's agent moves it, so no
    /// user can credit `outgoing_to` outside a payment and leave a
    /// window that the peer's cannot match.
    pub fn open<V: ValueModel>(&self, operator: Owner) -> Account<V> {
        Account::new(
            self.id(),
            self.journal,
            operator,
            self.currency,
            self.flow.code(),
            self.flow.normal_balance(),
        )
        .with_user_data(self.peer)
        .with_flags(AccountFlags::CREDITS_NEED_OWNER)
    }

    /// What a pseudo-account's row says. `None` unless its code names a
    /// flow, its normal side is that flow's, it refuses pushes, and its
    /// id is the one its flow, journal, peer and currency derive.
    pub fn of<V>(account: &Account<V>) -> Option<Self> {
        let flow = Flow::from_code(account.code)?;
        let pseudo = Self {
            flow,
            journal: account.journal_id,
            peer: account.user_data,
            currency: account.ledger,
        };
        (account.normal_balance == flow.normal_balance()
            && account.flags.contains(AccountFlags::CREDITS_NEED_OWNER)
            && account.id == pseudo.id())
        .then_some(pseudo)
    }
}

/// The external id a host gives a client's idempotency key `key`: a hash
/// of the client's id and the key under a domain of its own.
///
/// The external-id set also deduplicates payments between spaces
/// (`payment::Payment::external_id`). A host that let a client choose
/// raw external ids would let it spend a payment's id before the
/// payment arrives, and the payment would then be refused; derived this
/// way, a client's ids cannot meet a payment's, nor another client's.
pub fn client_external_id(client: &Owner, key: &[u8; 32]) -> ExternalId {
    ExternalId(blake2b_256(CLIENT_EXTERNAL_ID_DOMAIN, &[client, key]))
}
