//! Who each event acts for: [`Authority`], and the event types that
//! carry it.
//!
//! The host builds one authority per event: under VOS from the logged
//! origin and the ids it holds (its identity, roles and grants);
//! standalone from verified signatures, through the `signatures`
//! helper. The kernel never checks a signature.
//!
//! The rule: every entry needs its account owner's authority, except a
//! credit to a credit-normal account, a push payment into a liability
//! or equity account that its owner need not accept ([`needs_owner`]).
//! Posting or voiding a pending transfer needs the owners its credit
//! entries name, so the payee captures or releases a reservation and
//! the payer cannot take it back. Once the reservation expires it can
//! no longer be posted, and its payer, its payee or the host may void
//! it.

use alloc::vec::Vec;

use crate::ids::Owner;
use crate::types::{Account, Direction, Transfer};

use super::value::ValueModel;

/// The ids an event's caller proved it holds, and whether the event is
/// a system input. Ids are kept sorted and unique, so equal authorities
/// compare equal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Authority {
    owners: Vec<Owner>,
    host: bool,
}

impl Authority {
    /// The zero id is dropped: no account or registrar may be zero, so
    /// holding it could only match a row written by mistake.
    pub fn of(owners: impl IntoIterator<Item = Owner>) -> Self {
        let mut owners: Vec<Owner> = owners.into_iter().filter(|o| *o != [0; 32]).collect();
        owners.sort_unstable();
        owners.dedup();
        Self {
            owners,
            host: false,
        }
    }

    /// A system input that acts for no owner.
    pub fn host() -> Self {
        Self {
            owners: Vec::new(),
            host: true,
        }
    }

    /// The same ids, as a system input. The marker allows only what is
    /// host-only (`IMPORTED`, and voiding an expired reservation); it
    /// confers no owner.
    pub fn with_host(self) -> Self {
        Self { host: true, ..self }
    }

    /// Whether the caller may act for `account`.
    pub fn controls<V>(&self, account: &Account<V>) -> bool {
        self.holds(&account.owner)
    }

    /// Whether the caller holds `id`, such as a journal's registrar.
    pub fn holds(&self, id: &Owner) -> bool {
        self.owners.binary_search(id).is_ok()
    }

    pub fn is_host(&self) -> bool {
        self.host
    }

    /// The ids held, sorted.
    pub fn owners(&self) -> &[Owner] {
        &self.owners
    }
}

/// An event, the authority it acts under, and the witness its amounts
/// need.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authorized<T, W = ()> {
    pub event: T,
    pub authority: Authority,
    pub witness: W,
}

impl<T> Authorized<T> {
    /// An event under `authority`, for a model whose witness is `()`.
    pub fn new(event: T, authority: Authority) -> Self {
        Self {
            event,
            authority,
            witness: (),
        }
    }
}

/// A transfer as [`super::apply_batch`] takes it.
pub type TransferEvent<V> = Authorized<Transfer<V>, <V as ValueModel>::Witness>;

/// Whether an entry needs its account owner's authority. Every entry
/// does except a credit to a credit-normal account, unless the credit
/// closes the account.
///
/// | Entry | Effect | Owner needed |
/// |---|---|---|
/// | debit, debit-normal | an asset grows | yes: its owner vouches it arrived |
/// | debit, credit-normal | a deposit is spent | yes |
/// | credit, debit-normal | an asset shrinks | yes |
/// | credit, credit-normal | a push payment | only when closing it |
pub fn needs_owner(direction: Direction, normal: Direction, closing_credit: bool) -> bool {
    direction == Direction::Debit || normal == Direction::Debit || closing_credit
}
