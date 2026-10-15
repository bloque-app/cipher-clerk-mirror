//! Who each event acts for: [`Authority`], and the event types that
//! carry it.
//!
//! The host builds one authority per event: under VOS from the logged
//! origin and the ids it holds (its identity, roles and grants);
//! standalone from verified signatures, through the `signatures`
//! helper. The kernel never checks a signature. A grant that names
//! accounts narrows the authority to them ([`Authority::limited_to`]):
//! it then acts for an account only when it holds the owner and names
//! the account.
//!
//! The rule: every entry needs its account owner's authority, except a
//! credit to a credit-normal account, a push payment into a liability
//! or equity account that its owner need not accept ([`needs_owner`]).
//! An account flagged `CREDITS_NEED_OWNER` takes no such push.
//! Posting or voiding a pending transfer needs the owners its credit
//! entries name, so the payee captures or releases a reservation and
//! the payer cannot take it back. Once the reservation expires it can
//! no longer be posted, and its payer, its payee or the host may void
//! it.

use alloc::vec::Vec;

use crate::codec::{self, Codec, Record, Tagged};
use crate::ids::{AccountId, Owner};
use crate::types::{Account, AccountFlags, Direction, Transfer};

use super::value::ValueModel;

/// The ids an event's caller proved it holds, the accounts it may act
/// for when its grant names some, and whether the event is a system
/// input. Ids and accounts are kept sorted and unique, so equal
/// authorities compare equal and encode alike.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Authority {
    owners: Vec<Owner>,
    /// When present, the only accounts the caller may act for: an app
    /// granted some of an owner's accounts and not the others.
    accounts: Option<Vec<AccountId>>,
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
            accounts: None,
            host: false,
        }
    }

    /// A system input that acts for no owner.
    pub fn host() -> Self {
        Self {
            owners: Vec::new(),
            accounts: None,
            host: true,
        }
    }

    /// The same ids, acting only for `accounts`. Narrowing again keeps
    /// the accounts in both sets, so it never widens. The zero id is
    /// dropped, as no account has it.
    pub fn limited_to(self, accounts: impl IntoIterator<Item = AccountId>) -> Self {
        let mut named: Vec<AccountId> = accounts.into_iter().filter(|a| !a.is_zero()).collect();
        named.sort_unstable();
        named.dedup();
        if let Some(already) = &self.accounts {
            named.retain(|a| already.binary_search(a).is_ok());
        }
        Self {
            accounts: Some(named),
            ..self
        }
    }

    /// The same ids, as a system input. The marker allows only what is
    /// host-only (`IMPORTED`, and voiding an expired reservation); it
    /// confers no owner.
    pub fn with_host(self) -> Self {
        Self { host: true, ..self }
    }

    /// Whether the caller may act for `account`: it holds the owner,
    /// and the account set, when there is one, names the account.
    pub fn controls<V>(&self, account: &Account<V>) -> bool {
        self.holds(&account.owner) && self.reaches(&account.id)
    }

    /// Whether the caller holds `id`, such as a journal's registrar.
    pub fn holds(&self, id: &Owner) -> bool {
        self.owners.binary_search(id).is_ok()
    }

    /// Whether the account set, when there is one, names `account`.
    pub fn reaches(&self, account: &AccountId) -> bool {
        self.accounts
            .as_ref()
            .is_none_or(|named| named.binary_search(account).is_ok())
    }

    pub fn is_host(&self) -> bool {
        self.host
    }

    /// The ids held, sorted.
    pub fn owners(&self) -> &[Owner] {
        &self.owners
    }

    /// The accounts the caller is limited to, sorted, if it is.
    pub fn accounts(&self) -> Option<&[AccountId]> {
        self.accounts.as_deref()
    }
}

/// The owners, the optional account set and the host marker. Decoding
/// refuses a set out of order, repeated, or holding the zero id, which
/// no authority holds.
impl Codec for Authority {
    fn encode(&self, out: &mut Vec<u8>) {
        self.owners.encode(out);
        self.accounts.encode(out);
        self.host.encode(out);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        let owners: Vec<Owner> = Codec::decode(input)?;
        let accounts: Option<Vec<AccountId>> = Codec::decode(input)?;
        let host = bool::decode(input)?;
        let canonical = codec::ascending(&owners)
            && owners.first() != Some(&[0; 32])
            && accounts.as_ref().is_none_or(|named| {
                codec::ascending(named) && named.first() != Some(&AccountId::ZERO)
            });
        canonical.then_some(Self {
            owners,
            accounts,
            host,
        })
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

/// An input as the host logs it.
impl<T: Codec, W: Codec> Record for Authorized<T, W> {
    const VERSION: u8 = 1;
}

/// The version, the event's own encoding, its authority, then its
/// witness.
impl<T: Codec, W: Codec> Codec for Authorized<T, W> {
    fn encode(&self, out: &mut Vec<u8>) {
        codec::put_version::<Self>(out);
        self.event.encode(out);
        self.authority.encode(out);
        self.witness.encode(out);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        codec::version::<Self>(input)?;
        Some(Self {
            event: Codec::decode(input)?,
            authority: Codec::decode(input)?,
            witness: Codec::decode(input)?,
        })
    }
}

/// A logged transfer input, as the host's log hashes it: distinct from
/// an account input, whose layout it shares.
impl<V: Codec, W: Codec> Tagged for Authorized<Transfer<V>, W> {
    const DOMAIN: &'static [u8] = b"cipher-clerk/input/transfer";
}

/// A logged account creation, as the host's log hashes it.
impl<V: Codec, W: Codec> Tagged for Authorized<Account<V>, W> {
    const DOMAIN: &'static [u8] = b"cipher-clerk/input/account";
}

/// A transfer as [`super::apply_batch`] takes it.
pub type TransferEvent<V> = Authorized<Transfer<V>, <V as ValueModel>::Witness>;

/// Whether an entry in `direction` on `account` needs the account
/// owner's authority. Every entry does except a credit to a
/// credit-normal account, unless the credit closes the account or the
/// account is flagged `CREDITS_NEED_OWNER`.
///
/// | Entry | Effect | Owner needed |
/// |---|---|---|
/// | debit, debit-normal | an asset grows | yes: its owner vouches it arrived |
/// | debit, credit-normal | a deposit is spent | yes |
/// | credit, debit-normal | an asset shrinks | yes |
/// | credit, credit-normal | a push payment | only when closing it, or when the account refuses pushes |
pub fn needs_owner<V>(direction: Direction, account: &Account<V>, closing_credit: bool) -> bool {
    direction == Direction::Debit
        || account.normal_balance == Direction::Debit
        || closing_credit
        || account.flags.contains(AccountFlags::CREDITS_NEED_OWNER)
}
