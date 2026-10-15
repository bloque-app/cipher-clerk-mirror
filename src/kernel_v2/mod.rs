//! The v0.2 kernel surface of `docs/kernel-v2.md`: the `ValueModel`
//! seam and its plain `Value(u64)`, the per-event `Authority`, and a
//! `LedgerState` of point reads and writes, driven by a single-event
//! kernel. Accounts and transfers carry only the fields this kernel
//! reads; entries carry their final field set. Uses only `core` and
//! `alloc`.

mod kv;
mod tests;

use alloc::vec::Vec;

use crate::ids::{AccountId, ExternalId, JournalId, TransferId};
use crate::types::{AccountFlags, Direction, Layer, TransferFlags};

/// An identity id under VOS, or a public key standalone.
pub type Owner = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Created,
    IdMustNotBeZero,
    JournalIdMustNotBeZero,
    LedgerMustNotBeZero,
    EntriesMustNotBeEmpty,
    TimestampMustBeZero,
    ImportedTimestampMustBeNonzero,
    ImportedTimestampMustPostdateAccount,
    AccountNotFound,
    JournalNotFound,
    AccountIdAlreadyExists,
    TransferIdAlreadyExists,
    ExternalIdAlreadyUsed,
    AccountsMustHaveSameJournal,
    EntryLedgerMismatch,
    DebitAccountAlreadyClosed,
    CreditAccountAlreadyClosed,
    BalancesMustBeZeroOnCreate,
    UnbalancedTransfer,
    BalanceMustNotBeNegative,
    OverflowsBalance,
    InvalidWitness,
    InvalidOwner,
    Unauthorized,
    ImportedRequiresHost,
}

/// One event's outcome: the timestamp it was applied at, or 0 when it
/// was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventResult {
    pub timestamp: u64,
    pub status: Status,
}

// ----- encodings -----

/// A canonical byte form. `decode` reads one value off the front of
/// `input` and refuses bytes `encode` never makes, so values sit inside
/// larger records without a length of their own.
pub trait Codec: Sized {
    fn encode(&self, out: &mut Vec<u8>);
    fn decode(input: &mut &[u8]) -> Option<Self>;
}

impl Codec for () {
    fn encode(&self, _: &mut Vec<u8>) {}

    fn decode(_: &mut &[u8]) -> Option<Self> {
        Some(())
    }
}

/// Reads `N` bytes off the front of `input`.
pub fn take<const N: usize>(input: &mut &[u8]) -> Option<[u8; N]> {
    let (head, rest) = input.split_first_chunk::<N>()?;
    *input = rest;
    Some(*head)
}

// ----- the value seam -----

/// How a ledger represents amounts. The kernel touches amounts only
/// through these methods: zero-sum, delta application and the
/// negativity check.
pub trait ValueModel: Codec + Clone + PartialEq + core::fmt::Debug {
    /// What the model needs beside an event's amounts to check them:
    /// one per event, logged with it. `()` when amounts are plain.
    type Witness: Codec;

    /// Every value encodes to exactly this many bytes.
    const ENCODED_LEN: usize;

    fn zero() -> Self;

    /// `None` when the result leaves the model's range.
    fn add(&self, rhs: &Self) -> Option<Self>;

    /// `None` when the result leaves the model's range.
    fn sub(&self, rhs: &Self) -> Option<Self>;

    /// Every amount is a valid value, and each `(ledger, layer)` group
    /// debits what it credits. A model with hidden amounts checks their
    /// range proofs here, since `check_non_negative` sees only nets.
    fn check_zero_sum(entries: &[Entry<Self>], witness: &Self::Witness) -> Result<(), Status>;

    /// No net is below zero.
    fn check_non_negative(nets: &[Net<'_, Self>], witness: &Self::Witness) -> Result<(), Status>;
}

/// A flagged account's layer after an event's deltas.
#[derive(Debug)]
pub struct Net<'a, V> {
    pub account: AccountId,
    pub layer: Layer,
    pub normal: Direction,
    pub balance: &'a BalancePair<V>,
    /// The event moved this layer against the account's normal side,
    /// so its net may have fallen.
    pub reduced: bool,
}

/// A plain amount, in its currency's smallest unit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Value(pub u64);

impl Codec for Value {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_le_bytes());
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        Some(Value(u64::from_le_bytes(take(input)?)))
    }
}

impl ValueModel for Value {
    type Witness = ();

    const ENCODED_LEN: usize = 8;

    fn zero() -> Self {
        Value(0)
    }

    fn add(&self, rhs: &Self) -> Option<Self> {
        self.0.checked_add(rhs.0).map(Value)
    }

    fn sub(&self, rhs: &Self) -> Option<Self> {
        self.0.checked_sub(rhs.0).map(Value)
    }

    fn check_zero_sum(entries: &[Entry<Self>], _: &()) -> Result<(), Status> {
        // Debit and credit sums per (ledger, layer), in u128 so no sum overflows.
        let mut groups: Vec<(u32, Layer, u128, u128)> = Vec::new();
        for e in entries {
            let i = match groups
                .iter()
                .position(|g| (g.0, g.1) == (e.ledger, e.layer))
            {
                Some(i) => i,
                None => {
                    groups.push((e.ledger, e.layer, 0, 0));
                    groups.len() - 1
                }
            };
            match e.direction {
                Direction::Debit => groups[i].2 += u128::from(e.amount.0),
                Direction::Credit => groups[i].3 += u128::from(e.amount.0),
            }
        }
        require(
            groups.iter().all(|g| g.2 == g.3),
            Status::UnbalancedTransfer,
        )
    }

    fn check_non_negative(nets: &[Net<'_, Self>], _: &()) -> Result<(), Status> {
        require(
            nets.iter().all(|n| n.balance.net(n.normal) >= 0),
            Status::BalanceMustNotBeNegative,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalancePair<V> {
    pub dr: V,
    pub cr: V,
}

impl<V: ValueModel> BalancePair<V> {
    pub fn zero() -> Self {
        Self {
            dr: V::zero(),
            cr: V::zero(),
        }
    }
}

impl BalancePair<Value> {
    /// The balance on the normal side: `dr − cr` when debit-normal,
    /// `cr − dr` when credit-normal.
    pub fn net(&self, normal: Direction) -> i128 {
        let (dr, cr) = (i128::from(self.dr.0), i128::from(self.cr.0));
        match normal {
            Direction::Debit => dr - cr,
            Direction::Credit => cr - dr,
        }
    }
}

// ----- authority -----

/// Who an event acts for: the ids its caller proved it holds (its
/// identity, the roles and grants it carries), and whether it is a
/// system input. The host builds one per event. Ids are kept sorted and
/// unique, so equal authorities encode equally.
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

    /// The same ids, as a system input.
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
}

/// An event, the authority it acts under, and the witness its amounts
/// need.
#[derive(Clone, Debug)]
pub struct Authorized<T, W = ()> {
    pub event: T,
    pub authority: Authority,
    pub witness: W,
}

impl<T> Authorized<T> {
    pub fn new(event: T, authority: Authority) -> Self {
        Self {
            event,
            authority,
            witness: (),
        }
    }
}

/// A transfer as `apply_batch` takes it.
pub type TransferEvent<V> = Authorized<Transfer<V>, <V as ValueModel>::Witness>;

/// Whether an entry needs its account owner's authority. Every entry
/// does except a credit to a credit-normal account, a push payment its
/// owner need not accept, unless the credit closes the account.
pub fn needs_owner(direction: Direction, normal: Direction, closing_credit: bool) -> bool {
    direction == Direction::Debit || normal == Direction::Debit || closing_credit
}

// ----- records -----

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account<V> {
    pub id: AccountId,
    pub journal_id: JournalId,
    pub owner: Owner,
    pub ledger: u32,
    pub code: u16,
    pub flags: AccountFlags,
    pub normal_balance: Direction,
    pub balances: [BalancePair<V>; Layer::COUNT],
    pub timestamp: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Journal {
    pub id: JournalId,
    /// Creates accounts in this journal: a role or grant under VOS.
    pub registrar: Owner,
}

/// One line of a transfer, addressed as the transfer's id and its
/// position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry<V> {
    pub account_id: AccountId,
    pub direction: Direction,
    pub layer: Layer,
    pub amount: V,
    pub ledger: u32,
    pub code: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transfer<V> {
    pub id: TransferId,
    pub journal_id: JournalId,
    pub external_id: Option<ExternalId>,
    pub flags: TransferFlags,
    /// Stamps the transfer and its entries.
    pub timestamp: u64,
    pub entries: Vec<Entry<V>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PendingStatus {
    Pending = 0,
    Posted = 1,
    Voided = 2,
}

// ----- state -----

/// The kernel's view of its state: point reads and writes on single
/// keys. Journals are host rows the kernel only reads. A host that
/// cannot serve or witness a read aborts the step: it never answers
/// `None` for a row it could not see.
pub trait LedgerState {
    type Value: ValueModel;

    fn get_account(&self, id: &AccountId) -> Option<Account<Self::Value>>;
    fn put_account(&mut self, account: Account<Self::Value>);

    fn get_transfer(&self, id: &TransferId) -> Option<Transfer<Self::Value>>;
    fn put_transfer(&mut self, transfer: Transfer<Self::Value>);

    fn get_journal(&self, id: &JournalId) -> Option<Journal>;

    fn external_id_seen(&self, id: &ExternalId) -> bool;
    fn mark_external_id(&mut self, id: &ExternalId);

    fn transfer_voided(&self, id: &TransferId) -> bool;
    fn mark_transfer_voided(&mut self, id: &TransferId);

    fn pending_status(&self, id: &TransferId) -> Option<PendingStatus>;
    fn mark_pending_status(&mut self, id: &TransferId, status: PendingStatus);
}

// ----- the kernel -----

/// Apply each transfer under its own authority. Event `i` of `n` is
/// stamped `batch_timestamp − n + i + 1`, or keeps its own timestamp
/// when `IMPORTED`.
pub fn apply_batch<S: LedgerState>(
    state: &mut S,
    events: &[TransferEvent<S::Value>],
    batch_timestamp: u64,
) -> Vec<EventResult> {
    let n = events.len() as u64;
    let mut out = Vec::with_capacity(events.len());
    for (i, input) in events.iter().enumerate() {
        let stamp = batch_timestamp
            .saturating_sub(n)
            .saturating_add(i as u64 + 1);
        out.push(result(apply_transfer(state, input, stamp)));
    }
    out
}

/// Create each account under its own authority, which must hold its
/// journal's registrar.
pub fn apply_account_creations<S: LedgerState>(
    state: &mut S,
    events: &[Authorized<Account<S::Value>>],
    batch_timestamp: u64,
) -> Vec<EventResult> {
    let n = events.len() as u64;
    let mut out = Vec::with_capacity(events.len());
    for (i, input) in events.iter().enumerate() {
        let stamp = batch_timestamp
            .saturating_sub(n)
            .saturating_add(i as u64 + 1);
        out.push(result(create_account(state, input, stamp)));
    }
    out
}

/// Applies one transfer and returns the timestamp it was applied at.
fn apply_transfer<S: LedgerState>(
    state: &mut S,
    input: &TransferEvent<S::Value>,
    stamp: u64,
) -> Result<u64, Status> {
    let Authorized {
        event: t,
        authority,
        witness,
    } = input;
    require(!t.id.is_zero(), Status::IdMustNotBeZero)?;
    require(!t.journal_id.is_zero(), Status::JournalIdMustNotBeZero)?;
    require(!t.entries.is_empty(), Status::EntriesMustNotBeEmpty)?;
    let imported = t.flags.contains(TransferFlags::IMPORTED);
    require(
        !imported || authority.is_host(),
        Status::ImportedRequiresHost,
    )?;
    require(imported || t.timestamp == 0, Status::TimestampMustBeZero)?;
    require(
        !imported || t.timestamp != 0,
        Status::ImportedTimestampMustBeNonzero,
    )?;
    let stamp = if imported { t.timestamp } else { stamp };
    require(
        state.get_transfer(&t.id).is_none(),
        Status::TransferIdAlreadyExists,
    )?;
    if let Some(eid) = &t.external_id {
        require(!state.external_id_seen(eid), Status::ExternalIdAlreadyUsed)?;
    }
    S::Value::check_zero_sum(&t.entries, witness)?;

    let Touched {
        mut accounts,
        slots,
    } = load_accounts(state, &t.entries)?;
    for (e, &i) in t.entries.iter().zip(&slots) {
        let a = &accounts[i];
        require(
            a.journal_id == t.journal_id,
            Status::AccountsMustHaveSameJournal,
        )?;
        require(
            e.ledger == a.ledger && e.code == a.code,
            Status::EntryLedgerMismatch,
        )?;
        if a.flags.contains(AccountFlags::CLOSED) {
            return Err(match e.direction {
                Direction::Debit => Status::DebitAccountAlreadyClosed,
                Direction::Credit => Status::CreditAccountAlreadyClosed,
            });
        }
    }
    authorize(t, &accounts, &slots, authority)?;
    require(
        !imported || accounts.iter().all(|a| t.timestamp > a.timestamp),
        Status::ImportedTimestampMustPostdateAccount,
    )?;

    for (e, &i) in t.entries.iter().zip(&slots) {
        let pair = &mut accounts[i].balances[e.layer.as_index()];
        let side = match e.direction {
            Direction::Debit => &mut pair.dr,
            Direction::Credit => &mut pair.cr,
        };
        *side = side.add(&e.amount).ok_or(Status::OverflowsBalance)?;
    }
    S::Value::check_non_negative(&flagged_nets(&t.entries, &slots, &accounts), witness)?;

    for (e, &i) in t.entries.iter().zip(&slots) {
        let closing = match e.direction {
            Direction::Debit => TransferFlags::CLOSING_DEBIT,
            Direction::Credit => TransferFlags::CLOSING_CREDIT,
        };
        if t.flags.contains(closing) {
            accounts[i].flags = accounts[i].flags | AccountFlags::CLOSED;
        }
    }
    for mut a in accounts {
        a.timestamp = stamp;
        state.put_account(a);
    }
    state.put_transfer(Transfer {
        timestamp: stamp,
        ..t.clone()
    });
    if let Some(eid) = &t.external_id {
        state.mark_external_id(eid);
    }
    Ok(stamp)
}

/// Every entry's account owner must be held, except where
/// [`needs_owner`] exempts a push payment.
fn authorize<V>(
    t: &Transfer<V>,
    accounts: &[Account<V>],
    slots: &[usize],
    authority: &Authority,
) -> Result<(), Status> {
    let closing_credit = t.flags.contains(TransferFlags::CLOSING_CREDIT);
    let held = t.entries.iter().zip(slots).all(|(e, &i)| {
        let a = &accounts[i];
        !needs_owner(e.direction, a.normal_balance, closing_credit) || authority.controls(a)
    });
    require(held, Status::Unauthorized)
}

/// Each distinct account an event's entries touch, read once, and the
/// index into `accounts` of each entry's account.
struct Touched<V> {
    accounts: Vec<Account<V>>,
    slots: Vec<usize>,
}

fn load_accounts<S: LedgerState>(
    state: &S,
    entries: &[Entry<S::Value>],
) -> Result<Touched<S::Value>, Status> {
    let mut accounts: Vec<Account<S::Value>> = Vec::new();
    let mut slots = Vec::with_capacity(entries.len());
    for e in entries {
        let i = match accounts.iter().position(|a| a.id == e.account_id) {
            Some(i) => i,
            None => {
                let account = state
                    .get_account(&e.account_id)
                    .ok_or(Status::AccountNotFound)?;
                accounts.push(account);
                accounts.len() - 1
            }
        };
        slots.push(i);
    }
    Ok(Touched { accounts, slots })
}

/// Every layer the entries touch on a flagged account.
fn flagged_nets<'a, V>(
    entries: &[Entry<V>],
    slots: &[usize],
    accounts: &'a [Account<V>],
) -> Vec<Net<'a, V>> {
    let mut nets = Vec::new();
    for (i, a) in accounts.iter().enumerate() {
        if !a.flags.contains(AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE) {
            continue;
        }
        for layer in [Layer::Settled, Layer::Pending, Layer::Encumbrance] {
            let mut on_layer = entries
                .iter()
                .zip(slots)
                .filter(|(e, s)| **s == i && e.layer == layer)
                .peekable();
            if on_layer.peek().is_none() {
                continue;
            }
            nets.push(Net {
                account: a.id,
                layer,
                normal: a.normal_balance,
                balance: &a.balances[layer.as_index()],
                reduced: on_layer.any(|(e, _)| e.direction != a.normal_balance),
            });
        }
    }
    nets
}

fn create_account<S: LedgerState>(
    state: &mut S,
    input: &Authorized<Account<S::Value>>,
    stamp: u64,
) -> Result<u64, Status> {
    let a = &input.event;
    require(!a.id.is_zero(), Status::IdMustNotBeZero)?;
    require(!a.journal_id.is_zero(), Status::JournalIdMustNotBeZero)?;
    require(a.ledger != 0, Status::LedgerMustNotBeZero)?;
    // The zero owner is also the Ristretto identity's encoding.
    require(a.owner != [0; 32], Status::InvalidOwner)?;
    require(a.timestamp == 0, Status::TimestampMustBeZero)?;
    require(
        a.balances.iter().all(|b| *b == BalancePair::zero()),
        Status::BalancesMustBeZeroOnCreate,
    )?;
    require(
        state.get_account(&a.id).is_none(),
        Status::AccountIdAlreadyExists,
    )?;
    let journal = state
        .get_journal(&a.journal_id)
        .ok_or(Status::JournalNotFound)?;
    require(
        input.authority.holds(&journal.registrar),
        Status::Unauthorized,
    )?;
    state.put_account(Account {
        timestamp: stamp,
        ..a.clone()
    });
    Ok(stamp)
}

fn require(holds: bool, otherwise: Status) -> Result<(), Status> {
    if holds { Ok(()) } else { Err(otherwise) }
}

fn result(outcome: Result<u64, Status>) -> EventResult {
    match outcome {
        Ok(timestamp) => EventResult {
            timestamp,
            status: Status::Created,
        },
        Err(status) => EventResult {
            timestamp: 0,
            status,
        },
    }
}
