//! The v0.2 kernel surface of `docs/kernel-v2.md`: the `ValueModel`
//! seam and its plain `Value(u64)`, the per-event `Authority`, and a
//! `LedgerState` of point reads and writes, driven by a single-event
//! kernel. Records carry only the fields this surface changes or this
//! kernel reads. Uses only `core` and `alloc`.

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
    LedgerMustNotBeZero,
    EntriesMustNotBeEmpty,
    TimestampMustBeZero,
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
    InvalidOwner,
    Unauthorized,
    ImportedRequiresHost,
}

// ----- the value seam -----

/// How a ledger represents amounts. The kernel touches amounts only
/// through these methods: zero-sum, delta application and the
/// negativity check.
pub trait ValueModel: Clone + PartialEq + core::fmt::Debug {
    /// What the model needs beside an event's amounts to check them.
    /// One per event; `()` when amounts are plain.
    type Witness;

    /// Every value encodes to exactly this many bytes.
    const ENCODED_LEN: usize;

    fn zero() -> Self;

    /// `None` when the result leaves the model's range.
    fn add(&self, rhs: &Self) -> Option<Self>;

    /// `None` when the result leaves the model's range.
    fn sub(&self, rhs: &Self) -> Option<Self>;

    /// Every amount is a valid value, and each `(ledger, layer)` group
    /// debits what it credits.
    fn check_zero_sum(entries: &[Entry<Self>], witness: &Self::Witness) -> Result<(), Status>;

    /// No net is below zero.
    fn check_non_negative(nets: &[Net<'_, Self>], witness: &Self::Witness) -> Result<(), Status>;

    fn encode(&self, out: &mut Vec<u8>);

    /// The inverse of `encode`; `None` for bytes it never produces.
    fn decode(bytes: &[u8]) -> Option<Self>;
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

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_le_bytes());
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        Some(Value(u64::from_le_bytes(bytes.try_into().ok()?)))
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

/// Who an event acts for: the owners its caller proved control of, and
/// whether it is a system input. The host builds one per event. Owners
/// are kept sorted and unique, so equal authorities encode equally.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Authority {
    owners: Vec<Owner>,
    host: bool,
}

impl Authority {
    pub fn of(owners: impl IntoIterator<Item = Owner>) -> Self {
        let mut owners: Vec<Owner> = owners.into_iter().collect();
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

    /// The same owners, as a system input.
    pub fn with_host(self) -> Self {
        Self { host: true, ..self }
    }

    pub fn controls(&self, owner: &Owner) -> bool {
        self.owners.binary_search(owner).is_ok()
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
/// keys. Journals are host rows the kernel only reads.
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
) -> Vec<Status> {
    let n = events.len() as u64;
    let mut out = Vec::with_capacity(events.len());
    for (i, input) in events.iter().enumerate() {
        let stamp = batch_timestamp
            .saturating_sub(n)
            .saturating_add(i as u64 + 1);
        out.push(status(apply_transfer(state, input, stamp)));
    }
    out
}

/// Create each account under its own authority, which must hold its
/// journal's registrar.
pub fn apply_account_creations<S: LedgerState>(
    state: &mut S,
    events: &[Authorized<Account<S::Value>>],
    batch_timestamp: u64,
) -> Vec<Status> {
    let n = events.len() as u64;
    let mut out = Vec::with_capacity(events.len());
    for (i, input) in events.iter().enumerate() {
        let stamp = batch_timestamp
            .saturating_sub(n)
            .saturating_add(i as u64 + 1);
        out.push(status(create_account(state, input, stamp)));
    }
    out
}

fn apply_transfer<S: LedgerState>(
    state: &mut S,
    input: &TransferEvent<S::Value>,
    stamp: u64,
) -> Result<(), Status> {
    let Authorized {
        event: t,
        authority,
        witness,
    } = input;
    require(
        !t.id.is_zero() && !t.journal_id.is_zero(),
        Status::IdMustNotBeZero,
    )?;
    require(!t.entries.is_empty(), Status::EntriesMustNotBeEmpty)?;
    let imported = t.flags.contains(TransferFlags::IMPORTED);
    require(
        !imported || authority.is_host(),
        Status::ImportedRequiresHost,
    )?;
    require(imported || t.timestamp == 0, Status::TimestampMustBeZero)?;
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
    Ok(())
}

/// The rules a transfer's own entries decide: the owner of every
/// debited account, and under `CLOSING_CREDIT` of every credited one.
fn authorize<V>(
    t: &Transfer<V>,
    accounts: &[Account<V>],
    slots: &[usize],
    authority: &Authority,
) -> Result<(), Status> {
    let closing_credit = t.flags.contains(TransferFlags::CLOSING_CREDIT);
    let held = t
        .entries
        .iter()
        .zip(slots)
        .filter(|(e, _)| e.direction == Direction::Debit || closing_credit)
        .all(|(_, &i)| authority.controls(&accounts[i].owner));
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
) -> Result<(), Status> {
    let a = &input.event;
    require(
        !a.id.is_zero() && !a.journal_id.is_zero(),
        Status::IdMustNotBeZero,
    )?;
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
        input.authority.controls(&journal.registrar),
        Status::Unauthorized,
    )?;
    state.put_account(Account {
        timestamp: stamp,
        ..a.clone()
    });
    Ok(())
}

fn require(holds: bool, otherwise: Status) -> Result<(), Status> {
    if holds { Ok(()) } else { Err(otherwise) }
}

fn status(outcome: Result<(), Status>) -> Status {
    outcome.err().unwrap_or(Status::Created)
}
