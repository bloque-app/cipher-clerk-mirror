//! `LedgerState` over one key-value keyspace. A row's key is its
//! table's tag and its id, as a VOS agent's committed maps key rows.
//! Every key read or written is logged, so a test can assert which
//! point keys the kernel touched.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::marker::PhantomData;

use super::{
    Account, BalancePair, Entry, Journal, LedgerState, Owner, PendingStatus, Transfer, ValueModel,
};
use crate::ids::{AccountId, ExternalId, JournalId, TransferId};
use crate::types::{AccountFlags, Direction, Layer, TransferFlags};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Table {
    Accounts = 1,
    Transfers = 2,
    Journals = 3,
    ExternalIds = 4,
    Voided = 5,
    Pending = 6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

pub fn key(table: Table, id: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + id.len());
    key.push(table as u8);
    key.extend_from_slice(id);
    key
}

pub struct KvLedger<V> {
    rows: BTreeMap<Vec<u8>, Vec<u8>>,
    log: RefCell<Vec<(Access, Vec<u8>)>>,
    model: PhantomData<V>,
}

impl<V: ValueModel> KvLedger<V> {
    pub fn new() -> Self {
        Self {
            rows: BTreeMap::new(),
            log: RefCell::new(Vec::new()),
            model: PhantomData,
        }
    }

    pub fn put_journal(&mut self, journal: &Journal) {
        self.write(
            key(Table::Journals, &journal.id.0),
            journal.registrar.to_vec(),
        );
    }

    /// The keys accessed since the last call, in order.
    pub fn take_log(&self) -> Vec<(Access, Vec<u8>)> {
        self.log.take()
    }

    fn read(&self, key: Vec<u8>) -> Option<&[u8]> {
        let row = self.rows.get(&key).map(Vec::as_slice);
        self.log.borrow_mut().push((Access::Read, key));
        row
    }

    fn write(&mut self, key: Vec<u8>, row: Vec<u8>) {
        self.log.get_mut().push((Access::Write, key.clone()));
        self.rows.insert(key, row);
    }
}

impl<V: ValueModel> LedgerState for KvLedger<V> {
    type Value = V;

    fn get_account(&self, id: &AccountId) -> Option<Account<V>> {
        decode_account(self.read(key(Table::Accounts, &id.0))?)
    }

    fn put_account(&mut self, account: Account<V>) {
        self.write(
            key(Table::Accounts, &account.id.0),
            encode_account(&account),
        );
    }

    fn get_transfer(&self, id: &TransferId) -> Option<Transfer<V>> {
        decode_transfer(self.read(key(Table::Transfers, &id.0))?)
    }

    fn put_transfer(&mut self, transfer: Transfer<V>) {
        self.write(
            key(Table::Transfers, &transfer.id.0),
            encode_transfer(&transfer),
        );
    }

    fn get_journal(&self, id: &JournalId) -> Option<Journal> {
        let registrar: Owner = self.read(key(Table::Journals, &id.0))?.try_into().ok()?;
        Some(Journal { id: *id, registrar })
    }

    fn external_id_seen(&self, id: &ExternalId) -> bool {
        self.read(key(Table::ExternalIds, &id.0)).is_some()
    }

    fn mark_external_id(&mut self, id: &ExternalId) {
        self.write(key(Table::ExternalIds, &id.0), Vec::new());
    }

    fn transfer_voided(&self, id: &TransferId) -> bool {
        self.read(key(Table::Voided, &id.0)).is_some()
    }

    fn mark_transfer_voided(&mut self, id: &TransferId) {
        self.write(key(Table::Voided, &id.0), Vec::new());
    }

    fn pending_status(&self, id: &TransferId) -> Option<PendingStatus> {
        match self.read(key(Table::Pending, &id.0))? {
            [0] => Some(PendingStatus::Pending),
            [1] => Some(PendingStatus::Posted),
            [2] => Some(PendingStatus::Voided),
            _ => None,
        }
    }

    fn mark_pending_status(&mut self, id: &TransferId, status: PendingStatus) {
        self.write(key(Table::Pending, &id.0), vec![status as u8]);
    }
}

// ----- rows -----

fn encode_account<V: ValueModel>(a: &Account<V>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&a.id.0);
    out.extend_from_slice(&a.journal_id.0);
    out.extend_from_slice(&a.owner);
    out.extend_from_slice(&a.ledger.to_le_bytes());
    out.extend_from_slice(&a.code.to_le_bytes());
    out.extend_from_slice(&a.flags.0.to_le_bytes());
    out.push(a.normal_balance as u8);
    for pair in &a.balances {
        pair.dr.encode(&mut out);
        pair.cr.encode(&mut out);
    }
    out.extend_from_slice(&a.timestamp.to_le_bytes());
    out
}

fn decode_account<V: ValueModel>(bytes: &[u8]) -> Option<Account<V>> {
    let mut r = Reader(bytes);
    let account = Account {
        id: AccountId(r.array()?),
        journal_id: JournalId(r.array()?),
        owner: r.array()?,
        ledger: u32::from_le_bytes(r.array()?),
        code: u16::from_le_bytes(r.array()?),
        flags: AccountFlags(u16::from_le_bytes(r.array()?)),
        normal_balance: direction(r.byte()?)?,
        balances: [r.pair()?, r.pair()?, r.pair()?],
        timestamp: u64::from_le_bytes(r.array()?),
    };
    r.0.is_empty().then_some(account)
}

fn encode_transfer<V: ValueModel>(t: &Transfer<V>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&t.id.0);
    out.extend_from_slice(&t.journal_id.0);
    match &t.external_id {
        None => out.push(0),
        Some(eid) => {
            out.push(1);
            out.extend_from_slice(&eid.0);
        }
    }
    out.extend_from_slice(&t.flags.0.to_le_bytes());
    out.extend_from_slice(&t.timestamp.to_le_bytes());
    out.extend_from_slice(&(t.entries.len() as u32).to_le_bytes());
    for e in &t.entries {
        out.extend_from_slice(&e.account_id.0);
        out.push(e.direction as u8);
        out.push(e.layer.as_byte());
        e.amount.encode(&mut out);
        out.extend_from_slice(&e.ledger.to_le_bytes());
        out.extend_from_slice(&e.code.to_le_bytes());
    }
    out
}

fn decode_transfer<V: ValueModel>(bytes: &[u8]) -> Option<Transfer<V>> {
    let mut r = Reader(bytes);
    let id = TransferId(r.array()?);
    let journal_id = JournalId(r.array()?);
    let external_id = match r.byte()? {
        0 => None,
        1 => Some(ExternalId(r.array()?)),
        _ => return None,
    };
    let flags = TransferFlags(u16::from_le_bytes(r.array()?));
    let timestamp = u64::from_le_bytes(r.array()?);
    let count = u32::from_le_bytes(r.array()?);
    let mut entries = Vec::new();
    for _ in 0..count {
        entries.push(Entry {
            account_id: AccountId(r.array()?),
            direction: direction(r.byte()?)?,
            layer: layer(r.byte()?)?,
            amount: r.value()?,
            ledger: u32::from_le_bytes(r.array()?),
            code: u16::from_le_bytes(r.array()?),
        });
    }
    r.0.is_empty().then_some(Transfer {
        id,
        journal_id,
        external_id,
        flags,
        timestamp,
        entries,
    })
}

fn direction(byte: u8) -> Option<Direction> {
    match byte {
        0 => Some(Direction::Debit),
        1 => Some(Direction::Credit),
        _ => None,
    }
}

fn layer(byte: u8) -> Option<Layer> {
    match byte {
        0 => Some(Layer::Settled),
        1 => Some(Layer::Pending),
        2 => Some(Layer::Encumbrance),
        _ => None,
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn byte(&mut self) -> Option<u8> {
        Some(self.array::<1>()?[0])
    }

    fn value<V: ValueModel>(&mut self) -> Option<V> {
        V::decode(self.take(V::ENCODED_LEN)?)
    }

    fn pair<V: ValueModel>(&mut self) -> Option<BalancePair<V>> {
        Some(BalancePair {
            dr: self.value()?,
            cr: self.value()?,
        })
    }
}
