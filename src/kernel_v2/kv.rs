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
    Account, BalancePair, Codec, Entry, Journal, LedgerState, Owner, PendingStatus, Transfer,
    ValueModel, take,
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

/// Decodes a whole row: one value and nothing after it.
pub fn decode_row<T: Codec>(mut row: &[u8]) -> Option<T> {
    let value = T::decode(&mut row)?;
    row.is_empty().then_some(value)
}

pub fn encode_row<T: Codec>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    value.encode(&mut out);
    out
}

impl<V: ValueModel> LedgerState for KvLedger<V> {
    type Value = V;

    fn get_account(&self, id: &AccountId) -> Option<Account<V>> {
        decode_row(self.read(key(Table::Accounts, &id.0))?)
    }

    fn put_account(&mut self, account: Account<V>) {
        self.write(key(Table::Accounts, &account.id.0), encode_row(&account));
    }

    fn get_transfer(&self, id: &TransferId) -> Option<Transfer<V>> {
        decode_row(self.read(key(Table::Transfers, &id.0))?)
    }

    fn put_transfer(&mut self, transfer: Transfer<V>) {
        self.write(key(Table::Transfers, &transfer.id.0), encode_row(&transfer));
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

impl Codec for Direction {
    fn encode(&self, out: &mut Vec<u8>) {
        out.push(*self as u8);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        match take(input)? {
            [0] => Some(Direction::Debit),
            [1] => Some(Direction::Credit),
            _ => None,
        }
    }
}

impl Codec for Layer {
    fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.as_byte());
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        match take(input)? {
            [0] => Some(Layer::Settled),
            [1] => Some(Layer::Pending),
            [2] => Some(Layer::Encumbrance),
            _ => None,
        }
    }
}

impl<V: ValueModel> Codec for BalancePair<V> {
    fn encode(&self, out: &mut Vec<u8>) {
        self.dr.encode(out);
        self.cr.encode(out);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        Some(BalancePair {
            dr: V::decode(input)?,
            cr: V::decode(input)?,
        })
    }
}

impl<V: ValueModel> Codec for Account<V> {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.id.0);
        out.extend_from_slice(&self.journal_id.0);
        out.extend_from_slice(&self.owner);
        out.extend_from_slice(&self.ledger.to_le_bytes());
        out.extend_from_slice(&self.code.to_le_bytes());
        out.extend_from_slice(&self.flags.0.to_le_bytes());
        self.normal_balance.encode(out);
        for pair in &self.balances {
            pair.encode(out);
        }
        out.extend_from_slice(&self.timestamp.to_le_bytes());
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        Some(Account {
            id: AccountId(take(input)?),
            journal_id: JournalId(take(input)?),
            owner: take(input)?,
            ledger: u32::from_le_bytes(take(input)?),
            code: u16::from_le_bytes(take(input)?),
            flags: AccountFlags(u16::from_le_bytes(take(input)?)),
            normal_balance: Direction::decode(input)?,
            balances: [
                BalancePair::decode(input)?,
                BalancePair::decode(input)?,
                BalancePair::decode(input)?,
            ],
            timestamp: u64::from_le_bytes(take(input)?),
        })
    }
}

impl<V: ValueModel> Codec for Entry<V> {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.account_id.0);
        self.direction.encode(out);
        self.layer.encode(out);
        self.amount.encode(out);
        out.extend_from_slice(&self.ledger.to_le_bytes());
        out.extend_from_slice(&self.code.to_le_bytes());
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        Some(Entry {
            account_id: AccountId(take(input)?),
            direction: Direction::decode(input)?,
            layer: Layer::decode(input)?,
            amount: V::decode(input)?,
            ledger: u32::from_le_bytes(take(input)?),
            code: u16::from_le_bytes(take(input)?),
        })
    }
}

impl<V: ValueModel> Codec for Transfer<V> {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.id.0);
        out.extend_from_slice(&self.journal_id.0);
        match &self.external_id {
            None => out.push(0),
            Some(eid) => {
                out.push(1);
                out.extend_from_slice(&eid.0);
            }
        }
        out.extend_from_slice(&self.flags.0.to_le_bytes());
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for e in &self.entries {
            e.encode(out);
        }
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        let id = TransferId(take(input)?);
        let journal_id = JournalId(take(input)?);
        let external_id = match take(input)? {
            [0] => None,
            [1] => Some(ExternalId(take(input)?)),
            _ => return None,
        };
        let flags = TransferFlags(u16::from_le_bytes(take(input)?));
        let timestamp = u64::from_le_bytes(take(input)?);
        let count = u32::from_le_bytes(take(input)?);
        let mut entries = Vec::new();
        for _ in 0..count {
            entries.push(Entry::decode(input)?);
        }
        Some(Transfer {
            id,
            journal_id,
            external_id,
            flags,
            timestamp,
            entries,
        })
    }
}
