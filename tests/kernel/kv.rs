//! A `LedgerState` over one key-value keyspace, as a VOS agent's
//! committed maps hold rows: each key is a table tag and an id, each
//! row a record's canonical encoding, a set's member a `Marker`. Every key read or written is
//! logged, so a test can assert which point keys the kernel touched.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::marker::PhantomData;

use super::support::*;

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
    let mut key = vec![table as u8];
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
            codec::to_bytes(journal),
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

    /// Whether a set holds the member at `key`; its row is a `Marker`.
    fn member(&self, key: Vec<u8>) -> bool {
        self.read(key)
            .is_some_and(|row| codec::from_bytes::<Marker>(row).is_some())
    }

    fn write(&mut self, key: Vec<u8>, row: Vec<u8>) {
        self.log.get_mut().push((Access::Write, key.clone()));
        self.rows.insert(key, row);
    }
}

impl<V: ValueModel> LedgerState for KvLedger<V> {
    type Value = V;

    fn get_account(&self, id: &AccountId) -> Option<Account<V>> {
        codec::from_bytes(self.read(key(Table::Accounts, &id.0))?)
    }

    fn put_account(&mut self, account: Account<V>) {
        self.write(
            key(Table::Accounts, &account.id.0),
            codec::to_bytes(&account),
        );
    }

    fn get_transfer(&self, id: &TransferId) -> Option<Transfer<V>> {
        codec::from_bytes(self.read(key(Table::Transfers, &id.0))?)
    }

    fn put_transfer(&mut self, transfer: Transfer<V>) {
        self.write(
            key(Table::Transfers, &transfer.id.0),
            codec::to_bytes(&transfer),
        );
    }

    fn get_journal(&self, id: &JournalId) -> Option<Journal> {
        codec::from_bytes(self.read(key(Table::Journals, &id.0))?)
    }

    fn external_id_seen(&self, id: &ExternalId) -> bool {
        self.member(key(Table::ExternalIds, &id.0))
    }

    fn mark_external_id(&mut self, id: &ExternalId) {
        self.write(key(Table::ExternalIds, &id.0), codec::to_bytes(&Marker));
    }

    fn transfer_voided(&self, id: &TransferId) -> bool {
        self.member(key(Table::Voided, &id.0))
    }

    fn mark_transfer_voided(&mut self, id: &TransferId) {
        self.write(key(Table::Voided, &id.0), codec::to_bytes(&Marker));
    }

    fn pending_status(&self, id: &TransferId) -> Option<PendingStatus> {
        codec::from_bytes(self.read(key(Table::Pending, &id.0))?)
    }

    fn mark_pending_status(&mut self, id: &TransferId, status: PendingStatus) {
        self.write(key(Table::Pending, &id.0), codec::to_bytes(&status));
    }
}
