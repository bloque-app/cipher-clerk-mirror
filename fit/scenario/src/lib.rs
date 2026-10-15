//! What the fit check runs, the same code natively and in the PVM
//! guest: a script of events applied by the kernel to a key-value
//! store, as a VOS agent's committed maps hold rows.
//!
//! [`run`] takes the script's bytes and returns every event's result,
//! then every row of the state, so two runs compare byte for byte. It
//! never panics: bytes that are not a script return [`REFUSED`].

#![no_std]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use cipher_clerk::codec::{self, Codec};
use cipher_clerk::ids::{AccountId, ExternalId, JournalId, TransferId};
use cipher_clerk::state::{LedgerState, Marker, PendingStatus};
use cipher_clerk::{
    Account, Authorized, EventResult, Journal, Transfer, TransferEvent, Value,
    apply_account_creations, apply_batch,
};

/// The first byte of an output whose input was not a script.
pub const REFUSED: u8 = 0;
/// The first byte of an output that holds a run.
pub const RAN: u8 = 1;

/// One step of a script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// The host writes a journal.
    Journal(Journal),
    /// A batch of account creations, stamped `timestamp`.
    Accounts {
        timestamp: u64,
        events: Vec<Authorized<Account<Value>>>,
    },
    /// A batch of transfers, stamped `timestamp`.
    Transfers {
        timestamp: u64,
        events: Vec<TransferEvent<Value>>,
    },
}

/// A tag byte, then the step's fields.
impl Codec for Step {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Step::Journal(journal) => {
                1u8.encode(out);
                journal.encode(out);
            }
            Step::Accounts { timestamp, events } => {
                2u8.encode(out);
                timestamp.encode(out);
                events.encode(out);
            }
            Step::Transfers { timestamp, events } => {
                3u8.encode(out);
                timestamp.encode(out);
                events.encode(out);
            }
        }
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        Some(match u8::decode(input)? {
            1 => Step::Journal(Codec::decode(input)?),
            2 => Step::Accounts {
                timestamp: Codec::decode(input)?,
                events: Codec::decode(input)?,
            },
            3 => Step::Transfers {
                timestamp: Codec::decode(input)?,
                events: Codec::decode(input)?,
            },
            _ => return None,
        })
    }
}

/// The tables of the keyspace, the first byte of each key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Table {
    Accounts = 1,
    Transfers = 2,
    Journals = 3,
    ExternalIds = 4,
    Voided = 5,
    Pending = 6,
}

impl Table {
    pub fn key(self, id: &[u8]) -> Vec<u8> {
        let mut key = Vec::with_capacity(1 + id.len());
        key.push(self as u8);
        key.extend_from_slice(id);
        key
    }
}

/// What a host does beside the kernel's access: it writes journals.
pub trait Host: LedgerState<Value = Value> {
    fn put_journal(&mut self, journal: &Journal);
}

/// One keyspace of `Codec` rows: a table tag and an id per key, a
/// record per row, a `Marker` per member of a set.
#[derive(Clone, Debug, Default)]
pub struct KvStore {
    rows: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl KvStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn rows(&self) -> &BTreeMap<Vec<u8>, Vec<u8>> {
        &self.rows
    }

    /// Every row in key order: a `u32` count, then each key and row as
    /// a `u32` length and its bytes.
    pub fn dump(&self, out: &mut Vec<u8>) {
        (self.rows.len() as u32).encode(out);
        for (key, row) in &self.rows {
            for bytes in [key, row] {
                (bytes.len() as u32).encode(out);
                out.extend_from_slice(bytes);
            }
        }
    }

    fn row<T: Codec>(&self, table: Table, id: &[u8]) -> Option<T> {
        codec::from_bytes(self.rows.get(&table.key(id))?)
    }

    fn member(&self, table: Table, id: &[u8]) -> bool {
        self.row::<Marker>(table, id).is_some()
    }

    fn write<T: Codec>(&mut self, table: Table, id: &[u8], row: &T) {
        self.rows.insert(table.key(id), codec::to_bytes(row));
    }
}

impl Host for KvStore {
    fn put_journal(&mut self, journal: &Journal) {
        self.write(Table::Journals, &journal.id.0, journal);
    }
}

impl LedgerState for KvStore {
    type Value = Value;

    fn get_account(&self, id: &AccountId) -> Option<Account<Value>> {
        self.row(Table::Accounts, &id.0)
    }

    fn put_account(&mut self, account: Account<Value>) {
        self.write(Table::Accounts, &account.id.0, &account);
    }

    fn get_transfer(&self, id: &TransferId) -> Option<Transfer<Value>> {
        self.row(Table::Transfers, &id.0)
    }

    fn put_transfer(&mut self, transfer: Transfer<Value>) {
        self.write(Table::Transfers, &transfer.id.0, &transfer);
    }

    fn get_journal(&self, id: &JournalId) -> Option<Journal> {
        self.row(Table::Journals, &id.0)
    }

    fn external_id_seen(&self, id: &ExternalId) -> bool {
        self.member(Table::ExternalIds, &id.0)
    }

    fn mark_external_id(&mut self, id: &ExternalId) {
        self.write(Table::ExternalIds, &id.0, &Marker);
    }

    fn transfer_voided(&self, id: &TransferId) -> bool {
        self.member(Table::Voided, &id.0)
    }

    fn mark_transfer_voided(&mut self, id: &TransferId) {
        self.write(Table::Voided, &id.0, &Marker);
    }

    fn pending_status(&self, id: &TransferId) -> Option<PendingStatus> {
        self.row(Table::Pending, &id.0)
    }

    fn mark_pending_status(&mut self, id: &TransferId, status: PendingStatus) {
        self.write(Table::Pending, &id.0, &status);
    }
}

/// Plays `steps` on `host`, returning every event's result in order.
pub fn play<H: Host>(host: &mut H, steps: &[Step]) -> Vec<EventResult> {
    let mut results = Vec::new();
    for step in steps {
        match step {
            Step::Journal(journal) => host.put_journal(journal),
            Step::Accounts { timestamp, events } => {
                results.extend(apply_account_creations(host, events, *timestamp));
            }
            Step::Transfers { timestamp, events } => {
                results.extend(apply_batch(host, events, *timestamp));
            }
        }
    }
    results
}

/// Runs the script `input` on an empty store: [`RAN`], every result,
/// then the state's rows; or [`REFUSED`] alone for bytes that are not
/// a script.
pub fn run(input: &[u8]) -> Vec<u8> {
    let Some(steps) = codec::from_bytes::<Vec<Step>>(input) else {
        return alloc::vec![REFUSED];
    };
    let mut store = KvStore::new();
    let results = play(&mut store, &steps);
    let mut out = alloc::vec![RAN];
    results.encode(&mut out);
    store.dump(&mut out);
    out
}
