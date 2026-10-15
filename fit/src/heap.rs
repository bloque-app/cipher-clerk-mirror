//! The kernel's heap, counted natively.
//!
//! [`Counting`] wraps the system allocator and counts, on the thread
//! that asks, while [`measure`] runs. [`Metered`] is a store split the
//! way a VOS agent's is: what the agent does (building a key, encoding a
//! row, decoding one the host returned) is on the agent's heap and
//! counted; what the host does (keeping the rows) is not. A row handed
//! to the host leaves the agent's live bytes.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;

use cipher_clerk::codec::{self, Codec};
use cipher_clerk::ids::{AccountId, ExternalId, JournalId, TransferId};
use cipher_clerk::state::{LedgerState, Marker, PendingStatus};
use cipher_clerk::{Account, Journal, Transfer, Value};
use cipher_clerk_fit_scenario::{Host, Table};

/// What a measured stretch asked of the heap.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Allocations and reallocations.
    pub allocations: u64,
    /// Bytes they asked for.
    pub bytes: u64,
    /// The most bytes live at once, above the start.
    pub peak: i64,
    live: i64,
}

thread_local! {
    static STATS: Cell<Stats> = const {
        Cell::new(Stats { allocations: 0, bytes: 0, peak: 0, live: 0 })
    };
    static ON: Cell<bool> = const { Cell::new(false) };
}

fn counting() -> bool {
    ON.with(Cell::get)
}

fn record(requested: usize, grown: i64) {
    STATS.with(|stats| {
        let mut s = stats.get();
        s.allocations += 1;
        s.bytes += requested as u64;
        s.live += grown;
        s.peak = s.peak.max(s.live);
        stats.set(s);
    });
}

fn shrink(by: usize) {
    STATS.with(|stats| {
        let mut s = stats.get();
        s.live -= by as i64;
        stats.set(s);
    });
}

/// The system allocator, counting while [`measure`] runs.
pub struct Counting;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if counting() {
            record(layout.size(), layout.size() as i64);
        }
        // SAFETY: the caller's layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if counting() {
            shrink(layout.size());
        }
        // SAFETY: a block this allocator returned, with its layout.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if counting() {
            record(new_size, new_size as i64 - layout.size() as i64);
        }
        // SAFETY: a block this allocator returned, with its layout.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

/// Runs `f`, counting its heap on this thread. The binary must install
/// [`Counting`] as its global allocator.
pub fn measure<R>(f: impl FnOnce() -> R) -> (R, Stats) {
    STATS.with(|stats| stats.set(Stats::default()));
    ON.with(|on| on.set(true));
    let result = f();
    ON.with(|on| on.set(false));
    (result, STATS.with(Cell::get))
}

/// Runs `f` uncounted: the host's side.
fn hosted<R>(f: impl FnOnce() -> R) -> R {
    let was = ON.with(|on| on.replace(false));
    let result = f();
    ON.with(|on| on.set(was));
    result
}

/// The scenario's keyspace, with the agent's heap and the host's apart.
#[derive(Clone, Debug, Default)]
pub struct Metered {
    rows: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl Metered {
    pub fn new() -> Self {
        Self::default()
    }

    /// The host returns the row: the agent receives its bytes and
    /// decodes them.
    fn read<T: Codec>(&self, table: Table, id: &[u8]) -> Option<T> {
        let bytes = self.rows.get(&table.key(id))?.clone();
        codec::from_bytes(&bytes)
    }

    fn member(&self, table: Table, id: &[u8]) -> bool {
        self.read::<Marker>(table, id).is_some()
    }

    /// The agent encodes the row and hands it, with its key, to the host.
    fn write<T: Codec>(&mut self, table: Table, id: &[u8], row: &T) {
        let key = table.key(id);
        let bytes = codec::to_bytes(row);
        if counting() {
            shrink(key.capacity() + bytes.capacity());
        }
        hosted(|| self.rows.insert(key, bytes));
    }
}

impl Host for Metered {
    fn put_journal(&mut self, journal: &Journal) {
        self.write(Table::Journals, &journal.id.0, journal);
    }
}

impl LedgerState for Metered {
    type Value = Value;

    fn get_account(&self, id: &AccountId) -> Option<Account<Value>> {
        self.read(Table::Accounts, &id.0)
    }

    fn put_account(&mut self, account: Account<Value>) {
        self.write(Table::Accounts, &account.id.0, &account);
    }

    fn get_transfer(&self, id: &TransferId) -> Option<Transfer<Value>> {
        self.read(Table::Transfers, &id.0)
    }

    fn put_transfer(&mut self, transfer: Transfer<Value>) {
        self.write(Table::Transfers, &transfer.id.0, &transfer);
    }

    fn get_journal(&self, id: &JournalId) -> Option<Journal> {
        self.read(Table::Journals, &id.0)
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
        self.read(Table::Pending, &id.0)
    }

    fn mark_pending_status(&mut self, id: &TransferId, status: PendingStatus) {
        self.write(Table::Pending, &id.0, &status);
    }
}
