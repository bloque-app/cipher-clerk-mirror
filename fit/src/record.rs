//! A store that records every key the kernel reads and writes.
//!
//! `LedgerState` has no scan: each method names one key. The recording
//! shows which keys a step touched, so a test can check each is one
//! the host could name from the event, or from a row the event read,
//! before or while it runs: what an attestable method witnesses.

use std::cell::RefCell;
use std::collections::BTreeSet;

use cipher_clerk::ids::{AccountId, ExternalId, JournalId, TransferId};
use cipher_clerk::state::{LedgerState, PendingStatus};
use cipher_clerk::{Account, Authorized, Journal, Transfer, TransferEvent, Value};
use cipher_clerk_fit_scenario::{Host, KvStore, Step, Table};

/// A read or a write.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Access {
    Read,
    Write,
}

/// One access: what, in which table, under which id.
pub type Touch = (Access, Table, Vec<u8>);

/// A [`KvStore`] that logs its accesses.
#[derive(Default)]
pub struct Recording {
    pub store: KvStore,
    log: RefCell<Vec<Touch>>,
}

impl Recording {
    /// The accesses since the last call, in order.
    pub fn take(&self) -> Vec<Touch> {
        self.log.take()
    }

    fn note(&self, access: Access, table: Table, id: &[u8]) {
        self.log.borrow_mut().push((access, table, id.to_vec()));
    }
}

impl Host for Recording {
    fn put_journal(&mut self, journal: &Journal) {
        self.store.put_journal(journal);
    }
}

impl LedgerState for Recording {
    type Value = Value;

    fn get_account(&self, id: &AccountId) -> Option<Account<Value>> {
        self.note(Access::Read, Table::Accounts, &id.0);
        self.store.get_account(id)
    }

    fn put_account(&mut self, account: Account<Value>) {
        self.note(Access::Write, Table::Accounts, &account.id.0);
        self.store.put_account(account);
    }

    fn get_transfer(&self, id: &TransferId) -> Option<Transfer<Value>> {
        self.note(Access::Read, Table::Transfers, &id.0);
        self.store.get_transfer(id)
    }

    fn put_transfer(&mut self, transfer: Transfer<Value>) {
        self.note(Access::Write, Table::Transfers, &transfer.id.0);
        self.store.put_transfer(transfer);
    }

    fn get_journal(&self, id: &JournalId) -> Option<Journal> {
        self.note(Access::Read, Table::Journals, &id.0);
        self.store.get_journal(id)
    }

    fn external_id_seen(&self, id: &ExternalId) -> bool {
        self.note(Access::Read, Table::ExternalIds, &id.0);
        self.store.external_id_seen(id)
    }

    fn mark_external_id(&mut self, id: &ExternalId) {
        self.note(Access::Write, Table::ExternalIds, &id.0);
        self.store.mark_external_id(id);
    }

    fn transfer_voided(&self, id: &TransferId) -> bool {
        self.note(Access::Read, Table::Voided, &id.0);
        self.store.transfer_voided(id)
    }

    fn mark_transfer_voided(&mut self, id: &TransferId) {
        self.note(Access::Write, Table::Voided, &id.0);
        self.store.mark_transfer_voided(id);
    }

    fn pending_status(&self, id: &TransferId) -> Option<PendingStatus> {
        self.note(Access::Read, Table::Pending, &id.0);
        self.store.pending_status(id)
    }

    fn mark_pending_status(&mut self, id: &TransferId, status: PendingStatus) {
        self.note(Access::Write, Table::Pending, &id.0);
        self.store.mark_pending_status(id, status);
    }
}

/// The keys a transfer names: its own id in the transfer, pending and
/// voided tables, its journal, its entries' accounts, its external id,
/// the transfer it finalizes or voids, and that transfer's accounts as
/// `store` holds it.
pub fn named_by_transfer(store: &KvStore, t: &Transfer<Value>) -> BTreeSet<(Table, Vec<u8>)> {
    let mut keys = BTreeSet::new();
    let transfer = |keys: &mut BTreeSet<_>, t: &Transfer<Value>| {
        keys.insert((Table::Journals, t.journal_id.0.to_vec()));
        for table in [Table::Transfers, Table::Pending, Table::Voided] {
            keys.insert((table, t.id.0.to_vec()));
        }
        for entry in &t.entries {
            keys.insert((Table::Accounts, entry.account_id.0.to_vec()));
        }
    };
    transfer(&mut keys, t);
    if let Some(external) = &t.external_id {
        keys.insert((Table::ExternalIds, external.0.to_vec()));
    }
    for referenced in [t.pending_id, t.void_of].into_iter().flatten() {
        match store.get_transfer(&referenced) {
            Some(row) => transfer(&mut keys, &row),
            None => {
                for table in [Table::Transfers, Table::Pending, Table::Voided] {
                    keys.insert((table, referenced.0.to_vec()));
                }
            }
        }
    }
    keys
}

/// The keys an account creation names: the account and its journal.
pub fn named_by_account(account: &Account<Value>) -> BTreeSet<(Table, Vec<u8>)> {
    BTreeSet::from([
        (Table::Accounts, account.id.0.to_vec()),
        (Table::Journals, account.journal_id.0.to_vec()),
    ])
}

/// One step's trace: for each event, or each linked chain, what it
/// named and what the kernel touched.
pub struct Traced {
    pub events: Vec<String>,
    pub named: BTreeSet<(Table, Vec<u8>)>,
    pub touched: Vec<Touch>,
}

/// Plays `steps`, one event at a time, or one linked chain at a time,
/// and traces each.
pub fn trace(steps: &[Step]) -> Vec<Traced> {
    let mut host = Recording::default();
    let mut traces = Vec::new();
    for step in steps {
        match step {
            Step::Journal(journal) => host.put_journal(journal),
            Step::Accounts { timestamp, events } => {
                for event in events {
                    let named = named_by_account(&event.event);
                    cipher_clerk::apply_account_creations(
                        &mut host,
                        std::slice::from_ref(event),
                        *timestamp,
                    );
                    traces.push(Traced {
                        events: vec![describe_account(event)],
                        named,
                        touched: host.take(),
                    });
                }
            }
            Step::Transfers { timestamp, events } => {
                for chain in chains(events) {
                    let named = chain
                        .iter()
                        .flat_map(|e| named_by_transfer(&host.store, &e.event))
                        .collect();
                    cipher_clerk::apply_batch(&mut host, chain, *timestamp);
                    traces.push(Traced {
                        events: chain.iter().map(describe_transfer).collect(),
                        named,
                        touched: host.take(),
                    });
                }
            }
        }
    }
    traces
}

/// The batch's linked chains, each event that is not linked a chain of
/// its own.
pub fn chains(events: &[TransferEvent<Value>]) -> Vec<&[TransferEvent<Value>]> {
    let mut chains = Vec::new();
    let mut start = 0;
    for (k, event) in events.iter().enumerate() {
        if !event
            .event
            .flags
            .contains(cipher_clerk::TransferFlags::LINKED)
        {
            chains.push(&events[start..=k]);
            start = k + 1;
        }
    }
    if start < events.len() {
        chains.push(&events[start..]);
    }
    chains
}

fn describe_account(event: &Authorized<Account<Value>>) -> String {
    format!("create account {:02x}…", event.event.id.0[0])
}

fn describe_transfer(event: &TransferEvent<Value>) -> String {
    let t = &event.event;
    format!(
        "transfer {:02x}… flags {:#06x}, {} entries",
        t.id.0[0],
        t.flags.0,
        t.entries.len()
    )
}
