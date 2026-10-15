//! The reference store: [`MemLedger`], an in-memory `LedgerState` with
//! an account-history index. For tests, prototypes and host tooling;
//! a production host backs `LedgerState` with its own committed maps.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use crate::ids::{AccountId, ExternalId, JournalId, TransferId};

use crate::kernel::{Value, ValueModel};
use crate::state::{LedgerState, PendingStatus};
use crate::types::{Account, Journal, Transfer};

/// One row of an account's transfer history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryEntry {
    pub timestamp: u64,
    pub transfer_id: TransferId,
}

/// Where the next page of an account's history starts: pass back the
/// `next_cursor` of the previous [`TransferPage`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryCursor {
    pub timestamp: u64,
    pub transfer_id: TransferId,
}

/// One page of [`MemLedger::account_history`]; `next_cursor` is `Some`
/// while older transfers remain.
#[derive(Clone, Debug)]
pub struct TransferPage<V = Value> {
    pub transfers: Vec<Transfer<V>>,
    pub next_cursor: Option<HistoryCursor>,
}

/// Every table in a `BTreeMap` keyed by id bytes.
#[derive(Clone, Debug)]
pub struct MemLedger<V = Value> {
    pub accounts: BTreeMap<[u8; 16], Account<V>>,
    pub transfers: BTreeMap<[u8; 16], Transfer<V>>,
    pub external_ids: BTreeSet<[u8; 32]>,
    pub voided: BTreeSet<[u8; 16]>,
    pub journals: BTreeMap<[u8; 16], Journal>,
    pub pending_statuses: BTreeMap<[u8; 16], PendingStatus>,
    /// Each account's transfers in timestamp order, kept by
    /// `put_transfer`.
    pub account_transfers: BTreeMap<[u8; 16], Vec<HistoryEntry>>,
}

impl<V> Default for MemLedger<V> {
    fn default() -> Self {
        Self {
            accounts: BTreeMap::new(),
            transfers: BTreeMap::new(),
            external_ids: BTreeSet::new(),
            voided: BTreeSet::new(),
            journals: BTreeMap::new(),
            pending_statuses: BTreeMap::new(),
            account_transfers: BTreeMap::new(),
        }
    }
}

impl<V: ValueModel> MemLedger<V> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Writes a journal, as only the host may.
    pub fn put_journal(&mut self, journal: Journal) {
        self.journals.insert(journal.id.0, journal);
    }

    /// Writes a fresh journal with a random id and returns the id.
    #[cfg(feature = "signing")]
    pub fn bootstrap_journal(
        &mut self,
        registrar: impl Into<crate::ids::Owner>,
        code: u16,
    ) -> JournalId {
        let id = JournalId::random();
        self.put_journal(Journal::new(id, registrar, code));
        id
    }

    /// An account's transfers, newest first, `limit` per page. Pass
    /// `None` for the first page, then each page's `next_cursor`.
    pub fn account_history(
        &self,
        account: &AccountId,
        cursor: Option<HistoryCursor>,
        limit: usize,
    ) -> TransferPage<V> {
        let history = self
            .account_transfers
            .get(&account.0)
            .map(Vec::as_slice)
            .unwrap_or_default();
        // The page holds entries strictly older than the cursor.
        let end = match cursor {
            None => history.len(),
            Some(c) => history.partition_point(|h| {
                (h.timestamp, h.transfer_id.0) < (c.timestamp, c.transfer_id.0)
            }),
        };
        let page: Vec<&HistoryEntry> = history[..end].iter().rev().take(limit).collect();
        let next_cursor = match page.last() {
            Some(last) if limit > 0 && end > limit => Some(HistoryCursor {
                timestamp: last.timestamp,
                transfer_id: last.transfer_id,
            }),
            _ => None,
        };
        TransferPage {
            transfers: page
                .iter()
                .filter_map(|h| self.transfers.get(&h.transfer_id.0).cloned())
                .collect(),
            next_cursor,
        }
    }
}

impl<V: ValueModel> LedgerState for MemLedger<V> {
    type Value = V;

    fn get_account(&self, id: &AccountId) -> Option<Account<V>> {
        self.accounts.get(&id.0).cloned()
    }

    fn put_account(&mut self, account: Account<V>) {
        self.accounts.insert(account.id.0, account);
    }

    fn get_transfer(&self, id: &TransferId) -> Option<Transfer<V>> {
        self.transfers.get(&id.0).cloned()
    }

    fn put_transfer(&mut self, transfer: Transfer<V>) {
        let mut seen = BTreeSet::new();
        for entry in &transfer.entries {
            if seen.insert(entry.account_id.0) {
                self.account_transfers
                    .entry(entry.account_id.0)
                    .or_default()
                    .push(HistoryEntry {
                        timestamp: transfer.timestamp,
                        transfer_id: transfer.id,
                    });
            }
        }
        self.transfers.insert(transfer.id.0, transfer);
    }

    fn get_journal(&self, id: &JournalId) -> Option<Journal> {
        self.journals.get(&id.0).cloned()
    }

    fn external_id_seen(&self, id: &ExternalId) -> bool {
        self.external_ids.contains(&id.0)
    }

    fn mark_external_id(&mut self, id: &ExternalId) {
        self.external_ids.insert(id.0);
    }

    fn transfer_voided(&self, id: &TransferId) -> bool {
        self.voided.contains(&id.0)
    }

    fn mark_transfer_voided(&mut self, id: &TransferId) {
        self.voided.insert(id.0);
    }

    fn pending_status(&self, id: &TransferId) -> Option<PendingStatus> {
        self.pending_statuses.get(&id.0).copied()
    }

    fn mark_pending_status(&mut self, id: &TransferId, status: PendingStatus) {
        self.pending_statuses.insert(id.0, status);
    }
}
