//! Overlay state for a linked chain.
//!
//! `StagedLedger` holds a chain's writes in memory and reads through
//! them to its base. `commit` flushes the overlay to the base when the
//! chain succeeds; dropping it leaves the base untouched.

use alloc::collections::{BTreeMap, BTreeSet};

use crate::ids::{AccountId, ExternalId, JournalId, TransferId};

use crate::state::{LedgerState, PendingStatus};
use crate::types::{Account, Journal, Transfer};

pub(crate) struct StagedLedger<'s, S: LedgerState> {
    base: &'s mut S,
    accounts: BTreeMap<[u8; 16], Account<S::Value>>,
    transfers: BTreeMap<[u8; 16], Transfer<S::Value>>,
    external_ids: BTreeSet<[u8; 32]>,
    voided: BTreeSet<[u8; 16]>,
    pending: BTreeMap<[u8; 16], PendingStatus>,
}

impl<'s, S: LedgerState> StagedLedger<'s, S> {
    pub(crate) fn new(base: &'s mut S) -> Self {
        Self {
            base,
            accounts: BTreeMap::new(),
            transfers: BTreeMap::new(),
            external_ids: BTreeSet::new(),
            voided: BTreeSet::new(),
            pending: BTreeMap::new(),
        }
    }

    /// Writes the overlay to the base in key order, so every replica
    /// writes the same sequence.
    pub(crate) fn commit(self) {
        for (_, account) in self.accounts {
            self.base.put_account(account);
        }
        for (_, transfer) in self.transfers {
            self.base.put_transfer(transfer);
        }
        for id in self.external_ids {
            self.base.mark_external_id(&ExternalId(id));
        }
        for id in self.voided {
            self.base.mark_transfer_voided(&TransferId(id));
        }
        for (id, status) in self.pending {
            self.base.mark_pending_status(&TransferId(id), status);
        }
    }
}

impl<S: LedgerState> LedgerState for StagedLedger<'_, S> {
    type Value = S::Value;

    fn get_account(&self, id: &AccountId) -> Option<Account<S::Value>> {
        match self.accounts.get(&id.0) {
            Some(account) => Some(account.clone()),
            None => self.base.get_account(id),
        }
    }

    fn put_account(&mut self, account: Account<S::Value>) {
        self.accounts.insert(account.id.0, account);
    }

    fn get_transfer(&self, id: &TransferId) -> Option<Transfer<S::Value>> {
        match self.transfers.get(&id.0) {
            Some(transfer) => Some(transfer.clone()),
            None => self.base.get_transfer(id),
        }
    }

    fn put_transfer(&mut self, transfer: Transfer<S::Value>) {
        self.transfers.insert(transfer.id.0, transfer);
    }

    fn get_journal(&self, id: &JournalId) -> Option<Journal> {
        self.base.get_journal(id)
    }

    fn external_id_seen(&self, id: &ExternalId) -> bool {
        self.external_ids.contains(&id.0) || self.base.external_id_seen(id)
    }

    fn mark_external_id(&mut self, id: &ExternalId) {
        self.external_ids.insert(id.0);
    }

    fn transfer_voided(&self, id: &TransferId) -> bool {
        self.voided.contains(&id.0) || self.base.transfer_voided(id)
    }

    fn mark_transfer_voided(&mut self, id: &TransferId) {
        self.voided.insert(id.0);
    }

    fn pending_status(&self, id: &TransferId) -> Option<PendingStatus> {
        match self.pending.get(&id.0) {
            Some(status) => Some(*status),
            None => self.base.pending_status(id),
        }
    }

    fn mark_pending_status(&mut self, id: &TransferId, status: PendingStatus) {
        self.pending.insert(id.0, status);
    }
}
