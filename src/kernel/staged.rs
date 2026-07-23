//! Overlay state used to stage changes within a linked chain.
//!
//! `StagedLedger` wraps a base `LedgerState` and intercepts writes into
//! an in-memory overlay. Reads check the overlay first, then fall through
//! to the base. On chain success, `commit` flushes the overlay to the
//! base; on failure, the overlay is dropped and the base is unchanged.

use alloc::collections::{BTreeMap, BTreeSet};

use crate::ids::{AccountId, ExternalId, JournalId, TransferId};
use crate::state::{LedgerState, Oracle, PendingStatus};
use crate::types::{Account, Journal, Transfer};

pub(crate) struct StagedLedger<'s, S: LedgerState> {
    pub(crate) base: &'s mut S,
    accounts: BTreeMap<[u8; 16], Account>,
    transfers: BTreeMap<[u8; 16], Transfer>,
    external_ids: BTreeSet<[u8; 32]>,
    voided_transfers: BTreeSet<[u8; 16]>,
    pending_statuses: BTreeMap<[u8; 16], PendingStatus>,
}

impl<'s, S: LedgerState> StagedLedger<'s, S> {
    pub(crate) fn new(base: &'s mut S) -> Self {
        Self {
            base,
            accounts: BTreeMap::new(),
            transfers: BTreeMap::new(),
            external_ids: BTreeSet::new(),
            voided_transfers: BTreeSet::new(),
            pending_statuses: BTreeMap::new(),
        }
    }

    pub(crate) fn commit(mut self, w: &mut dyn Oracle) {
        // Drain in deterministic order. BTreeMap iteration is sorted by key.
        let accounts = core::mem::take(&mut self.accounts);
        for (_, a) in accounts {
            self.base.put_account(a, w);
        }
        let transfers = core::mem::take(&mut self.transfers);
        for (_, t) in transfers {
            self.base.put_transfer(t, w);
        }
        let eids = core::mem::take(&mut self.external_ids);
        for eid_bytes in eids {
            self.base.mark_external_id(&ExternalId(eid_bytes), w);
        }
        let voided = core::mem::take(&mut self.voided_transfers);
        for tid_bytes in voided {
            self.base.mark_transfer_voided(&TransferId(tid_bytes), w);
        }
        let pending = core::mem::take(&mut self.pending_statuses);
        for (tid_bytes, status) in pending {
            self.base
                .mark_pending_status(&TransferId(tid_bytes), status, w);
        }
    }
}

impl<'s, S: LedgerState> LedgerState for StagedLedger<'s, S> {
    fn root(&self) -> [u8; 32] {
        self.base.root()
    }

    fn get_account(&self, id: &AccountId, w: &mut dyn Oracle) -> Option<Account> {
        if let Some(a) = self.accounts.get(&id.0) {
            return Some(a.clone());
        }
        self.base.get_account(id, w)
    }

    fn put_account(&mut self, a: Account, _w: &mut dyn Oracle) {
        self.accounts.insert(a.id.0, a);
    }

    fn get_transfer(&self, id: &TransferId, w: &mut dyn Oracle) -> Option<Transfer> {
        if let Some(t) = self.transfers.get(&id.0) {
            return Some(t.clone());
        }
        self.base.get_transfer(id, w)
    }

    fn put_transfer(&mut self, t: Transfer, _w: &mut dyn Oracle) {
        self.transfers.insert(t.id.0, t);
    }

    fn external_id_seen(&self, eid: &ExternalId, w: &mut dyn Oracle) -> bool {
        self.external_ids.contains(&eid.0) || self.base.external_id_seen(eid, w)
    }

    fn mark_external_id(&mut self, eid: &ExternalId, _w: &mut dyn Oracle) {
        self.external_ids.insert(eid.0);
    }

    fn transfer_voided(&self, id: &TransferId, w: &mut dyn Oracle) -> bool {
        self.voided_transfers.contains(&id.0) || self.base.transfer_voided(id, w)
    }

    fn mark_transfer_voided(&mut self, id: &TransferId, _w: &mut dyn Oracle) {
        self.voided_transfers.insert(id.0);
    }

    fn get_journal(&self, id: &JournalId, w: &mut dyn Oracle) -> Option<Journal> {
        // Chains never mutate journals, so we always pass through.
        self.base.get_journal(id, w)
    }

    fn put_journal(&mut self, j: Journal, w: &mut dyn Oracle) {
        // Same — journal writes are bootstrap-side, off the chain path.
        self.base.put_journal(j, w);
    }

    fn pending_status(&self, id: &TransferId, w: &mut dyn Oracle) -> Option<PendingStatus> {
        if let Some(s) = self.pending_statuses.get(&id.0) {
            return Some(*s);
        }
        self.base.pending_status(id, w)
    }

    fn mark_pending_status(&mut self, id: &TransferId, status: PendingStatus, _w: &mut dyn Oracle) {
        self.pending_statuses.insert(id.0, status);
    }
}
