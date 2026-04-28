//! Off-VM convenience helpers for tests, prototyping, and host-side
//! tooling. Behind the `helpers` feature; not part of the kernel.
//!
//! - `MemLedger`: in-memory `LedgerState` impl backed by BTreeMaps.
//! - `MemOracle`: in-memory `Oracle` with a side-table of
//!   amount openings, plus the `commit(value)` ergonomic that builds
//!   an `Amount` and auto-records its opening in one call.
//!
//! These are not for production. They persist nothing and have no
//! concurrency or Merkle-root semantics — they're host-side scaffolding
//! for getting started quickly.

use alloc::collections::{BTreeMap, BTreeSet};

use crate::crypto::{Amount, AuthKey, Blinding};
use crate::ids::{AccountId, ExternalId, JournalId, TransferId};
use crate::state::{LedgerState, MerklePath, Oracle, PendingStatus, Reveal};
use crate::types::{Account, Journal, Transfer};

/// In-memory `LedgerState` impl. Use for tests / prototyping; back
/// production with persistent storage and Merkle proofs.
#[derive(Default, Clone)]
pub struct MemLedger {
    pub accounts: BTreeMap<[u8; 16], Account>,
    pub transfers: BTreeMap<[u8; 16], Transfer>,
    pub external_ids: BTreeSet<[u8; 32]>,
    pub voided: BTreeSet<[u8; 16]>,
    pub journals: BTreeMap<[u8; 16], Journal>,
    pub pending_statuses: BTreeMap<[u8; 16], PendingStatus>,
}

impl MemLedger {
    pub fn new() -> Self { Self::default() }

    /// Bootstrap this ledger with a fresh journal. Returns the journal
    /// id for use in subsequent calls. The host is the only party that
    /// can do this — journal creation is off-kernel by design.
    pub fn bootstrap_journal(&mut self, registrar: AuthKey, code: u16) -> JournalId {
        let id = JournalId::random();
        self.journals.insert(id.0, Journal::new(id, registrar, code));
        id
    }
}

impl LedgerState for MemLedger {
    fn root(&self) -> [u8; 32] { [0u8; 32] }
    fn get_account(&self, id: &AccountId, _: &mut dyn Oracle) -> Option<Account> {
        self.accounts.get(&id.0).cloned()
    }
    fn put_account(&mut self, a: Account, _: &mut dyn Oracle) {
        self.accounts.insert(a.id.0, a);
    }
    fn get_transfer(&self, id: &TransferId, _: &mut dyn Oracle) -> Option<Transfer> {
        self.transfers.get(&id.0).cloned()
    }
    fn put_transfer(&mut self, t: Transfer, _: &mut dyn Oracle) {
        self.transfers.insert(t.id.0, t);
    }
    fn external_id_seen(&self, eid: &ExternalId, _: &mut dyn Oracle) -> bool {
        self.external_ids.contains(&eid.0)
    }
    fn mark_external_id(&mut self, eid: &ExternalId, _: &mut dyn Oracle) {
        self.external_ids.insert(eid.0);
    }
    fn transfer_voided(&self, id: &TransferId, _: &mut dyn Oracle) -> bool {
        self.voided.contains(&id.0)
    }
    fn mark_transfer_voided(&mut self, id: &TransferId, _: &mut dyn Oracle) {
        self.voided.insert(id.0);
    }
    fn get_journal(&self, id: &JournalId, _: &mut dyn Oracle) -> Option<Journal> {
        self.journals.get(&id.0).cloned()
    }
    fn put_journal(&mut self, j: Journal, _: &mut dyn Oracle) {
        self.journals.insert(j.id.0, j);
    }
    fn pending_status(&self, id: &TransferId, _: &mut dyn Oracle) -> Option<PendingStatus> {
        self.pending_statuses.get(&id.0).copied()
    }
    fn mark_pending_status(&mut self, id: &TransferId, status: PendingStatus, _: &mut dyn Oracle) {
        self.pending_statuses.insert(id.0, status);
    }
}

/// In-memory `Oracle` impl. Tracks the (value, blinding) opening for
/// every `Amount` it commits to, so the kernel can later reveal them.
#[derive(Default, Clone)]
pub struct MemOracle {
    pub openings: BTreeMap<[u8; 32], (u64, Blinding)>,
}

impl MemOracle {
    pub fn new() -> Self { Self::default() }

    /// Build an `Amount` committing to `value` with a fresh blinding
    /// (drawn from `OsRng`) and record the opening so the kernel can
    /// reveal it later. The simplest way to construct amounts for
    /// transfers when you control both signing and verification.
    pub fn commit(&mut self, value: u64) -> Amount {
        let blinding = Blinding::random(&mut rand_core::OsRng);
        let amount = Amount::commit(value, &blinding);
        self.openings.insert(amount.0, (value, blinding));
        amount
    }

    /// `commit` with a caller-supplied blinding. Use when blindings
    /// must coordinate across multiple entries to satisfy the
    /// per-`(ledger, layer)` zero-sum invariant.
    pub fn commit_with_blinding(&mut self, value: u64, blinding: Blinding) -> Amount {
        let amount = Amount::commit(value, &blinding);
        self.openings.insert(amount.0, (value, blinding));
        amount
    }

    /// Manually record an opening for an `Amount` constructed elsewhere.
    pub fn record(&mut self, amount: Amount, value: u64, blinding: Blinding) {
        self.openings.insert(amount.0, (value, blinding));
    }
}

impl Oracle for MemOracle {
    fn reveal_amount(&mut self, a: &Amount) -> Reveal {
        let (value, blinding) = self
            .openings
            .get(&a.0)
            .copied()
            .expect("MemOracle: no opening recorded for this Amount");
        Reveal { value, blinding }
    }
    fn merkle_path(&mut self, _: &[u8; 32]) -> MerklePath {
        MerklePath { leaf: [0u8; 32], siblings: alloc::vec![], directions: alloc::vec![] }
    }
    fn next_blinding(&mut self) -> Blinding {
        Blinding::random(&mut rand_core::OsRng)
    }
}
