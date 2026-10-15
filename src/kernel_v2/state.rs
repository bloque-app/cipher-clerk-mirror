//! The kernel's view of storage: [`LedgerState`].

use crate::ids::{AccountId, ExternalId, JournalId, TransferId};

pub use crate::state::PendingStatus;

use super::types::{Account, Journal, Transfer};
use super::value::ValueModel;

/// Point reads and writes on single keys, the only access the kernel
/// makes, so a host can witness exactly what a step touched.
///
/// - **No root and no oracle:** the host owns roots, proofs and
///   witnessed reads.
/// - **A read the host cannot serve or witness aborts the step.** It
///   never answers `None` for a row it could not see: the kernel would
///   take that for a missing row, a wrong result rather than a refusal.
/// - **The bookkeeping sets** (external ids, voided transfers, pending
///   status) are methods, so the host commits them in its own maps.
/// - **The host writes journals;** the kernel only reads them.
/// - **One value model per store.**
pub trait LedgerState {
    type Value: ValueModel;

    fn get_account(&self, id: &AccountId) -> Option<Account<Self::Value>>;
    fn put_account(&mut self, account: Account<Self::Value>);

    fn get_transfer(&self, id: &TransferId) -> Option<Transfer<Self::Value>>;
    fn put_transfer(&mut self, transfer: Transfer<Self::Value>);

    fn get_journal(&self, id: &JournalId) -> Option<Journal>;

    fn external_id_seen(&self, id: &ExternalId) -> bool;
    fn mark_external_id(&mut self, id: &ExternalId);

    fn transfer_voided(&self, id: &TransferId) -> bool;
    fn mark_transfer_voided(&mut self, id: &TransferId);

    /// `None` when `id` is not a pending transfer.
    fn pending_status(&self, id: &TransferId) -> Option<PendingStatus>;
    fn mark_pending_status(&mut self, id: &TransferId, status: PendingStatus);
}
