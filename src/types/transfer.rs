use alloc::vec::Vec;
use rkyv::{Archive, Deserialize, Serialize};

use crate::crypto::Signature;
use crate::ids::{ExternalId, JournalId, TransferId, TxTemplateId};
use crate::types::entry::Entry;
use crate::types::flags::TransferFlags;

#[derive(Archive, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
pub struct Transfer {
    pub id: TransferId,
    pub journal_id: JournalId,
    /// Stable identifier for the higher-level operation that produced this
    /// transfer. The core kernel does not interpret this — templates / actor
    /// composition live above the kernel — but every transfer carries one
    /// for audit and idempotency.
    pub tx_template_id: TxTemplateId,
    /// Optional client-supplied uniqueness key; `None` opts out of
    /// idempotency, `Some(_)` must not collide with prior accepted transfers
    /// in the same journal.
    pub external_id: Option<ExternalId>,
    /// Defaults to `id` when constructed; carried so a chain of related
    /// transfers (a multi-step business operation) can be linked for audit
    /// without requiring kernel-level grouping.
    pub correlation_id: TransferId,
    /// If `Some`, this transfer is a void of the referenced one and its
    /// entries must mirror the original's (debits become credits, etc.).
    pub void_of: Option<TransferId>,
    pub flags: TransferFlags,
    pub timestamp: u64,
    pub entries: Vec<Entry>,
    /// One Schnorr signature per debited account, in canonical
    /// `entries`-order over debit-direction entries.
    pub signatures: Vec<Signature>,
}
