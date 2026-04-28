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
    /// One signature per *distinct* debited account, in
    /// first-appearance order: walk `entries` left-to-right; the i-th
    /// distinct account that appears in a debit entry must be matched
    /// by `signatures[i]`. An account that appears in multiple debit
    /// entries still contributes one signature (the first occurrence
    /// dictates position).
    ///
    /// Each signature is over the rkyv-archived signing payload
    /// returned by `kernel::apply::signing_message_for(&self)`. The
    /// payload covers everything except the signatures and the
    /// (kernel-stamped) timestamps.
    pub signatures: Vec<Signature>,
}

impl Transfer {
    /// Start a new transfer with default-empty optional fields. Pass
    /// `entries` and `signatures` separately; populate signatures with
    /// `Signature::ZERO` placeholders, then call `signing_message_for`
    /// and replace them.
    pub fn new(
        id: TransferId,
        journal_id: JournalId,
        tx_template_id: TxTemplateId,
        entries: Vec<Entry>,
        signatures: Vec<Signature>,
    ) -> Self {
        Self {
            id,
            journal_id,
            tx_template_id,
            external_id: None,
            correlation_id: id,
            void_of: None,
            flags: TransferFlags::NONE,
            timestamp: 0,
            entries,
            signatures,
        }
    }

    pub fn with_external_id(mut self, eid: ExternalId) -> Self {
        self.external_id = Some(eid);
        self
    }

    pub fn with_flags(mut self, flags: TransferFlags) -> Self {
        self.flags = flags;
        self
    }

    pub fn voiding(mut self, original: TransferId) -> Self {
        self.void_of = Some(original);
        self
    }
}
