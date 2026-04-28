use alloc::vec::Vec;
use rkyv::{Archive, Deserialize, Serialize};
#[allow(unused_imports)]
use rkyv::rancor;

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
    /// `Signature::ZERO` placeholders and use `signed_by` later, or
    /// pass real signatures directly.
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

    /// Minimal-args alternative to `new`: 3 args, defaults
    /// `tx_template_id` to ZERO and `signatures` to empty (use
    /// `signed_by` to fill them). Builder setters cover the rest.
    pub fn draft(id: TransferId, journal_id: JournalId, entries: Vec<Entry>) -> Self {
        Self::new(id, journal_id, TxTemplateId::ZERO, entries, Vec::new())
    }

    pub fn with_tx_template_id(mut self, id: TxTemplateId) -> Self {
        self.tx_template_id = id;
        self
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

    /// Bytes covered by each spend signature: the rkyv archive of the
    /// transfer's structural fields, with `signatures` and the
    /// kernel-stamped timestamps deliberately excluded. This is what
    /// signers must sign over.
    pub fn signing_payload(&self) -> Option<alloc::vec::Vec<u8>> {
        let stripped = TransferSigningView {
            id: self.id,
            journal_id: self.journal_id,
            tx_template_id: self.tx_template_id,
            external_id: self.external_id,
            correlation_id: self.correlation_id,
            void_of: self.void_of,
            flags: self.flags,
            entries: self.entries.clone(),
        };
        rkyv::to_bytes::<rancor::Error>(&stripped).ok().map(|b| b.to_vec())
    }

    /// Compute the signing payload, sign it once per provided
    /// `SecretKey` (in order, one per distinct debited account), and
    /// attach the signatures. Uses `OsRng` for nonces.
    #[cfg(feature = "signing")]
    pub fn signed_by(self, keys: &[&crate::crypto::SecretKey]) -> Self {
        self.signed_by_with(keys, &mut rand_core::OsRng)
    }

    /// `signed_by` with a caller-supplied RNG. Useful in tests or for
    /// deterministic signing schemes layered on top.
    #[cfg(feature = "signing")]
    pub fn signed_by_with<R: rand_core::RngCore + rand_core::CryptoRng>(
        mut self,
        keys: &[&crate::crypto::SecretKey],
        rng: &mut R,
    ) -> Self {
        let msg = self.signing_payload().expect("encode signing payload");
        self.signatures = keys.iter().map(|sk| sk.sign(&msg, rng)).collect();
        self
    }
}

#[derive(Archive, Serialize, Deserialize)]
struct TransferSigningView {
    id: TransferId,
    journal_id: JournalId,
    tx_template_id: TxTemplateId,
    external_id: Option<ExternalId>,
    correlation_id: TransferId,
    void_of: Option<TransferId>,
    flags: TransferFlags,
    entries: alloc::vec::Vec<Entry>,
}
