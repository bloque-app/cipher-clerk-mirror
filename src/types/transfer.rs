//! Transfer record: the kernel's unit of work. A `Transfer` carries
//! 2..N [`super::Entry`]s plus signatures; the kernel verifies, applies,
//! and emits an `EventResult` per transfer.

use alloc::vec::Vec;
use rkyv::{Archive, Deserialize, Serialize, rancor};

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
    /// If `Some` (and either POST_PENDING_TRANSFER or
    /// VOID_PENDING_TRANSFER is set), references the pending transfer
    /// being finalized. The kernel auto-derives the deltas from the
    /// referenced transfer's entries.
    pub pending_id: Option<TransferId>,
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
    /// Application-side opaque data the kernel does not interpret.
    /// Mirrors TigerBeetle's `user_data_128`. Useful for correlation
    /// tags, business-event references, etc.
    pub user_data: [u8; 32],
}

/// Zeroed default — useful as a builder seed
/// (`Transfer { id: ..., ..Transfer::default() }`) but the kernel
/// will reject this directly with `IdMustNotBeZero`. Use
/// [`Transfer::builder`] for valid construction.
impl Default for Transfer {
    fn default() -> Self {
        Self {
            id: TransferId::ZERO,
            journal_id: JournalId::ZERO,
            tx_template_id: TxTemplateId::ZERO,
            external_id: None,
            correlation_id: TransferId::ZERO,
            void_of: None,
            pending_id: None,
            flags: TransferFlags::NONE,
            timestamp: 0,
            entries: Vec::new(),
            signatures: Vec::new(),
            user_data: [0u8; 32],
        }
    }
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
            pending_id: None,
            flags: TransferFlags::NONE,
            timestamp: 0,
            entries,
            signatures,
            user_data: [0u8; 32],
        }
    }

    pub fn finalizing(mut self, pending: TransferId) -> Self {
        self.pending_id = Some(pending);
        self
    }

    pub fn with_user_data(mut self, user_data: [u8; 32]) -> Self {
        self.user_data = user_data;
        self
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

    /// Start a `TransferBuilder`. The simplest way to construct a
    /// transfer: pulls journal/ledger/code from the accounts you debit
    /// and credit, generates IDs as needed, and auto-orders signatures
    /// by first-appearance of debited account.
    #[cfg(feature = "signing")]
    pub fn builder(journal_id: JournalId) -> TransferBuilder {
        TransferBuilder::new(journal_id)
    }

    /// Bytes covered by each spend signature: the rkyv archive of the
    /// transfer's structural fields, with `signatures` and the
    /// kernel-stamped timestamps deliberately excluded. This is what
    /// signers must sign over.
    ///
    /// Infallible in practice — rkyv archive of a `Transfer` is a pure
    /// memory copy of fixed-size POD fields plus the entries `Vec`.
    /// The only failure mode is allocator OOM, on which we panic
    /// (consistent with `Voucher::signing_payload`,
    /// `SettlementClaim::signing_payload`, etc).
    pub fn signing_payload(&self) -> alloc::vec::Vec<u8> {
        let stripped = TransferSigningView {
            id: self.id,
            journal_id: self.journal_id,
            tx_template_id: self.tx_template_id,
            external_id: self.external_id,
            correlation_id: self.correlation_id,
            void_of: self.void_of,
            pending_id: self.pending_id,
            flags: self.flags,
            entries: self.entries.clone(),
            user_data: self.user_data,
        };
        rkyv::to_bytes::<rancor::Error>(&stripped)
            .expect("Transfer rkyv archive must succeed (allocator OOM otherwise)")
            .to_vec()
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
        let msg = self.signing_payload();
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
    pending_id: Option<TransferId>,
    flags: TransferFlags,
    entries: alloc::vec::Vec<Entry>,
    user_data: [u8; 32],
}

/// Fluent builder for `Transfer` that minimizes per-entry boilerplate.
///
/// Usage:
/// ```ignore
/// let t = Transfer::builder(journal_id)
///     .debit(&alice, Layer::Settled, amount)
///     .credit(&bob,  Layer::Settled, amount)
///     .signed_by(&[&alice_kp.secret]);
/// ```
///
/// Per-entry boilerplate (`transfer_id`, `journal_id`, `ledger`,
/// `code`, `EntryId`) is pulled from the builder and the touched
/// `Account`. The transfer's `id` defaults to a random
/// `TransferId::random()`; override with `.id(...)`.
#[cfg(feature = "signing")]
#[must_use = "TransferBuilder is incomplete until .signed_with(...) or .try_signed_with(...) is called"]
pub struct TransferBuilder {
    id: TransferId,
    journal_id: JournalId,
    tx_template_id: TxTemplateId,
    external_id: Option<ExternalId>,
    void_of: Option<TransferId>,
    pending_id: Option<TransferId>,
    flags: TransferFlags,
    entries: alloc::vec::Vec<Entry>,
    user_data: [u8; 32],
}

#[cfg(feature = "signing")]
impl TransferBuilder {
    pub fn new(journal_id: JournalId) -> Self {
        Self {
            id: TransferId::random(),
            journal_id,
            tx_template_id: TxTemplateId::ZERO,
            external_id: None,
            void_of: None,
            pending_id: None,
            flags: TransferFlags::NONE,
            entries: alloc::vec::Vec::new(),
            user_data: [0u8; 32],
        }
    }

    pub fn id(mut self, id: TransferId) -> Self {
        self.id = id;
        self
    }
    pub fn tx_template_id(mut self, id: TxTemplateId) -> Self {
        self.tx_template_id = id;
        self
    }
    pub fn external_id(mut self, eid: ExternalId) -> Self {
        self.external_id = Some(eid);
        self
    }
    pub fn voiding(mut self, original: TransferId) -> Self {
        self.void_of = Some(original);
        self
    }
    pub fn finalizing(mut self, pending: TransferId) -> Self {
        self.pending_id = Some(pending);
        self
    }
    pub fn flags(mut self, f: TransferFlags) -> Self {
        self.flags = f;
        self
    }
    pub fn user_data(mut self, ud: [u8; 32]) -> Self {
        self.user_data = ud;
        self
    }

    /// Append a debit entry on `account` for `amount` in the given
    /// `layer`. Inherits `account.ledger` and `account.code`.
    pub fn debit(
        mut self,
        account: &crate::types::Account,
        layer: crate::types::Layer,
        amount: crate::crypto::Amount,
    ) -> Self {
        self.entries.push(Entry::debit(
            crate::ids::EntryId::random(),
            self.id,
            self.journal_id,
            account.id,
            layer,
            amount,
            account.ledger,
            account.code,
        ));
        self
    }

    /// Append a credit entry. Symmetric to `debit`.
    pub fn credit(
        mut self,
        account: &crate::types::Account,
        layer: crate::types::Layer,
        amount: crate::crypto::Amount,
    ) -> Self {
        self.entries.push(Entry::credit(
            crate::ids::EntryId::random(),
            self.id,
            self.journal_id,
            account.id,
            layer,
            amount,
            account.ledger,
            account.code,
        ));
        self
    }

    /// Append an entry built externally (e.g. for void transfers that
    /// must mirror an original's exact entries).
    pub fn entry(mut self, e: Entry) -> Self {
        self.entries.push(e);
        self
    }

    /// Finalize as an unsigned `Transfer`. Use `.signed_by(...)`
    /// instead unless you're constructing test fixtures.
    pub fn build_unsigned(self) -> Transfer {
        Transfer {
            id: self.id,
            journal_id: self.journal_id,
            tx_template_id: self.tx_template_id,
            external_id: self.external_id,
            correlation_id: self.id,
            void_of: self.void_of,
            pending_id: self.pending_id,
            flags: self.flags,
            timestamp: 0,
            entries: self.entries,
            signatures: alloc::vec::Vec::new(),
            user_data: self.user_data,
        }
    }

    /// Finalize and sign. `keys` must be in the order matching
    /// first-appearance of distinct debited accounts in the entries
    /// (the same convention the kernel uses on verification).
    pub fn signed_by(self, keys: &[&crate::crypto::SecretKey]) -> Transfer {
        self.build_unsigned().signed_by(keys)
    }

    /// Convenience: pass `(account, secret_key)` pairs. The builder
    /// looks up the right key for each debited account by id, so
    /// callers don't have to remember the first-appearance ordering.
    ///
    /// # Panics
    ///
    /// Panics if any debited account in the entries has no matching
    /// `(account, secret)` pair in `signers`. For untrusted /
    /// fallible signing flows, prefer [`Self::try_signed_with`] which
    /// returns a `Result`.
    pub fn signed_with(
        self,
        signers: &[(&crate::types::Account, &crate::crypto::SecretKey)],
    ) -> Transfer {
        self.try_signed_with(signers)
            .expect("no SecretKey provided for a debited account")
    }

    /// Like [`Self::signed_with`] but returns
    /// `Err(missing_account_id)` instead of panicking when a debited
    /// account has no matching key on hand. Useful at FFI / CLI
    /// boundaries where the caller may not have audited the signer
    /// set.
    pub fn try_signed_with(
        self,
        signers: &[(&crate::types::Account, &crate::crypto::SecretKey)],
    ) -> Result<Transfer, crate::ids::AccountId> {
        let t = self.build_unsigned();
        // Find distinct debited account ids in first-appearance order,
        // then look up each in `signers`.
        let mut debited_ids: alloc::vec::Vec<crate::ids::AccountId> = alloc::vec::Vec::new();
        for e in &t.entries {
            if matches!(e.direction, crate::types::Direction::Debit)
                && !debited_ids.contains(&e.account_id)
            {
                debited_ids.push(e.account_id);
            }
        }
        let mut keys: alloc::vec::Vec<&crate::crypto::SecretKey> =
            alloc::vec::Vec::with_capacity(debited_ids.len());
        for id in &debited_ids {
            let sk = signers
                .iter()
                .find(|(a, _)| a.id == *id)
                .map(|(_, sk)| *sk)
                .ok_or(*id)?;
            keys.push(sk);
        }
        Ok(t.signed_by(&keys))
    }
}
