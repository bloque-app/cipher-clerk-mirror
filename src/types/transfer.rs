//! Transfer record, the kernel's unit of work, and its builder.

use alloc::vec::Vec;

use crate::codec::{self, Codec, Record, Tagged};
use crate::ids::{ExternalId, JournalId, TransferId, TxTemplateId};
use crate::types::flags::{Direction, Layer, TransferFlags};

use super::account::Account;
use super::entry::Entry;

/// A set of entries applied atomically. Its authority travels beside it
/// (`Authorized`), never inside it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "transport",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct Transfer<V> {
    pub id: TransferId,
    pub journal_id: JournalId,
    /// The higher-level operation that produced this transfer. The
    /// kernel does not interpret it.
    pub tx_template_id: TxTemplateId,
    /// Optional client idempotency key; `Some` must not repeat one the
    /// ledger accepted before.
    pub external_id: Option<ExternalId>,
    /// Groups related transfers for audit; `id` unless set.
    pub correlation_id: TransferId,
    /// Voids the referenced transfer: the entries must mirror its
    /// entries with directions flipped.
    pub void_of: Option<TransferId>,
    /// With `POST_PENDING_TRANSFER` or `VOID_PENDING_TRANSFER`, the
    /// pending transfer being finalized.
    pub pending_id: Option<TransferId>,
    /// With `PENDING`, how long the reservation lives, in the units of
    /// the kernel's timestamps: it expires at its own timestamp plus
    /// this. Nonzero then, and zero on every other transfer.
    pub timeout: u64,
    pub flags: TransferFlags,
    /// Zero when submitted, unless `IMPORTED`; the kernel stamps the
    /// transfer and its entries with it.
    pub timestamp: u64,
    pub entries: Vec<Entry<V>>,
    /// Application data the kernel does not interpret.
    pub user_data: [u8; 32],
}

/// All-zero fields, which the kernel refuses (`IdMustNotBeZero`): a
/// seed for struct-update syntax, not a transfer.
impl<V> Default for Transfer<V> {
    fn default() -> Self {
        Self {
            id: TransferId::ZERO,
            journal_id: JournalId::ZERO,
            tx_template_id: TxTemplateId::ZERO,
            external_id: None,
            correlation_id: TransferId::ZERO,
            void_of: None,
            pending_id: None,
            timeout: 0,
            flags: TransferFlags::NONE,
            timestamp: 0,
            entries: Vec::new(),
            user_data: [0; 32],
        }
    }
}

impl<V> Transfer<V> {
    pub fn new(
        id: TransferId,
        journal_id: JournalId,
        tx_template_id: TxTemplateId,
        entries: Vec<Entry<V>>,
    ) -> Self {
        Self {
            id,
            journal_id,
            tx_template_id,
            correlation_id: id,
            entries,
            ..Self::default()
        }
    }

    /// `new` with a zero template id.
    pub fn draft(id: TransferId, journal_id: JournalId, entries: Vec<Entry<V>>) -> Self {
        Self::new(id, journal_id, TxTemplateId::ZERO, entries)
    }

    pub fn finalizing(mut self, pending: TransferId) -> Self {
        self.pending_id = Some(pending);
        self
    }

    pub fn voiding(mut self, original: TransferId) -> Self {
        self.void_of = Some(original);
        self
    }

    pub fn with_user_data(mut self, user_data: [u8; 32]) -> Self {
        self.user_data = user_data;
        self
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

    pub fn with_timeout(mut self, timeout: u64) -> Self {
        self.timeout = timeout;
        self
    }

    /// A builder for a transfer with a random id.
    #[cfg(feature = "signing")]
    pub fn builder(journal_id: JournalId) -> TransferBuilder<V> {
        TransferBuilder::new(TransferId::random(), journal_id)
    }

    /// The transfer that voids this one: the same entries with their
    /// directions flipped.
    pub fn mirrored(&self, id: TransferId) -> Self
    where
        V: Clone,
    {
        let entries = self
            .entries
            .iter()
            .map(|e| Entry {
                direction: match e.direction {
                    Direction::Debit => Direction::Credit,
                    Direction::Credit => Direction::Debit,
                },
                ..e.clone()
            })
            .collect();
        Transfer::draft(id, self.journal_id, entries).voiding(self.id)
    }
}

/// A row of the transfers table, and the payload its owners sign
/// standalone.
impl<V: Codec> Record for Transfer<V> {
    const VERSION: u8 = 1;
}

impl<V: Codec> Tagged for Transfer<V> {
    const DOMAIN: &'static [u8] = b"cipher-clerk/transfer";
}

/// The version, then the fields in declaration order, the entries as a
/// `u32` count and each entry.
impl<V: Codec> Codec for Transfer<V> {
    fn encode(&self, out: &mut Vec<u8>) {
        codec::put_version::<Self>(out);
        self.id.encode(out);
        self.journal_id.encode(out);
        self.tx_template_id.encode(out);
        self.external_id.encode(out);
        self.correlation_id.encode(out);
        self.void_of.encode(out);
        self.pending_id.encode(out);
        self.timeout.encode(out);
        self.flags.encode(out);
        self.timestamp.encode(out);
        self.entries.encode(out);
        self.user_data.encode(out);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        codec::version::<Self>(input)?;
        Some(Transfer {
            id: Codec::decode(input)?,
            journal_id: Codec::decode(input)?,
            tx_template_id: Codec::decode(input)?,
            external_id: Codec::decode(input)?,
            correlation_id: Codec::decode(input)?,
            void_of: Codec::decode(input)?,
            pending_id: Codec::decode(input)?,
            timeout: Codec::decode(input)?,
            flags: Codec::decode(input)?,
            timestamp: Codec::decode(input)?,
            entries: Codec::decode(input)?,
            user_data: Codec::decode(input)?,
        })
    }
}

/// Builds a transfer whose entries take their ledger and code from the
/// accounts they touch.
///
/// ```
/// use cipher_clerk::prelude::*;
///
/// let journal = JournalId([1; 16]);
/// let cash = Account::<Value>::new(AccountId([2; 16]), journal, [0xB0; 32], 840u32, 1u16, Direction::Debit);
/// let wallet = Account::new(AccountId([3; 16]), journal, [0xA1; 32], 840u32, 1u16, Direction::Credit);
/// let t = TransferBuilder::new(TransferId([4; 16]), journal)
///     .debit(&cash, Layer::Settled, Value(100))
///     .credit(&wallet, Layer::Settled, Value(100))
///     .build();
/// assert_eq!(t.entries[1].ledger, wallet.ledger);
/// ```
#[must_use = "a builder does nothing until `build`"]
pub struct TransferBuilder<V> {
    transfer: Transfer<V>,
}

impl<V> TransferBuilder<V> {
    pub fn new(id: TransferId, journal_id: JournalId) -> Self {
        Self {
            transfer: Transfer::draft(id, journal_id, Vec::new()),
        }
    }

    pub fn id(mut self, id: TransferId) -> Self {
        self.transfer.id = id;
        self.transfer.correlation_id = id;
        self
    }

    pub fn tx_template_id(mut self, id: TxTemplateId) -> Self {
        self.transfer.tx_template_id = id;
        self
    }

    pub fn external_id(mut self, eid: ExternalId) -> Self {
        self.transfer.external_id = Some(eid);
        self
    }

    pub fn voiding(mut self, original: TransferId) -> Self {
        self.transfer.void_of = Some(original);
        self
    }

    pub fn finalizing(mut self, pending: TransferId) -> Self {
        self.transfer.pending_id = Some(pending);
        self
    }

    /// How long a `PENDING` reservation lives.
    pub fn timeout(mut self, timeout: u64) -> Self {
        self.transfer.timeout = timeout;
        self
    }

    pub fn flags(mut self, flags: TransferFlags) -> Self {
        self.transfer.flags = flags;
        self
    }

    pub fn user_data(mut self, user_data: [u8; 32]) -> Self {
        self.transfer.user_data = user_data;
        self
    }

    pub fn debit(self, account: &Account<V>, layer: Layer, amount: V) -> Self {
        self.entry(Entry::on(account, Direction::Debit, layer, amount))
    }

    pub fn credit(self, account: &Account<V>, layer: Layer, amount: V) -> Self {
        self.entry(Entry::on(account, Direction::Credit, layer, amount))
    }

    /// An entry built elsewhere, such as one with its own labels.
    pub fn entry(mut self, entry: Entry<V>) -> Self {
        self.transfer.entries.push(entry);
        self
    }

    pub fn build(self) -> Transfer<V> {
        self.transfer
    }
}
