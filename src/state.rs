//! The kernel's view of storage: [`LedgerState`], the lifecycle of a
//! pending transfer it records, and the rows of its bookkeeping sets.

use alloc::vec::Vec;

use crate::codec::{self, Codec, Record};
use crate::ids::{AccountId, ExternalId, JournalId, TransferId};
use crate::kernel::ValueModel;
use crate::types::{Account, Journal, Transfer};

/// Status of a `PENDING` transfer's two-phase lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "transport",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub enum PendingStatus {
    /// Reservation is live; can be posted or voided.
    Pending,
    /// Reservation was finalized via POST_PENDING_TRANSFER.
    Posted,
    /// Reservation was cancelled via VOID_PENDING_TRANSFER.
    Voided,
}

impl PendingStatus {
    /// Canonical 1-byte lifecycle code, the wire encoding of the
    /// pending-status set.
    pub fn code(self) -> u8 {
        match self {
            PendingStatus::Pending => 0,
            PendingStatus::Posted => 1,
            PendingStatus::Voided => 2,
        }
    }

    /// Inverse of [`Self::code`]; `None` for an unknown code.
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(PendingStatus::Pending),
            1 => Some(PendingStatus::Posted),
            2 => Some(PendingStatus::Voided),
            _ => None,
        }
    }
}

/// The row of the pending-status set, keyed by the pending transfer.
impl Record for PendingStatus {
    const VERSION: u8 = 1;
}

/// The version, then the lifecycle code.
impl Codec for PendingStatus {
    fn encode(&self, out: &mut Vec<u8>) {
        codec::put_version::<Self>(out);
        self.code().encode(out);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        codec::version::<Self>(input)?;
        Self::from_code(u8::decode(input)?)
    }
}

/// The row of a membership set (the external ids used, the transfers
/// voided), keyed by the member: its presence is the fact, and the row
/// holds only its version.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Marker;

impl Record for Marker {
    const VERSION: u8 = 1;
}

impl Codec for Marker {
    fn encode(&self, out: &mut Vec<u8>) {
        codec::put_version::<Self>(out);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        codec::version::<Self>(input)?;
        Some(Marker)
    }
}

/// Point reads and writes on single keys, the only access the kernel
/// makes, so a host can witness exactly what a step touched.
///
/// - **No root and no oracle:** the host owns roots, proofs and
///   witnessed reads.
/// - **A read the host cannot serve or witness aborts the step.** It
///   never answers `None` for a row it could not see: the kernel would
///   take that for a missing row, a wrong result rather than a refusal.
/// - **The bookkeeping sets** (external ids, voided transfers, pending
///   status) are methods, so the host commits them in its own maps,
///   with a [`Marker`] row per member of a set and a [`PendingStatus`]
///   row per reservation.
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
