//! Single double-entry line: one account, one direction, one
//! commitment.

use rkyv::{Archive, Deserialize, Serialize};

use crate::crypto::Amount;
use crate::ids::{AccountId, EntryId, JournalId, TransferId};
use crate::types::flags::{Direction, Layer};

/// One side of a double-entry transfer. A [`super::Transfer`] carries
/// 2..N entries; each [`Entry`] commits a single Pedersen `amount` to
/// one account on one [`Layer`] in one [`Direction`]. The kernel
/// requires `ledger` and `code` to equal the touched account's and
/// enforces zero-sum across entries grouped by `(ledger, layer)`.
///
/// The opening `(value, blinding)` for `amount` is held by the
/// [`crate::state::Oracle`], never persisted with the entry.
/// `timestamp` is set to 0 by builders and stamped by the kernel on
/// apply (unless [`super::TransferFlags::IMPORTED`] is set, in which
/// case the caller supplies it).
#[derive(Archive, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
pub struct Entry {
    pub id: EntryId,
    pub transfer_id: TransferId,
    pub journal_id: JournalId,
    pub account_id: AccountId,
    pub direction: Direction,
    pub layer: Layer,
    /// Pedersen commitment to the entry's amount. The opening (value, blinding)
    /// is supplied by the oracle, never persisted.
    pub amount: Amount,
    pub ledger: u32,
    pub code: u16,
    pub timestamp: u64,
}

impl Entry {
    // The 8-arg signature mirrors the wire-stable Entry struct field-for-
    // field. Wrapping in a builder would shuffle the ordering and force
    // callers (kernel + helpers + every test) to relearn it; the
    // current shape stays close to the spec.
    #[allow(clippy::too_many_arguments)]
    /// Build a debit entry with `timestamp = 0` (kernel stamps on accept).
    pub fn debit(
        id: EntryId,
        transfer_id: TransferId,
        journal_id: JournalId,
        account_id: AccountId,
        layer: Layer,
        amount: Amount,
        ledger: u32,
        code: u16,
    ) -> Self {
        Self {
            id,
            transfer_id,
            journal_id,
            account_id,
            direction: Direction::Debit,
            layer,
            amount,
            ledger,
            code,
            timestamp: 0,
        }
    }

    /// Build a credit entry with `timestamp = 0`.
    #[allow(clippy::too_many_arguments)]
    pub fn credit(
        id: EntryId,
        transfer_id: TransferId,
        journal_id: JournalId,
        account_id: AccountId,
        layer: Layer,
        amount: Amount,
        ledger: u32,
        code: u16,
    ) -> Self {
        Self {
            id,
            transfer_id,
            journal_id,
            account_id,
            direction: Direction::Credit,
            layer,
            amount,
            ledger,
            code,
            timestamp: 0,
        }
    }
}
