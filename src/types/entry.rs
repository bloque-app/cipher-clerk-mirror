use rkyv::{Archive, Deserialize, Serialize};

use crate::crypto::Amount;
use crate::ids::{AccountId, EntryId, JournalId, TransferId};
use crate::types::flags::{Direction, Layer};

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
            id, transfer_id, journal_id, account_id,
            direction: Direction::Debit, layer, amount, ledger, code,
            timestamp: 0,
        }
    }

    /// Build a credit entry with `timestamp = 0`.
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
            id, transfer_id, journal_id, account_id,
            direction: Direction::Credit, layer, amount, ledger, code,
            timestamp: 0,
        }
    }
}
