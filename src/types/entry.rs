use rkyv::{Archive, Deserialize, Serialize};

use crate::crypto::Commit;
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
    /// is supplied by the witness oracle, never persisted.
    pub amount: Commit,
    pub ledger: u32,
    pub code: u16,
    pub timestamp: u64,
}
