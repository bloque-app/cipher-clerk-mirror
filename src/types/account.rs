use rkyv::{Archive, Deserialize, Serialize};

use crate::crypto::{Commit, AuthKey};
use crate::ids::{AccountId, JournalId};
use crate::types::flags::{AccountFlags, Direction, Layer};

/// Per-(account, layer) commitment-form balance: separate debit and credit
/// rolling sums. Keeping them split (instead of a signed net) means the
/// homomorphic update is monotone within each side and the
/// `BALANCE_MUST_NOT_BE_NEGATIVE` invariant reduces to a single range
/// proof on `cr - dr` (or `dr - cr`, depending on `normal_balance`).
#[derive(Archive, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
pub struct BalancePair {
    pub dr: Commit,
    pub cr: Commit,
}

impl BalancePair {
    pub const ZERO: Self = Self { dr: Commit::ZERO, cr: Commit::ZERO };
}

#[derive(Archive, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
pub struct Account {
    pub id: AccountId,
    pub journal_id: JournalId,
    pub spend_pk: AuthKey,
    pub ledger: u32,
    pub code: u16,
    pub flags: AccountFlags,
    pub normal_balance: Direction,
    /// One `BalancePair` per `Layer`, indexed by `Layer::as_index()`.
    pub balances: [BalancePair; Layer::COUNT],
    pub timestamp: u64,
}
