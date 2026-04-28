use rkyv::{Archive, Deserialize, Serialize};

use crate::crypto::{Amount, AuthKey};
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
    pub dr: Amount,
    pub cr: Amount,
}

impl BalancePair {
    pub const ZERO: Self = Self { dr: Amount::ZERO, cr: Amount::ZERO };
}

#[derive(Archive, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
pub struct Account {
    pub id: AccountId,
    pub journal_id: JournalId,
    pub auth_key: AuthKey,
    pub ledger: u32,
    pub code: u16,
    pub flags: AccountFlags,
    pub normal_balance: Direction,
    /// One `BalancePair` per `Layer`, indexed by `Layer::as_index()`.
    pub balances: [BalancePair; Layer::COUNT],
    pub timestamp: u64,
    /// Application-side opaque data the kernel does not interpret.
    /// Use for secondary indexing, correlation tags, foreign-system
    /// references, etc. Mirrors TigerBeetle's `user_data_128`.
    pub user_data: [u8; 32],
}

impl Default for Account {
    fn default() -> Self {
        Self {
            id: AccountId::ZERO,
            journal_id: JournalId::ZERO,
            auth_key: AuthKey([0u8; 32]),
            ledger: 0,
            code: 0,
            flags: AccountFlags::NONE,
            normal_balance: Direction::Debit,
            balances: [BalancePair::ZERO; Layer::COUNT],
            timestamp: 0,
            user_data: [0u8; 32],
        }
    }
}

impl Account {
    /// Construct a fresh account with zero balances, no flags, and no
    /// timestamp (the kernel stamps it on accept). Call `.with_flags(...)`
    /// to add account-level flags before submitting.
    pub fn new(
        id: AccountId,
        journal_id: JournalId,
        auth_key: AuthKey,
        ledger: u32,
        code: u16,
        normal_balance: Direction,
    ) -> Self {
        Self {
            id,
            journal_id,
            auth_key,
            ledger,
            code,
            flags: AccountFlags::NONE,
            normal_balance,
            balances: [BalancePair::ZERO; Layer::COUNT],
            timestamp: 0,
            user_data: [0u8; 32],
        }
    }

    pub fn with_user_data(mut self, user_data: [u8; 32]) -> Self {
        self.user_data = user_data;
        self
    }

    pub fn with_flags(mut self, flags: AccountFlags) -> Self {
        self.flags = flags;
        self
    }

    /// Convenience: an asset account (debit-normal). Equivalent to
    /// `Account::new(..., Direction::Debit)`. Available with the
    /// `signing` feature so the auto-generated `id` can use OsRng.
    #[cfg(feature = "signing")]
    pub fn asset(journal_id: JournalId, auth_key: AuthKey, ledger: u32, code: u16) -> Self {
        Self::new(crate::ids::AccountId::random(), journal_id, auth_key, ledger, code, Direction::Debit)
    }

    /// Convenience: a liability or equity account (credit-normal).
    #[cfg(feature = "signing")]
    pub fn liability(journal_id: JournalId, auth_key: AuthKey, ledger: u32, code: u16) -> Self {
        Self::new(crate::ids::AccountId::random(), journal_id, auth_key, ledger, code, Direction::Credit)
    }

    /// Bytes the journal's registrar signs over to authorize creating
    /// this account. Equivalent to the rkyv archive of the account
    /// with `timestamp` zeroed (the kernel stamps it on accept).
    pub fn signing_payload(&self) -> Option<alloc::vec::Vec<u8>> {
        let mut canonical = self.clone();
        canonical.timestamp = 0;
        rkyv::to_bytes::<rkyv::rancor::Error>(&canonical).ok().map(|b| b.to_vec())
    }

    /// Read-only access to the balance pair for a given layer.
    pub fn balance(&self, layer: Layer) -> &BalancePair {
        &self.balances[layer.as_index()]
    }
}
