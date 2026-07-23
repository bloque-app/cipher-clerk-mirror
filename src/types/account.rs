//! Account record + its commitment-form balance pair.

use rkyv::{Archive, Deserialize, Serialize};

#[cfg(feature = "signing")]
use crate::conventions::AccountKind;
use crate::conventions::{AccountCode, Currency};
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
    pub const ZERO: Self = Self {
        dr: Amount::ZERO,
        cr: Amount::ZERO,
    };
}

/// A ledger account. Carries identity, the auth key that signs on
/// its behalf, accounting metadata (`ledger`, `code`, `normal_balance`),
/// kernel-honored flags ([`AccountFlags`]), and the three-layer
/// [`BalancePair`] running totals (one per [`Layer`]).
///
/// Created via [`crate::kernel::CreateAccount`] (registrar-signed);
/// the kernel updates `balances` on every applied transfer touching
/// this account.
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

/// Zeroed default — useful as a builder seed (`Account::default().with_flags(...)`)
/// but the kernel will reject this directly with `IdMustNotBeZero` /
/// `JournalIdMustNotBeZero`. Use [`Account::open`] /
/// [`Account::asset`] / [`Account::liability`] for valid construction.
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
    ///
    /// `ledger` and `code` accept anything implementing the `Currency`
    /// / `AccountCode` traits — `u32` / `u16` literals work, as do
    /// typed enums like `Iso4217::USD` or your own `MyAssets::Usdc`.
    pub fn new(
        id: AccountId,
        journal_id: JournalId,
        auth_key: AuthKey,
        ledger: impl Currency,
        code: impl AccountCode,
        normal_balance: Direction,
    ) -> Self {
        Self {
            id,
            journal_id,
            auth_key,
            ledger: ledger.as_ledger_id(),
            code: code.as_code(),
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

    /// Open a fresh account from an [`AccountKind`]. The kind picks
    /// the kernel-level `normal_balance` direction; typed `Currency`
    /// and `AccountCode` arguments give you human-readable currencies
    /// and account codes. Available with the `signing` feature so
    /// `AccountId::random()` can draw from OsRng.
    #[cfg(feature = "signing")]
    pub fn open(
        kind: AccountKind,
        journal_id: JournalId,
        auth_key: AuthKey,
        ledger: impl Currency,
        code: impl AccountCode,
    ) -> Self {
        Self::new(
            crate::ids::AccountId::random(),
            journal_id,
            auth_key,
            ledger,
            code,
            kind.normal_balance(),
        )
    }

    /// Convenience: an asset account (debit-normal). Equivalent to
    /// `Account::open(AccountKind::Asset, ...)`. Available with the
    /// `signing` feature so the auto-generated `id` can use OsRng.
    #[cfg(feature = "signing")]
    pub fn asset(
        journal_id: JournalId,
        auth_key: AuthKey,
        ledger: impl Currency,
        code: impl AccountCode,
    ) -> Self {
        Self::new(
            crate::ids::AccountId::random(),
            journal_id,
            auth_key,
            ledger,
            code,
            Direction::Debit,
        )
    }

    /// Convenience: a liability or equity account (credit-normal).
    #[cfg(feature = "signing")]
    pub fn liability(
        journal_id: JournalId,
        auth_key: AuthKey,
        ledger: impl Currency,
        code: impl AccountCode,
    ) -> Self {
        Self::new(
            crate::ids::AccountId::random(),
            journal_id,
            auth_key,
            ledger,
            code,
            Direction::Credit,
        )
    }

    /// Bytes the journal's registrar signs over to authorize creating
    /// this account. Equivalent to the rkyv archive of the account
    /// with `timestamp` zeroed (the kernel stamps it on accept).
    /// Infallible in practice; panics on allocator OOM.
    pub fn signing_payload(&self) -> alloc::vec::Vec<u8> {
        let mut canonical = self.clone();
        canonical.timestamp = 0;
        rkyv::to_bytes::<rkyv::rancor::Error>(&canonical)
            .expect("Account rkyv archive must succeed (allocator OOM otherwise)")
            .to_vec()
    }

    /// Read-only access to the balance pair for a given layer.
    pub fn balance(&self, layer: Layer) -> &BalancePair {
        &self.balances[layer.as_index()]
    }
}
