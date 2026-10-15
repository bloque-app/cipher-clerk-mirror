//! Account record and its per-layer balance pair.

use alloc::vec::Vec;
use rkyv::{Archive, Deserialize, Serialize};

use crate::codec::Codec;
use crate::conventions::{AccountCode, Currency};
#[cfg(feature = "signing")]
use crate::conventions::{AccountKind, Holder, UserMayNotHold};
use crate::ids::{AccountId, JournalId, Owner};
use crate::kernel_v2::ValueModel;
use crate::types::flags::{AccountFlags, Direction, Layer};

/// One layer's balance as separate debit and credit running sums.
/// Keeping the sides apart, instead of a signed net, keeps each update
/// an addition; the net is read against the account's normal side.
#[derive(Archive, Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BalancePair<V> {
    pub dr: V,
    pub cr: V,
}

impl<V: ValueModel> BalancePair<V> {
    pub fn zero() -> Self {
        Self {
            dr: V::zero(),
            cr: V::zero(),
        }
    }
}

impl<V: Codec> Codec for BalancePair<V> {
    fn encode(&self, out: &mut Vec<u8>) {
        self.dr.encode(out);
        self.cr.encode(out);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        Some(BalancePair {
            dr: V::decode(input)?,
            cr: V::decode(input)?,
        })
    }
}

/// A ledger account: its owner, accounting metadata (`ledger`, `code`,
/// `normal_balance`), the flags the kernel honours, and one
/// [`BalancePair`] per [`Layer`].
///
/// Created by [`crate::kernel_v2::apply_account_creations`] under the
/// journal's registrar; the kernel updates `balances` and `timestamp`
/// on every transfer that touches it.
#[derive(Archive, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Account<V> {
    pub id: AccountId,
    pub journal_id: JournalId,
    /// Whose authority moves this account: an identity id under VOS, a
    /// public key standalone. Never zero.
    pub owner: Owner,
    pub ledger: u32,
    pub code: u16,
    pub flags: AccountFlags,
    pub normal_balance: Direction,
    /// One pair per `Layer`, indexed by `Layer::as_index()`.
    pub balances: [BalancePair<V>; Layer::COUNT],
    pub timestamp: u64,
    /// Application data the kernel does not interpret.
    pub user_data: [u8; 32],
}

/// All-zero fields, which the kernel refuses (`IdMustNotBeZero`): a
/// seed for struct-update syntax, not an account.
impl<V: ValueModel> Default for Account<V> {
    fn default() -> Self {
        Self {
            id: AccountId::ZERO,
            journal_id: JournalId::ZERO,
            owner: [0; 32],
            ledger: 0,
            code: 0,
            flags: AccountFlags::NONE,
            normal_balance: Direction::Debit,
            balances: core::array::from_fn(|_| BalancePair::zero()),
            timestamp: 0,
            user_data: [0; 32],
        }
    }
}

impl<V: ValueModel> Account<V> {
    /// A fresh account: zero balances, no flags, no timestamp (the
    /// kernel stamps it on creation).
    pub fn new(
        id: AccountId,
        journal_id: JournalId,
        owner: impl Into<Owner>,
        ledger: impl Currency,
        code: impl AccountCode,
        normal_balance: Direction,
    ) -> Self {
        Self {
            id,
            journal_id,
            owner: owner.into(),
            ledger: ledger.as_ledger_id(),
            code: code.as_code(),
            normal_balance,
            ..Self::default()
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

    /// A fresh account of `kind` for `holder`, with a random id. A user
    /// may not hold a debit-normal account (see [`Holder`]).
    #[cfg(feature = "signing")]
    pub fn open(
        kind: AccountKind,
        journal_id: JournalId,
        holder: Holder,
        ledger: impl Currency,
        code: impl AccountCode,
    ) -> Result<Self, UserMayNotHold> {
        if !holder.may_hold(kind) {
            return Err(UserMayNotHold(kind));
        }
        Ok(Self::new(
            AccountId::random(),
            journal_id,
            holder.owner(),
            ledger,
            code,
            kind.normal_balance(),
        ))
    }

    /// A debit-normal account of the operator or a custodian, with a
    /// random id.
    #[cfg(feature = "signing")]
    pub fn asset(
        journal_id: JournalId,
        operator: impl Into<Owner>,
        ledger: impl Currency,
        code: impl AccountCode,
    ) -> Self {
        Self::new(
            AccountId::random(),
            journal_id,
            operator,
            ledger,
            code,
            Direction::Debit,
        )
    }

    /// A credit-normal account, which anyone may hold, with a random id.
    #[cfg(feature = "signing")]
    pub fn liability(
        journal_id: JournalId,
        owner: impl Into<Owner>,
        ledger: impl Currency,
        code: impl AccountCode,
    ) -> Self {
        Self::new(
            AccountId::random(),
            journal_id,
            owner,
            ledger,
            code,
            Direction::Credit,
        )
    }

    pub fn balance(&self, layer: Layer) -> &BalancePair<V> {
        &self.balances[layer.as_index()]
    }
}

impl<V: Codec> Codec for Account<V> {
    fn encode(&self, out: &mut Vec<u8>) {
        self.id.encode(out);
        self.journal_id.encode(out);
        self.owner.encode(out);
        self.ledger.encode(out);
        self.code.encode(out);
        self.flags.encode(out);
        self.normal_balance.encode(out);
        for pair in &self.balances {
            pair.encode(out);
        }
        self.timestamp.encode(out);
        self.user_data.encode(out);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        Some(Account {
            id: Codec::decode(input)?,
            journal_id: Codec::decode(input)?,
            owner: Codec::decode(input)?,
            ledger: Codec::decode(input)?,
            code: Codec::decode(input)?,
            flags: Codec::decode(input)?,
            normal_balance: Codec::decode(input)?,
            balances: [
                Codec::decode(input)?,
                Codec::decode(input)?,
                Codec::decode(input)?,
            ],
            timestamp: Codec::decode(input)?,
            user_data: Codec::decode(input)?,
        })
    }
}
