//! The amount seam: [`ValueModel`], and [`Value`], the plain model.

use core::fmt::Debug;

use alloc::vec::Vec;

use crate::codec::{Codec, take};
use crate::error::EventStatus;
use crate::ids::AccountId;
use crate::types::{Account, BalancePair, Direction, Entry, Layer};

/// How a ledger represents amounts. The kernel touches amounts only
/// through these methods:
/// - zero-sum, once per event over its entries;
/// - deltas, through `add` and `sub`, where `None` is
///   [`EventStatus::OverflowsBalance`];
/// - negativity, once per event over the available balance of every
///   flagged account it touches (see [`Net`]).
pub trait ValueModel: Codec + Clone + PartialEq + Debug {
    /// What the model needs beside an event's amounts to check them:
    /// one per event, logged with it and never stored with a record.
    /// `()` when amounts are plain.
    type Witness: Codec;

    /// Every value encodes to exactly this many bytes.
    const ENCODED_LEN: usize;

    fn zero() -> Self;

    /// `None` when the result leaves the model's range.
    fn add(&self, rhs: &Self) -> Option<Self>;

    /// `None` when the result leaves the model's range.
    fn sub(&self, rhs: &Self) -> Option<Self>;

    /// Every amount is a valid value, and each `(ledger, layer)` group
    /// debits what it credits. A model with hidden amounts checks their
    /// range proofs here, since `check_non_negative` sees only nets.
    fn check_zero_sum(entries: &[Entry<Self>], witness: &Self::Witness) -> Result<(), EventStatus>;

    /// No net is below zero. A model with hidden amounts checks a
    /// proof for each net the event reduced; one it did not reduce
    /// was non-negative before and still is.
    fn check_non_negative(
        nets: &[Net<'_, Self>],
        witness: &Self::Witness,
    ) -> Result<(), EventStatus>;
}

/// A flagged account's balances after an event's deltas: the rule
/// holds its available balance, what it can spend, non-negative.
///
/// The available balance is the Settled net less the holds of pending
/// reservations against it. A pending entry on the account's reducing
/// side holds its amount until it is posted or voided; a pending entry
/// on its normal side counts only once posted.
#[derive(Debug)]
pub struct Net<'a, V> {
    pub account: AccountId,
    pub normal: Direction,
    pub balances: &'a [BalancePair<V>; Layer::COUNT],
    /// Some delta of the event lowered the available balance, so it may
    /// have fallen. A post or void never lowers it: the hold was taken
    /// when the pending was created.
    pub reduced: bool,
}

impl<'a, V> Net<'a, V> {
    /// The side that lowers the account's balance.
    pub fn reducing(&self) -> Direction {
        match self.normal {
            Direction::Debit => Direction::Credit,
            Direction::Credit => Direction::Debit,
        }
    }

    pub fn pair(&self, layer: Layer) -> &'a BalancePair<V> {
        &self.balances[layer.as_index()]
    }
}

impl Net<'_, Value> {
    /// The available balance, in the currency's smallest unit.
    pub fn value(&self) -> i128 {
        available(self.balances, self.normal)
    }
}

/// The Settled net on the `normal` side, less the holds on the other.
fn available(balances: &[BalancePair<Value>; Layer::COUNT], normal: Direction) -> i128 {
    let pending = &balances[Layer::Pending.as_index()];
    let held = match normal {
        Direction::Debit => pending.cr,
        Direction::Credit => pending.dr,
    };
    balances[Layer::Settled.as_index()].net(normal) - i128::from(held.0)
}

/// A plain amount in its currency's smallest unit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    feature = "transport",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize),
    rkyv(derive(Debug, PartialEq, Eq))
)]
#[repr(transparent)]
pub struct Value(pub u64);

impl From<u64> for Value {
    fn from(value: u64) -> Self {
        Value(value)
    }
}

/// Eight bytes, little-endian.
impl Codec for Value {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_le_bytes());
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        Some(Value(u64::from_le_bytes(take(input)?)))
    }
}

impl ValueModel for Value {
    type Witness = ();

    const ENCODED_LEN: usize = 8;

    fn zero() -> Self {
        Value(0)
    }

    fn add(&self, rhs: &Self) -> Option<Self> {
        self.0.checked_add(rhs.0).map(Value)
    }

    fn sub(&self, rhs: &Self) -> Option<Self> {
        self.0.checked_sub(rhs.0).map(Value)
    }

    fn check_zero_sum(entries: &[Entry<Self>], _: &()) -> Result<(), EventStatus> {
        // Debit and credit sums per (ledger, layer), in u128 so no sum
        // overflows.
        let mut groups: Vec<((u32, Layer), u128, u128)> = Vec::new();
        for e in entries {
            let key = (e.ledger, e.layer);
            let i = match groups.iter().position(|g| g.0 == key) {
                Some(i) => i,
                None => {
                    groups.push((key, 0, 0));
                    groups.len() - 1
                }
            };
            match e.direction {
                Direction::Debit => groups[i].1 += u128::from(e.amount.0),
                Direction::Credit => groups[i].2 += u128::from(e.amount.0),
            }
        }
        if groups.iter().all(|g| g.1 == g.2) {
            Ok(())
        } else {
            Err(EventStatus::UnbalancedTransfer)
        }
    }

    fn check_non_negative(nets: &[Net<'_, Self>], _: &()) -> Result<(), EventStatus> {
        if nets.iter().all(|n| n.value() >= 0) {
            Ok(())
        } else {
            Err(EventStatus::BalanceMustNotBeNegative)
        }
    }
}

impl BalancePair<Value> {
    /// The balance on the normal side: `dr − cr` when debit-normal,
    /// `cr − dr` when credit-normal.
    pub fn net(&self, normal: Direction) -> i128 {
        let (dr, cr) = (i128::from(self.dr.0), i128::from(self.cr.0));
        match normal {
            Direction::Debit => dr - cr,
            Direction::Credit => cr - dr,
        }
    }
}

impl Account<Value> {
    /// This account's balance on `layer`, on its normal side.
    pub fn net(&self, layer: Layer) -> i128 {
        self.balance(layer).net(self.normal_balance)
    }

    /// What the account can spend: its Settled net less the holds of
    /// the reservations against it, the balance the kernel keeps
    /// non-negative on a flagged account.
    pub fn available(&self) -> i128 {
        available(&self.balances, self.normal_balance)
    }
}
