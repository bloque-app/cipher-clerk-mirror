//! Predicates over one account row (D6): what a space can state about
//! an account without disclosing its balance, such as "this account
//! holds at least 100".
//!
//! Each is a pure function of the row, over its available balance: the
//! Settled net less the holds of reservations against it
//! ([`Account::available`]), so funds a pending transfer has reserved
//! never count. A statement built on one discloses only its answer; the
//! credential that carries it, and the anchor the row was read at, are
//! VOS's attestation primitive's.
//!
//! ```
//! use cipher_clerk::predicates::{balance_at_least, balance_within};
//! use cipher_clerk::prelude::*;
//!
//! let mut wallet = Account::<Value>::new(
//!     AccountId([1; 16]), JournalId([2; 16]), [3; 32], 840u32, 1u16, Direction::Credit,
//! );
//! wallet.balances[Layer::Settled.as_index()].cr = Value(100);
//! // A reservation of 30 against it.
//! wallet.balances[Layer::Pending.as_index()].dr = Value(30);
//! assert!(balance_at_least(&wallet, Value(70)));
//! assert!(!balance_at_least(&wallet, Value(71)));
//! assert!(balance_within(&wallet, Value(50), Value(80)));
//! ```

use crate::kernel::Value;
use crate::types::Account;

/// Whether the account can spend at least `threshold`.
pub fn balance_at_least(account: &Account<Value>, threshold: Value) -> bool {
    account.available() >= i128::from(threshold.0)
}

/// Whether the account can spend at most `threshold`, which holds too
/// when its available balance is below zero.
pub fn balance_at_most(account: &Account<Value>, threshold: Value) -> bool {
    account.available() <= i128::from(threshold.0)
}

/// Whether the account's available balance lies in `low..=high`; never
/// when `low` exceeds `high`.
pub fn balance_within(account: &Account<Value>, low: Value, high: Value) -> bool {
    balance_at_least(account, low) && balance_at_most(account, high)
}
