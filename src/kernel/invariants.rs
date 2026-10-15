//! The accounts an event touches, the checks on them, and the deltas
//! the kernel applies to them.

use alloc::vec;
use alloc::vec::Vec;

use crate::error::EventStatus;
use crate::ids::JournalId;
use crate::state::LedgerState;
use crate::types::{Account, AccountFlags, BalancePair, Direction, Entry, Layer};

use super::value::{Net, NetKind, ValueModel};

pub(crate) fn require(holds: bool, otherwise: EventStatus) -> Result<(), EventStatus> {
    if holds { Ok(()) } else { Err(otherwise) }
}

/// How an event moved one of an account's nets.
#[derive(Clone, Copy, Default)]
struct Moved {
    touched: bool,
    reduced: bool,
}

const NETS: [NetKind; 2] = [NetKind::Available, NetKind::Encumbered];

/// Each distinct account an event's entries name, read once, in order
/// of first appearance.
pub(crate) struct Touched<V> {
    pub(crate) accounts: Vec<Account<V>>,
    /// The index into `accounts` of each entry's account.
    pub(crate) slots: Vec<usize>,
    /// Per account, how the event moved each of [`NETS`].
    moved: Vec<[Moved; 2]>,
}

impl<V: ValueModel> Touched<V> {
    pub(crate) fn load<S: LedgerState<Value = V>>(
        state: &S,
        entries: &[Entry<V>],
    ) -> Result<Self, EventStatus> {
        let mut accounts: Vec<Account<V>> = Vec::new();
        let mut slots = Vec::with_capacity(entries.len());
        for e in entries {
            let slot = match accounts.iter().position(|a| a.id == e.account_id) {
                Some(slot) => slot,
                None => {
                    let account = state
                        .get_account(&e.account_id)
                        .ok_or(EventStatus::AccountNotFound)?;
                    accounts.push(account);
                    accounts.len() - 1
                }
            };
            slots.push(slot);
        }
        let moved = vec![[Moved::default(); 2]; accounts.len()];
        Ok(Self {
            accounts,
            slots,
            moved,
        })
    }

    /// Each entry with its account.
    pub(crate) fn pairs<'a>(
        &'a self,
        entries: &'a [Entry<V>],
    ) -> impl Iterator<Item = (&'a Entry<V>, &'a Account<V>)> {
        entries
            .iter()
            .zip(&self.slots)
            .map(|(e, &slot)| (e, &self.accounts[slot]))
    }

    pub(crate) fn check_journal(&self, journal_id: JournalId) -> Result<(), EventStatus> {
        require(
            self.accounts.iter().all(|a| a.journal_id == journal_id),
            EventStatus::AccountsMustHaveSameJournal,
        )
    }

    /// Every entry's `ledger` and `code` equal its account's. Zero-sum
    /// groups by the entries' own labels, so without this a debtor
    /// could debit one currency and credit another under one label and
    /// convert between them.
    pub(crate) fn check_labels(&self, entries: &[Entry<V>]) -> Result<(), EventStatus> {
        require(
            self.pairs(entries)
                .all(|(e, a)| e.ledger == a.ledger && e.code == a.code),
            EventStatus::EntryLedgerMismatch,
        )
    }

    /// No entry touches a closed account; the status names the first
    /// offending entry's side.
    pub(crate) fn check_open(&self, entries: &[Entry<V>]) -> Result<(), EventStatus> {
        match self
            .pairs(entries)
            .find(|(_, a)| a.flags.contains(AccountFlags::CLOSED))
        {
            None => Ok(()),
            Some((e, _)) => Err(closed(e.direction)),
        }
    }

    /// Applies entry `entry`'s deltas: `amount` onto (`add`) or off its
    /// `side` of each listed layer. Each delta raises or lowers one of
    /// the account's nets; a net is reduced when the entry's deltas on
    /// it sum to a fall, so a post, which releases a hold and settles
    /// the same amount, leaves `Available` unreduced.
    pub(crate) fn apply(
        &mut self,
        entry: usize,
        side: Direction,
        amount: &V,
        deltas: &[(Layer, bool)],
    ) -> Result<(), EventStatus> {
        let slot = self.slots[entry];
        let account = &mut self.accounts[slot];
        let normal_side = side == account.normal_balance;
        let mut effect = [0i8; 2];
        for &(layer, add) in deltas {
            let pair = &mut account.balances[layer.as_index()];
            let value = match side {
                Direction::Debit => &mut pair.dr,
                Direction::Credit => &mut pair.cr,
            };
            *value = if add {
                value.add(amount)
            } else {
                value.sub(amount)
            }
            .ok_or(EventStatus::OverflowsBalance)?;
            // Adding to the normal side, or taking from the other,
            // raises a layer's net.
            let raises = if add == normal_side { 1 } else { -1 };
            let (net, change) = match layer {
                Layer::Settled => (0, raises),
                // Only holds on the reducing side count against what
                // the account can spend.
                Layer::Pending if normal_side => (0, 0),
                Layer::Pending => (0, raises),
                Layer::Encumbrance => (1, raises),
            };
            self.moved[slot][net].touched = true;
            effect[net] += change;
        }
        for (moved, effect) in self.moved[slot].iter_mut().zip(effect) {
            moved.reduced |= effect < 0;
        }
        Ok(())
    }

    /// Closes entry `entry`'s account. A closed account takes no post
    /// or void, so one holding reservations would strand their payees.
    pub(crate) fn close(&mut self, entry: usize) -> Result<(), EventStatus> {
        let account = &mut self.accounts[self.slots[entry]];
        require(
            *account.balance(Layer::Pending) == BalancePair::zero(),
            EventStatus::ClosingRequiresNoPendingBalance,
        )?;
        account.flags = account.flags | AccountFlags::CLOSED;
        Ok(())
    }

    /// Every net the event moved on a flagged account, after the deltas.
    pub(crate) fn flagged_nets(&self) -> Vec<Net<'_, V>> {
        let mut nets = Vec::new();
        for (account, moved) in self.accounts.iter().zip(&self.moved) {
            if !account
                .flags
                .contains(AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE)
            {
                continue;
            }
            for (kind, moved) in NETS.into_iter().zip(moved) {
                if moved.touched {
                    nets.push(Net {
                        account: account.id,
                        kind,
                        normal: account.normal_balance,
                        balances: &account.balances,
                        reduced: moved.reduced,
                    });
                }
            }
        }
        nets
    }

    /// Stamps every touched account and hands it back for writing.
    pub(crate) fn stamped(self, timestamp: u64) -> impl Iterator<Item = Account<V>> {
        self.accounts.into_iter().map(move |mut a| {
            a.timestamp = timestamp;
            a
        })
    }
}

pub(crate) fn closed(side: Direction) -> EventStatus {
    match side {
        Direction::Debit => EventStatus::DebitAccountAlreadyClosed,
        Direction::Credit => EventStatus::CreditAccountAlreadyClosed,
    }
}

/// `void` is a permutation of `original` with every direction flipped:
/// the same account, ledger, code, layer and amount per pair.
pub(crate) fn check_void_mirrors<V: PartialEq>(
    void: &[Entry<V>],
    original: &[Entry<V>],
) -> Result<(), EventStatus> {
    require(
        void.len() == original.len(),
        EventStatus::VoidEntriesMustMirror,
    )?;
    let mut consumed = vec![false; original.len()];
    for v in void {
        let mirror = (0..original.len()).find(|&i| {
            let o = &original[i];
            !consumed[i]
                && o.account_id == v.account_id
                && o.ledger == v.ledger
                && o.code == v.code
                && o.layer == v.layer
                && o.amount == v.amount
                && o.direction != v.direction
        });
        match mirror {
            Some(i) => consumed[i] = true,
            None => return Err(EventStatus::VoidEntriesMustMirror),
        }
    }
    Ok(())
}
