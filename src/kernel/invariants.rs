//! Domain invariants: per-`(ledger, layer)` zero-sum, rolling balance
//! update, account-flag constraints.

use alloc::vec::Vec;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::traits::Identity;

use crate::crypto::Commit;
use crate::error::EventStatus;
use crate::types::{Account, AccountFlags, BalancePair, Direction, Entry, Layer};

/// For a non-issuance transfer, every `(ledger, layer)` group of entries
/// must satisfy `Σ debit_amount == Σ credit_amount` as Ristretto points.
///
/// Pedersen is additively homomorphic, so this group equation
/// simultaneously asserts that values balance AND that the blindings
/// were chosen to match (the signer's obligation when constructing the
/// transfer).
pub fn check_zero_sum(entries: &[Entry]) -> Result<(), EventStatus> {
    // Small Vec; for a transfer with N entries we walk twice. Avoids a
    // BTreeMap dependency. For larger N we could swap in a small map.
    let mut groups: Vec<((u32, Layer), RistrettoPoint, RistrettoPoint)> = Vec::new();
    for e in entries {
        let key = (e.ledger, e.layer);
        let p = e.amount.to_point().ok_or(EventStatus::InvalidCommitment)?;
        let slot = match groups.iter_mut().find(|g| g.0 == key) {
            Some(s) => s,
            None => {
                groups.push((key, RistrettoPoint::identity(), RistrettoPoint::identity()));
                groups.last_mut().unwrap()
            }
        };
        match e.direction {
            Direction::Debit => slot.1 += p,
            Direction::Credit => slot.2 += p,
        }
    }
    for (_, dr, cr) in &groups {
        if dr != cr {
            return Err(EventStatus::UnbalancedTransfer);
        }
    }
    Ok(())
}

/// Apply a transfer's deltas to one account's rolling balance commitments.
/// `entries_for_account` must contain only entries whose `account_id`
/// matches `account.id`.
pub fn apply_deltas_to_account(
    account: &mut Account,
    entries_for_account: &[&Entry],
) -> Result<(), EventStatus> {
    for e in entries_for_account {
        let layer_idx = e.layer.as_index();
        let bp: &mut BalancePair = &mut account.balances[layer_idx];
        let delta = e.amount.to_point().ok_or(EventStatus::InvalidCommitment)?;
        match e.direction {
            Direction::Debit => {
                let old = bp.dr.to_point().ok_or(EventStatus::InvalidCommitment)?;
                bp.dr = Commit::from_point(&(old + delta));
            }
            Direction::Credit => {
                let old = bp.cr.to_point().ok_or(EventStatus::InvalidCommitment)?;
                bp.cr = Commit::from_point(&(old + delta));
            }
        }
    }
    Ok(())
}

/// Reject if either touched account is closed and not being reopened by
/// this transfer's closing flags. `closing_debit`/`closing_credit` here
/// mean "this transfer flips CLOSED off as part of the same operation"
/// — symmetric to TigerBeetle's same-flag-name semantics.
pub fn check_not_closed(
    account: &Account,
    side: Direction,
    closing_debit: bool,
    closing_credit: bool,
) -> Result<(), EventStatus> {
    if !account.flags.contains(AccountFlags::CLOSED) {
        return Ok(());
    }
    let reopened = match side {
        Direction::Debit => closing_debit,
        Direction::Credit => closing_credit,
    };
    if reopened {
        Ok(())
    } else {
        Err(match side {
            Direction::Debit => EventStatus::DebitAccountAlreadyClosed,
            Direction::Credit => EventStatus::CreditAccountAlreadyClosed,
        })
    }
}
