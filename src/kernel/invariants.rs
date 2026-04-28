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

/// Apply a transfer's deltas to one account's rolling balance commitments
/// and return the set of layers that were touched (for downstream
/// negativity checks).
pub fn apply_deltas_to_account(
    account: &mut Account,
    entries_for_account: &[&Entry],
) -> Result<[bool; Layer::COUNT], EventStatus> {
    let mut touched = [false; Layer::COUNT];
    for e in entries_for_account {
        let layer_idx = e.layer.as_index();
        touched[layer_idx] = true;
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
    Ok(touched)
}

/// For an account flagged `BALANCE_MUST_NOT_BE_NEGATIVE`, compute the
/// net balance commitment for each touched layer and return them so the
/// caller can range-check via the witness.
///
/// The net commitment direction is dictated by `normal_balance`:
/// debit-normal (assets) → `dr - cr`; credit-normal (liabilities,
/// equity) → `cr - dr`.
pub fn net_balance_points(
    account: &Account,
    touched: &[bool; Layer::COUNT],
) -> Result<Vec<(Layer, Commit)>, EventStatus> {
    let mut out = Vec::new();
    if !account.flags.contains(AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE) {
        return Ok(out);
    }
    for (i, hit) in touched.iter().enumerate() {
        if !hit {
            continue;
        }
        let bp = &account.balances[i];
        let dr = bp.dr.to_point().ok_or(EventStatus::InvalidCommitment)?;
        let cr = bp.cr.to_point().ok_or(EventStatus::InvalidCommitment)?;
        let net = match account.normal_balance {
            Direction::Debit => dr - cr,
            Direction::Credit => cr - dr,
        };
        let layer = match i {
            0 => Layer::Settled,
            1 => Layer::Pending,
            2 => Layer::Encumbrance,
            _ => return Err(EventStatus::RangeCheckFailed),
        };
        out.push((layer, Commit::from_point(&net)));
    }
    Ok(out)
}

/// Reject if either touched account is closed and not being reopened by
/// this transfer's closing flags.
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
