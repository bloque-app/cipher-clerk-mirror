//! Account creation, authorized against the journal's registrar.

use alloc::vec::Vec;

use crate::error::{EventResult, EventStatus};
use crate::state::LedgerState;
use crate::types::{Account, BalancePair};

use super::authority::Authorized;
use super::invariants::require;

/// Creates each account under its own authority, which must hold its
/// journal's registrar. Timestamps follow [`super::apply_batch`]:
/// event `i` of `n` is stamped `batch_timestamp − n + i + 1`.
///
/// The kernel checks, in order: the id, journal and ledger are nonzero
/// and the timestamp zero; the owner is nonzero; the balances are zero,
/// since creation cannot mint; the id is new; the journal exists; the
/// authority holds its registrar and, when limited to an account set,
/// names the new account.
pub fn apply_account_creations<S: LedgerState>(
    state: &mut S,
    events: &[Authorized<Account<S::Value>>],
    batch_timestamp: u64,
) -> Vec<EventResult> {
    let n = events.len() as u64;
    events
        .iter()
        .enumerate()
        .map(|(i, input)| {
            let stamp = batch_timestamp
                .saturating_sub(n)
                .saturating_add(i as u64 + 1);
            match create(state, input, stamp) {
                Ok(()) => EventResult {
                    timestamp: stamp,
                    status: EventStatus::Created,
                },
                Err(status) => EventResult::refused(status),
            }
        })
        .collect()
}

fn create<S: LedgerState>(
    state: &mut S,
    input: &Authorized<Account<S::Value>>,
    stamp: u64,
) -> Result<(), EventStatus> {
    let a = &input.event;
    require(!a.id.is_zero(), EventStatus::IdMustNotBeZero)?;
    require(!a.journal_id.is_zero(), EventStatus::JournalIdMustNotBeZero)?;
    require(a.timestamp == 0, EventStatus::TimestampMustBeZero)?;
    require(a.ledger != 0, EventStatus::LedgerMustNotBeZero)?;
    // The zero owner is also the encoding of the Ristretto identity,
    // which would verify every signature.
    require(a.owner != [0; 32], EventStatus::InvalidOwner)?;
    require(
        a.balances.iter().all(|b| *b == BalancePair::zero()),
        EventStatus::BalancesMustBeZeroOnCreate,
    )?;
    require(
        state.get_account(&a.id).is_none(),
        EventStatus::AccountIdAlreadyExists,
    )?;
    let journal = state
        .get_journal(&a.journal_id)
        .ok_or(EventStatus::JournalNotFound)?;
    require(
        input.authority.holds(&journal.registrar) && input.authority.reaches(&a.id),
        EventStatus::Unauthorized,
    )?;
    state.put_account(Account {
        timestamp: stamp,
        ..a.clone()
    });
    Ok(())
}
