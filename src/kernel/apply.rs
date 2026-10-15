//! `apply_batch`: validate, authorize and apply each transfer in turn.
//!
//! Linked chains are atomic. A chain is a contiguous run of events in
//! which every event but the last sets `TransferFlags::LINKED`. If any
//! event in a chain fails, the others are reported as
//! `LinkedEventFailed` and none of the chain's changes reach the state.
//! A chain still open at the end of the batch is `LinkedChainOpen` for
//! every event in it.

use alloc::vec::Vec;

use crate::error::{EventResult, EventStatus};
use crate::state::{LedgerState, PendingStatus};
use crate::types::{AccountFlags, Direction, Layer, Transfer, TransferFlags};

use super::authority::{Authority, TransferEvent, needs_owner};
use super::invariants::{Touched, check_void_mirrors, closed, require};
use super::staged::StagedLedger;
use super::value::ValueModel;

/// Applies `events` against `state`, each under its own authority.
///
/// `batch_timestamp` is stamped by the host, one per batch. Event `i`
/// of `n` is stamped `batch_timestamp − n + i + 1`, or keeps its own
/// timestamp when `IMPORTED`. The kernel reads no clock.
pub fn apply_batch<S: LedgerState>(
    state: &mut S,
    events: &[TransferEvent<S::Value>],
    batch_timestamp: u64,
) -> Vec<EventResult> {
    let mut out = Vec::with_capacity(events.len());
    let mut start = 0;
    while start < events.len() {
        let linked = |k: &usize| events[*k].event.flags.contains(TransferFlags::LINKED);
        let Some(end) = (start..events.len()).find(|k| !linked(k)) else {
            out.resize(
                events.len(),
                EventResult::refused(EventStatus::LinkedChainOpen),
            );
            break;
        };
        apply_chain(state, events, batch_timestamp, start..=end, &mut out);
        start = end + 1;
    }
    out
}

/// Applies one chain, which may be a single event, through a staging
/// overlay that reaches `state` only if every event succeeds.
fn apply_chain<S: LedgerState>(
    state: &mut S,
    events: &[TransferEvent<S::Value>],
    batch_timestamp: u64,
    chain: core::ops::RangeInclusive<usize>,
    out: &mut Vec<EventResult>,
) {
    let n = events.len() as u64;
    let first = out.len();
    let mut stage = StagedLedger::new(state);
    let mut failed = false;
    for k in chain {
        let input = &events[k];
        let stamp = if input.event.flags.contains(TransferFlags::IMPORTED) {
            input.event.timestamp
        } else {
            batch_timestamp
                .saturating_sub(n)
                .saturating_add(k as u64 + 1)
        };
        let result = if failed {
            EventResult::refused(EventStatus::LinkedEventFailed)
        } else {
            match apply_one(&mut stage, input, stamp) {
                Ok(()) => EventResult {
                    timestamp: stamp,
                    status: EventStatus::Created,
                },
                Err(status) => {
                    failed = true;
                    EventResult::refused(status)
                }
            }
        };
        out.push(result);
    }
    if failed {
        // The event that failed keeps its status; the rest read as
        // failed with it.
        for r in &mut out[first..] {
            if r.status == EventStatus::Created {
                *r = EventResult::refused(EventStatus::LinkedEventFailed);
            }
        }
    } else {
        stage.commit();
    }
}

fn apply_one<S: LedgerState>(
    state: &mut S,
    input: &TransferEvent<S::Value>,
    stamp: u64,
) -> Result<(), EventStatus> {
    let t = &input.event;
    require(!t.id.is_zero(), EventStatus::IdMustNotBeZero)?;
    require(!t.journal_id.is_zero(), EventStatus::JournalIdMustNotBeZero)?;

    let pending = t.flags.contains(TransferFlags::PENDING);
    let post = t.flags.contains(TransferFlags::POST_PENDING_TRANSFER);
    let void = t.flags.contains(TransferFlags::VOID_PENDING_TRANSFER);
    require(
        !(pending && (post || void)) && !(post && void),
        EventStatus::PendingFlagRequiresPendingLayer,
    )?;
    if post || void {
        return apply_finalize(state, input, stamp, post);
    }

    require(!t.entries.is_empty(), EventStatus::EntriesMustNotBeEmpty)?;
    require(
        !pending || t.entries.iter().all(|e| e.layer == Layer::Pending),
        EventStatus::PendingFlagRequiresPendingLayer,
    )?;
    // The Pending layer belongs to the two-phase lifecycle: only a
    // reservation writes it, and only its post or void releases it.
    require(
        pending || t.entries.iter().all(|e| e.layer != Layer::Pending),
        EventStatus::PendingLayerRequiresPendingFlag,
    )?;
    require(
        !pending || t.void_of.is_none(),
        EventStatus::VoidMustNotBeTwoPhase,
    )?;
    require(
        !pending || !closes(t),
        EventStatus::ClosingRequiresNoPendingBalance,
    )?;
    require(
        !pending || t.timeout != 0,
        EventStatus::PendingTimeoutMustBeNonzero,
    )?;
    require(
        pending || t.timeout == 0,
        EventStatus::TimeoutReservedForPendingTransfer,
    )?;
    require(t.pending_id.is_none(), EventStatus::PendingIdMustNotBeSet)?;
    check_timestamp(t, &input.authority)?;
    // Without this, a transfer with no external id could be replayed:
    // its record overwritten and its deltas applied twice.
    require(
        state.get_transfer(&t.id).is_none(),
        EventStatus::TransferIdAlreadyExists,
    )?;
    if let Some(original_id) = t.void_of {
        let original = state
            .get_transfer(&original_id)
            .ok_or(EventStatus::TransferNotFound)?;
        require(
            !state.transfer_voided(&original_id),
            EventStatus::TransferAlreadyVoided,
        )?;
        require(
            original.journal_id == t.journal_id,
            EventStatus::AccountsMustHaveSameJournal,
        )?;
        require(
            !is_two_phase(original.flags),
            EventStatus::VoidMustNotBeTwoPhase,
        )?;
        check_void_mirrors(&t.entries, &original.entries)?;
    }
    if let Some(eid) = &t.external_id {
        require(
            !state.external_id_seen(eid),
            EventStatus::ExternalIdAlreadyUsed,
        )?;
    }
    S::Value::check_zero_sum(&t.entries, &input.witness)?;

    let mut touched = Touched::load(state, &t.entries)?;
    touched.check_journal(t.journal_id)?;
    touched.check_labels(&t.entries)?;
    touched.check_open(&t.entries)?;
    authorize(t, &touched, &input.authority)?;
    check_postdates(t, &touched)?;

    for (i, e) in t.entries.iter().enumerate() {
        touched.apply(i, e.direction, &e.amount, &[(e.layer, true)])?;
    }
    S::Value::check_non_negative(&touched.flagged_nets(), &input.witness)?;

    // Closing is the last effect, once the transfer has succeeded.
    for (i, e) in t.entries.iter().enumerate() {
        let closing = match e.direction {
            Direction::Debit => TransferFlags::CLOSING_DEBIT,
            Direction::Credit => TransferFlags::CLOSING_CREDIT,
        };
        if t.flags.contains(closing) {
            touched.close(i)?;
        }
    }

    for account in touched.stamped(stamp) {
        state.put_account(account);
    }
    state.put_transfer(Transfer {
        timestamp: stamp,
        ..t.clone()
    });
    if let Some(eid) = &t.external_id {
        state.mark_external_id(eid);
    }
    if let Some(original_id) = t.void_of {
        state.mark_transfer_voided(&original_id);
    }
    if pending {
        state.mark_pending_status(&t.id, PendingStatus::Pending);
    }
    Ok(())
}

/// Posts or voids a pending transfer. Both release its reservation
/// from the Pending layer; a post also applies its entries to Settled.
fn apply_finalize<S: LedgerState>(
    state: &mut S,
    input: &TransferEvent<S::Value>,
    stamp: u64,
    post: bool,
) -> Result<(), EventStatus> {
    let t = &input.event;
    let pending_id = t.pending_id.ok_or(EventStatus::PendingIdMustBeSet)?;
    require(
        t.entries.is_empty(),
        EventStatus::PendingFinalizationMustHaveNoEntries,
    )?;
    require(
        t.void_of.is_none(),
        EventStatus::PendingFinalizationMustNotVoid,
    )?;
    require(
        t.timeout == 0,
        EventStatus::TimeoutReservedForPendingTransfer,
    )?;
    require(
        state.get_transfer(&t.id).is_none(),
        EventStatus::TransferIdAlreadyExists,
    )?;
    if let Some(eid) = &t.external_id {
        require(
            !state.external_id_seen(eid),
            EventStatus::ExternalIdAlreadyUsed,
        )?;
    }
    let pending = state
        .get_transfer(&pending_id)
        .ok_or(EventStatus::TransferNotFound)?;
    require(
        pending.journal_id == t.journal_id,
        EventStatus::AccountsMustHaveSameJournal,
    )?;
    match state.pending_status(&pending_id) {
        Some(PendingStatus::Pending) => {}
        Some(PendingStatus::Posted) => return Err(EventStatus::PendingTransferAlreadyPosted),
        Some(PendingStatus::Voided) => return Err(EventStatus::PendingTransferAlreadyVoided),
        None => return Err(EventStatus::PendingTransferNotMarkedPending),
    }
    check_timestamp(t, &input.authority)?;
    // A reservation lives for its timeout from the moment it was
    // applied; after that it may only be released.
    let expired = stamp >= pending.timestamp.saturating_add(pending.timeout);
    require(!(post && expired), EventStatus::PendingTransferExpired)?;

    let mut touched = Touched::load(state, &pending.entries)?;
    touched.check_labels(&pending.entries)?;
    // A closed account is named by the side the pending touched it on,
    // debit first.
    for account in &touched.accounts {
        if account.flags.contains(AccountFlags::CLOSED) {
            let debited = pending
                .entries
                .iter()
                .any(|e| e.account_id == account.id && e.direction == Direction::Debit);
            return Err(closed(if debited {
                Direction::Debit
            } else {
                Direction::Credit
            }));
        }
    }
    // Before expiry the payee captures or releases: the owners the
    // pending credits. After it, either side may release, and so may
    // the host, which acts for no owner.
    let authority = &input.authority;
    let holds_side = |side| {
        touched
            .pairs(&pending.entries)
            .filter(|(e, _)| e.direction == side)
            .all(|(_, a)| authority.controls(a))
    };
    let payee = holds_side(Direction::Credit);
    let authorized = if expired {
        authority.is_host()
            || ((payee || holds_side(Direction::Debit)) && acts_for_someone(&touched, authority))
    } else {
        payee && acts_for_someone(&touched, authority)
    };
    require(authorized, EventStatus::Unauthorized)?;
    check_postdates(t, &touched)?;

    let deltas: &[(Layer, bool)] = if post {
        &[(Layer::Pending, false), (Layer::Settled, true)]
    } else {
        &[(Layer::Pending, false)]
    };
    for (i, e) in pending.entries.iter().enumerate() {
        touched.apply(i, e.direction, &e.amount, deltas)?;
    }
    S::Value::check_non_negative(&touched.flagged_nets(), &input.witness)?;

    for account in touched.stamped(stamp) {
        state.put_account(account);
    }
    state.put_transfer(Transfer {
        timestamp: stamp,
        ..t.clone()
    });
    if let Some(eid) = &t.external_id {
        state.mark_external_id(eid);
    }
    state.mark_pending_status(
        &pending_id,
        if post {
            PendingStatus::Posted
        } else {
            PendingStatus::Voided
        },
    );
    Ok(())
}

/// Whether `t` closes the accounts on either side.
fn closes<V>(t: &Transfer<V>) -> bool {
    t.flags.contains(TransferFlags::CLOSING_DEBIT)
        || t.flags.contains(TransferFlags::CLOSING_CREDIT)
}

/// Whether `flags` mark a reservation or its post or void.
fn is_two_phase(flags: TransferFlags) -> bool {
    flags.contains(TransferFlags::PENDING)
        || flags.contains(TransferFlags::POST_PENDING_TRANSFER)
        || flags.contains(TransferFlags::VOID_PENDING_TRANSFER)
}

/// `IMPORTED` is a host-only operation with a caller-supplied
/// timestamp; every other transfer is submitted at zero and stamped by
/// the kernel.
fn check_timestamp<V>(t: &Transfer<V>, authority: &Authority) -> Result<(), EventStatus> {
    let imported = t.flags.contains(TransferFlags::IMPORTED);
    require(
        !imported || authority.is_host(),
        EventStatus::ImportedRequiresHost,
    )?;
    require(
        imported || t.timestamp == 0,
        EventStatus::TimestampMustBeZero,
    )?;
    require(
        !imported || t.timestamp != 0,
        EventStatus::ImportedTimestampMustBeNonzero,
    )
}

/// An imported transfer postdates every account it touches.
fn check_postdates<V>(t: &Transfer<V>, touched: &Touched<V>) -> Result<(), EventStatus> {
    require(
        !t.flags.contains(TransferFlags::IMPORTED)
            || touched.accounts.iter().all(|a| t.timestamp > a.timestamp),
        EventStatus::ImportedTimestampMustPostdateAccount,
    )
}

/// Every entry's account owner must be held, except where
/// [`needs_owner`] exempts a push payment. A void is held to the rule
/// over its own, mirrored entries.
fn authorize<V: ValueModel>(
    t: &Transfer<V>,
    touched: &Touched<V>,
    authority: &Authority,
) -> Result<(), EventStatus> {
    let closing_credit = t.flags.contains(TransferFlags::CLOSING_CREDIT);
    require(
        touched.pairs(&t.entries).all(|(e, a)| {
            !needs_owner(e.direction, a.normal_balance, closing_credit) || authority.controls(a)
        }) && acts_for_someone(touched, authority),
        EventStatus::Unauthorized,
    )
}

/// Some owner of an account the event touches is held. A balanced
/// transfer that moves value has a debit, which already needs its
/// owner; this refuses the rest, such as a zero credit nobody sent,
/// which would otherwise restamp an account and spend an external id.
fn acts_for_someone<V>(touched: &Touched<V>, authority: &Authority) -> bool {
    touched.accounts.iter().any(|a| authority.controls(a))
}
