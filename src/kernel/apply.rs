//! `apply_batch` driver: validate, authorize, and apply each event in turn.
//!
//! Linked chains are atomic: a chain is a contiguous run of events where
//! each except the last has `TransferFlags::LINKED` set. If any event in
//! the chain fails, all sibling events in the chain are reported as
//! `LinkedEventFailed` and no state changes are committed. An open chain
//! at end of batch (last event has `LINKED` set) yields
//! `LinkedChainOpen` for every event in it.

use alloc::vec::Vec;

use crate::error::{EventResult, EventStatus};
use crate::ids::AccountId;
use crate::state::{LedgerState, Oracle, PendingStatus};
use crate::types::{AccountFlags, Direction, Layer, Transfer, TransferFlags};

use super::invariants::{
    apply_deltas_to_account, check_not_closed, check_zero_sum, net_balance_points,
};
use super::staged::StagedLedger;
use super::verify::{check_signature, reveal_and_check};

/// Apply a batch of transfers against `state`.
///
/// `batch_seed_timestamp` is stamped by the host (one value per batch);
/// the kernel derives strictly-monotonic per-event timestamps from it as
/// `t_event_i = batch_seed_timestamp - n + i + 1`, mirroring TigerBeetle.
pub fn apply_batch<S: LedgerState, W: Oracle>(
    state: &mut S,
    events: &[Transfer],
    oracle: &mut W,
    batch_seed_timestamp: u64,
) -> Vec<EventResult> {
    let n = events.len() as u64;
    let mut out: Vec<EventResult> = Vec::with_capacity(events.len());

    let mut i = 0usize;
    while i < events.len() {
        // Find the end of the current chain (a chain is contiguous events
        // with LINKED set, plus a terminator without LINKED).
        let mut j = i;
        while j < events.len() && events[j].flags.contains(TransferFlags::LINKED) {
            j += 1;
        }
        let is_open_chain = j == events.len();

        if is_open_chain {
            // Open chain: no terminator. Discard all staged changes,
            // emit LinkedChainOpen for every event in the chain.
            for _ in i..events.len() {
                out.push(EventResult {
                    timestamp: 0,
                    status: EventStatus::LinkedChainOpen,
                });
            }
            break;
        }

        // The chain runs i..=j inclusive. j is the terminator.
        let chain_end = j;
        let chain_results =
            process_chain(state, events, oracle, batch_seed_timestamp, n, i, chain_end);
        out.extend(chain_results);
        i = chain_end + 1;
    }

    out
}

/// Process one chain (which may be a single non-linked event or a run
/// of LINKED events plus a non-LINKED terminator). All staging happens
/// within this scope; on failure nothing leaks to `state`.
fn process_chain<S: LedgerState, W: Oracle>(
    state: &mut S,
    events: &[Transfer],
    oracle: &mut W,
    batch_seed_timestamp: u64,
    n: u64,
    start: usize,
    end_inclusive: usize,
) -> Vec<EventResult> {
    let mut stage = StagedLedger::new(state);
    let mut chain_results: Vec<EventResult> = Vec::with_capacity(end_inclusive - start + 1);
    let mut chain_failed = false;

    for (k, event) in events
        .iter()
        .enumerate()
        .take(end_inclusive + 1)
        .skip(start)
    {
        // IMPORTED transfers carry their own timestamp; otherwise derive
        // strictly-monotonic per-event timestamps from the batch seed.
        let event_ts = if event.flags.contains(TransferFlags::IMPORTED) {
            event.timestamp
        } else {
            batch_seed_timestamp
                .saturating_sub(n)
                .saturating_add(k as u64 + 1)
        };

        let result = if chain_failed {
            EventResult {
                timestamp: 0,
                status: EventStatus::LinkedEventFailed,
            }
        } else {
            match apply_one(&mut stage, event, oracle, event_ts) {
                EventStatus::Created => EventResult {
                    timestamp: event_ts,
                    status: EventStatus::Created,
                },
                status => {
                    chain_failed = true;
                    EventResult {
                        timestamp: 0,
                        status,
                    }
                }
            }
        };
        chain_results.push(result);
    }

    if chain_failed {
        // Rewrite prior successes in this chain to LinkedEventFailed,
        // preserving the actual failure status on the failing event.
        for r in chain_results.iter_mut() {
            if r.status == EventStatus::Created {
                r.status = EventStatus::LinkedEventFailed;
                r.timestamp = 0;
            }
        }
        // `stage` drops here without committing.
    } else {
        stage.commit(oracle);
    }

    chain_results
}

fn apply_one<L: LedgerState, W: Oracle>(
    state: &mut L,
    event: &Transfer,
    oracle: &mut W,
    event_ts: u64,
) -> EventStatus {
    // ----- field validity -----
    if event.id.is_zero() {
        return EventStatus::IdMustNotBeZero;
    }
    if event.journal_id.is_zero() {
        return EventStatus::JournalIdMustNotBeZero;
    }

    let is_post_pending = event.flags.contains(TransferFlags::POST_PENDING_TRANSFER);
    let is_void_pending = event.flags.contains(TransferFlags::VOID_PENDING_TRANSFER);
    let is_finalize = is_post_pending || is_void_pending;
    let is_pending = event.flags.contains(TransferFlags::PENDING);

    if is_pending && is_finalize {
        return EventStatus::PendingFlagRequiresPendingLayer;
    }
    if is_post_pending && is_void_pending {
        return EventStatus::PendingFlagRequiresPendingLayer;
    }

    if is_finalize {
        return apply_pending_finalize(state, event, oracle, event_ts, is_post_pending);
    }

    if event.entries.is_empty() {
        return EventStatus::EntriesMustNotBeEmpty;
    }

    if is_pending {
        // Pending transfers must reserve on Layer::Pending exclusively.
        for e in &event.entries {
            if e.layer != Layer::Pending {
                return EventStatus::PendingFlagRequiresPendingLayer;
            }
        }
    }

    if event.pending_id.is_some() {
        // pending_id only meaningful with POST/VOID flags.
        return EventStatus::PendingIdMustNotBeSet;
    }

    let imported = event.flags.contains(TransferFlags::IMPORTED);
    if !imported && event.timestamp != 0 {
        return EventStatus::TimestampMustBeZero;
    }
    if imported && event.timestamp == 0 {
        // IMPORTED requires a real caller-supplied timestamp.
        return EventStatus::ImportedTimestampMustBeNonzero;
    }

    // ----- transfer-id uniqueness -----
    // Without this check, a signed transfer with no `external_id` could
    // be replayed: `state.put_transfer` would overwrite the prior record
    // but `apply_deltas_to_account` would re-apply, doubling balances.
    if state.get_transfer(&event.id, oracle).is_some() {
        return EventStatus::TransferIdAlreadyExists;
    }

    // ----- void semantics -----
    // If this is a void, validate the original transfer exists, isn't
    // already voided, isn't a pending, and that this transfer's entries
    // mirror it (same accounts/ledger/layer/amount, flipped directions).
    if let Some(orig_id) = event.void_of {
        let original = match state.get_transfer(&orig_id, oracle) {
            Some(t) => t,
            None => return EventStatus::TransferNotFound,
        };
        if state.transfer_voided(&orig_id, oracle) {
            return EventStatus::TransferAlreadyVoided;
        }
        // A pending ends only by its own post or void. A mirror void
        // would reverse its entries yet leave it pending, still postable.
        if original.flags.contains(TransferFlags::PENDING) {
            return EventStatus::PendingFinalizationMustNotVoid;
        }
        if original.journal_id != event.journal_id {
            return EventStatus::AccountsMustHaveSameJournal;
        }
        if let Err(s) = check_void_mirrors(&event.entries, &original.entries) {
            return s;
        }
    }

    // ----- entry-level structural checks -----
    let mut seen_entry_ids: Vec<&[u8; 16]> = Vec::with_capacity(event.entries.len());
    for e in &event.entries {
        if e.id.is_zero() {
            return EventStatus::IdMustNotBeZero;
        }
        if e.transfer_id != event.id {
            return EventStatus::EntryTransferIdMismatch;
        }
        if e.journal_id != event.journal_id {
            return EventStatus::AccountsMustHaveSameJournal;
        }
        if seen_entry_ids.iter().any(|id| **id == e.id.0) {
            return EventStatus::DuplicateEntryId;
        }
        seen_entry_ids.push(e.id.as_bytes());
    }

    // ----- idempotency -----
    if let Some(eid) = &event.external_id
        && state.external_id_seen(eid, oracle)
    {
        return EventStatus::ExternalIdAlreadyUsed;
    }

    // ----- per-entry range check via oracle opening -----
    for e in &event.entries {
        if let Err(s) = reveal_and_check(&e.amount, oracle) {
            return s;
        }
    }

    // ----- zero-sum invariant on public commitment points -----
    if let Err(s) = check_zero_sum(&event.entries) {
        return s;
    }

    // ----- collect distinct accounts and load -----
    let mut distinct_accounts: Vec<AccountId> = Vec::new();
    for e in &event.entries {
        if !distinct_accounts.contains(&e.account_id) {
            distinct_accounts.push(e.account_id);
        }
    }
    let mut loaded: Vec<crate::types::Account> = Vec::with_capacity(distinct_accounts.len());
    for id in &distinct_accounts {
        match state.get_account(id, oracle) {
            Some(a) => loaded.push(a),
            None => return EventStatus::AccountNotFound,
        }
    }
    for a in &loaded {
        if a.journal_id != event.journal_id {
            return EventStatus::AccountsMustHaveSameJournal;
        }
    }
    if let Err(s) = check_entries_match_accounts(&event.entries, &loaded) {
        return s;
    }

    // ----- closure check, collect debited accounts (signing key set) -----
    let mut debited: Vec<&crate::types::Account> = Vec::new();
    let mut credited: Vec<crate::ids::AccountId> = Vec::new();
    for e in &event.entries {
        let acct = loaded
            .iter()
            .find(|a| a.id == e.account_id)
            .expect("loaded above");
        match e.direction {
            Direction::Debit => {
                if let Err(s) = check_not_closed(acct, Direction::Debit) {
                    return s;
                }
                if !debited.iter().any(|a| a.id == acct.id) {
                    debited.push(acct);
                }
            }
            Direction::Credit => {
                if let Err(s) = check_not_closed(acct, Direction::Credit) {
                    return s;
                }
                if !credited.contains(&acct.id) {
                    credited.push(acct.id);
                }
            }
        }
    }

    // ----- authorization -----
    if event.signatures.len() != debited.len() {
        return EventStatus::SignatureCountMismatch;
    }
    let msg = event.signing_payload();
    for (acct, sig) in debited.iter().zip(event.signatures.iter()) {
        if let Err(s) = check_signature(&acct.auth_key, &msg, sig) {
            return s;
        }
    }

    // ----- IMPORTED timestamp must postdate every touched account -----
    if imported {
        for a in &loaded {
            if event.timestamp <= a.timestamp {
                return EventStatus::ImportedTimestampMustPostdateAccount;
            }
        }
    }

    // Snapshot debited / credited account ids before we lose the &Account
    // borrows by mutating loaded for balance updates.
    let debited_ids: Vec<crate::ids::AccountId> = debited.iter().map(|a| a.id).collect();
    let credited_ids = credited;

    // ----- apply rolling balance updates -----
    let mut touched_per_account: Vec<(usize, [bool; crate::types::Layer::COUNT])> =
        Vec::with_capacity(loaded.len());
    for (idx, acct) in loaded.iter_mut().enumerate() {
        let entries_for_acct: Vec<&crate::types::Entry> = event
            .entries
            .iter()
            .filter(|e| e.account_id == acct.id)
            .collect();
        match apply_deltas_to_account(acct, &entries_for_acct) {
            Ok(t) => touched_per_account.push((idx, t)),
            Err(s) => return s,
        }
        acct.timestamp = event_ts;
    }

    // ----- post-update negativity check on flagged accounts -----
    for (idx, touched) in &touched_per_account {
        if let Err(s) = check_flagged_nets(&loaded[*idx], touched, oracle) {
            return s;
        }
    }

    // ----- atomic CLOSING side-effects -----
    if event.flags.contains(TransferFlags::CLOSING_DEBIT) {
        for id in &debited_ids {
            if let Some(a) = loaded.iter_mut().find(|a| a.id == *id) {
                a.flags = a.flags | AccountFlags::CLOSED;
            }
        }
    }
    if event.flags.contains(TransferFlags::CLOSING_CREDIT) {
        for id in &credited_ids {
            if let Some(a) = loaded.iter_mut().find(|a| a.id == *id) {
                a.flags = a.flags | AccountFlags::CLOSED;
            }
        }
    }

    // ----- persist -----
    for acct in loaded {
        state.put_account(acct, oracle);
    }
    let mut to_store = event.clone();
    to_store.timestamp = event_ts;
    for e in to_store.entries.iter_mut() {
        e.timestamp = event_ts;
    }
    state.put_transfer(to_store, oracle);

    if let Some(eid) = &event.external_id {
        state.mark_external_id(eid, oracle);
    }
    if let Some(orig_id) = event.void_of {
        state.mark_transfer_voided(&orig_id, oracle);
    }

    if is_pending {
        state.mark_pending_status(&event.id, PendingStatus::Pending, oracle);
    }

    EventStatus::Created
}

/// Two-phase finalize: post or void a prior PENDING transfer.
fn apply_pending_finalize<L: LedgerState, W: Oracle>(
    state: &mut L,
    event: &Transfer,
    oracle: &mut W,
    event_ts: u64,
    is_post: bool,
) -> EventStatus {
    let pending_id = match event.pending_id {
        Some(id) => id,
        None => return EventStatus::PendingIdMustBeSet,
    };
    if !event.entries.is_empty() {
        return EventStatus::PendingFinalizationMustHaveNoEntries;
    }
    if event.void_of.is_some() {
        return EventStatus::PendingFinalizationMustNotVoid;
    }
    if state.get_transfer(&event.id, oracle).is_some() {
        return EventStatus::TransferIdAlreadyExists;
    }
    if let Some(eid) = &event.external_id
        && state.external_id_seen(eid, oracle)
    {
        return EventStatus::ExternalIdAlreadyUsed;
    }

    let pending = match state.get_transfer(&pending_id, oracle) {
        Some(t) => t,
        None => return EventStatus::TransferNotFound,
    };
    if pending.journal_id != event.journal_id {
        return EventStatus::AccountsMustHaveSameJournal;
    }
    match state.pending_status(&pending_id, oracle) {
        Some(PendingStatus::Pending) => {}
        Some(PendingStatus::Posted) => return EventStatus::PendingTransferAlreadyPosted,
        Some(PendingStatus::Voided) => return EventStatus::PendingTransferAlreadyVoided,
        None => return EventStatus::PendingTransferNotMarkedPending,
    }

    let imported = event.flags.contains(TransferFlags::IMPORTED);
    if !imported && event.timestamp != 0 {
        return EventStatus::TimestampMustBeZero;
    }
    if imported && event.timestamp == 0 {
        return EventStatus::ImportedTimestampMustBeNonzero;
    }

    // Collect the pending's distinct accounts, plus debited and
    // credited subsets (preserving first-appearance order).
    let mut distinct: Vec<AccountId> = Vec::new();
    let mut debited: Vec<AccountId> = Vec::new();
    let mut credited: Vec<AccountId> = Vec::new();
    for e in &pending.entries {
        if !distinct.contains(&e.account_id) {
            distinct.push(e.account_id);
        }
        match e.direction {
            Direction::Debit => {
                if !debited.contains(&e.account_id) {
                    debited.push(e.account_id);
                }
            }
            Direction::Credit => {
                if !credited.contains(&e.account_id) {
                    credited.push(e.account_id);
                }
            }
        }
    }

    let mut loaded: Vec<crate::types::Account> = Vec::with_capacity(distinct.len());
    for id in &distinct {
        match state.get_account(id, oracle) {
            Some(a) => loaded.push(a),
            None => return EventStatus::AccountNotFound,
        }
    }
    if let Err(s) = check_entries_match_accounts(&pending.entries, &loaded) {
        return s;
    }
    for a in &loaded {
        if a.flags.contains(AccountFlags::CLOSED) {
            // Distinguish which side the closed account is on for an
            // accurate error.
            if debited.contains(&a.id) {
                return EventStatus::DebitAccountAlreadyClosed;
            }
            return EventStatus::CreditAccountAlreadyClosed;
        }
    }

    if event.signatures.len() != debited.len() {
        return EventStatus::SignatureCountMismatch;
    }
    let msg = event.signing_payload();
    for (acct_id, sig) in debited.iter().zip(event.signatures.iter()) {
        let acct = loaded
            .iter()
            .find(|a| a.id == *acct_id)
            .expect("loaded above");
        if let Err(s) = check_signature(&acct.auth_key, &msg, sig) {
            return s;
        }
    }

    if imported {
        for a in &loaded {
            if event.timestamp <= a.timestamp {
                return EventStatus::ImportedTimestampMustPostdateAccount;
            }
        }
    }

    if let Err(s) = apply_finalize_deltas(&mut loaded, &pending.entries, is_post) {
        return s;
    }

    // A post moves the pending's entries onto Settled. An entry against an
    // account's normal side lowers that Settled net, and the pending's
    // creation never checked it: a pending debit offset by a pending
    // credit leaves Pending's net at zero, and posting the debit alone
    // takes Settled below zero. So a post range-checks the Settled net of
    // each flagged account it moves against its normal side. Its other
    // changes only raise a Settled net. Releasing Pending, on a post or a
    // void, is not range-checked: Pending is not spendable, and a check
    // there would let other transfers' Pending entries block this one.
    if is_post {
        let mut settled = [false; Layer::COUNT];
        settled[Layer::Settled.as_index()] = true;
        for acct in &loaded {
            let lowered = pending
                .entries
                .iter()
                .any(|e| e.account_id == acct.id && e.direction != acct.normal_balance);
            if lowered && let Err(s) = check_flagged_nets(acct, &settled, oracle) {
                return s;
            }
        }
    }

    let stamped = if imported { event.timestamp } else { event_ts };
    for acct in loaded.iter_mut() {
        acct.timestamp = stamped;
    }
    for acct in loaded {
        state.put_account(acct, oracle);
    }

    let mut to_store = event.clone();
    to_store.timestamp = stamped;
    state.put_transfer(to_store, oracle);

    if let Some(eid) = &event.external_id {
        state.mark_external_id(eid, oracle);
    }
    state.mark_pending_status(
        &pending_id,
        if is_post {
            PendingStatus::Posted
        } else {
            PendingStatus::Voided
        },
        oracle,
    );

    EventStatus::Created
}

/// For an account flagged `BALANCE_MUST_NOT_BE_NEGATIVE`, the net on each
/// `touched` layer must open to a `u64`; a negative net has no such
/// opening.
fn check_flagged_nets<W: Oracle>(
    account: &crate::types::Account,
    touched: &[bool; Layer::COUNT],
    oracle: &mut W,
) -> Result<(), EventStatus> {
    for (_layer, net) in net_balance_points(account, touched)? {
        if reveal_and_check(&net, oracle).is_err() {
            return Err(EventStatus::BalanceMustNotBeNegative);
        }
    }
    Ok(())
}

fn apply_finalize_deltas(
    loaded: &mut [crate::types::Account],
    pending_entries: &[crate::types::Entry],
    is_post: bool,
) -> Result<(), EventStatus> {
    use curve25519_dalek::ristretto::RistrettoPoint;
    use curve25519_dalek::traits::Identity;

    /// Replace `slot` with `f(slot_point, delta)`, or return error.
    fn update(
        slot: &mut crate::crypto::Amount,
        delta: RistrettoPoint,
        op: impl FnOnce(RistrettoPoint, RistrettoPoint) -> RistrettoPoint,
    ) -> Result<(), EventStatus> {
        let old = slot.to_point().unwrap_or_else(RistrettoPoint::identity);
        *slot = crate::crypto::Amount::from_point(&op(old, delta));
        Ok(())
    }

    let pending_layer = Layer::Pending.as_index();
    let settled_layer = Layer::Settled.as_index();

    for e in pending_entries {
        let acct = loaded
            .iter_mut()
            .find(|a| a.id == e.account_id)
            .ok_or(EventStatus::AccountNotFound)?;
        let delta = e.amount.to_point().ok_or(EventStatus::InvalidAmount)?;

        // Release from Pending: subtract.
        let pending_slot = match e.direction {
            Direction::Debit => &mut acct.balances[pending_layer].dr,
            Direction::Credit => &mut acct.balances[pending_layer].cr,
        };
        update(pending_slot, delta, |a, b| a - b)?;

        // For posts, also apply on Settled with original direction.
        if is_post {
            let settled_slot = match e.direction {
                Direction::Debit => &mut acct.balances[settled_layer].dr,
                Direction::Credit => &mut acct.balances[settled_layer].cr,
            };
            update(settled_slot, delta, |a, b| a + b)?;
        }
    }
    Ok(())
}

/// Every entry's `ledger` and `code` must equal those of the account it
/// touches. Zero-sum is checked per entry-labelled `(ledger, layer)`, so
/// without this a debtor could label a debit on one currency and a
/// credit on another with the same `ledger` and convert between them.
fn check_entries_match_accounts(
    entries: &[crate::types::Entry],
    accounts: &[crate::types::Account],
) -> Result<(), EventStatus> {
    for e in entries {
        let acct = accounts
            .iter()
            .find(|a| a.id == e.account_id)
            .ok_or(EventStatus::AccountNotFound)?;
        if e.ledger != acct.ledger || e.code != acct.code {
            return Err(EventStatus::EntryLedgerMismatch);
        }
    }
    Ok(())
}

/// Verify that `void_entries` is a permutation of `original_entries`
/// with all directions flipped. Account ids, ledger, code, layer, and
/// the amount commitment must match exactly per pair.
fn check_void_mirrors(
    void_entries: &[crate::types::Entry],
    original_entries: &[crate::types::Entry],
) -> Result<(), EventStatus> {
    if void_entries.len() != original_entries.len() {
        return Err(EventStatus::VoidEntriesMustMirror);
    }
    // Multiset matching: for each void entry consume one original whose
    // fields match (with flipped direction).
    let mut consumed: Vec<bool> = alloc::vec![false; original_entries.len()];
    'outer: for v in void_entries {
        let want_dir = match v.direction {
            Direction::Debit => Direction::Credit,
            Direction::Credit => Direction::Debit,
        };
        for (i, o) in original_entries.iter().enumerate() {
            if consumed[i] {
                continue;
            }
            if o.account_id == v.account_id
                && o.ledger == v.ledger
                && o.code == v.code
                && o.layer == v.layer
                && o.amount == v.amount
                && o.direction == want_dir
            {
                consumed[i] = true;
                continue 'outer;
            }
        }
        return Err(EventStatus::VoidEntriesMustMirror);
    }
    Ok(())
}

/// Compute the bytes a signer must produce a signature over for a
/// given transfer. Re-exported here for backward compatibility;
/// prefer `Transfer::signing_payload` and `Transfer::signed_by` on
/// new code.
pub fn signing_message_for(t: &Transfer) -> alloc::vec::Vec<u8> {
    t.signing_payload()
}
