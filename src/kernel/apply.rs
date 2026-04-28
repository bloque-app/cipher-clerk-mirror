//! `apply_batch` driver: validate, authorize, and apply each event in turn.
//!
//! Linked chains are atomic: a chain is a contiguous run of events where
//! each except the last has `TransferFlags::LINKED` set. If any event in
//! the chain fails, all sibling events in the chain are reported as
//! `LinkedEventFailed` and no state changes are committed. An open chain
//! at end of batch (last event has `LINKED` set) yields
//! `LinkedChainOpen` for every event in it.

use alloc::vec::Vec;
use rkyv::rancor;

use crate::error::{EventResult, EventStatus};
use crate::ids::AccountId;
use crate::state::{LedgerState, Oracle};
use crate::types::{AccountFlags, Direction, Transfer, TransferFlags};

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
                out.push(EventResult { timestamp: 0, status: EventStatus::LinkedChainOpen });
            }
            break;
        }

        // The chain runs i..=j inclusive. j is the terminator.
        let chain_end = j;
        let chain_results = process_chain(state, events, oracle, batch_seed_timestamp, n, i, chain_end);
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

    for k in start..=end_inclusive {
        let event = &events[k];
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
            EventResult { timestamp: 0, status: EventStatus::LinkedEventFailed }
        } else {
            match apply_one(&mut stage, event, oracle, event_ts) {
                EventStatus::Created => EventResult {
                    timestamp: event_ts,
                    status: EventStatus::Created,
                },
                status => {
                    chain_failed = true;
                    EventResult { timestamp: 0, status }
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
    if event.entries.is_empty() {
        return EventStatus::EntriesMustNotBeEmpty;
    }
    let imported = event.flags.contains(TransferFlags::IMPORTED);
    if !imported && event.timestamp != 0 {
        return EventStatus::TimestampMustBeZero;
    }
    if imported && event.timestamp == 0 {
        // IMPORTED requires a real caller-supplied timestamp.
        return EventStatus::TimestampMustBeZero;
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
    // already voided, and that this transfer's entries mirror it
    // (same accounts/ledger/layer/amount, flipped directions).
    if let Some(orig_id) = event.void_of {
        let original = match state.get_transfer(&orig_id, oracle) {
            Some(t) => t,
            None => return EventStatus::TransferNotFound,
        };
        if state.transfer_voided(&orig_id, oracle) {
            return EventStatus::TransferAlreadyVoided;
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
            return EventStatus::EntryLedgerMismatch;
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
    if let Some(eid) = &event.external_id {
        if state.external_id_seen(eid, oracle) {
            return EventStatus::ExternalIdAlreadyUsed;
        }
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
        if !distinct_accounts.iter().any(|a| *a == e.account_id) {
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
                if !credited.iter().any(|id| *id == acct.id) {
                    credited.push(acct.id);
                }
            }
        }
    }

    // ----- authorization -----
    if event.signatures.len() != debited.len() {
        return EventStatus::SignatureCountMismatch;
    }
    let msg = match transfer_signing_msg(event) {
        Some(m) => m,
        None => return EventStatus::InvalidAmount,
    };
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
    let debited_ids: Vec<crate::ids::AccountId> =
        debited.iter().map(|a| a.id).collect();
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
        let acct = &loaded[*idx];
        let nets = match net_balance_points(acct, touched) {
            Ok(n) => n,
            Err(s) => return s,
        };
        for (_layer, net_commit) in nets {
            if reveal_and_check(&net_commit, oracle).is_err() {
                return EventStatus::BalanceMustNotBeNegative;
            }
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

    EventStatus::Created
}

/// Verify that `void_entries` is a permutation of `original_entries`
/// with all directions flipped. Account ids, ledger, layer, and the
/// amount commitment must match exactly per pair.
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

fn transfer_signing_msg(t: &Transfer) -> Option<alloc::vec::Vec<u8>> {
    let stripped = TransferSigningView {
        id: t.id,
        journal_id: t.journal_id,
        tx_template_id: t.tx_template_id,
        external_id: t.external_id,
        correlation_id: t.correlation_id,
        void_of: t.void_of,
        flags: t.flags,
        entries: t.entries.clone(),
    };
    rkyv::to_bytes::<rancor::Error>(&stripped).ok().map(|b| b.to_vec())
}

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct TransferSigningView {
    id: crate::ids::TransferId,
    journal_id: crate::ids::JournalId,
    tx_template_id: crate::ids::TxTemplateId,
    external_id: Option<crate::ids::ExternalId>,
    correlation_id: crate::ids::TransferId,
    void_of: Option<crate::ids::TransferId>,
    flags: TransferFlags,
    entries: alloc::vec::Vec<crate::types::Entry>,
}

/// Compute the bytes a signer must produce a Schnorr signature over for
/// a given transfer.
pub fn signing_message_for(t: &Transfer) -> Option<alloc::vec::Vec<u8>> {
    transfer_signing_msg(t)
}

