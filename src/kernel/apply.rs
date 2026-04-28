//! `apply_batch` driver: validate, authorize, and apply each event in turn.
//!
//! v1 scope: single-transfer events, no linked chains, no voiding,
//! no issuance flag handling. Those layer on top of this skeleton in
//! follow-up commits.

use alloc::vec::Vec;
use rkyv::rancor;

use crate::crypto::{PubKey, Signature};
use crate::error::{EventResult, EventStatus};
use crate::ids::AccountId;
use crate::state::{LedgerState, Witness};
use crate::types::{Direction, Transfer, TransferFlags};

use super::invariants::{
    apply_deltas_to_account, check_not_closed, check_zero_sum, net_balance_points,
};
use super::verify::{check_signature, open_and_check};

/// Apply a batch of transfers against `state`. The `batch_seed_timestamp`
/// is stamped by the host (a single value per batch) and the kernel
/// derives strictly-monotonic per-event timestamps from it as
/// `t_event_i = batch_seed_timestamp - n + i + 1`, mirroring TigerBeetle.
pub fn apply_batch<S: LedgerState, W: Witness>(
    state: &mut S,
    events: &[Transfer],
    witness: &mut W,
    batch_seed_timestamp: u64,
) -> Vec<EventResult> {
    let n = events.len() as u64;
    let mut out = Vec::with_capacity(events.len());

    for (i, event) in events.iter().enumerate() {
        let event_ts = batch_seed_timestamp
            .saturating_sub(n)
            .saturating_add(i as u64 + 1);

        let status = apply_one(state, event, witness, event_ts);
        out.push(EventResult {
            timestamp: if status.is_success() { event_ts } else { 0 },
            status,
        });
    }
    out
}

fn apply_one<S: LedgerState, W: Witness>(
    state: &mut S,
    event: &Transfer,
    witness: &mut W,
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
    if !event.flags.contains(TransferFlags::IMPORTED) && event.timestamp != 0 {
        return EventStatus::TimestampMustBeZero;
    }

    // Defer richer features until the kernel grows them.
    if event.flags.contains(TransferFlags::ISSUANCE)
        || event.flags.contains(TransferFlags::LINKED)
        || event.flags.contains(TransferFlags::IMPORTED)
        || event.void_of.is_some()
    {
        return EventStatus::IssuanceRequiresIssuerFlag; // placeholder until those paths land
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
        if state.external_id_seen(eid, witness) {
            return EventStatus::ExternalIdAlreadyUsed;
        }
    }

    // ----- per-entry range check via witness opening -----
    // Mandatory: without it, an attacker can cancel a "negative" amount
    // against a "more negative" one and still satisfy zero-sum. The
    // bit-recombination forces every entry's value into [0, 2^64).
    for e in &event.entries {
        if let Err(s) = open_and_check(&e.amount, witness) {
            return s;
        }
    }

    // ----- zero-sum invariant on the public commitment points -----
    if let Err(s) = check_zero_sum(&event.entries) {
        return s;
    }

    // ----- per-account work: collect distinct accounts, load, authorize, apply -----
    let mut distinct_accounts: Vec<AccountId> = Vec::new();
    for e in &event.entries {
        if !distinct_accounts.iter().any(|a| *a == e.account_id) {
            distinct_accounts.push(e.account_id);
        }
    }

    // Load each touched account once.
    let mut loaded: Vec<crate::types::Account> = Vec::with_capacity(distinct_accounts.len());
    for id in &distinct_accounts {
        match state.get_account(id, witness) {
            Some(a) => loaded.push(a),
            None => return EventStatus::AccountNotFound,
        }
    }

    // Same journal across all touched accounts.
    for a in &loaded {
        if a.journal_id != event.journal_id {
            return EventStatus::AccountsMustHaveSameJournal;
        }
    }

    // Closure check, plus collect the signing key set for debited accounts.
    let mut debited: Vec<&crate::types::Account> = Vec::new();
    let mut credited: Vec<&crate::types::Account> = Vec::new();
    for e in &event.entries {
        let acct = loaded
            .iter()
            .find(|a| a.id == e.account_id)
            .expect("loaded above");
        match e.direction {
            Direction::Debit => {
                if let Err(s) = check_not_closed(acct, Direction::Debit, false, false) {
                    return s;
                }
                if !debited.iter().any(|a| a.id == acct.id) {
                    debited.push(acct);
                }
            }
            Direction::Credit => {
                if let Err(s) = check_not_closed(acct, Direction::Credit, false, false) {
                    return s;
                }
                if !credited.iter().any(|a| a.id == acct.id) {
                    credited.push(acct);
                }
            }
        }
    }

    // ----- authorization -----
    // One signature per debited account, in `debited` order. The signed
    // message is the rkyv-archived bytes of a *signing payload* that
    // covers the immutable parts of the transfer (id, journal, entries).
    if event.signatures.len() != debited.len() {
        return EventStatus::SignatureCountMismatch;
    }
    let msg = match transfer_signing_msg(event) {
        Some(m) => m,
        None => return EventStatus::InvalidCommitment,
    };
    for (acct, sig) in debited.iter().zip(event.signatures.iter()) {
        if let Err(s) = check_signature(&acct.spend_pk, &msg, sig) {
            return s;
        }
    }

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
            // Witness must supply an opening for the new net commitment;
            // the recombination's bit-bound enforces non-negativity.
            if open_and_check(&net_commit, witness).is_err() {
                return EventStatus::BalanceMustNotBeNegative;
            }
        }
    }

    for acct in loaded {
        state.put_account(acct, witness);
    }

    // ----- persist transfer (with kernel-stamped timestamps) -----
    let mut to_store = event.clone();
    to_store.timestamp = event_ts;
    for e in to_store.entries.iter_mut() {
        e.timestamp = event_ts;
    }
    state.put_transfer(to_store, witness);

    EventStatus::Created
}

/// Bytes covered by each spend signature: identity and structure of the
/// transfer, but NOT the signatures themselves nor the kernel-stamped
/// timestamp (which is derived deterministically and re-derivable on
/// verification).
fn transfer_signing_msg(t: &Transfer) -> Option<alloc::vec::Vec<u8>> {
    // We sign the rkyv archive of a stripped struct. Reusing the wire
    // format keeps the canonical bytes consistent.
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

// ----- helpers exposed for off-VM signing (tests / actor code) -----

/// Compute the bytes a signer must produce a Schnorr signature over for
/// a given transfer. Available without the `signing` feature so test
/// helpers can drive the kernel even without the dalek-side signing API.
pub fn signing_message_for(t: &Transfer) -> Option<alloc::vec::Vec<u8>> {
    transfer_signing_msg(t)
}

// Suppress unused-import warning on PubKey/Signature when only their
// types appear in trait bounds elsewhere; they're used transitively.
#[allow(dead_code)]
fn _types_used(_: &PubKey, _: &Signature) {}
