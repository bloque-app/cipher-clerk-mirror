//! Kernel-proven account creation.
//!
//! A `CreateAccount` event carries a candidate `Account` plus a
//! signature from the journal's registrar. The kernel checks:
//!  - the journal exists and is non-zero
//!  - the registrar's signature is valid over the rkyv-archived
//!    account body (no signature self-coverage)
//!  - the account id is non-zero and not already present in state
//!  - the account's auth key is not the identity point
//!  - the account's `ledger` (currency) is non-zero
//!  - the account's balances are all zero (no minting via creation)
//!  - the account belongs to the named journal
//!
//! On success the account is persisted with a kernel-stamped timestamp
//! mirroring the transfer-side semantics.

use alloc::vec::Vec;
use rkyv::{Archive, Deserialize, Serialize};

use crate::crypto::{Signature, verify_signature};
use crate::error::{EventResult, EventStatus};
use crate::state::{LedgerState, Oracle};
use crate::types::{Account, BalancePair, Layer};

/// A signed request to create one new account.
#[derive(Archive, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
pub struct CreateAccount {
    pub account: Account,
    pub signature: Signature,
}

#[cfg(feature = "signing")]
impl CreateAccount {
    /// Compute the registrar's signing payload, sign it, and bundle it
    /// with the account into a `CreateAccount` event ready to submit.
    /// Uses `OsRng` for nonces.
    pub fn signed(account: Account, registrar_sk: &crate::crypto::SecretKey) -> Self {
        Self::signed_with(account, registrar_sk, &mut rand_core::OsRng)
    }

    /// `signed` with a caller-supplied RNG.
    pub fn signed_with<R: rand_core::RngCore + rand_core::CryptoRng>(
        account: Account,
        registrar_sk: &crate::crypto::SecretKey,
        rng: &mut R,
    ) -> Self {
        let msg = account.signing_payload();
        let signature = registrar_sk.sign(&msg, rng);
        Self { account, signature }
    }
}

/// Apply a batch of account-creation events. Same per-event timestamp
/// derivation as `apply_batch` (`t_event_i = seed - n + i + 1`).
pub fn apply_account_creations<S: LedgerState, O: Oracle>(
    state: &mut S,
    events: &[CreateAccount],
    oracle: &mut O,
    batch_seed_timestamp: u64,
) -> Vec<EventResult> {
    let n = events.len() as u64;
    let mut out = Vec::with_capacity(events.len());

    for (i, ev) in events.iter().enumerate() {
        let event_ts = batch_seed_timestamp
            .saturating_sub(n)
            .saturating_add(i as u64 + 1);
        let status = apply_one(state, ev, oracle, event_ts);
        out.push(EventResult {
            timestamp: if status == EventStatus::Created {
                event_ts
            } else {
                0
            },
            status,
        });
    }
    out
}

fn apply_one<S: LedgerState, O: Oracle>(
    state: &mut S,
    ev: &CreateAccount,
    oracle: &mut O,
    event_ts: u64,
) -> EventStatus {
    let acct = &ev.account;

    // ----- field validity -----
    if acct.id.is_zero() {
        return EventStatus::IdMustNotBeZero;
    }
    if acct.journal_id.is_zero() {
        return EventStatus::JournalIdMustNotBeZero;
    }
    if acct.timestamp != 0 {
        return EventStatus::TimestampMustBeZero;
    }
    if acct.ledger == 0 {
        return EventStatus::LedgerMustNotBeZero;
    }
    if acct.auth_key.is_identity() {
        return EventStatus::InvalidAuthKey;
    }
    // Balances must be zero: account creation cannot mint.
    let zero = BalancePair::ZERO;
    for layer in 0..Layer::COUNT {
        if acct.balances[layer] != zero {
            return EventStatus::BalancesMustBeZeroOnCreate;
        }
    }

    // ----- existence -----
    if state.get_account(&acct.id, oracle).is_some() {
        return EventStatus::AccountIdAlreadyExists;
    }

    // ----- journal lookup + registrar signature -----
    let journal = match state.get_journal(&acct.journal_id, oracle) {
        Some(j) => j,
        None => return EventStatus::JournalNotFound,
    };
    let msg = acct.signing_payload();
    if !verify_signature(&journal.registrar_auth_key, &msg, &ev.signature) {
        return EventStatus::InvalidSignature;
    }

    // ----- persist -----
    let mut to_store = acct.clone();
    to_store.timestamp = event_ts;
    state.put_account(to_store, oracle);

    EventStatus::Created
}

/// Compute the bytes a registrar must produce a signature over to
/// authorize the creation of `account`. Re-exported for backward
/// compatibility; prefer `Account::signing_payload` and
/// `CreateAccount::signed` on new code.
pub fn signing_message_for(account: &Account) -> alloc::vec::Vec<u8> {
    account.signing_payload()
}
