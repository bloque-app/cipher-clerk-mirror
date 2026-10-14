//! Property tests for linked-chain semantics.
//!
//! Generates random sequences of LINKED-flagged events with occasional
//! injected failures and asserts:
//!   - chain success: every event in a chain is `Created`, all state
//!     changes are present
//!   - chain failure: every event in a chain reads as
//!     `LinkedEventFailed` *except* the one that actually failed (which
//!     keeps its real status), AND no state changes from this chain
//!     leak to the base ledger
//!   - open chain at end: every event in the unterminated chain is
//!     `LinkedChainOpen`
//!
//! Run with `cargo test --features signing`.

#![cfg(feature = "signing")]

extern crate alloc;

use alloc::collections::BTreeMap;
use curve25519_dalek::scalar::Scalar as DalekScalar;
use proptest::prelude::*;
use rand_core::{OsRng, RngCore};

use cipher_clerk::crypto::{Amount, AuthKey, Blinding, Keypair, SecretKey, Signature, sign};
use cipher_clerk::error::EventStatus;
use cipher_clerk::ids::{AccountId, EntryId, ExternalId, JournalId, TransferId, TxTemplateId};
use cipher_clerk::kernel::apply::signing_message_for;
use cipher_clerk::state::{LedgerState, MerklePath, Oracle, PendingStatus, Reveal};
use cipher_clerk::types::{Account, Direction, Entry, Journal, Layer, Transfer, TransferFlags};

#[derive(Default, Clone)]
struct MemState {
    accounts: BTreeMap<[u8; 16], Account>,
    transfers: BTreeMap<[u8; 16], Transfer>,
    external_ids: alloc::collections::BTreeSet<[u8; 32]>,
    voided: alloc::collections::BTreeSet<[u8; 16]>,
    journals: BTreeMap<[u8; 16], Journal>,
    pending_statuses: BTreeMap<[u8; 16], PendingStatus>,
}
impl LedgerState for MemState {
    fn root(&self) -> [u8; 32] {
        [0u8; 32]
    }
    fn get_account(&self, id: &AccountId, _: &mut dyn Oracle) -> Option<Account> {
        self.accounts.get(&id.0).cloned()
    }
    fn put_account(&mut self, a: Account, _: &mut dyn Oracle) {
        self.accounts.insert(a.id.0, a);
    }
    fn get_transfer(&self, id: &TransferId, _: &mut dyn Oracle) -> Option<Transfer> {
        self.transfers.get(&id.0).cloned()
    }
    fn put_transfer(&mut self, t: Transfer, _: &mut dyn Oracle) {
        self.transfers.insert(t.id.0, t);
    }
    fn external_id_seen(&self, eid: &ExternalId, _: &mut dyn Oracle) -> bool {
        self.external_ids.contains(&eid.0)
    }
    fn mark_external_id(&mut self, eid: &ExternalId, _: &mut dyn Oracle) {
        self.external_ids.insert(eid.0);
    }
    fn transfer_voided(&self, id: &TransferId, _: &mut dyn Oracle) -> bool {
        self.voided.contains(&id.0)
    }
    fn mark_transfer_voided(&mut self, id: &TransferId, _: &mut dyn Oracle) {
        self.voided.insert(id.0);
    }
    fn get_journal(&self, id: &JournalId, _: &mut dyn Oracle) -> Option<Journal> {
        self.journals.get(&id.0).cloned()
    }
    fn put_journal(&mut self, j: Journal, _: &mut dyn Oracle) {
        self.journals.insert(j.id.0, j);
    }
    fn pending_status(&self, id: &TransferId, _: &mut dyn Oracle) -> Option<PendingStatus> {
        self.pending_statuses.get(&id.0).copied()
    }
    fn mark_pending_status(&mut self, id: &TransferId, status: PendingStatus, _: &mut dyn Oracle) {
        self.pending_statuses.insert(id.0, status);
    }
}

#[derive(Default)]
struct TestOracle {
    openings: BTreeMap<[u8; 32], (u64, Blinding)>,
}
impl Oracle for TestOracle {
    fn reveal_amount(&mut self, c: &Amount) -> Reveal {
        let (value, blinding) = self
            .openings
            .get(&c.0)
            .copied()
            .unwrap_or((u64::MAX, Blinding::ZERO));
        Reveal { value, blinding }
    }
    fn merkle_path(&mut self, _: &[u8; 32]) -> MerklePath {
        MerklePath {
            leaf: [0u8; 32],
            siblings: alloc::vec![],
            directions: alloc::vec![],
        }
    }
    fn next_blinding(&mut self) -> Blinding {
        Blinding::ZERO
    }
}

fn rand_id_16() -> [u8; 16] {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    b
}
fn rand_dalek_scalar() -> DalekScalar {
    let mut buf = [0u8; 64];
    OsRng.fill_bytes(&mut buf);
    DalekScalar::from_bytes_mod_order_wide(&buf)
}
fn keypair() -> (SecretKey, AuthKey) {
    let kp = Keypair::generate();
    (kp.secret, kp.public)
}

#[derive(Clone, Debug)]
struct Plan {
    /// Per-event: (linked_to_next, should_fail).
    events: Vec<(bool, bool)>,
}

fn plan_strategy(max_len: usize) -> impl Strategy<Value = Plan> {
    prop::collection::vec((any::<bool>(), any::<bool>()), 1..=max_len)
        .prop_map(|events| Plan { events })
}

/// Build a transfer that's structurally balanced; if `fail` is set,
/// sign with the wrong key so the kernel rejects with InvalidSignature.
fn build_transfer(
    journal: JournalId,
    debit: &Account,
    debit_sk: &SecretKey,
    wrong_sk: &SecretKey,
    credit: &Account,
    oracle: &mut TestOracle,
    flags: TransferFlags,
    fail: bool,
) -> Transfer {
    let v = 100u64;
    let b_dalek = rand_dalek_scalar();
    let b = Blinding(b_dalek.to_bytes());
    let amount = Amount::commit(v, &b);
    oracle.openings.insert(amount.0, (v, b));

    let tid = TransferId(rand_id_16());
    let entries = vec![
        Entry::debit(
            EntryId(rand_id_16()),
            tid,
            journal,
            debit.id,
            Layer::Settled,
            amount,
            debit.ledger,
            debit.code,
        ),
        Entry::credit(
            EntryId(rand_id_16()),
            tid,
            journal,
            credit.id,
            Layer::Settled,
            amount,
            credit.ledger,
            credit.code,
        ),
    ];
    let mut t = Transfer::new(
        tid,
        journal,
        TxTemplateId(rand_id_16()),
        entries,
        vec![Signature::ZERO],
    )
    .with_flags(flags);
    let msg = signing_message_for(&t);
    let signer = if fail { wrong_sk } else { debit_sk };
    t.signatures = vec![sign(signer, &msg, &mut OsRng)];
    t
}

/// Spec: from a `Plan`, derive the expected `EventStatus` for each
/// event. Mirrors the kernel's chain semantics.
fn expected_statuses(plan: &Plan) -> Vec<EventStatus> {
    let n = plan.events.len();
    let mut out = vec![EventStatus::Created; n];

    // Walk chains: contiguous events with linked=true, plus a
    // terminator (linked=false). If any chain event has should_fail,
    // the whole chain is LinkedEventFailed (or InvalidSignature for
    // the offender). An open chain at end is LinkedChainOpen.
    let mut i = 0;
    while i < n {
        let mut j = i;
        while j < n && plan.events[j].0 {
            j += 1;
        }
        let open_chain = j == n; // last chain event linked but no terminator
        let chain_end = if open_chain { n - 1 } else { j };

        if open_chain {
            for k in i..n {
                out[k] = EventStatus::LinkedChainOpen;
            }
            break;
        }

        // Find a failure inside the chain (i..=chain_end).
        let failing = (i..=chain_end).find(|k| plan.events[*k].1);
        match failing {
            Some(failed_idx) => {
                for k in i..=chain_end {
                    out[k] = if k == failed_idx {
                        EventStatus::InvalidSignature
                    } else {
                        EventStatus::LinkedEventFailed
                    };
                }
            }
            None => {
                for k in i..=chain_end {
                    out[k] = EventStatus::Created;
                }
            }
        }
        i = chain_end + 1;
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 96, .. ProptestConfig::default() })]

    #[test]
    fn linked_chain_semantics_match_spec(plan in plan_strategy(10)) {
        let mut state = MemState::default();
        let mut oracle = TestOracle::default();
        let journal = JournalId(rand_id_16());

        let (alice_sk, alice_auth) = keypair();
        let (_, bob_auth) = keypair();
        let (attacker_sk, _) = keypair();
        let alice = Account::new(AccountId(rand_id_16()), journal, alice_auth, 840, 100, Direction::Debit);
        let bob = Account::new(AccountId(rand_id_16()), journal, bob_auth, 840, 200, Direction::Credit);
        state.accounts.insert(alice.id.0, alice.clone());
        state.accounts.insert(bob.id.0, bob.clone());

        let n = plan.events.len();
        let mut transfers = Vec::with_capacity(n);
        for (k, &(linked, should_fail)) in plan.events.iter().enumerate() {
            // The terminator of any chain (and standalone events) carry
            // no LINKED flag. All others do. The plan dictates this
            // directly via the linked_to_next bit.
            let flags = if linked { TransferFlags::LINKED } else { TransferFlags::NONE };
            // The last event in the batch never has linked_to_next set
            // unless we want to test open chains. Allow it.
            let _ = k;
            transfers.push(build_transfer(
                journal, &alice, &alice_sk, &attacker_sk, &bob,
                &mut oracle, flags, should_fail,
            ));
        }

        let expected = expected_statuses(&plan);
        let results = cipher_clerk::apply_batch(&mut state, &transfers, &mut oracle, 9_000_000);
        prop_assert_eq!(results.len(), n);
        for (i, (got, want)) in results.iter().zip(expected.iter()).enumerate() {
            prop_assert_eq!(
                got.status, *want,
                "event {} status: got {:?}, want {:?} (plan: {:?})",
                i, got.status, want, plan
            );
        }

        // Successfully committed transfers should be in state; failed
        // ones should not.
        for (i, t) in transfers.iter().enumerate() {
            let in_state = state.transfers.contains_key(&t.id.0);
            prop_assert_eq!(
                in_state, expected[i] == EventStatus::Created,
                "event {} state-presence mismatch", i
            );
        }
    }
}
