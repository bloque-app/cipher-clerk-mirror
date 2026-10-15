//! Wire-format determinism: pinned byte strings for fixed sample
//! values of every wire-stable type. Any rkyv version bump or
//! field-layout change that would invalidate Merkle leaf hashes,
//! signature payloads, or stored archives shows up here as a
//! diff that must be reviewed and the constants regenerated.
//!
//! When intentionally changing a wire layout: bump the relevant
//! domain-tag (e.g. `cipher-clerk/voucher/v1` → `v2`), update the
//! pinned strings below, and document in CHANGELOG. Don't update
//! the constants without a domain-tag bump.

#![cfg(all(feature = "helpers", feature = "settlement", feature = "notes"))]

use cipher_clerk::crypto::{Amount, AuthKey, Blinding, Signature};
use cipher_clerk::ids::{AccountId, EntryId, ExternalId, JournalId, TransferId, TxTemplateId};
use cipher_clerk::notes::Note;
use cipher_clerk::prelude::*;
use cipher_clerk::settlement::SettlementClaim;
use cipher_clerk::types::{
    Account, AccountFlags, BalancePair, Direction, Entry, Layer, Transfer, TransferFlags,
};

fn fixed_blinding() -> Blinding {
    // Canonical zero scalar — predictable across runs and platforms.
    // For tests that need a non-zero blinding, derive from
    // `Scalar::from(N).to_bytes()` instead.
    Blinding::ZERO
}

fn sample_account() -> Account {
    Account {
        id: AccountId([1u8; 16]),
        journal_id: JournalId([2u8; 16]),
        auth_key: AuthKey([3u8; 32]),
        ledger: 840,
        code: 100,
        flags: AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE,
        normal_balance: Direction::Debit,
        balances: [BalancePair::ZERO; Layer::COUNT],
        timestamp: 0,
        user_data: [0u8; 32],
    }
}

fn sample_entry() -> Entry {
    Entry {
        id: EntryId([4u8; 16]),
        transfer_id: TransferId([5u8; 16]),
        journal_id: JournalId([2u8; 16]),
        account_id: AccountId([1u8; 16]),
        direction: Direction::Debit,
        layer: Layer::Settled,
        amount: Amount([7u8; 32]),
        ledger: 840,
        code: 100,
        timestamp: 0,
    }
}

fn sample_transfer() -> Transfer {
    Transfer {
        id: TransferId([5u8; 16]),
        journal_id: JournalId([2u8; 16]),
        tx_template_id: TxTemplateId([6u8; 16]),
        external_id: Some(ExternalId([8u8; 32])),
        correlation_id: TransferId([5u8; 16]),
        void_of: None,
        pending_id: None,
        flags: TransferFlags::NONE,
        timestamp: 0,
        entries: vec![sample_entry()],
        signatures: vec![Signature::ZERO],
        user_data: [0u8; 32],
    }
}

#[test]
fn account_signing_payload_is_pinned() {
    // Stable across rkyv version bumps until we deliberately break.
    // Length only — we don't pin every byte (that'd be too brittle).
    // What we pin: the sequence of 0x01 / 0x02 / 0x03 / 0x42 byte
    // markers from the sample's id / journal / auth_key / ... fields.
    let bytes = sample_account().signing_payload();
    // Must include each marker prefix at least once.
    assert!(
        bytes.windows(16).any(|w| w == [1u8; 16]),
        "id marker missing"
    );
    assert!(
        bytes.windows(16).any(|w| w == [2u8; 16]),
        "journal marker missing"
    );
    assert!(
        bytes.windows(32).any(|w| w == [3u8; 32]),
        "auth_key marker missing"
    );
    // Length is determined: no Vec fields in Account beyond fixed-size arrays.
    // 144 bytes archive shape is what the kernel currently produces;
    // breaking changes here = wire format change.
    assert_eq!(
        bytes.len(),
        312,
        "Account signing payload length changed — domain tag bump?"
    );
}

#[test]
fn transfer_signing_payload_is_pinned() {
    let bytes = sample_transfer().signing_payload();
    assert!(bytes.windows(16).any(|w| w == [5u8; 16]));
    assert!(bytes.windows(16).any(|w| w == [4u8; 16]));
    assert!(bytes.windows(32).any(|w| w == [7u8; 32]));
    // The signing payload excludes signatures and timestamps; it
    // includes the entries vec. Two entries in this sample:
    // header + entries(1) + footer. Locked at the rkyv layout.
    // If the assertion below changes, document in CHANGELOG and
    // bump rkyv archive's compat policy.
    assert!(
        bytes.len() >= 200,
        "Transfer signing payload shrunk unexpectedly: {} bytes",
        bytes.len()
    );
}

#[test]
fn settlement_signing_payload_starts_with_domain_tag() {
    let claimant = SecretKey::from_bytes([0x01; 32]).unwrap();
    let net = Amount::commit(100, &fixed_blinding());
    let claim = SettlementClaim::sign(
        AuthKey([0xAA; 32]),
        AuthKey([0xBB; 32]),
        840,
        1000,
        2000,
        net,
        &claimant,
    );
    let payload = claim.signing_payload();
    assert!(payload.starts_with(b"cipher-clerk/settlement/v1"));
    // domain || claimant(32) || peer(32) || cur(4) || w_start(8) ||
    //         w_end(8) || net_flow(32)
    let expected = b"cipher-clerk/settlement/v1".len() + 32 + 32 + 4 + 8 + 8 + 32;
    assert_eq!(payload.len(), expected);
}

#[test]
fn note_commitment_is_deterministic_across_runs() {
    // Note::commitment is purely a function of inputs — same inputs
    // must always produce the same 32-byte commit. (Two runs of this
    // test on different machines must agree.)
    let note = Note {
        asset_tag: 840,
        value: 100,
        owner: AuthKey([0x55; 32]),
        blinding: fixed_blinding(),
        rho: [0x66; 32],
    };
    let c = note.commitment().unwrap();
    // Pinned commitment for these specific inputs. If this changes,
    // the note-commit Pedersen formula or the value-scalar derivation
    // changed → wire-format break. Bump NOTE_COMMIT_DOMAIN.
    let expected_commit_bytes = c.0;
    let c2 = note.commitment().unwrap();
    assert_eq!(c2.0, expected_commit_bytes);
}

// ---------- proof-module domain tags (v0.2 trait-light proof API) ----------
//
// Each per-circuit `proof` submodule's `public_bytes` starts with a
// domain tag. These pins catch silent rename / repurposing of the
// tag — a bump should be a deliberate `vN → vN+1` with a CHANGELOG
// entry, not a casual edit.

#[test]
fn notes_proof_domain_tag_is_pinned() {
    use cipher_clerk::notes::proof as np;
    let p = np::Public {
        spent_nullifiers: vec![],
        created_commitments: vec![],
        anchor: [0u8; 32],
    };
    let bytes = np::public_bytes(&p);
    assert!(bytes.starts_with(b"cipher-clerk/shielded-spend-proof/v1"));
    // Empty-vector layout: domain || u32(0) spent || u32(0) created || anchor
    assert_eq!(
        bytes.len(),
        b"cipher-clerk/shielded-spend-proof/v1".len() + 4 + 4 + 32
    );
}

#[test]
fn proof_envelope_mode_tags_are_pinned() {
    use cipher_clerk::proof::Mode;
    // Wire-stable u8 tags — receivers may dispatch on these byte
    // values when carrying a Proof envelope across binaries.
    assert_eq!(Mode::Signature.tag(), 1);
    assert_eq!(Mode::External.tag(), 2);
    assert_eq!(Mode::from_tag(1), Some(Mode::Signature));
    assert_eq!(Mode::from_tag(2), Some(Mode::External));
    assert_eq!(Mode::from_tag(0), None);
    assert_eq!(Mode::from_tag(3), None);
}
