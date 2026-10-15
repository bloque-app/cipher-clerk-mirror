//! Notes & nullifiers — L2 graph privacy.
//!
//! **Not for value.** The owner and nullifier rules are interim checks
//! with no spend proof. Inside one clerk the pool hides nothing from
//! the operator, who holds the pool key and sees every seal and open,
//! and the pool rebuilds its tree on every insert.
//!
//! L2 is meant to hide not just amounts but *the graph itself*: the
//! clerk would learn that some notes were spent and others created, but
//! not which user is involved. Same model as Zcash, Penumbra, or Aztec.
//!
//! ## What works today
//!
//! - [`Note::commitment`] — domain-separated Pedersen commit over
//!   `(asset_tag, value, owner, rho)` with `blinding`.
//! - [`Note::nullifier`] — blake2b-derived deterministic tag from
//!   the spend key and the note's commitment. Unlinkable to the
//!   commitment without the spend key; notes that differ in any field
//!   get distinct nullifiers, whatever their `rho`.
//! - [`NotePool`] — append-only Merkle tree of note commitments that
//!   refuses a commitment it already holds, plus a nullifier set with
//!   double-spend detection. Each insert scans the commitments and
//!   rebuilds the whole tree, O(n); nullifier lookups are O(log n).
//!
//! ## What's stubbed
//!
//! [`seal`] / [`open`] — the kernel-level account-↔-note bridges and
//! [`ShieldedTransfer`]'s zk proof body. Without the proof, a v0.1
//! note pool is *data-structurally* correct but not *privacy-preserving*:
//! anyone watching the chain can link spends to creates by amount and
//! timing. The zk proof is what hides the graph.
//!
//! ## What changes vs. the account model
//!
//! In the L0/L1 account model the kernel sees: "account A debited X,
//! account B credited Y." In the note model the kernel sees a fixed
//! pair of operations:
//!
//! - **Spend** an unspent note → publish a *nullifier* (unlinkable to
//!   the original commitment, but unique per note so double-spends
//!   are detected).
//! - **Create** a new unspent note → publish a fresh *commitment* into
//!   an append-only Merkle tree.
//!
//! A "transfer" becomes: spend N old notes, create M new notes, and
//! produce a single zk proof asserting:
//!
//! 1. Each spent note's commitment was in the Merkle tree at the
//!    referenced root.
//! 2. Each spent note's nullifier was correctly derived.
//! 3. The spender knows each note's spend key.
//! 4. `Σ input values == Σ output values` per asset class.
//!
//! ## Coexistence with accounts
//!
//! A single clerk runs both pools side-by-side. Users move value
//! between them via [`seal`] (account → note) and [`open`] (note →
//! account). This mirrors Zcash's transparent ↔ shielded pool.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

#[cfg(not(feature = "pvm-precompile"))]
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar;

use crate::crypto::{Amount, AuthKey, Blinding, blake2b_256, blake2b_512, pedersen_h};
use crate::viewing_keys::SpendKey;

pub mod proof;

const NOTE_COMMIT_DOMAIN: &[u8] = b"cipher-clerk/note-commit/v1";
const NULLIFIER_DOMAIN: &[u8] = b"cipher-clerk/nullifier/v2";

/// An unspent note — the equivalent of a coin/bill in this model.
///
/// `value` is hidden inside the Pedersen commitment derived in
/// [`Note::commitment`]. `rho` is a per-note nonce that makes
/// nullifiers distinct even across notes with identical
/// (asset, value, owner).
#[derive(Clone, Debug)]
pub struct Note {
    pub asset_tag: u32,
    pub value: u64,
    pub owner: AuthKey,
    pub blinding: Blinding,
    pub rho: [u8; 32],
}

impl Note {
    /// Commitment to the note: a domain-separated Pedersen commit
    /// where the "value scalar" is `blake2b_512_to_scalar` of the
    /// note's public attributes (asset_tag || value || owner || rho).
    /// This binds the commitment to all four fields while still being
    /// homomorphic over the blinding factor.
    ///
    /// Wire shape: `commit_scalar * G + blinding * H`, with
    /// `commit_scalar = blake2b_512_to_scalar(domain, asset_tag,
    /// value, owner, rho)`.
    ///
    /// Returns `None` if `blinding` is non-canonical (i.e. raw bytes
    /// were stuffed into `Blinding(...)` instead of going through
    /// `Blinding::from_bytes` / `Blinding::random`). Without this
    /// check, two distinct ill-formed notes could collide on
    /// `Amount::ZERO` and silently end up in the same pool slot. The
    /// host and `pvm-precompile` builds share one canonicality check,
    /// so both refuse the same blindings.
    pub fn commitment(&self) -> Option<Amount> {
        if !crate::crypto::scalar::is_canonical_scalar(&self.blinding.0) {
            return None;
        }
        let parts: [&[u8]; 4] = [
            &self.asset_tag.to_le_bytes(),
            &self.value.to_le_bytes(),
            &self.owner.0,
            &self.rho,
        ];
        let wide = blake2b_512(NOTE_COMMIT_DOMAIN, &parts);
        #[cfg(feature = "pvm-precompile")]
        {
            // The commitment runs through the precompiles: the shim's
            // wide reduction is one ECALL, and the blinding was checked
            // canonical above, so it skips dalek's validation chain.
            use zkpvm_precompiles::{
                RISTRETTO_BASEPOINT_TABLE as G, RistrettoPoint as ZRP, Scalar as ZScalar,
            };
            let v: ZScalar = ZScalar::from_bytes_mod_order_wide(&wide);
            let b: ZScalar = ZScalar::from_canonical_bytes_unchecked(self.blinding.0);
            let h = ZRP::from_bytes(super::crypto::commit::PEDERSEN_H_COMPRESSED.to_bytes());
            let p = &v * &G + &b * &h;
            return Some(Amount(p.to_bytes()));
        }
        #[cfg(not(feature = "pvm-precompile"))]
        {
            let v_scalar = Scalar::from_bytes_mod_order_wide(&wide);
            let b_scalar = Scalar::from_bytes_mod_order(self.blinding.0);
            let p = &v_scalar * RISTRETTO_BASEPOINT_TABLE + b_scalar * pedersen_h();
            Some(Amount::from_point(&p))
        }
    }

    /// Compute the nullifier — a deterministic, unlinkable tag derived
    /// from the spend key and the note's commitment. Publishing this
    /// consumes the note.
    ///
    /// Deriving over the commitment rather than `rho` alone means two
    /// notes that share a `rho` but differ in any other field cannot
    /// share a nullifier, so a sender cannot pay twice with notes of
    /// which only one is spendable. Two identical notes would share
    /// one: [`proof::check`] refuses repeated `rho` among a
    /// transaction's outputs, and [`NotePool::insert_commitment`]
    /// refuses a commitment the pool already holds.
    ///
    /// Returns `None` if the note has no commitment (non-canonical
    /// blinding).
    pub fn nullifier(&self, spend_key: &SpendKey) -> Option<Nullifier> {
        Some(Nullifier::derive(spend_key, &self.commitment()?))
    }
}

/// Tag published to mark a note as spent. Unlinkable to the note's
/// commitment without the spend key, but unique per note so the clerk
/// can detect double-spend.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Nullifier(pub [u8; 32]);

impl Nullifier {
    fn derive(spend_key: &SpendKey, commitment: &Amount) -> Self {
        use zeroize::Zeroize;
        let mut key_bytes = spend_key.scalar.to_bytes();
        let nf = blake2b_256(NULLIFIER_DOMAIN, &[&key_bytes, &commitment.0]);
        key_bytes.zeroize();
        Self(nf)
    }
}

/// A note-pool transfer: spend some notes, create some notes, all
/// proven balanced and authorized in a single zk proof.
#[derive(Clone, Debug)]
pub struct ShieldedTransfer {
    /// Nullifiers of consumed notes.
    pub spent: Vec<Nullifier>,
    /// Commitments of newly-minted notes.
    pub created: Vec<Amount>,
    /// Merkle root the membership proofs reference.
    pub anchor: [u8; 32],
    /// Proof bytes binding the above (membership, nullifier derivation,
    /// spend-key knowledge, value balance). This module builds no
    /// proof, so [`seal`] and [`open`] leave it empty.
    pub proof: Vec<u8>,
}

/// In-memory note pool: append-only Merkle tree of distinct
/// commitments + a nullifier set with double-spend detection. Each
/// commitment insert scans the commitments and rebuilds the whole
/// tree, O(n); nullifier inserts and lookups are O(log n).
///
/// Maintains an **anchor history**: every `insert_commitment` records
/// the resulting Merkle root. Callers can produce inclusion proofs
/// against any past anchor via [`Self::prove_inclusion_at`], so a
/// note created at version `v` carries a witness against
/// `anchor_at(v)` even after later inserts have moved the live root
/// forward. This is the property a real shielded-spend circuit needs:
/// the spender proves "my note was in the pool at *some* anchor I
/// committed to," not just at the latest one.
///
/// Production storage would back the tree with a persistent KV; this
/// in-memory variant is the host-side prototype.
#[derive(Default, Clone, Debug)]
pub struct NotePool {
    /// All commitments in insertion order (defines tree leaves).
    pub commitments: Vec<Amount>,
    /// Spent-note tags. Each must be unique on insert.
    pub nullifiers: BTreeSet<[u8; 32]>,
    /// Anchor after each commitment was inserted. `anchors[i]` is the
    /// Merkle root over `commitments[..=i]`. The empty-pool anchor
    /// (`[0u8; 32]`) is implicit at version `None`.
    anchors: Vec<[u8; 32]>,
}

impl NotePool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a fresh note commitment and record the resulting anchor
    /// in the version history. Caller is responsible for having
    /// authorized the create.
    ///
    /// Refuses a commitment the pool already holds with
    /// [`NotePoolError::DuplicateCommitment`]: two identical notes share
    /// one nullifier, so only one of them could ever be spent.
    pub fn insert_commitment(&mut self, commit: Amount) -> Result<(), NotePoolError> {
        if self.contains_commitment(&commit) {
            return Err(NotePoolError::DuplicateCommitment);
        }
        self.commitments.push(commit);
        let leaves: Vec<[u8; 32]> = self
            .commitments
            .iter()
            .map(|c| crate::merkle::leaf_hash(&c.0))
            .collect();
        self.anchors.push(crate::merkle::merkle_root(&leaves));
        Ok(())
    }

    /// Mark a nullifier as spent. Returns `Err(NotePoolError::DoubleSpend)`
    /// if it was already present.
    pub fn spend(&mut self, nf: Nullifier) -> Result<(), NotePoolError> {
        if !self.nullifiers.insert(nf.0) {
            return Err(NotePoolError::DoubleSpend);
        }
        Ok(())
    }

    /// Whether a nullifier has been published.
    pub fn is_spent(&self, nf: &Nullifier) -> bool {
        self.nullifiers.contains(&nf.0)
    }

    /// Whether a commitment is in the tree (linear scan; v0.2 swaps
    /// for an indexed lookup).
    pub fn contains_commitment(&self, commit: &Amount) -> bool {
        self.commitments.iter().any(|c| c.0 == commit.0)
    }

    /// Anchor: blake2b-Merkle root over all commitments in insertion
    /// order. Domain-separated by [`crate::merkle::MERKLE_NODE`].
    /// Equivalent to [`Self::anchor_at`] for the latest version.
    pub fn anchor(&self) -> [u8; 32] {
        self.anchors.last().copied().unwrap_or([0u8; 32])
    }

    /// Anchor as of version `v` — i.e. the root over the first `v + 1`
    /// commitments. Returns `None` for `v >= self.version_count()`.
    /// `version` is 0-indexed: the first insert produces version 0.
    pub fn anchor_at(&self, version: usize) -> Option<[u8; 32]> {
        self.anchors.get(version).copied()
    }

    /// Number of recorded anchor versions — equals the number of
    /// commitments inserted so far.
    pub fn version_count(&self) -> usize {
        self.anchors.len()
    }

    /// Build an inclusion proof for `commitments[commit_idx]` against
    /// the anchor as of `anchor_version`. Returns `None` if either
    /// index is out of range or `commit_idx > anchor_version` (the
    /// commitment was inserted after the named anchor).
    pub fn prove_inclusion_at(
        &self,
        commit_idx: usize,
        anchor_version: usize,
    ) -> Option<crate::merkle::MerkleInclusionProof> {
        if commit_idx > anchor_version {
            return None;
        }
        if anchor_version >= self.commitments.len() {
            return None;
        }
        let leaves: Vec<[u8; 32]> = self.commitments[..=anchor_version]
            .iter()
            .map(|c| crate::merkle::leaf_hash(&c.0))
            .collect();
        crate::merkle::prove_inclusion(&leaves, commit_idx)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum NotePoolError {
    DoubleSpend,
    NoteNotInTree,
    InvalidProof,
    UnbalancedShieldedTransfer,
    /// The commitment is already in the pool, or repeated in one seal.
    DuplicateCommitment,
}

/// Move value from a transparent account into the note pool.
///
/// Compound operation:
/// 1. Debit `source` by `note.value` (signed by `source_secret`).
/// 2. Credit the `shielded_pool` pseudo-account (a single asset
///    account that mirrors the note pool's total balance).
/// 3. Insert `note.commitment()` into the pool.
///
/// The kernel transfer's amount uses a fresh blinding tracked in the
/// oracle; the note's commitment uses its own blinding (binding to
/// the note's full attribute set). The `shielded_pool` balance grows
/// by the same value as the note represents — so the pool's balance
/// always equals the sum of unspent note values.
///
/// **No zk proof yet** — this is the v0.1 data-structural version.
/// An on-chain observer can link `seal` to its later `open` by
/// matching the kernel transfer's amount; the v0.2 zk proof closes
/// that channel.
//
// The 9-arg signature reflects the kernel-bridge plumbing this
// helper has to do (ledger, pool, oracle, journal, source-account,
// secret, asset, value, blinding). Wrapping in a builder would hide
// the failure modes; for a showcase helper, an explicit signature is
// clearer than a fluent one.
#[cfg(feature = "helpers")]
#[allow(clippy::too_many_arguments)]
pub fn seal(
    ledger: &mut crate::helpers::MemLedger,
    pool: &mut NotePool,
    oracle: &mut crate::helpers::MemOracle,
    journal: crate::ids::JournalId,
    source: &crate::types::Account,
    source_secret: &crate::crypto::SecretKey,
    shielded_pool: &crate::types::Account,
    note: Note,
    timestamp: u64,
) -> Result<ShieldedTransfer, NotePoolError> {
    seal_many(
        ledger,
        pool,
        oracle,
        journal,
        source,
        source_secret,
        shielded_pool,
        alloc::vec![note],
        timestamp,
    )
}

/// Multi-output [`seal`]: mint N notes from a single transparent debit.
///
/// All output notes must share `asset_tag` (the kernel debit is one
/// commitment per ledger; mixing assets in one seal would break per-
/// (ledger, layer) zero-sum).
///
/// Steps:
/// 1. Compute the per-note commitments and verify each note's
///    blinding is canonical.
/// 2. Debit `source` by `Σ note.value` against the shielded-pool
///    pseudo-account. One kernel transfer, one Pedersen commitment to
///    the total.
/// 3. Insert every commitment into the pool tree (in order).
///
/// Returns a [`ShieldedTransfer`] whose `created` field carries each
/// commitment in the same order as `notes`.
///
/// Returns `Err(NotePoolError::UnbalancedShieldedTransfer)` on empty
/// input or asset-tag disagreement; `Err(NotePoolError::InvalidProof)`
/// if any note has a non-canonical blinding.
#[cfg(feature = "helpers")]
#[allow(clippy::too_many_arguments)]
pub fn seal_many(
    ledger: &mut crate::helpers::MemLedger,
    pool: &mut NotePool,
    oracle: &mut crate::helpers::MemOracle,
    journal: crate::ids::JournalId,
    source: &crate::types::Account,
    source_secret: &crate::crypto::SecretKey,
    shielded_pool: &crate::types::Account,
    notes: alloc::vec::Vec<Note>,
    timestamp: u64,
) -> Result<ShieldedTransfer, NotePoolError> {
    if notes.is_empty() {
        return Err(NotePoolError::UnbalancedShieldedTransfer);
    }
    let asset_tag = notes[0].asset_tag;
    if !notes.iter().all(|n| n.asset_tag == asset_tag) {
        return Err(NotePoolError::UnbalancedShieldedTransfer);
    }

    let mut commitments: alloc::vec::Vec<Amount> = alloc::vec::Vec::with_capacity(notes.len());
    let mut total_value: u64 = 0;
    for n in &notes {
        let c = n.commitment().ok_or(NotePoolError::InvalidProof)?;
        if pool.contains_commitment(&c) || commitments.contains(&c) {
            return Err(NotePoolError::DuplicateCommitment);
        }
        commitments.push(c);
        total_value = total_value
            .checked_add(n.value)
            .ok_or(NotePoolError::UnbalancedShieldedTransfer)?;
    }

    let amt = oracle.commit(total_value);
    let t = crate::types::Transfer::builder(journal)
        .debit(source, crate::types::Layer::Settled, amt)
        .credit(shielded_pool, crate::types::Layer::Settled, amt)
        .signed_with(&[(source, source_secret)]);

    let results = ledger.apply_batch_with_openings(&[t], oracle, timestamp);
    if results[0].status != crate::error::EventStatus::Created {
        return Err(NotePoolError::InvalidProof);
    }

    for c in &commitments {
        pool.insert_commitment(*c)?;
    }

    Ok(ShieldedTransfer {
        spent: alloc::vec::Vec::new(),
        created: commitments,
        anchor: pool.anchor(),
        proof: Vec::new(),
    })
}

/// Move value from the note pool back to a transparent account.
///
/// Compound operation:
/// 1. Verify the note's commitment is in the pool.
/// 2. Derive its nullifier and publish it in the pool (rejects on
///    double-spend).
/// 3. Debit `shielded_pool` by `note.value` (signed by
///    `pool_secret`); credit `dest`.
///
/// `spend_key` authorizes the nullifier derivation; in v0.2 a zk
/// proof would prove knowledge of the spend key without revealing
/// it. Today's signature on the kernel-transfer side is from the
/// pool's clerk-managed secret.
#[cfg(feature = "helpers")]
#[allow(clippy::too_many_arguments)]
pub fn open(
    ledger: &mut crate::helpers::MemLedger,
    pool: &mut NotePool,
    oracle: &mut crate::helpers::MemOracle,
    journal: crate::ids::JournalId,
    note: &Note,
    spend_key: &SpendKey,
    shielded_pool: &crate::types::Account,
    pool_secret: &crate::crypto::SecretKey,
    dest: &crate::types::Account,
    timestamp: u64,
) -> Result<ShieldedTransfer, NotePoolError> {
    let commitment = note.commitment().ok_or(NotePoolError::InvalidProof)?;
    if !pool.contains_commitment(&commitment) {
        return Err(NotePoolError::NoteNotInTree);
    }
    // Defense-in-depth: refuse to derive a nullifier from a spend
    // key whose public form doesn't match the note's owner. Without
    // this check a caller (CLI or host) could pass a mismatched
    // spend_key and the pool would accept the resulting nullifier
    // (different from the legit one) — first-claimant-wins, even
    // though the kernel-side balance check would catch a subsequent
    // legitimate spend, the attacker would already have stolen the
    // value. The library now refuses at the source.
    if spend_key.public() != note.owner {
        return Err(NotePoolError::InvalidProof);
    }
    let nf = Nullifier::derive(spend_key, &commitment);
    pool.spend(nf)?;

    let amt = oracle.commit(note.value);
    let t = crate::types::Transfer::builder(journal)
        .debit(shielded_pool, crate::types::Layer::Settled, amt)
        .credit(dest, crate::types::Layer::Settled, amt)
        .signed_with(&[(shielded_pool, pool_secret)]);
    let results = ledger.apply_batch_with_openings(&[t], oracle, timestamp);
    if results[0].status != crate::error::EventStatus::Created {
        return Err(NotePoolError::InvalidProof);
    }

    Ok(ShieldedTransfer {
        spent: alloc::vec![nf],
        created: alloc::vec::Vec::new(),
        anchor: pool.anchor(),
        proof: Vec::new(),
    })
}

#[cfg(all(test, feature = "signing"))]
mod tests {
    use super::*;
    use crate::crypto::Keypair;

    fn random_blinding() -> Blinding {
        Blinding::random(&mut rand_core::OsRng)
    }

    fn random_rho() -> [u8; 32] {
        use rand_core::RngCore;
        let mut buf = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut buf);
        buf
    }

    #[test]
    fn note_commit_is_deterministic() {
        let kp = Keypair::generate();
        let blinding = random_blinding();
        let rho = random_rho();
        let note = Note {
            asset_tag: 840,
            value: 100,
            owner: kp.public,
            blinding,
            rho,
        };
        let c1 = note.commitment().unwrap();
        let c2 = note.commitment().unwrap();
        assert_eq!(c1.0, c2.0);
    }

    #[test]
    fn changing_any_field_changes_the_commit() {
        let kp = Keypair::generate();
        let kp2 = Keypair::generate();
        let blinding = random_blinding();
        let rho = random_rho();
        let base = Note {
            asset_tag: 840,
            value: 100,
            owner: kp.public,
            blinding,
            rho,
        };
        let c0 = base.commitment().unwrap();

        let mut alt = base.clone();
        alt.value = 101;
        assert_ne!(c0.0, alt.commitment().unwrap().0);

        let mut alt = base.clone();
        alt.asset_tag = 978;
        assert_ne!(c0.0, alt.commitment().unwrap().0);

        let mut alt = base.clone();
        alt.owner = kp2.public;
        assert_ne!(c0.0, alt.commitment().unwrap().0);

        let mut alt = base.clone();
        alt.rho = [9u8; 32];
        assert_ne!(c0.0, alt.commitment().unwrap().0);

        let mut alt = base.clone();
        alt.blinding = random_blinding();
        assert_ne!(c0.0, alt.commitment().unwrap().0);
    }

    #[test]
    fn commitment_refuses_blindings_at_or_above_the_group_order() {
        use crate::crypto::scalar::GROUP_ORDER_LE;
        use crate::crypto::scalar::tests::non_canonical_with_bit_255_clear;
        let owner = Keypair::generate();
        let mut below = GROUP_ORDER_LE;
        below[0] -= 1;
        let note = |blinding: [u8; 32]| Note {
            asset_tag: 840,
            value: 100,
            owner: owner.public,
            blinding: Blinding(blinding),
            rho: [3u8; 32],
        };
        for bytes in non_canonical_with_bit_255_clear() {
            assert!(note(bytes).commitment().is_none(), "{bytes:02x?}");
        }
        assert!(note(below).commitment().is_some());
    }

    #[test]
    fn nullifier_is_deterministic_per_note() {
        let owner = Keypair::generate();
        let spend = SpendKey::from_bytes(owner.secret.to_bytes()).unwrap();
        let blinding = random_blinding();
        let rho = random_rho();
        let note = Note {
            asset_tag: 840,
            value: 7,
            owner: owner.public,
            blinding,
            rho,
        };
        let n1 = note.nullifier(&spend).unwrap();
        let n2 = note.nullifier(&spend).unwrap();
        assert_eq!(n1, n2);
    }

    #[test]
    fn different_rho_yields_different_nullifier() {
        let owner = Keypair::generate();
        let spend = SpendKey::from_bytes(owner.secret.to_bytes()).unwrap();
        let blinding = random_blinding();

        let make = |rho| Note {
            asset_tag: 840,
            value: 7,
            owner: owner.public,
            blinding,
            rho,
        };
        let n1 = make([1u8; 32]).nullifier(&spend).unwrap();
        let n2 = make([2u8; 32]).nullifier(&spend).unwrap();
        assert_ne!(n1, n2);
    }

    #[test]
    fn notes_sharing_rho_have_distinct_nullifiers() {
        let owner = Keypair::generate();
        let spend = SpendKey::from_bytes(owner.secret.to_bytes()).unwrap();
        let rho = random_rho();
        let make = |value| Note {
            asset_tag: 840,
            value,
            owner: owner.public,
            blinding: random_blinding(),
            rho,
        };
        assert_ne!(
            make(100).nullifier(&spend).unwrap(),
            make(100).nullifier(&spend).unwrap()
        );
        assert_ne!(
            make(100).nullifier(&spend).unwrap(),
            make(5).nullifier(&spend).unwrap()
        );
    }

    /// A later transaction minting a note identical to an earlier one
    /// would give both copies one nullifier, so spending one would burn
    /// the other. The pool refuses the second copy.
    #[test]
    fn faerie_gold_across_transactions_is_refused_by_the_pool() {
        let mut pool = NotePool::new();
        let owner = Keypair::generate();
        let spend = SpendKey::from_bytes(owner.secret.to_bytes()).unwrap();
        let note = Note {
            asset_tag: 840,
            value: 100,
            owner: owner.public,
            blinding: random_blinding(),
            rho: random_rho(),
        };
        let first = note.clone();
        let again = note;
        assert_eq!(first.nullifier(&spend), again.nullifier(&spend));
        pool.insert_commitment(first.commitment().unwrap()).unwrap();
        let anchor = pool.anchor();
        assert_eq!(
            pool.insert_commitment(again.commitment().unwrap()),
            Err(NotePoolError::DuplicateCommitment)
        );
        assert_eq!(pool.commitments.len(), 1);
        assert_eq!(pool.anchor(), anchor);
    }

    #[test]
    fn note_pool_double_spend_detected() {
        let mut pool = NotePool::new();
        let owner = Keypair::generate();
        let spend = SpendKey::from_bytes(owner.secret.to_bytes()).unwrap();
        let note = Note {
            asset_tag: 840,
            value: 50,
            owner: owner.public,
            blinding: random_blinding(),
            rho: random_rho(),
        };
        pool.insert_commitment(note.commitment().unwrap()).unwrap();
        let nf = note.nullifier(&spend).unwrap();
        assert!(!pool.is_spent(&nf));
        pool.spend(nf).unwrap();
        assert!(pool.is_spent(&nf));
        assert_eq!(pool.spend(nf), Err(NotePoolError::DoubleSpend));
    }

    #[test]
    fn note_pool_anchor_changes_on_insert() {
        let mut pool = NotePool::new();
        let r0 = pool.anchor();
        let owner = Keypair::generate();
        let note = Note {
            asset_tag: 840,
            value: 1,
            owner: owner.public,
            blinding: random_blinding(),
            rho: random_rho(),
        };
        pool.insert_commitment(note.commitment().unwrap()).unwrap();
        let r1 = pool.anchor();
        assert_ne!(r0, r1);
    }

    #[test]
    fn note_pool_finds_inserted_commitment() {
        let mut pool = NotePool::new();
        let owner = Keypair::generate();
        let note = Note {
            asset_tag: 840,
            value: 1,
            owner: owner.public,
            blinding: random_blinding(),
            rho: random_rho(),
        };
        let c = note.commitment().unwrap();
        assert!(!pool.contains_commitment(&c));
        pool.insert_commitment(c).unwrap();
        assert!(pool.contains_commitment(&c));
    }

    fn make_note(value: u64) -> Note {
        let owner = Keypair::generate();
        Note {
            asset_tag: 840,
            value,
            owner: owner.public,
            blinding: random_blinding(),
            rho: random_rho(),
        }
    }

    #[test]
    fn anchor_at_returns_root_after_each_insert() {
        let mut pool = NotePool::new();
        assert_eq!(pool.version_count(), 0);
        assert_eq!(pool.anchor(), [0u8; 32]); // empty pool

        let n0 = make_note(1);
        let n1 = make_note(2);
        let n2 = make_note(3);

        pool.insert_commitment(n0.commitment().unwrap()).unwrap();
        let a0 = pool.anchor();
        assert_eq!(pool.anchor_at(0), Some(a0));
        assert_eq!(pool.version_count(), 1);

        pool.insert_commitment(n1.commitment().unwrap()).unwrap();
        let a1 = pool.anchor();
        assert_ne!(a0, a1);
        assert_eq!(pool.anchor_at(0), Some(a0)); // historical anchor preserved
        assert_eq!(pool.anchor_at(1), Some(a1));

        pool.insert_commitment(n2.commitment().unwrap()).unwrap();
        let a2 = pool.anchor();
        assert_ne!(a1, a2);
        assert_eq!(pool.anchor_at(0), Some(a0));
        assert_eq!(pool.anchor_at(1), Some(a1));
        assert_eq!(pool.anchor_at(2), Some(a2));
    }

    #[test]
    fn anchor_at_out_of_range_returns_none() {
        let mut pool = NotePool::new();
        assert_eq!(pool.anchor_at(0), None);
        let n0 = make_note(1);
        pool.insert_commitment(n0.commitment().unwrap()).unwrap();
        assert!(pool.anchor_at(0).is_some());
        assert_eq!(pool.anchor_at(1), None);
        assert_eq!(pool.anchor_at(99), None);
    }

    #[test]
    fn prove_inclusion_at_historical_anchor_verifies() {
        // Insert three notes; verify the first-inserted note still
        // proves inclusion against version 0 (when only it existed).
        let mut pool = NotePool::new();
        let n0 = make_note(1);
        let n1 = make_note(2);
        let n2 = make_note(3);
        let c0 = n0.commitment().unwrap();
        pool.insert_commitment(c0).unwrap();
        let anchor_v0 = pool.anchor_at(0).unwrap();
        pool.insert_commitment(n1.commitment().unwrap()).unwrap();
        pool.insert_commitment(n2.commitment().unwrap()).unwrap();

        let witness = pool.prove_inclusion_at(0, 0).unwrap();
        let leaf = crate::merkle::leaf_hash(&c0.0);
        assert!(witness.verify(&leaf, &anchor_v0));
    }

    #[test]
    fn prove_inclusion_at_later_anchor_verifies() {
        // Verifies the first-inserted note against the LATER anchor
        // (version 2) — proves inclusion in the larger tree.
        let mut pool = NotePool::new();
        let n0 = make_note(1);
        let n1 = make_note(2);
        let n2 = make_note(3);
        let c0 = n0.commitment().unwrap();
        pool.insert_commitment(c0).unwrap();
        pool.insert_commitment(n1.commitment().unwrap()).unwrap();
        pool.insert_commitment(n2.commitment().unwrap()).unwrap();
        let anchor_v2 = pool.anchor_at(2).unwrap();

        let witness = pool.prove_inclusion_at(0, 2).unwrap();
        let leaf = crate::merkle::leaf_hash(&c0.0);
        assert!(witness.verify(&leaf, &anchor_v2));
    }

    #[test]
    fn prove_inclusion_at_rejects_future_commit() {
        // commit_idx > anchor_version: the commit was inserted after
        // the named anchor, so it's not in that historical tree.
        let mut pool = NotePool::new();
        let n0 = make_note(1);
        let n1 = make_note(2);
        pool.insert_commitment(n0.commitment().unwrap()).unwrap();
        pool.insert_commitment(n1.commitment().unwrap()).unwrap();
        // n1 (idx 1) was not in version 0.
        assert!(pool.prove_inclusion_at(1, 0).is_none());
    }

    #[test]
    fn prove_inclusion_at_rejects_out_of_range_anchor() {
        let mut pool = NotePool::new();
        let n0 = make_note(1);
        pool.insert_commitment(n0.commitment().unwrap()).unwrap();
        assert!(pool.prove_inclusion_at(0, 99).is_none());
    }
}
