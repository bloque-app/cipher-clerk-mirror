//! Notes & nullifiers — L2 graph privacy.
//!
//! L2 hides not just amounts but *the graph itself*: the clerk learns
//! that some notes were spent and others created, but not which user
//! is involved. Same model as Zcash, Penumbra, or Aztec.
//!
//! ## What works today
//!
//! - [`Note::commitment`] — domain-separated Pedersen commit over
//!   `(asset_tag, value, owner, rho)` with `blinding`.
//! - [`Note::nullifier`] — blake2b-derived deterministic tag from
//!   `(spend_key, rho)`. Unlinkable to the commitment without the
//!   spend key, but unique per note so double-spends are detectable.
//! - [`NotePool`] — append-only Merkle tree of note commitments + a
//!   nullifier set with O(log n) insert and double-spend detection.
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

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar;

use crate::crypto::{blake2b_256, blake2b_512, pedersen_h, Amount, AuthKey, Blinding};
use crate::proof_system::{HasProofBackend, ProofBackend};
use crate::viewing_keys::SpendKey;

const NOTE_COMMIT_DOMAIN: &[u8] = b"cipher-clerk/note-commit/v1";
const NULLIFIER_DOMAIN: &[u8] = b"cipher-clerk/nullifier/v1";

/// Opaque handle to a note-pool zk proof. **Stub** until v0.2.
#[derive(Clone, Debug, Default)]
pub struct ShieldedProof {
    pub bytes: Vec<u8>,
}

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
    /// `Amount::ZERO` and silently end up in the same pool slot.
    pub fn commitment(&self) -> Option<Amount> {
        let parts: [&[u8]; 4] = [
            &self.asset_tag.to_le_bytes(),
            &self.value.to_le_bytes(),
            &self.owner.0,
            &self.rho,
        ];
        let wide = blake2b_512(NOTE_COMMIT_DOMAIN, &parts);
        let v_scalar = Scalar::from_bytes_mod_order_wide(&wide);
        let b_scalar = Scalar::from_canonical_bytes(self.blinding.0).into_option()?;
        let p = &v_scalar * RISTRETTO_BASEPOINT_TABLE + b_scalar * pedersen_h();
        Some(Amount::from_point(&p))
    }

    /// Compute the nullifier — a deterministic, unlinkable tag derived
    /// from the spend key and `rho`. Publishing this consumes the
    /// note.
    pub fn nullifier(&self, spend_key: &SpendKey) -> Nullifier {
        let bytes = blake2b_256(
            NULLIFIER_DOMAIN,
            &[&spend_key_bytes(spend_key), &self.rho],
        );
        Nullifier(bytes)
    }
}

fn spend_key_bytes(sk: &SpendKey) -> [u8; 32] {
    sk.scalar.to_bytes()
}

/// Tag published to mark a note as spent. Unlinkable to the note's
/// commitment without the spend key, but unique per note so the clerk
/// can detect double-spend.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Nullifier(pub [u8; 32]);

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
    /// zk proof binding the above (membership + nullifier-derivation
    /// + spend-key knowledge + value balance). Stubbed in v0.1.
    pub proof: ShieldedProof,
}

/// In-memory note pool: append-only Merkle tree of commitments + a
/// nullifier set with O(log n) insert and double-spend detection.
///
/// Production storage would back the tree with a persistent KV; this
/// in-memory variant is the host-side prototype.
#[derive(Default, Clone, Debug)]
pub struct NotePool {
    /// All commitments in insertion order (defines tree leaves).
    pub commitments: Vec<Amount>,
    /// Spent-note tags. Each must be unique on insert.
    pub nullifiers: BTreeSet<[u8; 32]>,
}

impl NotePool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a fresh note commitment. Caller is responsible for
    /// having authorized the create (via the spend's zk proof in v0.2).
    pub fn insert_commitment(&mut self, commit: Amount) {
        self.commitments.push(commit);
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
    pub fn anchor(&self) -> [u8; 32] {
        let leaves: Vec<[u8; 32]> = self
            .commitments
            .iter()
            .map(|c| crate::merkle::leaf_hash(&c.0))
            .collect();
        crate::merkle::merkle_root(&leaves)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum NotePoolError {
    DoubleSpend,
    NoteNotInTree,
    InvalidProof,
    UnbalancedShieldedTransfer,
}

impl HasProofBackend for ShieldedTransfer {
    fn backend(&self) -> ProofBackend {
        ProofBackend::Signing
    }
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
#[cfg(feature = "helpers")]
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
    let amt = oracle.commit(note.value);
    let t = crate::types::Transfer::builder(journal)
        .debit(source, crate::types::Layer::Settled, amt)
        .credit(shielded_pool, crate::types::Layer::Settled, amt)
        .signed_with(&[(source, source_secret)]);
    let commitment = note.commitment().ok_or(NotePoolError::InvalidProof)?;
    let results = ledger.apply_batch_with_openings(&[t], oracle, timestamp);
    if results[0].status != crate::error::EventStatus::Created {
        return Err(NotePoolError::InvalidProof);
    }

    pool.insert_commitment(commitment);

    Ok(ShieldedTransfer {
        spent: alloc::vec::Vec::new(),
        created: alloc::vec![commitment],
        anchor: pool.anchor(),
        proof: ShieldedProof::default(),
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
    let nf = note.nullifier(spend_key);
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
        proof: ShieldedProof::default(),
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
        let n1 = note.nullifier(&spend);
        let n2 = note.nullifier(&spend);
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
        let n1 = make([1u8; 32]).nullifier(&spend);
        let n2 = make([2u8; 32]).nullifier(&spend);
        assert_ne!(n1, n2);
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
        pool.insert_commitment(note.commitment().unwrap());
        let nf = note.nullifier(&spend);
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
        pool.insert_commitment(note.commitment().unwrap());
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
        pool.insert_commitment(c);
        assert!(pool.contains_commitment(&c));
    }
}
