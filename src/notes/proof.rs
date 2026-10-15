//! Shielded-spend integrity rules — what's true if a
//! [`super::ShieldedTransfer`] was honestly produced.
//!
//! [`check`] states the rules over a `Public` part everyone sees and a
//! `Secret` part only the spender holds, and panics when they fail;
//! [`public_bytes`] is the canonical encoding of the public part.
//!
//! ## Public — what the chain sees
//!
//! - `spent_nullifiers` — tags marking notes consumed by this transfer.
//! - `created_commitments` — commitments of newly-minted notes.
//! - `anchor` — the note-pool Merkle root the membership proofs reference.
//!
//! ## Secret — what only the spender knows
//!
//! - `spent_inputs` — for each entry in `spent_nullifiers`, the full
//!   note + the spend key used to derive the nullifier.
//! - `created_outputs` — for each entry in `created_commitments`, the
//!   full note that was committed.
//!
//! ## Check
//!
//! [`check`] enforces five rules a real shielded-spend circuit needs:
//!
//! 1. **Owner binding**: each spent input's `spend_key.public()` is
//!    the note's `owner`, so knowing a note's plaintext (as its sender
//!    or an auditor does) is not enough to spend it.
//! 2. **Nullifier derivation**: each spent input's
//!    `note.nullifier(spend_key) == spent_nullifiers[i]`.
//! 3. **Commitment binding**: each created output's
//!    `note.commitment() == created_commitments[i]`.
//! 4. **Distinct output `rho`**: no two created outputs share a `rho`,
//!    so a transaction cannot mint two copies of one note that share a
//!    nullifier (Faerie Gold).
//! 5. **Per-asset value balance**: `Σ input values == Σ output values`
//!    for every `asset_tag`.
//!
//! What `check` does *not* enforce:
//!
//! - **Spend-key knowledge** beyond (1) and (2): the secret carries
//!   the cleartext key and `check` runs the derivations. One key signs,
//!   derives nullifiers and seeds the viewing keys, so proving cannot
//!   be delegated without spend authority.
//! - **Outputs already in the pool**: `check` does not see the pool,
//!   so an output identical to a note an earlier transaction minted is
//!   refused only when [`super::NotePool::insert_commitment`] inserts
//!   it.
//!
//! ## Anchor membership
//!
//! Each spent input carries a [`MerkleInclusionProof`] witnessing that
//! the note's commitment is in the [`super::NotePool`]'s tree at
//! `anchor`. `check` verifies the proof against
//! `leaf_hash(commit.0)` and rejects on mismatch.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::crypto::Amount;
use crate::merkle::{MerkleInclusionProof, leaf_hash};
use crate::viewing_keys::SpendKey;

use super::{Note, Nullifier};

/// Domain-separation tag for shielded-spend public-input bytes.
pub const NOTES_PROOF_DOMAIN: &[u8] = b"cipher-clerk/shielded-spend-proof/v1";

/// What the chain sees about a shielded transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Public {
    pub spent_nullifiers: Vec<Nullifier>,
    pub created_commitments: Vec<Amount>,
    pub anchor: [u8; 32],
}

/// What only the spender knows. Intentionally does not derive `Debug`
/// — `spend_key` is sensitive and shouldn't end up in logs.
#[derive(Clone)]
pub struct Secret {
    pub spent_inputs: Vec<SpentInput>,
    pub created_outputs: Vec<CreatedOutput>,
}

/// One spent note + the key used to spend it + the Merkle witness
/// proving the note's commitment is in the pool at `public.anchor`.
/// No `Debug` — see [`Secret`].
#[derive(Clone)]
pub struct SpentInput {
    pub note: Note,
    pub spend_key: SpendKey,
    pub anchor_witness: MerkleInclusionProof,
}

/// One newly-minted note.
#[derive(Clone, Debug)]
pub struct CreatedOutput {
    pub note: Note,
}

/// Run the shielded-spend integrity rules. Panics on violation.
pub fn check(public: &Public, secret: &Secret) {
    assert_eq!(
        secret.spent_inputs.len(),
        public.spent_nullifiers.len(),
        "spent_inputs count must match spent_nullifiers"
    );
    assert_eq!(
        secret.created_outputs.len(),
        public.created_commitments.len(),
        "created_outputs count must match created_commitments"
    );

    for (i, input) in secret.spent_inputs.iter().enumerate() {
        assert!(
            input.spend_key.public() == input.note.owner,
            "spend key does not own spent_inputs[{}]",
            i
        );
        let commit = input
            .note
            .commitment()
            .expect("spent note has canonical blinding");
        let derived = Nullifier::derive(&input.spend_key, &commit);
        assert_eq!(
            derived, public.spent_nullifiers[i],
            "nullifier mismatch at index {}",
            i
        );
        let leaf = leaf_hash(&commit.0);
        assert!(
            input.anchor_witness.verify(&leaf, &public.anchor),
            "spent_inputs[{}] not a member of public.anchor",
            i
        );
    }

    for (i, output) in secret.created_outputs.iter().enumerate() {
        assert!(
            secret.created_outputs[..i]
                .iter()
                .all(|earlier| earlier.note.rho != output.note.rho),
            "created_outputs[{}] repeats an earlier output's rho",
            i
        );
        let derived = output
            .note
            .commitment()
            .expect("created note has canonical blinding");
        assert_eq!(
            derived.0, public.created_commitments[i].0,
            "commitment mismatch at index {}",
            i
        );
    }

    let mut balance: BTreeMap<u32, i128> = BTreeMap::new();
    for input in &secret.spent_inputs {
        *balance.entry(input.note.asset_tag).or_insert(0) -= input.note.value as i128;
    }
    for output in &secret.created_outputs {
        *balance.entry(output.note.asset_tag).or_insert(0) += output.note.value as i128;
    }
    for (tag, net) in &balance {
        assert_eq!(*net, 0, "asset {} not balanced (net {})", tag, net);
    }
}

/// Canonical public-input bytes the verifier checks the proof against.
/// Wire shape: domain || spent_count || nullifiers || created_count ||
/// commitments || anchor. Counts are length-prefixed `u32` so an
/// attacker-supplied payload can't be ambiguously parsed.
pub fn public_bytes(public: &Public) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        NOTES_PROOF_DOMAIN.len()
            + 4
            + public.spent_nullifiers.len() * 32
            + 4
            + public.created_commitments.len() * 32
            + 32,
    );
    out.extend_from_slice(NOTES_PROOF_DOMAIN);
    out.extend_from_slice(&(public.spent_nullifiers.len() as u32).to_le_bytes());
    for nf in &public.spent_nullifiers {
        out.extend_from_slice(&nf.0);
    }
    out.extend_from_slice(&(public.created_commitments.len() as u32).to_le_bytes());
    for c in &public.created_commitments {
        out.extend_from_slice(&c.0);
    }
    out.extend_from_slice(&public.anchor);
    out
}

#[cfg(test)]
#[cfg(feature = "signing")]
mod tests {
    use super::*;
    use crate::crypto::Blinding;

    fn note(asset_tag: u32, value: u64, sk: &SpendKey) -> Note {
        // Derive owner pubkey from the spend key.
        let owner_pt = &sk.scalar * curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
        let owner = crate::crypto::AuthKey(owner_pt.compress().to_bytes());
        Note {
            asset_tag,
            value,
            owner,
            blinding: Blinding::random(&mut rand_core::OsRng),
            rho: rand_32(),
        }
    }

    fn rand_32() -> [u8; 32] {
        use rand_core::RngCore;
        let mut b = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut b);
        b
    }

    fn balanced_sample() -> (Public, Secret) {
        // Spend two notes worth (60, 40) of asset 1; create one note
        // worth 100 of asset 1. Both inputs are inserted into a
        // NotePool so we can produce real anchor witnesses.
        let sk1 = SpendKey::generate(&mut rand_core::OsRng);
        let sk2 = SpendKey::generate(&mut rand_core::OsRng);
        let in1 = note(1, 60, &sk1);
        let in2 = note(1, 40, &sk2);
        let out1 = note(1, 100, &sk1);

        let in1_commit = in1.commitment().unwrap();
        let in2_commit = in2.commitment().unwrap();
        let mut pool = crate::notes::NotePool::new();
        pool.insert_commitment(in1_commit).unwrap();
        pool.insert_commitment(in2_commit).unwrap();

        let leaves: alloc::vec::Vec<[u8; 32]> = pool
            .commitments
            .iter()
            .map(|c| crate::merkle::leaf_hash(&c.0))
            .collect();
        let w1 = crate::merkle::prove_inclusion(&leaves, 0).unwrap();
        let w2 = crate::merkle::prove_inclusion(&leaves, 1).unwrap();
        let anchor = pool.anchor();

        let nf1 = in1.nullifier(&sk1).unwrap();
        let nf2 = in2.nullifier(&sk2).unwrap();
        let c1 = out1.commitment().unwrap();

        (
            Public {
                spent_nullifiers: alloc::vec![nf1, nf2],
                created_commitments: alloc::vec![c1],
                anchor,
            },
            Secret {
                spent_inputs: alloc::vec![
                    SpentInput {
                        note: in1,
                        spend_key: sk1,
                        anchor_witness: w1,
                    },
                    SpentInput {
                        note: in2,
                        spend_key: sk2,
                        anchor_witness: w2,
                    }
                ],
                created_outputs: alloc::vec![CreatedOutput { note: out1 }],
            },
        )
    }

    #[test]
    #[should_panic(expected = "not a member of public.anchor")]
    fn check_panics_on_missing_anchor_membership() {
        let (mut p, s) = balanced_sample();
        // Mutate anchor — witnesses no longer recompute to it.
        p.anchor[0] ^= 1;
        check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "not a member of public.anchor")]
    fn check_panics_on_tampered_witness() {
        let (p, mut s) = balanced_sample();
        // Tamper with the first witness's first sibling.
        s.spent_inputs[0].anchor_witness.siblings[0][0] ^= 1;
        check(&p, &s);
    }

    #[test]
    fn check_passes_on_balanced_inputs() {
        let (p, s) = balanced_sample();
        check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "asset 1 not balanced")]
    fn check_panics_on_value_imbalance() {
        let (mut p, mut s) = balanced_sample();
        // Bump the output to 101 (was 100); rebuild commitment so the
        // commitment-binding rule still passes — the failure must be
        // the value-balance rule.
        let sk_out = s.spent_inputs[0].spend_key.clone();
        let bad = note(1, 101, &sk_out);
        let bad_commit = bad.commitment().unwrap();
        s.created_outputs = alloc::vec![CreatedOutput { note: bad }];
        p.created_commitments = alloc::vec![bad_commit];
        check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "spend key does not own spent_inputs[0]")]
    fn check_panics_when_a_non_owner_spends() {
        // The sender of a note knows its plaintext. Spending it with the
        // sender's own key yields a fresh nullifier that would pass the
        // derivation rule; the owner rule refuses it.
        let (mut p, mut s) = balanced_sample();
        let sender = SpendKey::generate(&mut rand_core::OsRng);
        p.spent_nullifiers[0] = s.spent_inputs[0].note.nullifier(&sender).unwrap();
        s.spent_inputs[0].spend_key = sender;
        check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "created_outputs[1] repeats an earlier output's rho")]
    fn check_refuses_faerie_gold_within_a_transaction() {
        // Two outputs to one owner under one `rho`: the recipient would
        // count both, yet with a rho-keyed nullifier only one could be
        // spent.
        let (mut p, mut s) = balanced_sample();
        let owner = s.spent_inputs[0].spend_key.clone();
        let first = note(1, 50, &owner);
        let mut second = note(1, 50, &owner);
        second.rho = first.rho;
        p.created_commitments =
            alloc::vec![first.commitment().unwrap(), second.commitment().unwrap()];
        s.created_outputs = alloc::vec![
            CreatedOutput { note: first },
            CreatedOutput { note: second },
        ];
        check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "nullifier mismatch")]
    fn check_panics_on_nullifier_swap() {
        let (mut p, s) = balanced_sample();
        // Swap the two nullifiers — derivation no longer matches.
        p.spent_nullifiers.swap(0, 1);
        check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "commitment mismatch")]
    fn check_panics_on_commitment_substitution() {
        let (mut p, s) = balanced_sample();
        // Replace the published commitment with garbage.
        p.created_commitments[0] = Amount([0xab; 32]);
        check(&p, &s);
    }

    #[test]
    #[should_panic(expected = "spent_inputs count must match")]
    fn check_panics_on_count_mismatch() {
        let (mut p, s) = balanced_sample();
        p.spent_nullifiers.pop();
        check(&p, &s);
    }

    #[test]
    fn check_handles_multiple_assets() {
        // Two assets, each balanced independently. Both inputs go into
        // a shared NotePool so we have a real anchor.
        let sk1 = SpendKey::generate(&mut rand_core::OsRng);
        let sk2 = SpendKey::generate(&mut rand_core::OsRng);
        let in_usd = note(1, 50, &sk1);
        let in_eur = note(2, 80, &sk2);
        let out_usd = note(1, 50, &sk1);
        let out_eur = note(2, 80, &sk2);

        let in_usd_commit = in_usd.commitment().unwrap();
        let in_eur_commit = in_eur.commitment().unwrap();
        let mut pool = crate::notes::NotePool::new();
        pool.insert_commitment(in_usd_commit).unwrap();
        pool.insert_commitment(in_eur_commit).unwrap();
        let leaves: alloc::vec::Vec<[u8; 32]> = pool
            .commitments
            .iter()
            .map(|c| crate::merkle::leaf_hash(&c.0))
            .collect();
        let w_usd = crate::merkle::prove_inclusion(&leaves, 0).unwrap();
        let w_eur = crate::merkle::prove_inclusion(&leaves, 1).unwrap();

        let public = Public {
            spent_nullifiers: alloc::vec![
                in_usd.nullifier(&sk1).unwrap(),
                in_eur.nullifier(&sk2).unwrap(),
            ],
            created_commitments: alloc::vec![
                out_usd.commitment().unwrap(),
                out_eur.commitment().unwrap(),
            ],
            anchor: pool.anchor(),
        };
        let secret = Secret {
            spent_inputs: alloc::vec![
                SpentInput {
                    note: in_usd,
                    spend_key: sk1.clone(),
                    anchor_witness: w_usd,
                },
                SpentInput {
                    note: in_eur,
                    spend_key: sk2.clone(),
                    anchor_witness: w_eur,
                },
            ],
            created_outputs: alloc::vec![
                CreatedOutput { note: out_usd },
                CreatedOutput { note: out_eur },
            ],
        };
        check(&public, &secret);
    }

    #[test]
    fn public_bytes_starts_with_domain_and_includes_anchor() {
        let (p, _) = balanced_sample();
        let b = public_bytes(&p);
        assert!(b.starts_with(NOTES_PROOF_DOMAIN));
        assert_eq!(b[b.len() - 32..], p.anchor);
    }

    #[test]
    fn public_bytes_changes_when_anchor_changes() {
        let (p, _) = balanced_sample();
        let baseline = public_bytes(&p);
        let mut p2 = p.clone();
        p2.anchor = [9u8; 32];
        assert_ne!(baseline, public_bytes(&p2));
    }
}
