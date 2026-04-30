//! End-to-end signature-mode proof flow.
//!
//! For each per-circuit module, this exercises the full lifecycle a
//! user-side prover/verifier would run:
//!
//! 1. Build the per-circuit `Public` and `Secret` structs.
//! 2. Run `check(public, secret)` as a sanity test (panics on bad
//!    inputs; success here is the same property a privacy-preserving
//!    runtime would prove).
//! 3. Compute canonical `public_bytes(public)`.
//! 4. `proof::signature::sign(&public_bytes, &issuer_sk)` produces a
//!    `Proof { Mode::Signature, sig_64 }` envelope.
//! 5. Roundtrip the envelope's `bytes` through a buffer ("wire").
//! 6. `proof::signature::verify(&public_bytes, &issuer_pk, &proof)`
//!    on the receiver side.
//!
//! Negative-path tests show the verifier rejecting tampered envelopes
//! and wrong-mode envelopes.

#![cfg(all(
    feature = "signing",
    feature = "voucher",
    feature = "settlement",
    feature = "notes",
    feature = "disclosure"
))]

use cipher_clerk::crypto::{Amount, Blinding, Keypair};
use cipher_clerk::ids::{AccountId, TransferId};
use cipher_clerk::proof::{signature, Mode, Proof, ProofError};
use cipher_clerk::types::Layer;

#[test]
fn voucher_proof_signature_round_trip() {
    use cipher_clerk::voucher::proof as vp;

    let issuer = Keypair::generate();
    let amount: u64 = 250;
    let blinding = Blinding::random(&mut rand_core::OsRng);
    let amount_commit = Amount::commit(amount, &blinding);

    let public = vp::Public {
        issuer: issuer.public,
        amount_commit,
        state_root_before: [11u8; 32],
        state_root_after: [22u8; 32],
    };
    let secret = vp::Secret {
        amount,
        amount_blinding: blinding,
        sender_balance_before: 1_000,
    };

    // 1+2: sanity check the rules.
    vp::check(&public, &secret);

    // 3: canonical public bytes.
    let public_bytes = vp::public_bytes(&public);

    // 4: sign.
    let proof = signature::sign(&public_bytes, &issuer.secret);
    assert_eq!(proof.mode, Mode::Signature);
    assert_eq!(proof.bytes.len(), 64);

    // 5: round-trip through a wire buffer (ProofMode tag + bytes).
    let mut wire = alloc_with_mode_tag(&proof);
    let parsed = parse_with_mode_tag(&wire).expect("round-trip");
    assert_eq!(parsed, proof);
    // Tamper one bit at the end of the signature: verify must reject.
    *wire.last_mut().unwrap() ^= 1;
    let tampered = parse_with_mode_tag(&wire).unwrap();
    assert_eq!(
        signature::verify(&public_bytes, &issuer.public, &tampered),
        Err(ProofError::BadSignature)
    );

    // 6: verify the original.
    signature::verify(&public_bytes, &issuer.public, &proof).expect("honest proof verifies");
}

#[test]
fn settlement_proof_signature_round_trip() {
    use cipher_clerk::settlement::proof as sp;

    let claimant = Keypair::generate();
    let peer = Keypair::generate();
    let value: u64 = 500;
    let blinding = Blinding::random(&mut rand_core::OsRng);
    let pos = Amount::commit(value, &blinding);
    let net_flow_commit =
        Amount::from_point(&(-pos.to_point().unwrap())); // peer owes claimant

    let public = sp::Public {
        claimant: claimant.public,
        peer: peer.public,
        currency: 840,
        window_start: 1_000,
        window_end: 2_000,
        net_flow_commit,
    };
    let secret = sp::Secret {
        net_flow_value: value,
        claimant_owes: false,
        net_flow_blinding: blinding,
    };

    sp::check(&public, &secret);
    let public_bytes = sp::public_bytes(&public);
    let proof = signature::sign(&public_bytes, &claimant.secret);
    signature::verify(&public_bytes, &claimant.public, &proof).expect("honest proof verifies");

    // Verifier rejects when given a different claimant.
    let other = Keypair::generate();
    assert_eq!(
        signature::verify(&public_bytes, &other.public, &proof),
        Err(ProofError::BadSignature)
    );
}

#[test]
fn notes_proof_signature_round_trip() {
    use cipher_clerk::merkle::{leaf_hash, prove_inclusion};
    use cipher_clerk::notes::proof as np;
    use cipher_clerk::notes::{Note, NotePool};
    use cipher_clerk::viewing_keys::SpendKey;
    use rand_core::RngCore;

    fn note(asset_tag: u32, value: u64) -> Note {
        // The note's `owner` field is just hashed into the commitment;
        // it doesn't need to be the spend key's derived pubkey for the
        // math. Use a fresh AuthKey to keep this test self-contained.
        let owner_kp = Keypair::generate();
        let mut rho = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut rho);
        Note {
            asset_tag,
            value,
            owner: owner_kp.public,
            blinding: Blinding::random(&mut rand_core::OsRng),
            rho,
        }
    }

    // Spend one input note worth 200; create one output note worth 200.
    let sk = SpendKey::generate();
    let input = note(7, 200);
    let output = note(7, 200);

    let in_commit = input.commitment().unwrap();
    let mut pool = NotePool::new();
    pool.insert_commitment(in_commit);
    let leaves: Vec<[u8; 32]> = pool.commitments.iter().map(|c| leaf_hash(&c.0)).collect();
    let witness = prove_inclusion(&leaves, 0).unwrap();

    let public = np::Public {
        spent_nullifiers: vec![input.nullifier(&sk)],
        created_commitments: vec![output.commitment().unwrap()],
        anchor: pool.anchor(),
    };
    let secret = np::Secret {
        spent_inputs: vec![np::SpentInput {
            note: input,
            spend_key: sk,
            anchor_witness: witness,
        }],
        created_outputs: vec![np::CreatedOutput { note: output }],
    };

    np::check(&public, &secret);
    let public_bytes = np::public_bytes(&public);

    // The shielded-spend proof is signed by the issuing clerk in the
    // signing-mode baseline.
    let issuer = Keypair::generate();
    let proof = signature::sign(&public_bytes, &issuer.secret);
    signature::verify(&public_bytes, &issuer.public, &proof).expect("honest proof verifies");
}

#[test]
fn disclosure_balance_at_least_round_trip() {
    use cipher_clerk::disclosure::proof as dp;

    let clerk = Keypair::generate();
    let public = dp::balance_at_least::Public {
        account: AccountId([4u8; 16]),
        layer: Layer::Settled,
        threshold: 100,
        state_root: [9u8; 32],
    };
    let secret = dp::balance_at_least::Secret {
        actual_balance: 250,
    };
    dp::balance_at_least::check(&public, &secret);
    let public_bytes = dp::balance_at_least::public_bytes(&public);
    let proof = signature::sign(&public_bytes, &clerk.secret);
    signature::verify(&public_bytes, &clerk.public, &proof).expect("honest proof verifies");
}

#[test]
fn disclosure_transfer_amount_equals_round_trip() {
    use cipher_clerk::disclosure::proof as dp;

    let clerk = Keypair::generate();
    let value: u64 = 1234;
    let blinding = Blinding::random(&mut rand_core::OsRng);
    let amount_commit = Amount::commit(value, &blinding);

    let public = dp::transfer_amount_equals::Public {
        transfer_id: TransferId([5u8; 16]),
        value,
        amount_commit,
        state_root: [9u8; 32],
    };
    let secret = dp::transfer_amount_equals::Secret { blinding };
    dp::transfer_amount_equals::check(&public, &secret);
    let public_bytes = dp::transfer_amount_equals::public_bytes(&public);
    let proof = signature::sign(&public_bytes, &clerk.secret);
    signature::verify(&public_bytes, &clerk.public, &proof).expect("honest proof verifies");
}

#[test]
fn signature_verifier_rejects_external_mode_envelope() {
    // Build a syntactically-valid signature, swap `mode` to External,
    // verify rejects with WrongMode.
    use cipher_clerk::voucher::proof as vp;
    let issuer = Keypair::generate();
    let blinding = Blinding::random(&mut rand_core::OsRng);
    let public = vp::Public {
        issuer: issuer.public,
        amount_commit: Amount::commit(50, &blinding),
        state_root_before: [0u8; 32],
        state_root_after: [0u8; 32],
    };
    let public_bytes = vp::public_bytes(&public);
    let mut p = signature::sign(&public_bytes, &issuer.secret);
    p.mode = Mode::External;
    assert_eq!(
        signature::verify(&public_bytes, &issuer.public, &p),
        Err(ProofError::WrongMode)
    );
}

// ----- helpers: a tiny wire format the e2e test uses to round-trip the
// Proof envelope through bytes. cipher-clerk doesn't ship a canonical
// Proof wire format because the choice of where to put it (inside a
// Voucher's `proof` field, alongside a Disclosure file, in a separate
// envelope) is the user's. The format below is just `[mode_tag_u8 ||
// bytes]`, the simplest thing that round-trips.

fn alloc_with_mode_tag(p: &Proof) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + p.bytes.len());
    out.push(p.mode.tag());
    out.extend_from_slice(&p.bytes);
    out
}

fn parse_with_mode_tag(buf: &[u8]) -> Option<Proof> {
    let (tag, rest) = buf.split_first()?;
    let mode = Mode::from_tag(*tag)?;
    Some(Proof {
        mode,
        bytes: rest.to_vec(),
    })
}
