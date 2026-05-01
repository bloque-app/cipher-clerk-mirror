# Proofs and external runtimes

Cipher-clerk separates **what gets proved** from **what runtime
proves it**. Every privacy module ships a typed proof shape;
verifiers route the proof bytes through whichever backend the
deployment picked.

> The full pattern lives in
> [`docs/proofs.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/proofs.md).
> This chapter is the integrator-facing summary.

## The proof envelope

```rust,ignore
pub struct Proof {
    pub mode: Mode,        // Signature | External
    pub bytes: Vec<u8>,
}
```

Two modes, wire-stable u8 tag in front of the bytes:

- `Mode::Signature` — built-in baseline. The clerk signs the public
  inputs of a circuit; verification is a single signature check.
  Suitable for trusted-issuer flows.
- `Mode::External` — the `bytes` are produced by an external
  privacy-preserving runtime (Stwo, Risc0, SP1, anything). The
  cipher-clerk side defines the public inputs (`public_bytes`); the
  runtime produces the proof; the verifier feeds both into the
  runtime's verifier.

## Per-circuit shape

Every privacy module exposes the same trait-light shape:

```rust,ignore
mod proof {
    pub struct Public { /* public inputs */ }
    pub struct Secret { /* private witness */ }
    pub fn check(public: &Public, secret: &Secret) -> Result<(), ProofError>;
    pub fn public_bytes(public: &Public) -> Vec<u8>; // canonical, domain-separated
}
```

The five circuits:

| Module | What it proves |
|---|---|
| [`voucher::proof`] | `amount_commit ↔ Pedersen(amount, blinding)` + balance no-underflow |
| [`settlement::proof`] | `net_flow_commit == ±Pedersen(value, blinding)` per direction |
| [`notes::proof`] | nullifier derivation + commitment binding + per-asset balance + Merkle membership at `anchor` |
| [`disclosure::proof::*`] | Four claim shapes (balance-at-least, transfer-existed, transfer-amount-equals, aggregate-in-window) |
| [`kernel::proof`] | The state transition itself: `apply_batch_refine` takes `root_before` to `root_after` producing the claimed event-results digest |

## Wiring an external runtime

Pseudocode for the Stwo case (any other runtime is structurally the
same):

```rust,ignore
// Producer side (signer / proof maker):
let public = voucher::proof::Public { /* ... */ };
let secret = voucher::proof::Secret { /* ... */ };
voucher::proof::check(&public, &secret)?;       // sanity

let pi_bytes = voucher::proof::public_bytes(&public);
let stwo_proof = stwo_runtime::prove(
    voucher_circuit,
    pi_bytes,
    /* private witness derived from `secret` */,
)?;

let proof = Proof {
    mode: Mode::External,
    bytes: stwo_proof,
};

// Verifier side:
let pi_bytes = voucher::proof::public_bytes(&public);
match proof.mode {
    Mode::Signature => proof::signature::verify(&pi_bytes, &proof.bytes, &issuer_pk)?,
    Mode::External => stwo_runtime::verify(voucher_vk, &pi_bytes, &proof.bytes)?,
}
```

The `Mode::Signature` and `Mode::External` paths differ only in the
verify step — the `public_bytes` is identical. So a deployment can
ship signature-mode today and migrate to external-mode without
changing the wire format.

## Kernel-proof anchors everything

`kernel::proof` ties `root_before` and `root_after` to a batch of
transfers. Every per-circuit module also anchors against the same
`(root_before, root_after)` pair, so **one kernel proof per batch
discharges the state-root half of every other proof in that batch**.

Production deployments that produce zkVM proofs typically:

1. Run a batch of transfers through `apply_batch_refine` to get the
   `RefinedBatch` (with anchors).
2. Produce one `kernel::proof` proving the transition.
3. For each per-circuit proof in the batch (vouchers, disclosures,
   etc.), the verifier checks the per-circuit `public_bytes`
   AGAINST the same `(root_before, root_after)` from the kernel
   proof.

The kernel proof becomes the source of truth for state-root
authenticity; per-circuit proofs become local statements about
specific facts inside that state.

## Today: signing-mode baseline

Until external runtimes are wired up, the library ships with
`Mode::Signature` filled in. The CLI uses it; the test suite covers
it (`tests/proof_signature_flow.rs`); wire formats are pinned
(`tests/wire_format_determinism.rs`). Migrating to external mode is
a one-line substitution at the proof producer; verifiers dispatch
on the `Mode` tag at parse time, so receiver code already handles
both.
