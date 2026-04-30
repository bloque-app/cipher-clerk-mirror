# Proofs

cipher-clerk's privacy modules — `voucher`, `disclosure`, `settlement`,
`notes` — each emit a *proof* alongside their wire-format records. A
proof is evidence that the record was produced honestly. This doc
explains the shape so users can plug in any privacy-preserving runtime
(Stwo, Risc0, SP1, …) without touching the library.

## What a proof is

Each kind of proof has two halves:

- A **public** part — the bytes everyone sees (state roots,
  commitments, timestamps).
- A **secret** part — the bytes only the issuer knows (private
  balances, blindings, spend keys).

A **check** function is the rule book linking the two:

```rust
pub fn check(public: &Public, secret: &Secret);
```

It panics on any rule violation. Inside a privacy-preserving runtime,
a panic translates to "the proof won't verify". Outside, it's a fast
sanity check you can call directly in tests — same code, two contexts.

## Two ways to make a proof

| Mode | Trust model | When to use |
|---|---|---|
| `ProofMode::Signature` | Trust the clerk's signature | Tests, single-clerk demos, before wiring a runtime |
| `ProofMode::External` | Cryptographic — verifier checks the proof against public bytes | Production, multi-party deployments, audits |

Both modes produce the same envelope:

```rust
pub struct Proof {
    pub mode: ProofMode,
    pub bytes: Vec<u8>,
}
```

### Signature mode (built in, no extra deps)

```rust
use cipher_clerk::voucher::proof::{Public, Secret, check, public_bytes};
use cipher_clerk::proof::signature;

let (public, secret) = build_voucher_inputs();
check(&public, &secret);                            // sanity-check
let payload = public_bytes(&public);                // canonical bytes
let proof = signature::sign(&payload, &issuer_sk);  // clerk-signs
// later, verifier side:
signature::verify(&payload, &public.issuer, &proof)?;
```

The signature confirms the bytes came from the clerk. The clerk could
have signed bad bytes, but they didn't — that's the trust assumption.

### External mode (you bring the runtime)

The integration is ~25 lines of glue per circuit, no library changes:

```rust
use cipher_clerk::voucher::proof::{Public, Secret, check, public_bytes};
use cipher_clerk::proof::{Proof, ProofMode, ProofError};

// Producer: run `check` inside the runtime, capture the resulting bytes.
fn make_voucher_proof(public: &Public, secret: &Secret) -> Proof {
    let bytes = my_runtime.run_and_seal(
        || check(public, secret),
        public_bytes(public),
    );
    Proof { mode: ProofMode::External, bytes }
}

// Verifier: ask the runtime to check the bytes against the public part.
fn verify_voucher_proof(public: &Public, proof: &Proof) -> Result<(), ProofError> {
    if proof.mode != ProofMode::External {
        return Err(ProofError::WrongMode);
    }
    my_runtime
        .verify(&proof.bytes, &public_bytes(public))
        .map_err(|_| ProofError::BadSignature)
}
```

Replace `my_runtime` with whatever your runtime calls these operations.
The library doesn't depend on it; it doesn't even know it exists.

## Why this shape

- **No traits.** Each circuit has its own concrete `Public` and
  `Secret` structs. The function signatures are the only safety —
  you can't pass `voucher::proof::Public` to `disclosure::proof::check`
  by accident.
- **No generics.** `Proof` is a single concrete type; `ProofMode` is
  a runtime enum. Wire-stable, easy to log, easy to debug.
- **No zk-specific vocabulary in the API.** "Public" / "secret" /
  "check" / "mode" are plain English. A user who's never heard of
  SNARKs can read this.
- **Same `check` runs everywhere.** The body is just regular Rust.
  Hosts run it for sanity tests; runtimes run it inside the prover.

## Available circuits today

| Circuit | Module | Status |
|---|---|---|
| Kernel state-transition (root_before → root_after for a batch) | [`kernel::proof`](../src/kernel/proof.rs) | Shipped |
| Voucher (cross-clerk debit transition) | [`voucher::proof`](../src/voucher/proof.rs) | Public/Secret/check/public_bytes shipped |
| Settlement (per-peer net flow ↔ Pedersen commit + sign) | [`settlement::proof`](../src/settlement/proof.rs) | Shipped |
| Shielded spend (note-pool nullifier derivation + commitment binding + per-asset balance) | [`notes::proof`](../src/notes/proof.rs) | Shipped |
| Disclosure (four claim shapes: balance-at-least, transfer-existed, transfer-amount-equals, aggregate-in-window) | [`disclosure::proof`](../src/disclosure/proof.rs) | Shipped |

All five follow the same `Public` / `Secret` / `check` / `public_bytes`
shape. Disclosure has four sub-modules (one per claim shape); the
others are single-shape.

`kernel::proof` is the load-bearing one — it ties `root_before` and
`root_after` to the actual sequence of transfers that took the ledger
from one to the other. The per-circuit modules each anchor against
the same `(root_before, root_after)` pair, so a single kernel proof
discharges the state-root half of every voucher / disclosure /
settlement / shielded-spend proof in the same batch.

## Domain separation

Each circuit's `public_bytes` starts with a circuit-specific
domain tag (e.g. `b"cipher-clerk/voucher-proof/v1"`). A signature on
voucher bytes can't be replayed as a disclosure proof and vice versa.

## What this doesn't cover

- **Choosing a runtime.** That's a deployment decision; we list a
  handful of options at the top but don't recommend one.
- **State-root transitions.** A voucher's `(state_root_before,
  state_root_after)` pair is what a chain anchors against; the
  *consistency* of that transition with kernel apply is a separate
  circuit (planned alongside `apply_batch_refine`'s zk wrap).
- **Cross-currency netting.** `settlement::proof` segregates per
  currency. FX layers stay user-side.

See [`vos-integration.md`](vos-integration.md) for how proofs flow
through a VOS parent / sub-actor lifecycle.
