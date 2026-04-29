# zkVM integration plan

The target zkVM is the in-development **zkpvm** crate (Stwo STARK
prover + custom RISC-V/PVM dialect from the JAM/Polkadot family).
mini-clerk runs as a **VOS actor**: a Rust program compiled to a PVM
blob, executed via `TracingPvm`, and proven by `zkpvm::prove`.

This doc describes the integration shape, the expected cost picture
based on mini-clerk's native benchmarks, and the precompile request
to the zkpvm team.

## Integration shape

The mini-clerk kernel is already shaped for this:

- `no_std` + `alloc`-only — works inside the PVM as-is.
- Pure function of `(state, events, oracle, batch_seed_timestamp)`
  with no clock reads, no async, no allocator-clever patterns.
- All signing (`Keypair::generate`, `Transfer::signed_by`,
  `CreateAccount::signed`) is off-VM, behind the `signing` cargo
  feature. The PVM actor builds with `default-features = false` (just
  the kernel) — no `getrandom`, no `OsRng`.

The actor pattern:

```rust
// In a VOS actor (compiled to PVM blob):
//
//   actor::handler!(fn apply_batch_handler(input: &[u8]) -> &[u8] { ... })
//
// Inside the handler:
//   1. rkyv-deserialize input into the kernel's batch shape:
//        - state Merkle root
//        - signed Transfer events
//        - private inputs (amount openings, blindings, Merkle paths)
//   2. Construct a LedgerState impl backed by VOS storage capability.
//   3. Construct an Oracle impl reading from the private-input bytes.
//   4. Call mini_clerk::apply_batch(&mut state, &events, &mut oracle, seed_ts).
//   5. rkyv-serialize the EventResult vector and return it as the
//      handler's public output.
```

What lives where:

- **mini-clerk core (this crate)**: the kernel, types, crypto, and the
  `LedgerState` / `Oracle` traits. *Unchanged* by zkVM integration.
- **VOS actor crate (separate, in the kunekt workspace)**: the actor
  scaffolding, the `LedgerState` impl over VOS storage, the `Oracle`
  impl reading private-input bytes, and the handler entry points.
- **zkpvm**: traces the PVM execution and produces a Stwo STARK proof
  that "the actor's handler returned `output` given `input` plus
  `private_input`."

The VOS actor's *private input* is the witness oracle data the kernel
needs at runtime: per-amount openings (value + blinding), Merkle paths
into state, and any fresh blindings the kernel asks for. These never
appear in the public output, so the verifier learns only what the
event results say — not the underlying values or balances.

## Cost picture

Native benchmark numbers (from `cargo bench --features helpers`, dev
profile — release would be ~5× faster):

| Operation | Native time |
|---|---|
| `verify_signature` (Schnorr-on-Ristretto) | ~177 µs |
| `Amount::commit` (Pedersen, 2× scalar mul) | ~54 µs |
| Single 2-entry transfer apply_batch | ~480 µs |
| Linked chain of 10 events | ~12.7 ms |

Inside the PVM, RISC-V re-execution multiplies this by however many
cycles each native operation compiles to, and the Stwo prover
multiplies again by the per-cycle proving cost. **The dominant cost is
Ristretto scalar multiplication**: every Pedersen commit is 2 muls,
every Schnorr verify is 2 muls plus a hash, every rolling-balance
update is 1 add (cheap). A typical transfer is dominated by ~5 scalar
muls.

### Precompile ask

zkpvm already ships **a blake2b precompile** (`ECALL_BLAKE2B_COMPRESS =
100`), gated through the CPU's `Ecalli` opcode and consumed by the
`Blake2bChip` in the prover. That covers our hash needs (challenge
derivation, hash-to-curve) without paying RISC-V cycle cost for the
hash itself.

The biggest win for mini-clerk would be a **Ristretto255 scalar
multiplication precompile**:

- API surface: a single ECALL that takes a scalar and a compressed
  point, returns a compressed point. Variable-base. Plus a fixed-base
  variant (multiply-by-G) for the common case.
- Inputs: `(scalar: [u8; 32], point: [u8; 32])` — both 32-byte
  little-endian/canonical.
- Output: `[u8; 32]` compressed Ristretto.

That single precompile covers:
- Pedersen `Amount::commit` (basepoint mul + variable mul).
- Schnorr verify (fixed-base mul + variable-base mul).
- Schnorr signing (fixed-base mul × 2).
- Rolling balance updates (1 variable mul per delta).

Without it, a single transfer is ~10-20M cycles inside the PVM
(estimate; needs measurement). With it, drops by ~3 orders of
magnitude — same cost profile as native plus the prover's per-cycle
overhead.

### What's NOT a precompile concern

- **Hash domain separation**: blake2b precompile already covers it.
- **Signature scheme**: Schnorr-on-Ristretto reuses the scalar-mul
  precompile; no separate "verify_schnorr" precompile needed.
- **Range proofs**: not in our model — we use bit-decomposition via
  the oracle (private witness), so range checks are arithmetic
  comparisons in the kernel, not curve operations.
- **Pedersen H point**: we derive `H` via blake2b + hash-to-curve at
  start of execution. With the blake2b precompile + scalar mul
  precompile, the cost is bounded.

## Open questions

These are unanswered until we have a working PVM actor + measurements:

1. **Actual cycle count per transfer** without and with the Ristretto
   precompile. The bench numbers are native; PVM cycles are different
   units. Need a profile run inside zkpvm's `prove_profiled`.
2. **Trace length per transfer**. Stwo's per-row cost dominates proof
   time. A transfer that hits 50,000 PVM steps is ~50× more expensive
   to prove than one at 1,000.
3. **Memory footprint** for a typical batch. PVM has explicit page
   counts; mini-clerk's `Vec`-heavy paths (entries, signatures,
   distinct_accounts collection) need to fit.
4. **Batch size that's worth proving.** Per-transfer fixed cost +
   per-cycle scaling means large batches amortize better. There's
   probably an optimum batch size; needs measurement.

## Roadmap

This crate (mini-clerk) doesn't need to change for the integration.
Work happens in the kunekt workspace:

1. **Build a minimal mini-clerk actor**: handler that runs a
   1-event hard-coded batch. Compile to PVM, prove, verify. Establishes
   the integration plumbing works.
2. **Profile** with `prove_profiled`: get cycle count + proof time +
   proof size for the minimal case.
3. **Request the Ristretto precompile** from the zkpvm team based on
   measured cycle cost. Cite this doc.
4. **Re-profile** with the precompile to confirm the speedup matches
   the back-of-envelope estimate.
5. **Scale up**: 10-event chain, multi-account transfer, two-phase
   pending. Confirm linear scaling, no surprises.

## Constraints mini-clerk imposes on the actor

- The actor crate must use mini-clerk with `default-features = false`.
  No `signing`, no `helpers`, just the kernel + types + crypto +
  state traits.
- The actor's `LedgerState` impl must be deterministic across
  re-execution (same reads → same returned bytes). Storage backed by
  PVM persistent memory satisfies this naturally.
- The actor's `Oracle` impl must answer queries deterministically from
  the private input. Same private-input bytes → same revealed values.
- Signed Transfer bytes (rkyv-archived) must arrive intact in the
  public input. If anything strips bytes between off-chain signing and
  on-chain verification, the signature check in the kernel fails.

## What this crate *can* offer to make integration easier

- **rkyv-archived value types** (Account, Transfer, Entry, etc.) are
  already `Archive + Serialize + Deserialize`. The actor reads/writes
  bytes directly.
- **`signing_payload()` on Transfer / Account** computes the bytes
  signers must cover. The actor never needs to re-derive this; it just
  passes signed bytes through.
- **`MemLedger` / `MemOracle` from `mini_clerk::helpers`** are *not*
  for in-PVM use (they require std + getrandom for some helpers); they
  exist for tests and host-side tooling. The actor must implement its
  own LedgerState / Oracle backed by PVM storage and private inputs.
