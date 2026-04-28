# mini-clerk

A `no_std` Rust core library for a **private double-entry financial ledger**.

You give it transfers, it gives you balanced state transitions. Amounts are
hidden, balances stay non-negative, transfers are signature-authorized,
and every accept/reject decision is deterministic and reproducible — the
same code can run on a normal CPU, inside a virtualized execution
environment (a riscv-ish VM), or as a guest program inside a zkVM that
re-executes it to produce a proof.

## Why you might want this

| You want… | Why this fits |
|---|---|
| **Confidential balances**, but still real double-entry accounting (debits = credits, no money created or destroyed) | Amounts are hidden inside `Amount` values; the kernel checks balance using homomorphic group equations, never plaintext |
| **Auditable history** with cryptographic guarantees, not just a database log | Append-only: voids are mirror entries, never edits. Every accepted transfer is signature-authorized. State transitions are deterministic and reproducible |
| **A ledger that runs in unusual places** — embedded VMs, blockchain execution environments, zkVMs | `no_std` + `alloc`-only, no clock, no async, no allocator-clever tricks, all data structures are fixed-width and rkyv-archivable |
| **Strong invariants without a database** | The library is storage-agnostic: you provide a `LedgerState` impl (in-memory map, Merkle witness, persistent KV — whatever you want), the kernel stays pure |
| **Optional zk-proof generation** without committing to a specific zkVM | The kernel is a pure function of `(state, events, oracle, time_seed)`. Drop it into RISC Zero, SP1, Stwo, Nexus, etc., to prove correct execution. Or never prove anything at all — works the same |

## What's in the box

- **Account** + **Transfer** + **Entry** value types, rkyv-archived for
  stable wire/Merkle bytes.
- **Three balance layers** per account (settled, pending, encumbrance) —
  enough to express card-style holds, escrow, normal posted balances —
  without bringing in a full state machine.
- **Per-`(ledger, layer)` zero-sum** invariant: a transfer can touch
  multiple currencies and layers; each group balances independently.
- **Linked chains**: contiguous events execute atomically. Any failure
  rolls back the whole chain.
- **Voiding via mirror entries** with double-void protection.
- **Idempotency** via per-transfer `external_id`.
- **`BALANCE_MUST_NOT_BE_NEGATIVE`** flag enforces non-negativity through a
  range check on the post-update net balance commitment.
- **`CLOSING_DEBIT` / `CLOSING_CREDIT`** for atomically closing an account
  at the end of its last transfer.
- **`IMPORTED`** for backfill / replay-from-history with caller-supplied
  timestamps.
- **Closed error taxonomy** with a `transient()` classifier so callers
  can distinguish "retry-safe" from "permanent failure".

## What it does not do

- Persistence — you bring storage.
- Networking — you bring it.
- Account or journal *creation* — currently a host-side concern; on the
  roadmap as a kernel-proven event.
- Generate zk-proofs itself — the kernel is shaped so a host zkVM can,
  but the prover hookup lives outside this crate.
- High-level "templates" for composite operations — those compose at the
  layer above (e.g. as separate actors that emit primitive transfers).

## Crypto, briefly

All crypto is internal to the library. You don't need to understand it
to use it, but if you want to: amounts are Pedersen commitments over
Ristretto255, blindings are scalars on the same curve, signatures are
Schnorr-on-Ristretto with a blake2b challenge. The kernel verifies
balanced state transitions using the homomorphic property of Pedersen
commitments. Range and non-negativity are enforced by re-deriving an
amount's plaintext through an `Oracle` and checking it commits back to
the same point — no separate range-proof scheme required.

## Status

Pre-1.0. Core kernel, primitives, and 21 tests (including
shadow-mode property tests that lockstep a plaintext reference
implementation against the real kernel) are in place. Account/journal
genesis, viewing keys, and a packaged zkVM guest are next.

## Quick start

See [`examples/quickstart.rs`](examples/quickstart.rs) for a runnable
example that opens two accounts, posts a balanced transfer, and verifies
the resulting state.
