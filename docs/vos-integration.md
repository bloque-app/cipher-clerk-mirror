# VOS integration

cipher-clerk is designed to slot into a VOS-style actor topology: a
parent PVM agent that holds persistent state and spawns one stateless
sub-actor per *concern* — typically one per currency / sub-ledger,
plus orchestration actors (Bridge, Disclosure, Settlement). This doc
captures the requirements and the matching cipher-clerk surface.

For the underlying kernel architecture see
[`zkvm-integration.md`](zkvm-integration.md) and
[`privacy-flows.md`](privacy-flows.md).

## Topology — unified ledger + sibling task actors

The recommended default: **one ledger sub-actor holding all
currencies for the clerk**, plus stateless sibling sub-actors for
adjacent concerns (disclosure proofs, voucher bridge, settlement
aggregation, optional L2 notes pool).

```
                  ┌──────────────────────────────┐
                  │  Parent agent (PVM)          │
                  │   - persistent storage        │
                  │   - JAM block ts              │
                  │   - settlement window timer   │
                  └────────────┬─────────────────┘
                               │
        ┌──────────┬───────────┼───────────┬──────────┬──────────┐
        │          │           │           │          │          │
   ┌────▼──────┐ ┌─▼────────┐ ┌▼────────┐ ┌▼───────┐ ┌▼────────┐
   │ Ledger    │ │Disclosure│ │ Bridge  │ │Settle  │ │ Notes   │
   │ subactor  │ │ subactor │ │subactor │ │subactor│ │subactor │
   │  (the     │ │ (proofs  │ │(voucher │ │(per-   │ │(L2 pool │
   │  only     │ │  per     │ │  in/out,│ │ window │ │ ops;    │
   │  stateful │ │  query)  │ │  cross- │ │ aggreg-│ │ optional)│
   │  one — all│ │          │ │  clerk  │ │ ation) │ │         │
   │  currs    │ │          │ │  flow)  │ │        │ │         │
   │  + accts) │ │          │ │         │ │        │ │         │
   └───────────┘ └──────────┘ └─────────┘ └────────┘ └─────────┘
```

- **Parent** is the only actor that mutates persistent state. All
  state changes go through the accumulate phase.
- **Ledger subactor** is the canonical state machine. Receives a
  read-only snapshot in refine, returns a delta + proof.
- **Sibling subactors** are stateless workers — they read from the
  parent's snapshot, compute, return results. Each has a different
  concurrency profile (disclosure is on-demand, settlement runs on
  a window timer, bridge handles inbound voucher streams).

### Why unified, not per-currency

The kernel's per-`(ledger, layer)` zero-sum invariant is a *kernel
guarantee* in cipher-clerk: a single 4/5-entry exchange transfer
balances per-currency natively. Splitting per currency moves that
into a parent-level inter-actor 2PC protocol — strictly weaker, and
compounding complexity on top of refine/accumulate's own atomicity
model. Settlement is also per-peer (not per-currency), so cross-
currency aggregation in a split topology requires the parent to pull
from N per-currency subactors and stitch. The unified ledger
naturally scopes one clerk identity, one registrar, one state-root.

### When to split per-currency

Three legitimate reasons:

1. **Jurisdictional isolation.** A US-licensed entity holding USD
   and an EU-licensed entity holding EUR are *separate clerks* —
   not separate subactors of the same clerk. Cross-jurisdiction is
   cross-clerk (vouchers), not cross-sub-actor.
2. **Scale.** When one ledger's snapshot is too large to refine in
   one PVM frame. cipher-clerk's SMT root + per-call empty-chain
   memoization keeps `root()` sub-millisecond at demo scale; the
   threshold is millions of accounts before this binds.
3. **Per-currency finality.** If currencies have different
   confirmation rules (e.g., chain-confirmed vs. clerk-only), the
   slow-finality currency shouldn't block the fast one. Niche.

For typical deployments — consumer banking, multi-asset wallets,
FX — **stick with one unified ledger subactor**.

## Lifecycle of one batch

1. **Parent** receives a request (`pay alice → bob 100 USD`).
2. **Parent** identifies the affected sub-ledgers (USD only here).
3. **Parent** prepares a `RefineRequest` per sub-actor:
   - read-only snapshot of that sub-actor's ledger state
   - the witness-stream (oracle data) for any commitments touched
   - the batch of transfers
   - `batch_seed_timestamp` (e.g. JAM block ts)
4. **Sub-actor** runs `apply_batch(snapshot, batch, oracle, ts)`,
   produces `Vec<EventResult>` and a state-delta.
5. **Sub-actor** generates a zk proof binding `(root_before,
   root_after, batch)` to the deterministic execution trace.
6. **Sub-actor** returns `RefineResponse { results, delta, proof,
   root_before, root_after }`. Exits.
7. **Parent** verifies the proof, then in **accumulate**:
   - re-runs `apply_batch` against persistent state (deterministic
     replay; same inputs → same outputs)
   - confirms post-state root matches sub-actor's `root_after`
   - persists the records
8. For multi-currency batches (e.g. exchange): parent runs steps
   3-6 in parallel per currency, then commits all sub-deltas
   atomically in step 7. If any sub-actor fails, the parent rolls
   back the whole group.

## What VOS must guarantee

| Requirement | Why | cipher-clerk dependency |
|---|---|---|
| Sub-actor receives a read-only snapshot of just its sub-ledger | Stateless refine; per-currency segregation | `LedgerStateRead` trait (split from `LedgerState`) |
| `batch_seed_timestamp` is deterministic and equal in refine + accumulate | Per-event timestamps must match across phases | Pass JAM block ts; cipher-clerk derives the rest |
| Witness-stream is captured in refine and replayed in accumulate | Same Pedersen openings on both sides | `Oracle` impl that records calls in refine, replays in accumulate |
| Sub-actor cannot mutate shared parent state | No leaks across actor boundaries | `SnapshotLedger` adapter panics on `put_*` |
| Cross-currency transfers commit atomically | A failed EUR side mustn't leave the USD side committed | Parent's accumulate batches all sub-deltas under LINKED-chain semantics |
| Proof binds to `(root_before, root_after)` | Stale snapshots must be detected | `Voucher::verify_against` already supports root anchoring; same shape for refine proofs |
| Each sub-actor holds its own clerk keypair | Per-currency authorization | Voucher / SettlementClaim signed by sub-actor's key |
| Settlement aggregates across all sub-actors per peer | Chain settles bilateral net flows, not per-currency | Parent rolls up sub-actor `outgoing-to-{peer}` + `incoming-from-{peer}` balances; emits one combined claim |

## What VOS must NOT do

- **No clock reads inside actors.** cipher-clerk reads no clocks; if
  the actor wrapper does, refine ≠ accumulate and the proof becomes
  unverifiable.
- **No randomness sources without seeded determinism.** Blindings are
  drawn by the host (parent) and passed in via `Oracle::next_blinding`.
  Sub-actors don't draw fresh randomness.
- **No async/await in refine.** Refine must be a pure function from
  inputs to outputs. Anything async happens in the parent.
- **No cross-actor messages during refine.** Each sub-actor sees only
  its own ledger snapshot and the relevant batch; cross-actor
  coordination is the parent's accumulate-phase job.
- **No mutation of `Account` / `Transfer` after construction.** The
  rkyv archive is the canonical bytes. Mutating fields post-build
  produces a different Merkle leaf and breaks proof verification.

## What cipher-clerk provides

- **Pure `apply_batch`** — `(state, events, oracle, ts) → results`
  with deterministic outputs. Documented as such; tested in
  `tests/proptest_determinism.rs`.
- **`LedgerState` / `Oracle` traits** — host-supplied storage and
  witness-source.
- **Wire-stable record types** — `Account`, `Transfer`, `Voucher`,
  `SettlementClaim`, `DisclosureProof` all rkyv-archive deterministically
  (pinned by `tests/wire_format_determinism.rs`).
- **Per-(ledger, layer) zero-sum** — multi-currency transfers can
  span sub-ledgers; the kernel's check is per-currency so an exchange
  is one transfer touching N currencies, not N transfers.
- **Incremental SMT root** — `MemLedger::root()` reads from
  pre-maintained sub-SMTs in O(1); per-write update is O(log N).
- **Domain-separated proof backends** — `ProofBackend::Signing`
  today, `ProofBackend::Stwo` slot when zkpvm lands. Same wire
  shape; same `verify_*` API.
- **Constant-time crypto paths** — see `STATUS.md`'s
  constant-time-properties table.

## Refine-mode helper (planned)

In v0.2 alongside the zkpvm wiring:

```rust
pub struct RefinedBatch {
    pub results: Vec<EventResult>,
    pub state_delta: StateDelta,
    pub root_before: [u8; 32],
    pub root_after: [u8; 32],
}

pub fn apply_batch_refine<S: LedgerStateRead, O: Oracle>(
    snapshot: &S,
    events: &[Transfer],
    oracle: &mut O,
    batch_seed_timestamp: u64,
) -> RefinedBatch;
```

`StateDelta` is an enum of `PutAccount(Account)` /
`PutTransfer(Transfer)` / etc. The parent's accumulate phase
iterates the delta against persistent storage. No double execution
of the kernel itself — the proof binds to the trace produced in
refine.

## Open questions for VOS

- **How does the parent expose a per-sub-actor `LedgerState`
  snapshot?** Naive: serialize the relevant subset and pass via
  message. Better: capability handle backed by parent-side memory.
- **What's the SettlementClaim aggregation primitive across sub-
  actors?** Today's `reconcile` is bilateral per (peer, currency,
  window). For multi-currency it's `Σ_currency reconcile(...)`; should
  the API surface be a per-peer roll-up?
- **How are voucher state-roots reconciled when one sub-actor's
  root changes mid-batch?** The voucher carries the *sub-actor's*
  root (USD ledger), not the parent's composite root. Verifiers
  need to know which root to anchor against.

These are coordination concerns at the VOS layer — cipher-clerk's
primitives are agnostic.
