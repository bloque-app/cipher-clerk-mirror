# VOS actor pattern

Cipher-clerk's intended deployment shape is as a **VOS actor**
inside a larger system: a stateless sub-actor that takes an
immutable snapshot of state, processes a batch of events, and
returns a delta the parent applies in its accumulate phase.

> The wire-level integration spec lives in
> [`docs/vos-integration.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/vos-integration.md).
> This chapter is the conceptual overview.

## The two phases

**Refine.** A sub-actor runs against an immutable view of state:

```rust,ignore
let refined = apply_batch_refine(&snapshot, &events, &oracle, ts);
// refined: { results, delta, root_before, root_after }
```

The kernel verifies and "applies" the batch, but writes go into a
`StateDelta` instead of mutating the snapshot. The sub-actor cannot
observe writes from concurrent sub-actors during refine — that's by
design (no mid-refine cross-actor messages, no nondeterminism).

**Accumulate.** The parent actor folds each child's delta into
shared state:

```rust,ignore
delta.apply(&mut state, &mut oracle);
```

The parent reconciles deltas, resolves conflicts, and produces the
new canonical state.

## What VOS must guarantee

- **Read-only snapshots.** Sub-actors get an immutable `&S: LedgerState`.
  `SnapshotLedger` wraps any state and panics on writes — use it as a
  defense-in-depth check for sub-actor implementations.
- **Deterministic timestamps.** The parent supplies
  `batch_seed_timestamp` from a trusted source. The kernel derives
  per-event timestamps strictly monotonically from this seed; no
  clock reads.
- **Witness replay.** Anything the kernel asks the oracle for must
  be reproducible from the snapshot. In production this means
  pre-computing witnesses at refine boundary and stashing them in
  the oracle.
- **Cross-actor atomicity.** If actor A's batch references actor
  B's state, the parent must serialize the deltas: A runs first,
  parent applies A's delta, B runs against the post-A state. The
  kernel doesn't do cross-actor coordination; that's the parent's
  job.
- **State-root binding.** Every external observer is anchored to a
  `(root_before, root_after)` pair. Cross-clerk vouchers carry this
  pair so the receiver can confirm they were produced against a
  state the issuer claims.
- **Per-actor keys.** Each sub-actor has its own clerk keypair.
  Cross-actor messages are signed by the sending actor and verified
  by the receiver against the parent's actor-pubkey registry.

## What VOS must NOT do

- **No clock reads inside refine.** The kernel takes its time from
  `batch_seed_timestamp` only.
- **No fresh randomness inside refine.** All randomness flows
  through pre-computed witness data on the oracle.
- **No async inside refine.** The kernel is synchronous and pure.
  Async I/O happens outside refine (load → decode → pass in).
- **No cross-actor messages mid-refine.** Sub-actors are stateless
  and don't talk to each other. Coordination happens in the
  parent's accumulate phase.
- **No post-construction record mutation.** Once a `Transfer` /
  `Voucher` / etc. is signed, it's immutable. Mutation breaks the
  signature.

## What cipher-clerk provides

- `apply_batch_refine` — the refine entry point.
- `StateDelta` — captures proposed mutations; `delta.apply` is the
  accumulate primitive.
- `SnapshotLedger` — read-only adapter; panics on writes for
  defense-in-depth.
- `kernel::proof` — proves the refine transition itself
  (`root_before` → `root_after` produced the claimed event results).
- `settlement::reconcile_multi_peer` — bundles N bilateral peer
  pairs into per-currency aggregate net-flow commitments for one
  chain transition.

## Cross-clerk shielded value

A canonical VOS use case: clerk A and clerk B run as separate
actors under the same parent. Alice in clerk A pays Bob in clerk B:

1. Clerk A's `shielded-send` produces a `ShieldedVoucher` with the
   `(root_before, root_after)` of A's state.
2. The voucher rides over a parent-mediated channel to clerk B.
3. Clerk B's `shielded-receive` verifies the voucher against the
   issuer (clerk A's clerk key + claimed root) and inserts the note
   into B's pool.
4. Both deltas land in the parent's accumulate phase together.

→ The library piece for this is in [`voucher`] +
[`notes`]; the protocol-level coordination is the parent's
responsibility.
