# Embedding cipher-clerk

The library is `no_std + alloc` with no I/O, no clock, and no
global state. Embedding it means providing three things:

1. A **storage layer** that implements `LedgerState`.
2. An **oracle** that supplies private inputs (commitment openings,
   merkle witnesses) when the kernel asks for them.
3. A **driver** that calls `apply_batch` with batches of transfers
   and a timestamp.

The driver can be a single-process binary, a host running a zkVM,
or an actor inside a larger system.

## Storage: `LedgerState`

```rust,ignore
pub trait LedgerState {
    fn get_account(&self, id: &AccountId) -> Option<&Account>;
    fn put_account(&mut self, account: Account);
    // ... rest of the kernel's read/write surface ...
}
```

The `helpers` feature provides `MemLedger`, an in-memory backend
for tests and the CLI showcase. Real deployments implement
`LedgerState` against their preferred KV store.

A read-only adapter `SnapshotLedger` wraps any `LedgerState` and
panics on writes — defense-in-depth for refine-phase sub-actors
that should not mutate shared state.

## Oracle: private inputs

```rust,ignore
pub trait Oracle {
    fn reveal_amount(&self, commit: Amount) -> (u64, Blinding);
    fn merkle_path(&self, account: AccountId, layer: Layer) -> Vec<[u8; 32]>;
    // ...
}
```

The kernel asks the oracle for openings when it needs to verify
range or balance constraints. In a host-VM deployment the oracle is
just a `BTreeMap<Amount, (u64, Blinding)>` populated before calling
`apply_batch`. In a zkVM deployment the oracle is the proof's
secret witness.

`MemOracle` is the in-memory implementation. Its `strict()` mode
panics on unknown commitments; the default returns a synthetic
non-matching opening so the kernel rejects cleanly.

## Driver

The two entry points are:

```rust,ignore
pub fn apply_batch<S: LedgerState, O: Oracle>(
    state: &mut S,
    events: &[Transfer],
    oracle: &mut O,
    batch_seed_timestamp: u64,
) -> Vec<EventResult>;

pub fn apply_account_creations<S: LedgerState>(
    state: &mut S,
    accounts: &[CreateAccount],
) -> Vec<EventResult>;
```

Both are pure: no I/O, no allocation beyond `alloc::vec::Vec`, no
nondeterminism. Same inputs produce the same outputs byte-for-byte
— the property that makes re-execution proofs sound.

## Refine and accumulate

For host-actor integration there is a third entry:

```rust,ignore
pub fn apply_batch_refine<S: LedgerState, O: Oracle>(
    snapshot: &S,
    events: &[Transfer],
    oracle: &O,
    batch_seed_timestamp: u64,
) -> RefinedBatch;
```

This runs the kernel against an immutable borrow, captures the
proposed mutations into a `StateDelta`, and returns
`RefinedBatch { results, delta, root_before, root_after }`. The
parent then calls `delta.apply(&mut state, &mut oracle)` to fold
the changes into shared state.

→ [VOS actor pattern](vos-actor.md) covers the full lifecycle.

## Feature flags recap

| Feature | What it adds | Use when |
|---|---|---|
| `helpers` | `MemLedger`, `MemOracle` | Tests, showcase, CLI |
| `signing` | `Keypair`, `SecretKey`, `sign()` | Off-kernel signers |
| `viewing-keys` | Key hierarchy, ECDH envelopes | L1 amount privacy |
| `voucher` | Cross-clerk shielded transfer | L1 cross-clerk |
| `notes` | Shielded pool, nullifiers | L2 graph privacy |
| `fmd-experimental` | Fuzzy Message Detection | L3 metadata |
| `stealth-experimental` | Diversifier-based addresses | L3 payee |
| `disclosure` | Selective-disclosure proofs | Audit / regulator handoff |
| `settlement` | Bilateral net-flow reconciliation | Inter-clerk settlement |

## Constraints

- **No clock reads.** The kernel takes a `batch_seed_timestamp`
  from the driver and derives strictly-monotonic per-event
  timestamps. Source the seed from a trusted external clock (block
  timestamp, host-attested system time).
- **No fresh randomness inside the kernel.** All randomness flows
  through the oracle or pre-computed witness data.
- **No async inside `apply_batch`.** The kernel is synchronous and
  pure. If storage is async, load and decode outside the call.
- **No cross-actor messages mid-refine.** `apply_batch_refine`
  runs to completion against an immutable snapshot; state
  reconciliation across actors happens during the parent's
  accumulate phase.
