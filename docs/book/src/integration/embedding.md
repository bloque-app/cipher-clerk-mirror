# Embedding cipher-clerk

Cipher-clerk is a `no_std + alloc` library — it has no I/O, no
clock, no global state. Embedding it means giving it three things:

1. A **storage layer** that implements [`LedgerState`].
2. An **oracle** that supplies private inputs (commitment openings,
   merkle witnesses) when the kernel asks for them.
3. A **driver** that calls `apply_batch` with batches of transfers
   and a timestamp.

The library doesn't care whether your driver is a single-process
binary, a host running a zkVM, or a VOS actor inside a larger
system.

## Storage: `LedgerState`

```rust,ignore
pub trait LedgerState {
    fn get_account(&self, id: &AccountId) -> Option<&Account>;
    fn put_account(&mut self, account: Account);
    // ... and the rest of the kernel's read/write surface ...
}
```

The `helpers` feature ships [`MemLedger`] — an in-memory backend
suitable for tests and the CLI showcase. **Production builds
should NOT use `MemLedger`.** Implement `LedgerState` against your
preferred KV store (sled, redb, sqlite, your VM's persistent
state).

A read-only adapter [`SnapshotLedger`] wraps any `LedgerState` and
panics on every write — useful for VOS-style refine-phase
sub-actors that should never mutate shared state.

## Oracle: private inputs

```rust,ignore
pub trait Oracle {
    fn reveal_amount(&self, commit: Amount) -> (u64, Blinding);
    fn merkle_path(&self, account: AccountId, layer: Layer) -> Vec<[u8; 32]>;
    // ...
}
```

The kernel asks the oracle for openings only when it needs to
verify range or balance constraints. In a host-VM deployment, the
oracle is just a `BTreeMap<Amount, (u64, Blinding)>` that you
populate before calling `apply_batch`. In a zkVM deployment, the
oracle is the proof's secret witness.

`MemOracle` is the showcase implementation; it ships with a
`strict()` mode that panics on unknown commitments (vs. the default
which returns a synthetic non-matching opening so the kernel
rejects cleanly).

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
nondeterminism. Same inputs → same outputs, byte-for-byte. This is
what makes re-execution proofs sound.

## Refine / accumulate (VOS pattern)

For VOS actor integration there's a third entry:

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
parent VOS actor then calls `delta.apply(&mut state, &mut oracle)`
to fold the changes into shared state during the accumulate phase.

See [VOS actor pattern](vos-actor.md) for the full lifecycle and
[`docs/vos-integration.md`](https://github.com/virto-network/cipher-clerk/blob/main/docs/vos-integration.md)
for the wire-level integration spec.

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

## Constraints and gotchas

- **No clock reads.** The kernel takes a `batch_seed_timestamp` from
  the driver. Inside the kernel, derived per-event timestamps are
  strictly monotonic. Production drivers should source the seed
  from a trusted external clock (block timestamp, system time
  attested by the host).
- **No fresh randomness inside the kernel.** All randomness flows
  through the oracle (or through pre-computed witness data).
- **Async is not allowed inside `apply_batch`.** The kernel is
  synchronous and pure. If your storage is async, do the I/O
  outside (load + decode) and pass the data in.
- **No cross-actor messages mid-refine.** `apply_batch_refine`
  runs to completion against an immutable snapshot. State
  reconciliation across actors happens during the parent's
  accumulate phase.
