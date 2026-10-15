# Embedding cipher-clerk

The library is `no_std + alloc` with no I/O, no clock, and no
global state. Embedding it means providing three things:

1. A **storage layer** that implements `LedgerState`.
2. An **oracle** that supplies private inputs (commitment openings)
   when the kernel asks for them.
3. A **driver** that calls `apply_batch` with batches of transfers
   and a timestamp.

The driver can be a single-process binary or an actor inside a
larger system.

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
`LedgerState` against their preferred KV store. Every access is a
point read or write on one key, so a host can witness what a batch
touched; roots and proofs over the state are the host's.

## Oracle: private inputs

```rust,ignore
pub trait Oracle {
    fn reveal_amount(&mut self, amount: &Amount) -> Reveal;
    // ...
}
```

The kernel asks the oracle for openings when it needs to verify
range or balance constraints. In a host-VM deployment the oracle is
just a `BTreeMap<Amount, (u64, Blinding)>` populated before calling
`apply_batch`.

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
nondeterminism. Same inputs produce the same outputs byte-for-byte,
so every replica that applies a batch reaches the same state.

## Feature flags recap

| Feature | What it adds | Use when |
|---|---|---|
| `helpers` | `MemLedger`, `MemOracle` | Tests, showcase, CLI |
| `signing` | `Keypair`, `SecretKey`, `sign()` | Off-kernel signers |
| `viewing-keys` | Key hierarchy, ECDH envelopes | L1 amount privacy |
| `notes` | Shielded pool, nullifiers | L2 graph privacy |
| `fmd-experimental` | Fuzzy Message Detection | L3 metadata |
| `stealth-experimental` | Diversifier-based addresses | L3 payee |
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
