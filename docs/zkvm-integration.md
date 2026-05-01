# zkVM integration plan

The target zkVM is **zkpvm** (Stwo STARK prover) running PVM blobs
produced by **VOS** (the Rust→PVM actor framework, JAM/JAR-aligned).
cipher-clerk integrates as a **VOS actor**: a Rust crate using `#[actor]`
+ `#[messages]`, compiled to a PVM blob, executed via `TracingPvm`,
proven via `zkpvm::prove`.

The cipher-clerk kernel itself needs **zero changes** for this — its v1
shape (no_std + alloc + pure function + no clock) is already what VOS
actors require. Integration work happens in a *separate actor crate*
in the kunekt workspace.

## Concept-mapping

| cipher-clerk | VOS / zkpvm |
|---|---|
| `LedgerState` trait | actor's storage hostcalls (`STORAGE_R` / `STORAGE_W`) |
| `Oracle` trait | actor's input bytes (private input via `FETCH`) |
| `apply_batch` call | a `#[msg]` handler on the actor |
| Signed `Transfer` bytes | the message payload (rkyv-archived) |
| `EventResult` vec | the handler's return value (auto-replied via VOS) |
| Off-chain signing (`Keypair`, `Transfer::signed_by`) | runs in the agent/wallet that *sends* messages, not in the PVM |
| Determinism | guaranteed structurally (PVM has no clock, no syscalls beyond hostcalls) |

VOS phases:
- **Refine** (pure compute): the actor reads state via `STORAGE_R`,
  runs `apply_batch`, buffers writes into a `RefinePayload`. No
  side effects committed yet.
- **Accumulate** (commit): the host replays the refine payload's
  effects via the real `STORAGE_W` / `TRANSFER` hostcalls.

This split is naturally compatible with cipher-clerk: the kernel reads
and writes through the `LedgerState` trait; in refine, writes go to
the actor's effect buffer; in accumulate, they go to real storage.

## Sketch: a `cipher-clerk-actor` crate

**`cipher-clerk-actor/Cargo.toml`:**

```toml
[package]
name = "cipher-clerk-actor"
version = "0.1.0"
edition = "2024"

[dependencies]
vos = { path = "../../../crates/vos", default-features = false, features = ["macros", "service"] }
cipher-clerk = { path = "../../../../cipher-clerk", default-features = false }

[profile.release]
opt-level = "s"
lto = true
panic = "abort"
```

cipher-clerk built with `default-features = false` — no `signing`, no
`helpers`, no `getrandom`. Just the kernel + types + crypto + state
traits.

**`cipher-clerk-actor/src/main.rs`:**

```rust
//! Ledger actor: applies a batch of signed transfers and records the
//! resulting state in the actor's per-service storage.

#![no_std]

use vos::{actor, messages, value::Msg};
use mini_clerk::prelude::*;
use mini_clerk::state::{MerklePath, PendingStatus, Reveal};
use mini_clerk::types::{Account, Journal, Transfer};

#[actor]
struct Ledger;

#[messages]
impl Ledger {
    fn new() -> Self { Ledger }

    /// Apply a serialized batch.
    /// Input: rkyv-archived BatchRequest (events + oracle data + seed timestamp).
    /// Output: rkyv-archived Vec<EventResult>.
    #[msg]
    async fn apply(&self, ctx: &mut Context<Self>, request: BatchRequest) -> BatchResponse {
        let mut state = StorageLedger::new(ctx);
        let mut oracle = InMemoryOracle::new(request.oracle_data);
        let results = mini_clerk::apply_batch(
            &mut state,
            &request.events,
            &mut oracle,
            request.batch_seed_timestamp,
        );
        BatchResponse { results }
    }

    /// Apply a batch of CreateAccount events. Mirror of `apply` for the
    /// genesis path. Off-VM signing is by whoever holds the journal's
    /// registrar secret.
    #[msg]
    async fn create_accounts(
        &self,
        ctx: &mut Context<Self>,
        request: CreateAccountsRequest,
    ) -> BatchResponse {
        let mut state = StorageLedger::new(ctx);
        let mut oracle = NullOracle;
        let results = mini_clerk::apply_account_creations(
            &mut state,
            &request.events,
            &mut oracle,
            request.batch_seed_timestamp,
        );
        BatchResponse { results }
    }
}

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct BatchRequest {
    events: alloc::vec::Vec<Transfer>,
    /// Pre-supplied oracle openings, keyed by Amount bytes. The
    /// off-chain caller produces these from the values it committed.
    oracle_data: alloc::vec::Vec<(Amount, Reveal)>,
    batch_seed_timestamp: u64,
}

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct CreateAccountsRequest {
    events: alloc::vec::Vec<mini_clerk::kernel::CreateAccount>,
    batch_seed_timestamp: u64,
}

#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct BatchResponse {
    results: alloc::vec::Vec<EventResult>,
}

// =================================================================
// Storage-backed LedgerState. Buffers writes via the VOS Context
// (which queues them as effects in refine, replayed in accumulate).
// =================================================================

struct StorageLedger<'a> { ctx: &'a mut Context<Ledger> }

impl<'a> StorageLedger<'a> {
    fn new(ctx: &'a mut Context<Ledger>) -> Self { Self { ctx } }
}

impl<'a> LedgerState for StorageLedger<'a> {
    fn root(&self) -> [u8; 32] { [0u8; 32] /* host can compute Merkle root if needed */ }

    fn get_account(&self, id: &AccountId, _: &mut dyn Oracle) -> Option<Account> {
        self.ctx.load::<Account>(&account_key(id))
    }
    fn put_account(&mut self, a: Account, _: &mut dyn Oracle) {
        let key = account_key(&a.id);
        // ctx.save / ctx.write_typed buffers a WRITE effect in refine
        let bytes = mini_clerk::rkyv_to_bytes(&a);
        self.ctx.write_raw(&key, &bytes);
    }
    // ... transfer / journal / external_id / voided / pending_status ...
}

fn account_key(id: &AccountId) -> alloc::vec::Vec<u8> {
    let mut k = alloc::vec::Vec::with_capacity(2 + 16);
    k.extend_from_slice(b"a:");
    k.extend_from_slice(&id.0);
    k
}

// =================================================================
// In-memory oracle backed by the request's pre-supplied openings.
// =================================================================

struct InMemoryOracle {
    openings: alloc::vec::Vec<(Amount, Reveal)>,
}

impl InMemoryOracle {
    fn new(data: alloc::vec::Vec<(Amount, Reveal)>) -> Self {
        Self { openings: data }
    }
}

impl Oracle for InMemoryOracle {
    fn reveal_amount(&mut self, a: &Amount) -> Reveal {
        self.openings.iter()
            .find(|(c, _)| c.0 == a.0)
            .map(|(_, r)| Reveal { value: r.value, blinding: r.blinding.clone() })
            .expect("missing oracle opening for amount")
    }
    fn merkle_path(&mut self, _: &[u8; 32]) -> MerklePath {
        MerklePath { leaf: [0u8; 32], siblings: alloc::vec![], directions: alloc::vec![] }
    }
    fn next_blinding(&mut self) -> Blinding { Blinding::ZERO }
}

struct NullOracle;
impl Oracle for NullOracle {
    fn reveal_amount(&mut self, _: &Amount) -> Reveal { unreachable!("CreateAccount path doesn't reveal amounts") }
    fn merkle_path(&mut self, _: &[u8; 32]) -> MerklePath { MerklePath { leaf: [0u8; 32], siblings: alloc::vec![], directions: alloc::vec![] } }
    fn next_blinding(&mut self) -> Blinding { Blinding::ZERO }
}
```

The actor is ~80 lines of integration glue. Most of the work is the
`StorageLedger` impl mapping cipher-clerk's trait methods to VOS's
`ctx.load` / `ctx.write_raw`. The `Oracle` impl is even smaller — just
a side-table lookup.

## Cost picture

Native bench numbers (`cargo bench --features helpers`, dev profile —
release would be ~5× faster):

| Operation | Native time |
|---|---|
| `verify_signature` (Schnorr-on-Ristretto) | ~177 µs |
| `Amount::commit` (Pedersen, 2× scalar mul) | ~54 µs |
| Single 2-entry transfer apply_batch | ~480 µs |
| Linked chain of 10 events | ~12.7 ms |
| Pending + post in chain | ~980 µs |

A typical transfer is dominated by ~5 Ristretto scalar muls (Pedersen
×2, Schnorr verify ×2, balance update ×1). Inside the PVM, each scalar
mul without a precompile is ~1-2M cycles in re-execution; the Stwo
prover then multiplies again by per-cycle proving cost.

**Estimate without precompile**: ~10-20M PVM cycles per transfer.
**Estimate with Ristretto scalar-mul precompile**: ~50-200K cycles per
transfer (mostly the surrounding kernel logic, not the curve ops).

For comparison, zkpvm's existing `blake2b` precompile is consumed via
ECALL slot 100 and observed to keep proof time tractable for hash-
heavy actors (`prove_blake2b_via_ecall` test in `zkpvm/tests/`).

## Precompile request to the zkpvm team

Adding a **Ristretto255 scalar multiplication** precompile alongside
the existing blake2b one is the single biggest unlock for proving
cipher-clerk batches efficiently.

**Proposed API** (mirroring the blake2b precompile shape at
`ECALL_BLAKE2B_COMPRESS = 100`):

- `ECALL_RISTRETTO_MUL` (TBD slot, e.g. 101): variable-base mul.
  - `phi[10]` = pointer to scalar (32 bytes, canonical mod ℓ)
  - `phi[11]` = pointer to compressed point (32 bytes)
  - `phi[12]` = pointer to output (32 bytes, compressed)
- `ECALL_RISTRETTO_BASEPOINT_MUL` (TBD slot, e.g. 102): fixed-base
  mul (multiply by the standard Ristretto basepoint G).
  - `phi[10]` = pointer to scalar
  - `phi[11]` = pointer to output

That single primitive covers:
- `Amount::commit` (basepoint mul + variable mul)
- `verify_signature` (basepoint mul + variable mul)
- `sign` (basepoint mul × 2)
- `apply_deltas_to_account` (variable adds — uses point arithmetic
  but no muls; cheap)

Domain separation, hash-to-curve for the fixed `H` generator, and
Schnorr challenge derivation reuse the existing blake2b precompile —
no new hash work needed.

**What's NOT needed:**
- A `verify_schnorr` aggregate precompile — it's just two scalar muls.
- A range-proof precompile — we use bit-decomposition via the oracle
  (private witness), so range checks are kernel-side comparisons.
- A pairing precompile — Ristretto255 doesn't pair; not in our model.

## Integration roadmap

Work happens in the kunekt workspace, not in cipher-clerk. Suggested
order:

1. **Build a minimal `cipher-clerk-actor`** following the sketch above.
   Hand-coded one-event fixture batch (no oracle data), confirm trace
   captures the kernel's apply_batch path, prove + verify roundtrip.

2. **Profile** with `prove_profiled`: cycle count, proof time, proof
   size for the minimal case. This is the first real number we'll
   have for "what does it cost to prove a single cipher-clerk transfer
   in the current zkpvm?"

3. **Request the Ristretto precompile** with the measured number as
   the justification.

4. **Re-profile** post-precompile to confirm the speedup matches the
   estimate (~3 orders of magnitude).

5. **Scale**: 10-event chain → multi-account transfer → two-phase
   pending. Confirm linear scaling, no surprises in trace size or
   proof time per event.

6. **Wire cipher-clerk-actor into the wider VOS application** (whatever
   that looks like in kunekt — agents, wallets, API gateways).

## Constraints the actor must respect

- **`cipher-clerk` with `default-features = false`** in the actor
  Cargo.toml. The `signing` feature pulls in `getrandom` (std-only);
  the `helpers` feature pulls in `MemLedger`/`MemOracle` (irrelevant
  inside the PVM).
- **Determinism**: the actor's `LedgerState` impl must be
  deterministic across re-execution (same reads → same returned
  bytes). Storage backed by VOS persistent KV satisfies this.
- **Determinism (oracle)**: the actor's `Oracle` impl must answer
  queries deterministically from the request's input bytes. Same
  request → same revealed values.
- **Signed Transfer bytes** (rkyv-archived) must arrive intact in the
  message payload. Anything that strips or reorders bytes between
  off-chain signing and on-chain verification will break the
  signature check.
- **No `OsRng` inside the actor**. Blindings either come from the
  pre-supplied oracle data or aren't needed in the kernel path
  (`Oracle::next_blinding` is currently called by the kernel only in
  paths the actor doesn't exercise).

## Open questions until measurement

1. **Actual cycle count** per transfer in the current zkpvm without a
   curve precompile. The estimate is ~10-20M; we'll know after step 2.
2. **Trace shape**: is cipher-clerk's apply_batch dominated by ALU,
   memory, or branches? Affects which chips bottleneck.
3. **Memory footprint** vs PVM page allocation. The kernel uses
   `Vec` heavily (entries, signatures, distinct_accounts collection);
   needs to fit the actor's heap budget.
4. **Optimal batch size** — fixed PVM startup cost amortizes across
   events; there's likely a sweet spot.
5. **Oracle data on-the-wire size**: each `Reveal` is 40 bytes (8
   value + 32 blinding). For an N-entry batch, oracle data is roughly
   40 × (N + post-update-net-balance-checks). Not heavy but worth
   noting.

## What this crate *can* offer

cipher-clerk's existing surface is integration-ready. Specifically:

- **rkyv-archived value types** ready for over-the-wire input/output.
- **`Transfer::signing_payload()` / `Account::signing_payload()`** so
  off-chain signers (agents, wallets) compute exactly the bytes the
  kernel will verify against. No re-deriving needed in the actor.
- **`v0.1.0` tag** so the actor crate can pin to a stable version.

cipher-clerk does *not* need to ship VOS-specific code. The actor is
its own crate in the kunekt workspace, and the integration glue is
~80 lines as sketched above.
