//! The VOS fit check: does cipher-clerk's kernel run as a VOS agent
//! runs it? It depends on nothing of VOS's agent framework: only on
//! the PVM interpreter and the ELF linker VOS master pins (`vos-pvm`,
//! `vos-pvm-compiler`), which run a guest without it.
//!
//! ```text
//! cargo test --manifest-path fit/Cargo.toml -- --nocapture
//! ```
//!
//! The guest (`fit/guest`) builds with the guest recipe of VOS's
//! vos-core branch (`pvm/guest/`): the `riscv64em-vos` target, which
//! master's actors build for too (RV64EM, the `lp64e` ABI, abort on
//! panic), the standard-program linker script, and the guest toolchain
//! it pins. `link_elf_spi` links it, and master's interpreter runs it.
//! [`script`] builds the scenario: every kind of event, each with the
//! status it must end with; [`inputs`] the arbitrary ones. A payment in
//! the numbers is a two-entry transfer within one space, on the guest's
//! own store.
//!
//! ## What each check proves, and what it does not
//!
//! - **Host and PVM agree** ([`guest`], [`pvm`]). The scenario crate
//!   decodes a script, applies it with the kernel to a key-value store
//!   of `Codec` rows, and encodes every event's result and every row in
//!   key order. That output is compared byte for byte between the
//!   host (x86-64) and the guest on the interpreter, from a release
//!   build and from an unoptimized one, for the scenario, a batch of
//!   payments and arbitrary scripts.
//!   - It proves the kernel and its encodings have no target-dependent
//!     behaviour on those inputs, on the interpreter VOS's refine path
//!     runs, and that a program built by vos-core's guest recipe runs
//!     them. Of the arbitrary inputs, only those that decode as scripts
//!     reach the kernel; the test counts them.
//!   - It does not prove it for every input; it runs the store inside
//!     the guest, where VOS serves rows through host calls from its
//!     committed maps; and it does not cover the recompiler, which the
//!     refine path never uses. The gas is VOS's metering of the
//!     interpreter, including decoding the script and dumping the
//!     rows: a proxy for cost, not a proving cost.
//! - **Witnessable** ([`record`]). Every key the kernel reads or writes,
//!   for every kind of event, is a point key the event names (its id,
//!   its journal, its entries' accounts, its external id) or the row it
//!   finalizes or voids names.
//!   - `LedgerState` has no scan, so no store can be asked for one; the
//!     recording shows the keys are ones a host can name before or while
//!     the event runs, which is what an attestable method witnesses.
//!   - It checks the scenario's events, not every input, and it does
//!     not show the host can serve each read witnessed: that is VOS's.
//! - **Cheap** ([`elf`], [`heap`]).
//!   - The unoptimized guest, in which every function the program can
//!     reach keeps its symbol, links no function of `blake2`, `digest`,
//!     `sha2`, `curve25519-dalek` or `cipher_clerk::crypto`: no input
//!     can make the kernel path hash or do curve arithmetic. The
//!     agent's helpers beside the kernel do hash: a payment's external
//!     id and a pseudo-account's id are BLAKE2b hashes.
//!   - The kernel's heap per event, counted natively on the agent's
//!     side of a store split as VOS's is, against a VOS handler's 64 KiB.
//!     The guest's own count includes its in-guest store, so it is not
//!     an agent's.
//! - **No OS randomness.** Built with every feature but `helpers`, the
//!   library's dependency graph holds no `getrandom`: a guest has no OS
//!   random source, and a VOS agent derives what it needs from its
//!   batch's seed. The check reads the graph, not a run.
//! - **Panic-free** ([`inputs`] and the `fuzz` binary). Arbitrary bytes,
//!   valid scripts with bytes changed, and arbitrary events, through
//!   the whole path: natively in a binary built with `panic = "abort"`
//!   and overflow checks, and on the PVM, whose target aborts on panic.
//!   A panic kills the process, or traps the guest. Fuzzing samples:
//!   it finds panics, it does not prove there are none.

pub mod elf;
pub mod guest;
pub mod heap;
pub mod inputs;
pub mod pvm;
pub mod record;
pub mod script;
