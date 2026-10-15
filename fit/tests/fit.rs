//! The VOS fit check. Run with `--nocapture` for its numbers.

use std::collections::BTreeMap;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use cipher_clerk::codec;
use cipher_clerk_fit::guest::{self, Build};
use cipher_clerk_fit::heap::{self, Metered};
use cipher_clerk_fit::script::{self, Kind};
use cipher_clerk_fit::{elf, inputs, pvm, record};
use cipher_clerk_fit_scenario::{Host, KvStore, Step, play, run};

#[global_allocator]
static HEAP: heap::Counting = heap::Counting;

/// A VOS agent's heap per handler, the reference budget.
const BUDGET: i64 = 64 * 1024;

#[test]
fn the_script_does_what_it_says() {
    let script = script::every_kind();
    let results = play(&mut KvStore::new(), &script.steps);
    let statuses: Vec<_> = results.iter().map(|r| r.status).collect();
    let expected: Vec<_> = script.expected.iter().map(|(_, s)| *s).collect();
    assert_eq!(statuses, expected);
    let kinds: std::collections::BTreeSet<Kind> = script.expected.iter().map(|(k, _)| *k).collect();
    assert_eq!(kinds.len(), 12, "every kind of event: {kinds:?}");
}

/// The same input, natively and on the PVM, from both builds.
fn agree(input: &[u8]) -> [pvm::Run; 2] {
    let native = run(input);
    [Build::Release, Build::Audit].map(|build| {
        let ran = pvm::run(guest::program(build), input)
            .unwrap_or_else(|e| panic!("{build:?} guest: {e}"));
        assert_eq!(
            ran.output, native,
            "{build:?} guest disagrees with the host"
        );
        ran
    })
}

#[test]
fn host_and_pvm_agree_byte_for_byte() {
    let every_kind = script::every_kind();
    let [release, audit] = agree(&every_kind.bytes());
    let flat = pvm::run_flat(guest::program(Build::Release), &every_kind.bytes()).unwrap();
    assert_eq!((&flat.output, flat.gas), (&release.output, release.gas));
    println!(
        "every kind ({} events): host and PVM agree on {} bytes of statuses and rows; \
         gas {} (release build), {} (unoptimized build)",
        every_kind.expected.len(),
        release.output.len(),
        release.gas,
        audit.gas
    );

    // What a payment costs on the PVM: the difference between a batch
    // of them and none, per payment.
    let n = 100;
    let [none, _] = agree(&script::payments(0).bytes());
    let [some, _] = agree(&script::payments(n).bytes());
    let per = |a: u64, b: u64| (b - a) as f64 / n as f64;
    println!(
        "a payment (a two-entry transfer in one space) on the PVM: {:.0} gas, {:.1} allocations, {:.0} bytes asked \
         (decoding it, applying it and dumping its row)",
        per(none.gas, some.gas),
        per(none.heap.allocations, some.heap.allocations),
        per(none.heap.bytes, some.heap.bytes),
    );
    println!(
        "the guest's heap over {n} payments: peak {} live bytes, {} bytes of arena",
        some.heap.peak, some.heap.arena
    );
}

/// `cases` inputs of `strategy`, from a fixed seed.
fn sample(strategy: impl Strategy<Value = Vec<u8>>, cases: usize, seed: u8) -> Vec<Vec<u8>> {
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &[seed; 32]);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    (0..cases)
        .map(|_| strategy.new_tree(&mut runner).unwrap().current())
        .collect()
}

/// Arbitrary inputs on the PVM, whose panic strategy is abort: each
/// halts, and agrees with the host. `FIT_PVM_CASES` sets the inputs
/// per kind (default 200).
#[test]
fn arbitrary_inputs_halt_on_the_pvm_and_agree() {
    let n = std::env::var("FIT_PVM_CASES")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(200);
    let scripts = inputs::script().prop_map(|steps| codec::to_bytes(&steps));
    let cases = [
        ("arbitrary bytes", sample(inputs::bytes(), n, 1)),
        ("mutated scripts", sample(inputs::mutated(), n, 2)),
        ("arbitrary events", sample(scripts, n, 3)),
    ];
    let mut ran = 0;
    for (name, inputs) in cases {
        let scripts = (inputs.iter())
            .filter(|input| agree(input)[0].output[0] == cipher_clerk_fit_scenario::RAN)
            .count();
        println!(
            "{name}: {} inputs halted on the PVM and agreed, {scripts} of them scripts the kernel ran",
            inputs.len()
        );
        ran += scripts;
    }
    println!("{ran} of the {} inputs ran the kernel", 3 * n);
    assert!(ran >= n, "every arbitrary-event script runs");
}

#[test]
fn every_access_is_a_point_key_its_event_names() {
    let traces = record::trace(&script::every_kind().steps);
    let mut most = 0;
    for traced in &traces {
        for (access, table, id) in &traced.touched {
            assert!(
                traced.named.contains(&(*table, id.clone())),
                "{:?} touched {access:?} {table:?} {} it does not name",
                traced.events,
                hex(id)
            );
        }
        most = most.max(traced.touched.len());
    }
    let accesses: usize = traces.iter().map(|t| t.touched.len()).sum();
    println!(
        "{} events or chains, {accesses} point accesses, at most {most} for one, \
         each on a key its event named",
        traces.len()
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn the_kernel_links_no_hash_and_no_curve_arithmetic() {
    let functions = elf::functions(guest::elf(Build::Audit));
    let linked = |path: &str| functions.iter().filter(|f| f.contains(path)).count();
    // The analysis sees the kernel, so an absence means something.
    assert!(linked("cipher_clerk::kernel::apply::apply_batch") > 0);
    assert!(linked("cipher_clerk::kernel::create_account::apply_account_creations") > 0);
    for path in [
        "blake2::",
        "digest::",
        "sha2::",
        "curve25519_dalek::",
        "cipher_clerk::crypto::",
    ] {
        assert_eq!(linked(path), 0, "the guest links {path}");
    }
    println!(
        "the unoptimized guest links {} functions, {} of cipher_clerk, none of blake2, \
         digest, sha2, curve25519_dalek or cipher_clerk::crypto",
        functions.len(),
        linked("cipher_clerk::")
    );
}

#[test]
fn the_kernel_heap_per_event_fits_a_handler() {
    // Each event of the scenario, or linked chain, on its own.
    let mut store = Metered::new();
    let mut by_kind: BTreeMap<Kind, (usize, heap::Stats)> = BTreeMap::new();
    let script = script::every_kind();
    let mut kinds = script.expected.iter().map(|(k, _)| *k);
    for step in &script.steps {
        match step {
            Step::Journal(journal) => store.put_journal(journal),
            Step::Accounts { timestamp, events } => {
                for event in events {
                    let ((), stats) = heap::measure(|| {
                        cipher_clerk::apply_account_creations(
                            &mut store,
                            std::slice::from_ref(event),
                            *timestamp,
                        );
                    });
                    tally(&mut by_kind, kinds.next().unwrap(), stats);
                }
            }
            Step::Transfers { timestamp, events } => {
                for chain in record::chains(events) {
                    let ((), stats) = heap::measure(|| {
                        cipher_clerk::apply_batch(&mut store, chain, *timestamp);
                    });
                    let kind = kinds.next().unwrap();
                    kinds.by_ref().take(chain.len() - 1).for_each(drop);
                    tally(&mut by_kind, kind, stats);
                }
            }
        }
    }
    println!(
        "{:<14} {:>6} {:>12} {:>10} {:>10}",
        "event", "count", "allocations", "bytes", "peak"
    );
    for (kind, (count, most)) in &by_kind {
        println!(
            "{:<14} {count:>6} {:>12} {:>10} {:>10}",
            format!("{kind:?}"),
            most.allocations,
            most.bytes,
            most.peak
        );
        assert!(most.peak <= BUDGET, "{kind:?} peaks at {} bytes", most.peak);
    }

    // Batches of payments: the heap per payment, and the peak.
    for n in [1, 10, 100, 1000] {
        let mut store = Metered::new();
        let script = script::payments(n);
        let (setup, batch) = script.steps.split_at(script.steps.len() - 1);
        play(&mut store, setup);
        let Step::Transfers { timestamp, events } = &batch[0] else {
            unreachable!()
        };
        let (results, stats) =
            heap::measure(|| cipher_clerk::apply_batch(&mut store, events, *timestamp));
        assert!(
            results
                .iter()
                .all(|r| r.status == cipher_clerk::EventStatus::Created)
        );
        println!(
            "a batch of {n:>4} payments: {:>6.1} allocations and {:>6.0} bytes per payment, peak {:>6} bytes",
            stats.allocations as f64 / n as f64,
            stats.bytes as f64 / n as f64,
            stats.peak
        );
        if n <= 100 {
            assert!(
                stats.peak <= BUDGET,
                "{n} payments peak at {} bytes",
                stats.peak
            );
        }
    }
}

/// The worst of each kind: the most allocations, bytes and peak.
fn tally(by_kind: &mut BTreeMap<Kind, (usize, heap::Stats)>, kind: Kind, stats: heap::Stats) {
    let (count, most) = by_kind.entry(kind).or_default();
    *count += 1;
    most.allocations = most.allocations.max(stats.allocations);
    most.bytes = most.bytes.max(stats.bytes);
    most.peak = most.peak.max(stats.peak);
}

/// The fuzz binary, built with `panic = "abort"`: a panic aborts it.
#[test]
fn fuzzing_under_abort_finds_no_panic() {
    let cases = std::env::var("FIT_FUZZ_CASES").unwrap_or_else(|_| "5000".into());
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_fuzz"))
        .env("FIT_FUZZ_CASES", &cases)
        .output()
        .unwrap();
    print!("{}", String::from_utf8_lossy(&out.stdout));
    assert!(
        out.status.success(),
        "the fuzzer stopped ({:?}):\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Built with every feature but `helpers`, the library links no OS
/// random source: every key, nonce and ephemeral secret comes from an
/// rng its caller passes, and ids are the caller's.
#[test]
fn without_helpers_the_library_links_no_os_randomness() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let tree = |features: &str| -> Vec<String> {
        let out = std::process::Command::new(std::env::var("CARGO").unwrap_or("cargo".into()))
            .arg("tree")
            .arg("--manifest-path")
            .arg(root.join("Cargo.toml"))
            .args(["-p", "cipher-clerk", "-e", "normal", "--prefix", "none"])
            .args(["--features", features])
            .output()
            .expect("run cargo tree");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).unwrap();
        text.lines()
            .filter_map(|line| line.split_whitespace().next())
            .map(String::from)
            .collect()
    };
    let every_but_helpers = "transport,signing,signatures,settlement,viewing-keys,notes,\
                             fmd-experimental,stealth-experimental,pvm-precompile";
    let without = tree(every_but_helpers);
    assert!(
        without.iter().any(|c| c == "rand_core"),
        "the analysis sees rand_core"
    );
    assert!(
        !without.iter().any(|c| c == "getrandom"),
        "getrandom without `helpers`"
    );
    // `helpers` is where the OS source comes in.
    assert!(tree("helpers").iter().any(|c| c == "getrandom"));
    println!(
        "every feature but `helpers`: {} crates, none of them getrandom",
        without.len()
    );
}
