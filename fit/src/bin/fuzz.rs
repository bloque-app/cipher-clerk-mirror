//! Fuzzes the kernel under `panic = "abort"`, as a VOS handler runs: a
//! panic aborts this process, which the fit check's test reports.
//!
//! Each case is a script for the scenario, decoded, applied and
//! encoded: arbitrary bytes, valid scripts with bytes changed, and
//! arbitrary events after the setup. `FIT_FUZZ_CASES` sets the cases
//! per kind (default 2000).

use std::cell::Cell;

use proptest::strategy::Strategy;
use proptest::test_runner::{Config, TestRunner};

use cipher_clerk::codec;
use cipher_clerk_fit::inputs;
use cipher_clerk_fit_scenario::{RAN, run};

fn main() {
    let cases = std::env::var("FIT_FUZZ_CASES")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(2000);
    let config = Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    };
    let scripts = inputs::script().prop_map(|steps| codec::to_bytes(&steps));
    for (name, ran) in [
        ("arbitrary bytes", fuzz(&config, inputs::bytes())),
        ("mutated scripts", fuzz(&config, inputs::mutated())),
        ("arbitrary events", fuzz(&config, scripts)),
    ] {
        println!("{name}: {cases} cases, {ran} decoded as scripts and ran");
    }
}

/// Runs every case of `strategy` through the scenario; returns how many
/// decoded as scripts and ran.
fn fuzz(config: &Config, strategy: impl Strategy<Value = Vec<u8>>) -> u32 {
    let ran = Cell::new(0);
    TestRunner::new(config.clone())
        .run(&strategy, |input| {
            if run(&input)[0] == RAN {
                ran.set(ran.get() + 1);
            }
            Ok(())
        })
        .expect("a case failed");
    ran.get()
}
