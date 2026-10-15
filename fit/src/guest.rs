//! The PVM guest (`fit/guest`), built once per test binary with the
//! guest toolchain, and linked into a standard program.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// How the guest is built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Build {
    /// As VOS builds its programs: size-optimized, fat LTO.
    Release,
    /// Unoptimized and without LTO, so nothing is inlined away: every
    /// function the program can reach keeps its symbol.
    Audit,
}

impl Build {
    fn profile(self) -> &'static str {
        match self {
            Build::Release => "release",
            Build::Audit => "audit",
        }
    }
}

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// The guest toolchain, from `guest/rust-toolchain.toml`.
fn toolchain() -> String {
    let file = std::fs::read_to_string(root().join("guest/rust-toolchain.toml"))
        .expect("guest/rust-toolchain.toml");
    file.lines()
        .find_map(|line| line.trim().strip_prefix("channel = "))
        .map(|channel| channel.trim_matches('"').to_string())
        .expect("a channel in guest/rust-toolchain.toml")
}

/// Builds the guest and returns its ELF's path. The variables cargo
/// sets for the build running this one are cleared, so the guest gets
/// its own toolchain, target and flags.
fn build(build: Build) -> PathBuf {
    let target_dir = root().join("target/guest");
    let status = Command::new("rustup")
        .args([
            "run",
            &toolchain(),
            "cargo",
            "build",
            "--quiet",
            "--profile",
        ])
        .arg(build.profile())
        .arg("--target-dir")
        .arg(&target_dir)
        .current_dir(root().join("guest"))
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("CARGO")
        .env_remove("RUSTC")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTDOC")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARGO_BUILD_RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_TARGET")
        .env_remove("CARGO_MAKEFLAGS")
        .env_remove("MAKEFLAGS")
        .env_remove("MFLAGS")
        .status()
        .expect("run rustup: the guest needs the toolchain in guest/rust-toolchain.toml");
    assert!(status.success(), "the guest's {build:?} build failed");
    target_dir
        .join("riscv64em-vos")
        .join(build.profile())
        .join("fit-guest.elf")
}

/// The guest's ELF.
pub fn elf(build: Build) -> &'static [u8] {
    static RELEASE: OnceLock<Vec<u8>> = OnceLock::new();
    static AUDIT: OnceLock<Vec<u8>> = OnceLock::new();
    let cell = match build {
        Build::Release => &RELEASE,
        Build::Audit => &AUDIT,
    };
    cell.get_or_init(|| std::fs::read(self::build(build)).expect("read the guest's ELF"))
}

/// The guest as a standard program: what `vos_pvm::refine` runs.
pub fn program(build: Build) -> &'static [u8] {
    static RELEASE: OnceLock<Vec<u8>> = OnceLock::new();
    static AUDIT: OnceLock<Vec<u8>> = OnceLock::new();
    let cell = match build {
        Build::Release => &RELEASE,
        Build::Audit => &AUDIT,
    };
    cell.get_or_init(|| vos_pvm_compiler::link_elf_spi(elf(build)).expect("link the guest"))
}
