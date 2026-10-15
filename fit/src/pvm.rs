//! Running the guest on the PVM interpreter VOS master pins, as a
//! kernel-free refine invocation: no host calls, the interpreter on
//! every target.
//!
//! The interpreter keeps guest memory flat or sparse; VOS pins the two
//! as indistinguishable. A flat image spans the 4 GiB address space
//! and costs the host most of a second to map, so the fit check runs
//! sparse and compares with a flat run where it matters
//! ([`run_flat`]).

use vos_pvm::ExitReason;
use vos_pvm::refine::{self, MemoryModel};

/// Gas enough for any script the fit check runs; a runaway program
/// still stops.
pub const GAS: u64 = 1 << 40;

/// The guest's own count of its heap: the same quantities
/// [`crate::heap::Stats`] counts natively.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestHeap {
    pub allocations: u64,
    pub bytes: u64,
    pub peak: u64,
    /// How far into its bump arena the guest reached.
    pub arena: u64,
}

/// A guest run that halted.
#[derive(Clone, Debug)]
pub struct Run {
    /// The scenario's output.
    pub output: Vec<u8>,
    /// The gas used, the interpreter's per-page charge for the
    /// program's memory included.
    pub gas: u64,
    pub heap: GuestHeap,
}

/// Runs the script `input` on the program, or says how it stopped if
/// it did not halt with an output.
pub fn run(program: &[u8], input: &[u8]) -> Result<Run, String> {
    run_with(program, input, MemoryModel::Sparse)
}

/// [`run`], with guest memory in one flat image.
pub fn run_flat(program: &[u8], input: &[u8]) -> Result<Run, String> {
    run_with(program, input, MemoryModel::Flat)
}

fn run_with(program: &[u8], input: &[u8], model: MemoryModel) -> Result<Run, String> {
    let invocation =
        refine::execute_with(program, input, GAS, model).map_err(|e| format!("not run: {e:?}"))?;
    if invocation.exit != ExitReason::Halt {
        return Err(format!("exit {:?}", invocation.exit));
    }
    let mut output = invocation.output().ok_or("no readable output")?;
    let trailer = output
        .len()
        .checked_sub(32)
        .ok_or("output shorter than the heap trailer")?;
    let stats: Vec<u64> = output[trailer..]
        .chunks(8)
        .map(|word| u64::from_le_bytes(word.try_into().unwrap()))
        .collect();
    output.truncate(trailer);
    Ok(Run {
        output,
        gas: invocation.gas_used,
        heap: GuestHeap {
            allocations: stats[0],
            bytes: stats[1],
            peak: stats[2],
            arena: stats[3],
        },
    })
}
