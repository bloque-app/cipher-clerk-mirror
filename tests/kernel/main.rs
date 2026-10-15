//! The kernel's specification: every rule it enforces, stated once and
//! run for each value model by `spec!`.

#![cfg(feature = "helpers")]

#[macro_use]
mod support;

mod authority;
mod chains;
mod flags;
mod genesis;
mod kv;
mod labels;
mod properties;
mod surface;
mod transfers;
mod two_phase;
mod voids;
