#![doc = include_str!("../README.md")]
//! Implementation of Pluggable Anonymous Credentials
//! Top-level API for ASM scheme.
//! See Section 4 of [bdks25](https://eprint.iacr.org/2026/XXX).
//!
//! Public API for use by examples and external crates.
pub mod core;
pub mod plugin;
pub mod predicate;
pub mod display;
mod error;
pub(crate) mod utils;
pub(crate) mod helper;
