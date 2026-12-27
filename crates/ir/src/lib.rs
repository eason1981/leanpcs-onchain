//! A verifier, recorded: the intermediate representation the code generator compiles.
//!
//! A verifier written over a symbolic scalar is run once on the [`Recorder`]: every value it computes becomes a
//! [`Node`] of a graph with shared subterms, every read of its proof an input at a byte offset, every Fiat–Shamir
//! challenge a hash of the transcript, and every check it makes a [`Check`]. The result, a [`Program`], says nothing
//! about the EVM: the code generator (`lpevm-codegen`) turns it into a contract, and [`eval`] computes it in Rust, the
//! reference the contract is checked against.
//!
//! The file formats a prover writes and this toolbox reads ([`mod@format`]) carry a version header and the SHA-256 of
//! their body.

pub mod claim;
pub mod eval;
pub mod format;
pub mod hash;
pub mod hex;
mod program;
mod recorder;

pub use program::*;
pub use recorder::{Recorder, Sym};

/// Keccak-256, as the EVM's `KECCAK256`.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    use sha3::{Digest, Keccak256};
    Keccak256::digest(data).into()
}
