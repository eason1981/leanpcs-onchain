//! leanPCS's π2 verifier of an instance (`leanvm_rec::pi2::contract`), as a program of this toolbox, and leanPCS's own
//! contract for it.
//!
//! The instance is built by whoever has π2's circuit (a prover: π2's circuit is compiled from its π1's recorded
//! verifier); this crate needs only the instance and the recorded π2 verifier, and writes nothing.

use std::collections::BTreeMap;

use leanvm_rec::pi2::circuit::Read;
use leanvm_rec::pi2::contract::{Instance, Recorded, calls, compile_verifier};
use leanvm_rec::pi2::verifier::Spec;
use lpevm_ir::Program;
use lpevm_ir::format::InstanceParams;
use lpevm_ir::hex::B32;

use crate::{Entry, Unsupported, UpEnding, from_graph};

/// The pinned leanPCS commit.
pub const LEANPCS_REV: &str = "78afe6408383550547aee57392aa265bd4aabab7";

/// How π2's contract is entered: π2's transcript name (its fold's), the instance's IV, the stream's length.
pub fn entry(inst: &Instance, recorded: &Recorded) -> Entry {
    Entry {
        name: inst.spec.name().to_vec(),
        iv: inst.iv,
        stream_len: recorded.stream_len,
    }
}

/// How many of π1's claim hashes π2's stream starts with (those π2's circuit computes): leanPCS's
/// `pi2::contract::given_hashes`, which it does not export.
pub fn given_hashes(spec: &Spec) -> usize {
    let hashes = spec.reads.iter().take_while(|r| **r == Read::Hash).count();
    assert_eq!(
        spec.reads.iter().filter(|r| **r == Read::Hash).count(),
        hashes,
        "the hashes are read first"
    );
    hashes
}

/// π2's verifier of `inst` as a program: it returns the statement π2's contract returns, of the same given hashes and
/// claims.
pub fn program(inst: &Instance, recorded: &Recorded) -> Result<Program, Unsupported> {
    let claims = calls(inst, recorded);
    let ending = UpEnding::Statement {
        given: given_hashes(inst.spec),
        claims: &claims,
    };
    from_graph(&recorded.graph, &entry(inst, recorded), ending)
}

/// leanPCS's own π2 contract of `inst` (its verifying build): the differential oracle.
pub fn oracle_code(inst: &Instance, recorded: &Recorded) -> Vec<u8> {
    compile_verifier(inst, recorded, false).code
}

/// The instance file's body for `program`, whose contract takes the public-input adapter `public_input` (`raw` for
/// leanPCS's own calldata, `statement-root` for `S ‖ R`), with `params` (the shape and provenance the prover adds).
pub fn instance_params(
    description: &str,
    program: &Program,
    public_input: &str,
    mut params: BTreeMap<String, String>,
) -> InstanceParams {
    debug_assert!(matches!(public_input, "raw" | "statement-root"), "an adapter name");
    params.insert("leanpcs_rev".into(), LEANPCS_REV.into());
    let name = String::from_utf8_lossy(&program.transcript.name.0).into_owned();
    params.insert("transcript_name".into(), name);
    InstanceParams {
        description: description.into(),
        field: program.field,
        program_sha256: B32(program.digest()),
        public_input: public_input.into(),
        statement_claims: program.given() + program.claims().len(),
        params,
    }
}
