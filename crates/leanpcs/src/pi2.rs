//! leanPCS's π2 verifier of an instance (`leanvm_rec::pi2::contract`), as a program of this toolbox, and leanPCS's own
//! contract for it.
//!
//! The instance is built by whoever has π2's circuit (a prover: π2's circuit is compiled from its π1's recorded
//! verifier); this crate needs only the instance and the recorded π2 verifier, and writes nothing.

use std::collections::BTreeMap;

use leanvm_rec::pi2::contract::{Instance, Recorded, calls, compile_verifier, frame_payloads};
use leanvm_rec::pi2::verifier::NAME;
use lpevm_ir::Program;
use lpevm_ir::format::InstanceParams;
use lpevm_ir::hex::B32;

use crate::{Entry, Unsupported, UpEnding, from_graph};

/// The pinned leanPCS commit.
pub const LEANPCS_REV: &str = "38432076ad4b8154f427f4e0eb851e8f799d8dc3";

/// How π2's contract is entered: π2's transcript name, the instance's IV, the stream's length, π1's claims hashed in
/// the circuit read from the frame.
pub fn entry(inst: &Instance, recorded: &Recorded) -> Entry {
    Entry {
        name: NAME,
        iv: inst.iv,
        stream_len: recorded.stream_len,
        frame: frame_payloads(inst.spec),
    }
}

/// π2's verifier of `inst` as a program: it checks the claims π2's contract checks, at the same payloads.
pub fn program(inst: &Instance, recorded: &Recorded) -> Result<Program, Unsupported> {
    let claims = calls(inst, recorded);
    from_graph(&recorded.graph, &entry(inst, recorded), UpEnding::Claims(&claims))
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
    declared_claims: usize,
    mut params: BTreeMap<String, String>,
) -> InstanceParams {
    debug_assert!(matches!(public_input, "raw" | "statement-root"), "an adapter name");
    params.insert("leanpcs_rev".into(), LEANPCS_REV.into());
    params.insert("transcript_name".into(), String::from_utf8_lossy(&NAME).into_owned());
    InstanceParams {
        description: description.into(),
        field: program.field,
        program_sha256: B32(program.digest()),
        public_input: public_input.into(),
        declared_claims,
        params,
    }
}
