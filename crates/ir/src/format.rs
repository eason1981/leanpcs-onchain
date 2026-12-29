//! The files a prover writes and the toolbox reads. Each is a JSON envelope:
//!
//! ```json
//! { "format": "leanpcs-onchain/ir", "version": 3, "sha256": "…", "body": { … } }
//! ```
//!
//! `sha256` is the SHA-256 of the body's canonical encoding (compact JSON, fields in declaration order); a reader
//! refuses another format, another version, an unknown field or a body that does not hash to it. The hash pins the
//! body, not the file's bytes (key order, whitespace, hex case): `fixtures/SHA256SUMS` pins those of the committed
//! fixtures. The formats:
//!
//! - [`IR`]: a [`Program`], the verifier recorded;
//! - [`INSTANCE`]: [`InstanceParams`], what the program was recorded for (the field, the public-input adapter its
//!   contract takes, where it came from);
//! - [`PROOF`]: [`ProofFixture`], a proof: the proof frame's key, the public input and its preimage, the stream, the
//!   PCS claims and the statement it returns;
//! - [`ORACLE`]: [`Oracle`], another compiler's contract for the same instance, for differential tests.
//!
//! Version 3 claims have no out-of-domain answer; files of an earlier version are refused.

use std::collections::BTreeMap;

use lpevm_field::FieldId;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::Program;
use crate::hex::{B32, B40, Bytes};

pub const IR: &str = "leanpcs-onchain/ir";
pub const INSTANCE: &str = "leanpcs-onchain/instance";
pub const PROOF: &str = "leanpcs-onchain/proof";
pub const ORACLE: &str = "leanpcs-onchain/oracle";

/// The version every format is at.
pub const VERSION: u32 = 3;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<T> {
    format: String,
    version: u32,
    sha256: String,
    body: T,
}

/// The SHA-256 of a body's canonical encoding.
pub fn body_digest<T: Serialize>(body: &T) -> [u8; 32] {
    Sha256::digest(serde_json::to_vec(body).expect("serializable")).into()
}

/// A file of `format` holding `body`.
pub fn write<T: Serialize>(format: &str, body: &T) -> String {
    let envelope = Envelope {
        format: format.to_string(),
        version: VERSION,
        sha256: crate::hex::encode(&body_digest(body)),
        body,
    };
    let mut s = serde_json::to_string_pretty(&envelope).expect("serializable");
    s.push('\n');
    s
}

/// A file that is not what its reader expects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatError(pub String);

impl std::fmt::Display for FormatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FormatError {}

/// The body of a file of `format`, its version and hash checked.
pub fn read<T: Serialize + DeserializeOwned>(format: &str, text: &str) -> Result<T, FormatError> {
    let e: Envelope<T> = serde_json::from_str(text).map_err(|e| FormatError(format!("{format}: {e}")))?;
    if e.format != format {
        return Err(FormatError(format!("a {} file, not {format}", e.format)));
    }
    if e.version != VERSION {
        return Err(FormatError(format!("{format} version {}, not {VERSION}", e.version)));
    }
    let digest = crate::hex::encode(&body_digest(&e.body));
    if digest != e.sha256 {
        return Err(FormatError(format!(
            "{format}: the body hashes to {digest}, not {}",
            e.sha256
        )));
    }
    Ok(e.body)
}

/// A program file, its program validated.
pub fn read_program(text: &str) -> Result<Program, FormatError> {
    let p: Program = read(IR, text)?;
    p.validate().map_err(|e| FormatError(e.to_string()))?;
    Ok(p)
}

/// What a program was recorded for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstanceParams {
    pub description: String,
    pub field: FieldId,
    /// The SHA-256 of the program ([`Program::digest`]).
    pub program_sha256: B32,
    /// The public-input adapter its contract takes (`lpevm-codegen`'s names: `raw`, `statement-root`).
    pub public_input: String,
    /// How many PCS claims a proof's statement is of (the given hashes and the claims the contract encodes).
    pub statement_claims: usize,
    /// Free-form provenance and shape parameters (the recorder that wrote it, its source's version, sizes).
    pub params: BTreeMap<String, String>,
}

/// A proof of an instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofFixture {
    pub description: String,
    /// The SHA-256 of the program the proof is for.
    pub program_sha256: B32,
    /// The proof frame's key (32 bytes: the PIOP contract's address, then 12 zero bytes), which the seed hashes with
    /// the rest of the resolved claim.
    pub key: Bytes,
    /// The statement's digest `S` and the root `R` the public input binds (the `statement-root` adapter), if any.
    pub statement: Option<B32>,
    pub root: Option<B32>,
    /// The program's public input.
    pub public_input: B32,
    pub stream: Bytes,
    /// The PCS claims the proof's statement is of, each encoded, in order: those whose hashes the stream starts with,
    /// then those the contract encodes.
    pub claims: Vec<Bytes>,
    /// The statement the contract returns: the leanPCS EIP draft's `pcs_statement` of `claims`.
    pub pcs_statement: B40,
    /// Free-form provenance (the block, the shape).
    pub params: BTreeMap<String, String>,
}

/// Another compiler's contract for the program's instance: the differential oracle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Oracle {
    pub description: String,
    pub program_sha256: B32,
    /// Its runtime code, called with the `raw` public-input layout.
    pub code: Bytes,
    /// Its execution gas on the proof fixture, in EIP-8141's pure context, as its own test machine measured it.
    pub execution_gas: u64,
    pub params: BTreeMap<String, String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_body_or_header_is_refused() {
        let body = Oracle {
            description: "x".into(),
            program_sha256: B32([1; 32]),
            code: Bytes(vec![0x5f, 0x5f, 0xfd]),
            execution_gas: 7,
            params: BTreeMap::new(),
        };
        let text = write(ORACLE, &body);
        assert_eq!(read::<Oracle>(ORACLE, &text).unwrap(), body);
        assert!(read::<Oracle>(PROOF, &text).is_err(), "another format");
        let changed = text.replace("\"execution_gas\": 7", "\"execution_gas\": 8");
        assert_ne!(changed, text);
        assert!(read::<Oracle>(ORACLE, &changed).is_err(), "a changed body");
        let version = format!("\"version\": {VERSION}");
        let earlier = text.replace(&version, &format!("\"version\": {}", VERSION - 1));
        assert_ne!(earlier, text);
        assert!(read::<Oracle>(ORACLE, &earlier).is_err(), "another version");
        let extra = text.replace("\"execution_gas\": 7", "\"execution_gas\": 7, \"junk\": 1");
        assert!(read::<Oracle>(ORACLE, &extra).is_err(), "an unknown body field");
        let extra = text.replace(&version, &format!("{version}, \"junk\": 1"));
        assert_ne!(extra, text);
        assert!(read::<Oracle>(ORACLE, &extra).is_err(), "an unknown envelope field");
    }

    #[test]
    fn an_unknown_nested_field_is_refused() {
        let ok: crate::Node = serde_json::from_str(r#"{"Input":{"offset":0,"len":1}}"#).unwrap();
        assert_eq!(ok, crate::Node::Input { offset: 0, len: 1 });
        assert!(serde_json::from_str::<crate::Node>(r#"{"Input":{"offset":0,"len":1,"junk":1}}"#).is_err());
    }
}
