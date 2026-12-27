//! A fixture directory and what the command line does with it.
//!
//! A fixture directory holds `program.json` (the verifier's IR), `instance.json` (what it was recorded for),
//! `proof.json` (a proof) and, optionally, `oracle.json` (another compiler's contract for the same instance).

use std::path::Path;

use lpevm_codegen::{Contract, Options, PublicInputAdapter, Raw, StatementRootBinding, compile};
use lpevm_gas::{OracleGas, Report, Thresholds};
use lpevm_ir::Program;
use lpevm_ir::format::{self, InstanceParams, Oracle, ProofFixture};
use lpevm_ir::hash::{H40_BYTES, claim_hash, pcs_statement};
use lpevm_machine::{Address, Chain, Config, Outcome, TX_MAX_GAS_LIMIT, Verification};

/// A fixture directory, read and cross-checked: every file is of the same program.
pub struct Fixture {
    pub program: Program,
    pub instance: InstanceParams,
    pub proof: ProofFixture,
    pub oracle: Option<Oracle>,
}

fn read_text(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

impl Fixture {
    pub fn read(dir: &Path) -> Result<Self, String> {
        let program = format::read_program(&read_text(&dir.join("program.json"))?).map_err(|e| e.to_string())?;
        let instance: InstanceParams =
            format::read(format::INSTANCE, &read_text(&dir.join("instance.json"))?).map_err(|e| e.to_string())?;
        let proof: ProofFixture =
            format::read(format::PROOF, &read_text(&dir.join("proof.json"))?).map_err(|e| e.to_string())?;
        let oracle_path = dir.join("oracle.json");
        let oracle: Option<Oracle> = if oracle_path.exists() {
            Some(format::read(format::ORACLE, &read_text(&oracle_path)?).map_err(|e| e.to_string())?)
        } else {
            None
        };
        let digest = program.digest();
        let mut of = vec![
            ("instance", instance.program_sha256.0),
            ("proof", proof.program_sha256.0),
        ];
        if let Some(o) = &oracle {
            of.push(("oracle", o.program_sha256.0));
        }
        for (name, d) in of {
            if d != digest {
                return Err(format!("{name}.json is not of this program"));
            }
        }
        if instance.field != program.field {
            return Err("instance.json names another field".into());
        }
        let adapter = adapter(&instance.public_input).ok_or_else(|| {
            format!(
                "instance.json names an unknown public-input adapter {}",
                instance.public_input
            )
        })?;
        let (given, encoded) = (program.given(), program.claims().len());
        if proof.claims.len() != instance.statement_claims || proof.claims.len() != given + encoded {
            return Err(format!(
                "proof.json has {} claims; instance.json's statement has {}, the program's {given} + {encoded}",
                proof.claims.len(),
                instance.statement_claims
            ));
        }
        if let Some(k) = (proof.claims.iter()).position(|c| lpevm_ir::claim::decode(program.field, &c.0).is_none()) {
            return Err(format!("proof.json's claim {k} is not a well-formed claim"));
        }
        if pcs_statement(&proof.claims.iter().map(|c| &c.0).collect::<Vec<_>>()) != proof.pcs_statement.0 {
            return Err("proof.json's statement is not its claims'".into());
        }
        let stream = &proof.stream.0;
        if stream.len() < H40_BYTES * given
            || (0..given).any(|k| stream[H40_BYTES * k..H40_BYTES * (k + 1)] != claim_hash(&proof.claims[k].0))
        {
            return Err("proof.json's stream does not start with its given claims' hashes".into());
        }
        let key = &proof.key.0;
        if key.len() != lpevm_codegen::KEY_BYTES
            || key[lpevm_codegen::PIOP_BYTES..].iter().any(|&b| b != 0)
            || key.iter().all(|&b| b == 0)
        {
            return Err("proof.json's key is not a PIOP contract's address and 12 zero bytes".into());
        }
        if adapter.prefix_len() == 64 && (proof.statement.is_none() || proof.root.is_none()) {
            return Err("proof.json lacks S or R, which the adapter takes".into());
        }
        if adapter.public_input(&lpevm_gas::msg_of(adapter.as_ref(), &proof)) != proof.public_input.0 {
            return Err("proof.json's public input is not the adapter's".into());
        }
        Ok(Self {
            program,
            instance,
            proof,
            oracle,
        })
    }

    /// The adapter the instance's contract takes.
    pub fn adapter(&self) -> Box<dyn PublicInputAdapter> {
        adapter(&self.instance.public_input).expect("a known adapter")
    }

    /// The proof frame's key.
    pub fn key(&self) -> [u8; 32] {
        self.proof.key.0.as_slice().try_into().expect("a checked key")
    }

    /// Where the key installs the PIOP contract.
    pub fn address(&self) -> Address {
        Address::from_slice(&self.proof.key.0[..lpevm_codegen::PIOP_BYTES])
    }

    /// The PIOP contract's input for `adapter`: the resolved claim, then the stream.
    pub fn input(&self, adapter: &dyn PublicInputAdapter) -> Vec<u8> {
        lpevm_codegen::calldata(
            &self.key(),
            &lpevm_gas::msg_of(adapter, &self.proof),
            &self.proof.stream.0,
        )
    }

    /// The program's contract with `adapter`.
    pub fn contract(&self, adapter: &dyn PublicInputAdapter, measure: bool) -> Contract {
        compile(&self.program, &Options { adapter, measure })
    }

    /// A chain with `code` where the key names.
    pub fn chain(&self, config: Config, code: &[u8]) -> Chain {
        let mut chain = Chain::new(config);
        chain.install(self.address(), code);
        chain
    }

    /// `code` run in the pure context on the input for `adapter`, with ample gas.
    pub fn run(&self, config: Config, code: &[u8], adapter: &dyn PublicInputAdapter) -> Outcome {
        self.chain(config, code)
            .execute_pure(self.address(), &self.input(adapter), TX_MAX_GAS_LIMIT)
    }

    /// `LEANPCS_VERIFIER` on the proof's leanPCS proof frame, `code` its PIOP contract, with ample gas.
    pub fn verify(&self, config: Config, code: &[u8]) -> Verification {
        let adapter = self.adapter();
        let data = lpevm_gas::frame_data(adapter.as_ref(), &self.proof);
        self.chain(config, code).leanpcs_verifier(&data, TX_MAX_GAS_LIMIT)
    }

    /// The gas report of the instance's contract, with the oracle's execution (on the `raw` layout, in the pure
    /// context) if there is one. Fails when the contract or the oracle does not return the proof's statement.
    pub fn report(&self, name: &str, config: Config) -> Result<Report, String> {
        assert_eq!(
            config.field, self.program.field,
            "the machine multiplies in the program's field"
        );
        let adapter = self.adapter();
        let contract = self.contract(adapter.as_ref(), false);
        let v = self.verify(config, &contract.code);
        if !v.accepted {
            return Err(format!(
                "LEANPCS_VERIFIER does not accept the proof frame: {:?}",
                v.outcome.and_then(|o| o.failure)
            ));
        }
        let mut report = lpevm_gas::report(name, &self.program, &contract, adapter.as_ref(), &self.proof, config);
        if let Some(o) = &self.oracle {
            let raw = self.contract(&Raw, false);
            let statement = Some(self.proof.pcs_statement.0.to_vec());
            let ours = self.run(config, &raw.code, &Raw);
            let theirs = self.run(config, &o.code.0, &Raw);
            if ours.output != statement || theirs.output != statement {
                return Err(format!(
                    "on the raw layout, ours returns the statement: {}, the oracle: {}",
                    ours.output == statement,
                    theirs.output == statement
                ));
            }
            report.oracle = Some(OracleGas {
                description: o.description.clone(),
                code_bytes: o.code.0.len(),
                execution: theirs.execution,
                ours_execution: ours.execution,
                delta_percent: 100.0 * (ours.execution as f64 - theirs.execution as f64) / theirs.execution as f64,
            });
        }
        Ok(report)
    }
}

/// The adapter of a name an instance file records.
pub fn adapter(name: &str) -> Option<Box<dyn PublicInputAdapter>> {
    match name {
        "raw" => Some(Box::new(Raw)),
        "statement-root" => Some(Box::new(StatementRootBinding::default())),
        _ => None,
    }
}

/// Thresholds as `gas/thresholds.json` holds them: by report name.
pub fn read_thresholds(path: &Path) -> Result<std::collections::BTreeMap<String, Thresholds>, String> {
    serde_json::from_str(&read_text(path)?).map_err(|e| format!("{}: {e}", path.display()))
}
