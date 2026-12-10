//! A fixture directory and what the command line does with it.
//!
//! A fixture directory holds `program.json` (the verifier's IR), `instance.json` (what it was recorded for),
//! `proof.json` (a proof) and, optionally, `oracle.json` (another compiler's contract for the same instance).

use std::path::Path;

use lpevm_codegen::{Contract, Options, PublicInputAdapter, Raw, StatementRootBinding, compile};
use lpevm_gas::{OracleGas, Report, Thresholds};
use lpevm_ir::Program;
use lpevm_ir::format::{self, InstanceParams, Oracle, ProofFixture};
use lpevm_machine::{Config, PcsFrame};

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
        if proof.frame.len() != instance.declared_claims {
            return Err(format!(
                "proof.json's frame has {} claims, instance.json declares {}",
                proof.frame.len(),
                instance.declared_claims
            ));
        }
        if adapter.prefix_len() == 64 && (proof.statement.is_none() || proof.root.is_none()) {
            return Err("proof.json lacks S or R, which the adapter takes".into());
        }
        if adapter.public_input(&lpevm_gas::prefix_of(adapter.as_ref(), &proof)) != proof.public_input.0 {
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

    /// The proof's frame of PCS claims.
    pub fn frame(&self) -> PcsFrame {
        PcsFrame::of(self.proof.frame.iter().map(|c| c.0.clone()))
    }

    /// The calldata of the proof for `adapter`.
    pub fn calldata(&self, adapter: &dyn PublicInputAdapter) -> Vec<u8> {
        lpevm_codegen::calldata(&lpevm_gas::prefix_of(adapter, &self.proof), &self.proof.stream.0, 0)
    }

    /// The program's contract with `adapter`.
    pub fn contract(&self, adapter: &dyn PublicInputAdapter, measure: bool) -> Contract {
        compile(&self.program, &Options { adapter, measure })
    }

    /// The gas report of the instance's contract, with the oracle's execution (on the `raw` layout) if there is one.
    /// Fails when the contract or the oracle does not accept the proof.
    pub fn report(&self, name: &str, config: Config) -> Result<Report, String> {
        assert_eq!(
            config.field, self.program.field,
            "the machine multiplies in the program's field"
        );
        let adapter = self.adapter();
        let contract = self.contract(adapter.as_ref(), false);
        let ran = lpevm_machine::call(config, &contract.code, &self.calldata(adapter.as_ref()), &self.frame());
        if !ran.attests() {
            return Err(format!("the contract does not accept the proof: {:?}", ran.failure));
        }
        let mut report = lpevm_gas::report(name, &self.program, &contract, adapter.as_ref(), &self.proof, config);
        if let Some(o) = &self.oracle {
            let raw = self.contract(&Raw, false);
            let data = self.calldata(&Raw);
            let ours = lpevm_machine::call(config, &raw.code, &data, &self.frame());
            let theirs = lpevm_machine::call(config, &o.code.0, &data, &self.frame());
            if !ours.attests() || !theirs.attests() {
                return Err(format!(
                    "on the raw layout, ours accepts: {}, the oracle accepts: {}",
                    ours.attests(),
                    theirs.attests()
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
