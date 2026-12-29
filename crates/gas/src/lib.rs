//! What a leanPCS proof frame costs, as a report (JSON and markdown) and a threshold check.
//!
//! **Pricing** (the leanPCS EIP draft at leanPCS commit e1314509, "Gas"): the contract is the PIOP contract of a
//! leanPCS proof frame, `data = claim ‖ statement ‖ transcript` with `claim = k ‖ m ‖ key ‖ msg`. The frame is charged
//! its whole `limits.execution`: `COLD_ACCOUNT_ACCESS` (2,600), which `LEANPCS_VERIFIER` charges for the PIOP
//! contract, and the PIOP contract's gas in the pure context. Its gas is the larger of the standard `4 · tokens +
//! execution + PCS_GAS` (EIP-8141's tokens: the claim's bytes at 1 a zero byte and 4 a nonzero byte, the proof's at 4
//! a byte whatever its value) and EIP-7976's floor `64 · len(data) + PCS_GAS`. `PCS_GAS` (5,000, provisional) is what
//! the frame adds to EIP-8288's `dependency_proof_gas`, whatever its number of claims. The rows leave out
//! `FRAME_TX_INTRINSIC_COST` and the per-frame costs, as leanPCS's reports do.
//!
//! Every report names its field and `FIELD_MUL`'s price: with the 192-bit field and the draft's provisional 10 gas,
//! the numbers are the contract's shape, not a final cost.

pub mod opcodes;

use lpevm_codegen::{Contract, PublicInputAdapter};
use lpevm_ir::Program;
use lpevm_ir::format::ProofFixture;
use lpevm_machine::{COLD_ACCOUNT_ACCESS, Chain, Config, Frame, TX_MAX_GAS_LIMIT, calldata_gas, proof_start};
use serde::{Deserialize, Serialize};

/// The leanPCS EIP draft's `PCS_GAS` (provisional): what each leanPCS proof frame adds, whatever its number of claims.
pub const PCS_GAS: u64 = 5_000;

/// A frame's gas: the standard (data at the standard rate, execution, PCS gas), the floor (64 a byte, PCS gas), and
/// the larger, which the transaction pays.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxGas {
    pub standard: u64,
    pub floor: u64,
    pub total: u64,
}

impl TxGas {
    fn of(standard: u64, floor: u64) -> Self {
        Self {
            standard,
            floor,
            total: standard.max(floor),
        }
    }
}

/// EIP-8141's tokens of a proof frame's `data`: the claim's at 1 a zero byte and 4 a nonzero byte, the proof's at 4 a
/// byte.
fn proof_frame_tokens(data: &[u8]) -> u64 {
    let end = proof_start(data).unwrap_or(data.len());
    let claim: u64 = data[..end].iter().map(|&b| if b == 0 { 1 } else { 4 }).sum();
    claim + 4 * (data.len() - end) as u64
}

/// The gas of a leanPCS proof frame of `data` whose `limits.execution` is `execution`, charged in full (see the
/// crate's documentation).
pub fn proof_frame_gas(data: &[u8], execution: u64) -> TxGas {
    TxGas::of(
        4 * proof_frame_tokens(data) + execution + PCS_GAS,
        64 * data.len() as u64 + PCS_GAS,
    )
}

/// A legacy transaction (a deployment): its base, then the larger of the calldata at the standard rate plus the
/// execution and the calldata at EIP-7976's floor.
pub fn tx_legacy(calldata: &[u8], execution: u64) -> u64 {
    21_000 + (calldata_gas(calldata) + execution).max(64 * calldata.len() as u64)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Named {
    pub name: String,
    pub gas: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpcodeGas {
    pub opcode: String,
    pub count: u64,
    pub gas: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deployment {
    pub code_bytes: usize,
    pub init_code_bytes: usize,
    /// Gas used less the base cost and the init code at the standard rate (the creation's 32,000, its init code's 2 a
    /// word, the code deposit of 200 a byte, and the constructor's execution).
    pub execution: u64,
    /// The creation transaction's gas with its base and EIP-7976's floor.
    pub tx: u64,
}

/// Another compiler's contract on the same proof, in the pure context.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OracleGas {
    pub description: String,
    pub code_bytes: usize,
    pub execution: u64,
    /// Ours with the same (`raw`) public-input layout, and `(ours - theirs) / theirs` in percent.
    pub ours_execution: u64,
    pub delta_percent: f64,
}

/// A leanPCS proof frame's report. The fields a base branch's report may lack have defaults, so that it reads as a
/// baseline (only its execution and code size are used).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub name: String,
    pub field: String,
    pub field_mul_gas: u64,
    pub public_input: String,
    pub code_bytes: usize,
    pub max_code_bytes: usize,
    #[serde(default)]
    pub max_init_code_bytes: usize,
    /// The frame's `data`: its bytes, its claim's (`k ‖ m ‖ key ‖ msg`), its transcript's (the stream).
    #[serde(default)]
    pub proof_frame_bytes: usize,
    #[serde(default)]
    pub claim_bytes: usize,
    pub stream_bytes: usize,
    /// The PIOP contract's gas in the pure context, and the frame's `limits.execution` (that and the cold access).
    pub execution: u64,
    #[serde(default)]
    pub proof_frame_execution_limit: u64,
    pub phases: Vec<Named>,
    pub opcodes: Vec<OpcodeGas>,
    pub field_muls: usize,
    pub xors: usize,
    pub hashes: usize,
    pub checks: usize,
    /// The statement's claims: the hashes the stream gives, the claims the contract encodes.
    #[serde(default)]
    pub given_hashes: usize,
    #[serde(default)]
    pub claims_encoded: usize,
    pub memory_words: usize,
    /// The frame's gas.
    #[serde(default)]
    pub tx: TxGas,
    pub deployment: Deployment,
    pub oracle: Option<OracleGas>,
}

/// The frame data of `proof` for `contract` with `adapter`: `claim ‖ statement ‖ stream`.
pub fn frame_data(adapter: &dyn PublicInputAdapter, proof: &ProofFixture) -> Vec<u8> {
    let key: [u8; 32] = proof.key.0.as_slice().try_into().expect("a 32-byte key");
    Frame::leanpcs(
        &key,
        &msg_of(adapter, proof),
        &proof.pcs_statement.0,
        &proof.stream.0,
        0,
    )
    .data
}

/// Run `contract` (compiled from `program` with `adapter`, not measuring) as the PIOP contract of `proof`'s leanPCS
/// proof frame, installed where the key names, and report its gas. Panics unless `LEANPCS_VERIFIER` accepts.
pub fn report(
    name: &str,
    program: &Program,
    contract: &Contract,
    adapter: &dyn PublicInputAdapter,
    proof: &ProofFixture,
    config: Config,
) -> Report {
    let data = frame_data(adapter, proof);
    let mut chain = Chain::new(config);
    chain.install(lpevm_machine::Address::from_slice(&proof.key.0[..20]), &contract.code);
    let verification = chain.leanpcs_verifier(&data, TX_MAX_GAS_LIMIT);
    let outcome = verification.outcome.expect("the PIOP contract runs");
    assert!(
        verification.accepted,
        "LEANPCS_VERIFIER accepts the frame: {:?}",
        outcome.failure
    );
    let execution = outcome.execution - COLD_ACCOUNT_ACCESS;
    let total: u64 = outcome.gas_by_pc.iter().sum();
    assert_eq!(total, execution, "the instructions' gas is the execution's");

    let mut phases: Vec<Named> = Vec::new();
    for (pc, &gas) in outcome.gas_by_pc.iter().enumerate().filter(|(_, g)| **g > 0) {
        let phase = &contract.phases[contract.phase_of[pc] as usize];
        match phases.iter_mut().find(|p| &p.name == phase) {
            Some(p) => p.gas += gas,
            None => phases.push(Named {
                name: phase.clone(),
                gas,
            }),
        }
    }
    phases.sort_by_key(|p| std::cmp::Reverse(p.gas));

    let init = lpevm_codegen::creation_code(&contract.code);
    let mut deployer = Chain::new(config);
    let (address, deployed) = deployer.deploy(&init);
    let address = address.expect("the contract deploys");
    assert_eq!(deployer.code(address), contract.code);

    let limit = outcome.execution;
    let claim_bytes = proof_start(&data).expect("a leanPCS proof frame");
    let s = &contract.stats;
    Report {
        name: name.to_string(),
        field: program.field.label().to_string(),
        field_mul_gas: config.field_mul_gas,
        public_input: adapter.name().to_string(),
        code_bytes: contract.code.len(),
        max_code_bytes: lpevm_codegen::MAX_CODE,
        max_init_code_bytes: lpevm_codegen::MAX_INIT_CODE,
        proof_frame_bytes: data.len(),
        claim_bytes,
        stream_bytes: proof.stream.0.len(),
        execution,
        proof_frame_execution_limit: limit,
        phases,
        opcodes: opcodes::by_opcode(&contract.code, &outcome.gas_by_pc),
        field_muls: s.field_muls,
        xors: s.xors,
        hashes: s.hashes,
        checks: s.checks,
        given_hashes: s.given,
        claims_encoded: s.claims,
        memory_words: s.memory_words,
        tx: proof_frame_gas(&data, limit),
        deployment: Deployment {
            code_bytes: contract.code.len(),
            init_code_bytes: init.len(),
            execution: deployed.execution,
            tx: tx_legacy(&init, deployed.execution),
        },
        oracle: None,
    }
}

/// The message `adapter` takes for `proof`: `S ‖ R`, or the public input.
pub fn msg_of(adapter: &dyn PublicInputAdapter, proof: &ProofFixture) -> Vec<u8> {
    match adapter.prefix_len() {
        32 => proof.public_input.0.to_vec(),
        64 => {
            let (s, r) = (proof.statement.expect("S"), proof.root.expect("R"));
            [s.0, r.0].concat()
        }
        n => panic!("an adapter message of {n} bytes"),
    }
}

impl Report {
    /// The report as markdown.
    pub fn markdown(&self) -> String {
        let mut s = String::new();
        let mut line = |t: String| {
            s.push_str(&t);
            s.push('\n');
        };
        line(format!("# Gas: {}", self.name));
        line(String::new());
        line(format!(
            "Field {}; `FIELD_MUL` {} gas (provisional). Public input: `{}`. The contract is a leanPCS proof frame's \
             PIOP contract, measured on the test machine (revm 27.1.0, Cancun rules, EIP-8141's pure context and \
             EIP-8563's `KECCAKF1600` emulated). The frame's gas is the leanPCS EIP draft's (leanPCS e1314509): a flat \
             `PCS_GAS` of {} per proof frame and at most {} claims a statement, without \
             `FRAME_TX_INTRINSIC_COST` and the per-frame costs, as leanPCS's reports do.",
            self.field,
            self.field_mul_gas,
            self.public_input,
            PCS_GAS,
            lpevm_ir::hash::MAX_PCS_CLAIMS_PER_STATEMENT
        ));
        line(String::new());
        line("| | |".into());
        line("|---|---:|".into());
        let row = |k: &str, v: String| format!("| {k} | {v} |");
        line(row(
            "execution (PIOP contract, pure context)",
            self.execution.to_string(),
        ));
        line(row(
            "proof frame data",
            format!(
                "{} B: claim {} B, statement 40 B, transcript {} B",
                self.proof_frame_bytes, self.claim_bytes, self.stream_bytes
            ),
        ));
        line(row(
            "statement",
            format!(
                "{} claims: {} hashes given by the transcript, {} encoded by the contract",
                self.given_hashes + self.claims_encoded,
                self.given_hashes,
                self.claims_encoded
            ),
        ));
        line(row(
            "proof frame gas",
            format!(
                "`limits.execution` {} (cold access {} included), `PCS_GAS` {}: standard {} / floor {} → **{}**",
                self.proof_frame_execution_limit,
                COLD_ACCOUNT_ACCESS,
                PCS_GAS,
                self.tx.standard,
                self.tx.floor,
                self.tx.total
            ),
        ));
        line(row(
            "code",
            format!("{} B of {} (EIP-170)", self.code_bytes, self.max_code_bytes),
        ));
        line(row(
            "deployment",
            format!(
                "init code {} B of {} (EIP-3860); execution {}; tx {} (base and EIP-7976 floor included)",
                self.deployment.init_code_bytes,
                self.max_init_code_bytes,
                self.deployment.execution,
                self.deployment.tx
            ),
        ));
        line(row(
            "IR nodes computed",
            format!(
                "{} products, {} sums, {} transcript and adapter hashes, {} verifier check(s); memory {} words",
                self.field_muls, self.xors, self.hashes, self.checks, self.memory_words
            ),
        ));
        if let Some(o) = &self.oracle {
            line(row(
                "oracle",
                format!(
                    "{}: {} B, execution {} (pure context); ours on the same (`raw`) layout {}, {:+.2}%",
                    o.description, o.code_bytes, o.execution, o.ours_execution, o.delta_percent
                ),
            ));
        }
        line(String::new());
        line("## Execution by phase".into());
        line(String::new());
        line("| phase | gas |".into());
        line("|---|---:|".into());
        for p in &self.phases {
            line(format!("| {} | {} |", p.name, p.gas));
        }
        line(String::new());
        line("## Execution by instruction".into());
        line(String::new());
        line("| instruction | count | gas |".into());
        line("|---|---:|---:|".into());
        for o in &self.opcodes {
            line(format!("| {} | {} | {} |", o.opcode, o.count, o.gas));
        }
        s
    }
}

/// Bounds a report must keep.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Thresholds {
    /// The `FIELD_MUL` price the check runs at: the committed report must be at it.
    pub field_mul_gas: u64,
    pub execution_max: u64,
    /// The proof frame's gas.
    pub tx_max: u64,
    pub code_bytes_max: usize,
    /// The largest regression against the baseline report (the base branch's), in percent, of the execution and the
    /// code size.
    pub regression_percent_max: f64,
    /// The largest `|ours - oracle| / oracle`, in percent.
    pub oracle_delta_percent_max: f64,
}

/// The bounds `report` breaks against `thresholds` and the `baseline` report.
pub fn check(report: &Report, baseline: &Report, thresholds: &Thresholds) -> Vec<String> {
    let mut broken = Vec::new();
    // A pure-context verifier can call precompiles only, no library: it is one contract, under both limits.
    if report.code_bytes > lpevm_codegen::MAX_CODE {
        broken.push(format!(
            "runtime code {} B > EIP-170's {}",
            report.code_bytes,
            lpevm_codegen::MAX_CODE
        ));
    }
    if report.deployment.init_code_bytes > lpevm_codegen::MAX_INIT_CODE {
        broken.push(format!(
            "init code {} B > EIP-3860's {}",
            report.deployment.init_code_bytes,
            lpevm_codegen::MAX_INIT_CODE
        ));
    }
    if report.execution > thresholds.execution_max {
        broken.push(format!("execution {} > {}", report.execution, thresholds.execution_max));
    }
    if report.tx.total > thresholds.tx_max {
        broken.push(format!("proof frame gas {} > {}", report.tx.total, thresholds.tx_max));
    }
    if report.code_bytes > thresholds.code_bytes_max {
        broken.push(format!("code {} B > {}", report.code_bytes, thresholds.code_bytes_max));
    }
    let worse = |now: f64, then: f64| 100.0 * (now - then) / then;
    let r = worse(report.execution as f64, baseline.execution as f64);
    if r > thresholds.regression_percent_max {
        broken.push(format!("execution {:+.2}% against the baseline report", r));
    }
    let r = worse(report.code_bytes as f64, baseline.code_bytes as f64);
    if r > thresholds.regression_percent_max {
        broken.push(format!("code size {:+.2}% against the baseline report", r));
    }
    if let Some(o) = &report.oracle
        && o.delta_percent.abs() > thresholds.oracle_delta_percent_max
    {
        broken.push(format!("{:+.2}% against the oracle", o.delta_percent));
    }
    broken
}

#[cfg(test)]
mod tests {
    use super::*;

    fn committed() -> (Report, Thresholds) {
        let report = serde_json::from_str(include_str!("../../../gas/pi2-reference.json")).unwrap();
        let mut t: std::collections::BTreeMap<String, Thresholds> =
            serde_json::from_str(include_str!("../../../gas/thresholds.json")).unwrap();
        (report, t.remove("pi2-reference").unwrap())
    }

    /// EIP-170's and EIP-3860's limits hold whatever the thresholds allow.
    #[test]
    fn the_size_limits_are_enforced() {
        let (report, mut t) = committed();
        t.code_bytes_max = usize::MAX;
        assert!(check(&report, &report, &t).is_empty());
        let mut big = report.clone();
        big.code_bytes = lpevm_codegen::MAX_CODE;
        big.deployment.init_code_bytes = lpevm_codegen::MAX_INIT_CODE;
        assert!(check(&big, &big, &t).is_empty(), "at the limits");
        big.code_bytes += 1;
        let broken = check(&big, &big, &t);
        assert!(broken.len() == 1 && broken[0].contains("EIP-170"), "{broken:?}");
        big.code_bytes -= 1;
        big.deployment.init_code_bytes += 1;
        let broken = check(&big, &big, &t);
        assert!(broken.len() == 1 && broken[0].contains("EIP-3860"), "{broken:?}");
    }

    /// The proof frame's pricing: the claim's bytes at 16/4, the proof's at 16 whatever their value, the execution
    /// in full, `PCS_GAS` on both sides (leanPCS's `proof_frame_gas` test).
    #[test]
    fn proof_frame_pricing() {
        let mut key = [0u8; 32];
        key[..20].fill(7);
        let data = Frame::leanpcs(&key, &[0; 32], &[0; 40], &[0], 0).data;
        let g = proof_frame_gas(&data, 100);
        let claim = 2 * 16 + 20 * 16 + 12 * 4 + 32 * 4;
        assert_eq!(g.standard, claim + 41 * 16 + 100 + PCS_GAS);
        assert_eq!(g.floor, 64 * (66 + 41) + PCS_GAS);
        assert_eq!(g.total, g.standard.max(g.floor));
    }
}
