//! What a verifying call costs, as a report (JSON and markdown) and a threshold check.
//!
//! **Pricings.** A verifying call is an EIP-8141 frame transaction; its gas is computed without
//! `FRAME_TX_INTRINSIC_COST` and the per-frame costs (as leanPCS's reports do), and EIP-7976's floor applies (64 gas a
//! byte of every frame's data). Four pricings:
//!
//! - **pre-#15 draft** (the leanPCS EIP draft at leanPCS commit 38432076, superseded upstream by leanPCS PR #15; kept
//!   because leanPCS's own contract, the differential oracle, still has this shape): the frame of PCS claims (a scheme
//!   byte, then 32 bytes a claim) is data of the transaction, and `pcs_gas = 5,000 + 1,000 c` is added to both the
//!   standard gas and the floor;
//! - **ordinary call and `PCS_STATEMENT_GAS`** (an early approximation of leanPCS PR #15, before it was merged): the
//!   ordinary call's pricing with `PCS_STATEMENT_GAS = 60,000` added to both, the frame of claims' bytes not counted;
//! - **EIP-8141 proof frame** (ethereum/EIPs commit 8f98797088; Proof Frames, Gas Accounting): the contract as a proof
//!   frame's verifier, `data = key ‖ msg ‖ proof`; the frame pays its whole `limits.execution`, here the cold access
//!   (2,600) plus the ordinary call's execution, an estimate; the proof's bytes count as non-zero, the floor is 64 a
//!   byte. Bytes and execution only: the contract cannot run in a proof frame yet (its ending reads the frame of
//!   claims), and the claims are not counted;
//! - **merged design** (the leanPCS EIP draft at leanPCS commit 05399590, PR #15 merged), an estimate: a leanPCS proof
//!   frame, whose proof is `statement ‖ piop ‖ piop_key ‖ transcript` (32, 20 and 32 bytes, then the transcript), and
//!   whose verifier `LEANPCS_VERIFIER` runs the PIOP contract in the pure context after charging the cold access. It
//!   is the proof-frame pricing above with the 84 bytes of that header added to the proof, and `PCS_STATEMENT_GAS`,
//!   which the frame adds to EIP-8288's `dependency_proof_gas`, added to both the standard gas and the floor (an
//!   assumption, as in the approximation above: the draft does not say whether the floor includes it). The transcript
//!   is taken as this contract's proof and the execution as its ordinary call's: a PIOP that returns its statement,
//!   rather than checking a frame of claims, would differ; the verifier's own `keccak256(piop ‖ piop_key)` check is
//!   unpriced in the draft and not counted.
//!   `PCS_VERIFY_GAS` (30,000) is a mempool budget, not transaction gas, and is not counted.
//!
//! Every report names its field and `FIELD_MUL`'s price: with the 192-bit field and the draft's provisional 10 gas,
//! the numbers are the contract's shape, not a final cost.

pub mod opcodes;

use lpevm_codegen::{Contract, PublicInputAdapter};
use lpevm_ir::Program;
use lpevm_ir::format::ProofFixture;
use lpevm_machine::{COLD_ACCOUNT_ACCESS, Chain, Config, PcsFrame, calldata_gas};
use serde::{Deserialize, Serialize};

/// The pre-#15 draft's PCS gas: `5,000` if the transaction has claims, and `1,000` a claim.
pub fn pcs_gas_main(claims: usize) -> u64 {
    if claims == 0 { 0 } else { 5_000 + 1_000 * claims as u64 }
}

/// The merged draft's `PCS_STATEMENT_GAS` (provisional), a leanPCS proof frame's share of `dependency_proof_gas`.
pub const PCS_STATEMENT_GAS: u64 = 60_000;

/// The merged draft's `PCS_VERIFY_GAS` (provisional): a mempool budget per statement, not transaction gas.
pub const PCS_VERIFY_GAS: u64 = 30_000;

/// The header of a leanPCS proof frame's proof, before the transcript: `statement` (32), `piop` (20), `piop_key` (32).
pub const LEANPCS_PROOF_HEADER: usize = 32 + 20 + 32;

/// A transaction's gas: the standard (calldata at 16/4, execution, PCS gas), the floor (64 a byte, PCS gas), and the
/// larger, which it pays.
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

/// Pre-#15-draft pricing of a verifying call of `calldata` and `execution`, with a frame of PCS claims of `frame_data`
/// declaring `claims` claims.
pub fn tx_main(calldata: &[u8], execution: u64, frame_data: &[u8], claims: usize) -> TxGas {
    let pcs = pcs_gas_main(claims);
    TxGas::of(
        calldata_gas(calldata) + calldata_gas(frame_data) + execution + pcs,
        64 * (calldata.len() + frame_data.len()) as u64 + pcs,
    )
}

/// The ordinary call's pricing with `PCS_STATEMENT_GAS` added: an early approximation of PR #15 (see the crate's
/// documentation).
pub fn tx_pr15(calldata: &[u8], execution: u64) -> TxGas {
    TxGas::of(
        calldata_gas(calldata) + execution + PCS_STATEMENT_GAS,
        64 * calldata.len() as u64 + PCS_STATEMENT_GAS,
    )
}

/// EIP-8141 pricing of the contract as the verifier of a proof frame (see the crate's documentation): a proof frame of
/// `data = key ‖ msg ‖ proof` and the execution gas limit `execution_limit`, charged in full.
pub fn tx_proof_frame(key: &[u8; 32], msg: &[u8; 32], proof: &[u8], execution_limit: u64) -> TxGas {
    let claim = [&key[..], &msg[..]].concat();
    TxGas::of(
        calldata_gas(&claim) + 16 * proof.len() as u64 + execution_limit,
        64 * (claim.len() + proof.len()) as u64,
    )
}

/// The merged design's pricing (an estimate, see the crate's documentation): a leanPCS proof frame of `data = key ‖
/// msg ‖ statement ‖ piop ‖ piop_key ‖ transcript`, its execution gas limit `execution_limit` charged in full, and
/// `PCS_STATEMENT_GAS`.
pub fn tx_merged(key: &[u8; 32], msg: &[u8; 32], transcript: &[u8], execution_limit: u64) -> TxGas {
    // The header's bytes are placeholders: a proof's bytes are all priced as non-zero.
    let proof = [&[0xffu8; LEANPCS_PROOF_HEADER][..], transcript].concat();
    let frame = tx_proof_frame(key, msg, &proof, execution_limit);
    TxGas::of(frame.standard + PCS_STATEMENT_GAS, frame.floor + PCS_STATEMENT_GAS)
}

/// The proof of the contract's proof frame: the calldata less the frame index, and less the public input, which is
/// the frame's `msg`, with the `raw` adapter (`key` is the code's Keccak-256).
pub fn proof_frame_proof(adapter: &dyn PublicInputAdapter, calldata: &[u8]) -> Vec<u8> {
    assert!(!calldata.is_empty(), "calldata ends with the frame index");
    let skip = if adapter.name() == "raw" { 32 } else { 0 };
    calldata[skip..calldata.len() - 1].to_vec()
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

/// Another compiler's contract on the same proof.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OracleGas {
    pub description: String,
    pub code_bytes: usize,
    pub execution: u64,
    /// Ours with the same (`raw`) public-input layout, and `(ours - theirs) / theirs` in percent.
    pub ours_execution: u64,
    pub delta_percent: f64,
}

/// A verifying call's report.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub name: String,
    pub field: String,
    pub field_mul_gas: u64,
    pub public_input: String,
    pub code_bytes: usize,
    pub max_code_bytes: usize,
    // Defaults, so that a baseline report from before these fields still reads.
    #[serde(default)]
    pub max_init_code_bytes: usize,
    pub calldata_bytes: usize,
    pub calldata_zero_bytes: usize,
    pub stream_bytes: usize,
    pub calldata_gas: u64,
    pub calldata_floor: u64,
    pub execution: u64,
    pub phases: Vec<Named>,
    pub opcodes: Vec<OpcodeGas>,
    pub field_muls: usize,
    pub xors: usize,
    pub hashes: usize,
    pub checks: usize,
    pub claims_checked: usize,
    pub claims_declared: usize,
    pub frame_bytes: usize,
    pub memory_words: usize,
    pub tx_main_without_frame: TxGas,
    pub tx_main: TxGas,
    pub tx_pr15: TxGas,
    /// The proof frame's `data` length and execution gas limit, and its pricing.
    #[serde(default)]
    pub proof_frame_bytes: usize,
    #[serde(default)]
    pub proof_frame_execution_limit: u64,
    #[serde(default)]
    pub tx_proof_frame: TxGas,
    /// The merged design's leanPCS proof frame's `data` length, and its pricing (an estimate).
    #[serde(default)]
    pub merged_frame_bytes: usize,
    #[serde(default)]
    pub tx_merged: TxGas,
    pub deployment: Deployment,
    pub oracle: Option<OracleGas>,
}

/// Run `contract` (compiled from `program` with `adapter`, not measuring) on `proof` and report its gas. Panics unless
/// it accepts.
pub fn report(
    name: &str,
    program: &Program,
    contract: &Contract,
    adapter: &dyn PublicInputAdapter,
    proof: &ProofFixture,
    config: Config,
) -> Report {
    let prefix = prefix_of(adapter, proof);
    let calldata = lpevm_codegen::calldata(&prefix, &proof.stream.0, 0);
    let frame = PcsFrame::of(proof.frame.iter().map(|c| c.0.clone()));
    let mut chain = Chain::new(config);
    chain.install(lpevm_machine::VERIFIER, &contract.code);
    let outcome = chain.call(lpevm_machine::VERIFIER, &calldata, &frame);
    assert!(
        outcome.attests(),
        "the contract accepts the proof: {:?}",
        outcome.failure
    );
    let total: u64 = outcome.gas_by_pc.iter().sum();
    assert_eq!(total, outcome.execution, "the instructions' gas is the execution's");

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

    let frame_data = frame.data();
    let key = lpevm_ir::keccak256(&contract.code);
    let proof_bytes = proof_frame_proof(adapter, &calldata);
    let limit = COLD_ACCOUNT_ACCESS + outcome.execution;
    let s = &contract.stats;
    Report {
        name: name.to_string(),
        field: program.field.label().to_string(),
        field_mul_gas: config.field_mul_gas,
        public_input: adapter.name().to_string(),
        code_bytes: contract.code.len(),
        max_code_bytes: lpevm_codegen::MAX_CODE,
        max_init_code_bytes: lpevm_codegen::MAX_INIT_CODE,
        calldata_bytes: calldata.len(),
        calldata_zero_bytes: calldata.iter().filter(|&&b| b == 0).count(),
        stream_bytes: proof.stream.0.len(),
        calldata_gas: calldata_gas(&calldata),
        calldata_floor: 64 * calldata.len() as u64,
        execution: outcome.execution,
        phases,
        opcodes: opcodes::by_opcode(&contract.code, &outcome.gas_by_pc),
        field_muls: s.field_muls,
        xors: s.xors,
        hashes: s.hashes,
        checks: s.checks,
        claims_checked: s.claims,
        claims_declared: proof.frame.len(),
        frame_bytes: frame_data.len(),
        memory_words: s.memory_words,
        tx_main_without_frame: tx_main(&calldata, outcome.execution, &[], 0),
        tx_main: tx_main(&calldata, outcome.execution, &frame_data, proof.frame.len()),
        tx_pr15: tx_pr15(&calldata, outcome.execution),
        proof_frame_bytes: 64 + proof_bytes.len(),
        proof_frame_execution_limit: limit,
        tx_proof_frame: tx_proof_frame(&key, &proof.public_input.0, &proof_bytes, limit),
        merged_frame_bytes: 64 + LEANPCS_PROOF_HEADER + proof_bytes.len(),
        tx_merged: tx_merged(&key, &proof.public_input.0, &proof_bytes, limit),
        deployment: Deployment {
            code_bytes: contract.code.len(),
            init_code_bytes: init.len(),
            execution: deployed.execution,
            tx: tx_legacy(&init, deployed.execution),
        },
        oracle: None,
    }
}

/// The calldata prefix `adapter` takes for `proof`: `S ‖ R`, or the public input.
pub fn prefix_of(adapter: &dyn PublicInputAdapter, proof: &ProofFixture) -> Vec<u8> {
    match adapter.prefix_len() {
        32 => proof.public_input.0.to_vec(),
        64 => {
            let (s, r) = (proof.statement.expect("S"), proof.root.expect("R"));
            [s.0, r.0].concat()
        }
        n => panic!("an adapter prefix of {n} bytes"),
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
            "Field {}; `FIELD_MUL` {} gas (provisional). Public input: `{}`. Measured on the test machine \
             (revm 27.1.0, Cancun rules, EIP-8141 frame introspection emulated). The `tx` rows leave out \
             `FRAME_TX_INTRINSIC_COST` and the per-frame costs, as leanPCS's reports do.",
            self.field, self.field_mul_gas, self.public_input
        ));
        line(String::new());
        line("| | |".into());
        line("|---|---:|".into());
        let row = |k: &str, v: String| format!("| {k} | {v} |");
        line(row("execution", self.execution.to_string()));
        line(row(
            "calldata",
            format!(
                "{} B ({} zero; stream {} B): {} gas standard, {} floor",
                self.calldata_bytes,
                self.calldata_zero_bytes,
                self.stream_bytes,
                self.calldata_gas,
                self.calldata_floor
            ),
        ));
        line(row(
            "frame of PCS claims",
            format!(
                "{} claims declared, {} B; {} checked by the contract",
                self.claims_declared, self.frame_bytes, self.claims_checked
            ),
        ));
        line(row(
            "tx, pre-#15 draft (leanPCS 38432076, superseded), no frame",
            format!(
                "standard {} / floor {} → **{}**",
                self.tx_main_without_frame.standard, self.tx_main_without_frame.floor, self.tx_main_without_frame.total
            ),
        ));
        line(row(
            "tx, pre-#15 draft (leanPCS 38432076, superseded), with the frame and `pcs_gas`",
            format!(
                "standard {} / floor {} → **{}**",
                self.tx_main.standard, self.tx_main.floor, self.tx_main.total
            ),
        ));
        line(row(
            "tx, ordinary call + `PCS_STATEMENT_GAS` (an early approximation of leanPCS PR #15)",
            format!(
                "standard {} / floor {} → **{}**",
                self.tx_pr15.standard, self.tx_pr15.floor, self.tx_pr15.total
            ),
        ));
        line(row(
            "tx, EIP-8141 proof frame (contract verifier; bytes and execution only)",
            format!(
                "data {} B, `limits.execution` {}: standard {} / floor {} → **{}**",
                self.proof_frame_bytes,
                self.proof_frame_execution_limit,
                self.tx_proof_frame.standard,
                self.tx_proof_frame.floor,
                self.tx_proof_frame.total
            ),
        ));
        line(row(
            "tx, merged design (leanPCS 05399590; estimate: proof frame + 84 B header + `PCS_STATEMENT_GAS`)",
            format!(
                "data {} B, `limits.execution` {}, `PCS_STATEMENT_GAS` {}: standard {} / floor {} → **{}** \
                 (`PCS_VERIFY_GAS` {}, mempool only, not counted)",
                self.merged_frame_bytes,
                self.proof_frame_execution_limit,
                PCS_STATEMENT_GAS,
                self.tx_merged.standard,
                self.tx_merged.floor,
                self.tx_merged.total,
                PCS_VERIFY_GAS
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
                    "{}: {} B, execution {}; ours on the same (`raw`) layout {}, {:+.2}%",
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
    pub tx_main_max: u64,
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
    if report.tx_main.total > thresholds.tx_main_max {
        broken.push(format!(
            "pre-#15-draft tx {} > {}",
            report.tx_main.total, thresholds.tx_main_max
        ));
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

    /// The proof frame's pricing: `key ‖ msg` at the standard rate, the proof as all non-zero, the limit in full; the
    /// floor 64 a byte of the data.
    #[test]
    fn proof_frame_pricing() {
        let mut key = [1u8; 32];
        key[0] = 0;
        let proof = [0u8, 0, 7];
        let g = tx_proof_frame(&key, &[0; 32], &proof, 5_000);
        assert_eq!(g.standard, (4 + 31 * 16) + 32 * 4 + 3 * 16 + 5_000);
        assert_eq!(g.floor, 64 * 67);
        assert_eq!(g.total, g.standard.max(g.floor));
        assert_eq!(proof_frame_proof(&lpevm_codegen::Raw, &[9; 40]), vec![9; 7]);
    }

    /// The merged design's pricing: the proof-frame pricing with the 84-byte header as non-zero bytes, and
    /// `PCS_STATEMENT_GAS` on both sides.
    #[test]
    fn merged_pricing() {
        let (key, msg, transcript) = ([1u8; 32], [2u8; 32], [0u8, 0, 7]);
        let frame = tx_proof_frame(&key, &msg, &transcript, 5_000);
        let g = tx_merged(&key, &msg, &transcript, 5_000);
        assert_eq!(g.standard, frame.standard + 84 * 16 + PCS_STATEMENT_GAS);
        assert_eq!(g.floor, frame.floor + 84 * 64 + PCS_STATEMENT_GAS);
        assert_eq!(g.total, g.standard.max(g.floor));
    }
}
