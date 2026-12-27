// SPDX-License-Identifier: MIT OR Apache-2.0
// The vector reader below is adapted from leanPCS (https://github.com/leanEthereum/leanPCS, commit 38432076,
// crates/leanvm/univariate/tests/vectors/mod.rs), Copyright (c) 2026 leanEthereum, MIT OR Apache-2.0 (see NOTICE).
//! Export leanPCS's own π2 instance in this toolbox's formats:
//! `export_reference_pi2 <leanPCS checkout>/crates/leanvm/univariate/tests/vectors/keccak128_rec4.txt <out-dir>`.
//!
//! The instance is leanPCS's reference shape: π2, in D8t's rows of 8 (the deployed rows), over the real π1-rec4 proof
//! of its committed vector (the Keccak VM, 128 signatures), as its `real_end_to_end` test builds it. The export proves
//! π2 on that proof, opens and verifies π2's three claims, and checks, before writing: leanPCS's contract returns the
//! statement of the six claims the block proves (π1's three, from the vector, and π2's three), and its proof frame
//! is accepted with exactly the gas it needs; the proof, the contract and the gas are leanPCS's pinned ones; this
//! toolbox's evaluator of the translated program accepts the proof and computes the same claims and statement. It
//! writes `program.json`, `instance.json` (the `raw` adapter: the proof frame's message is the public input),
//! `proof.json` and `oracle.json` (leanPCS's π2 contract and its gas in the pure context).
//!
//! The vector must be the one at the pinned commit (README: "Adding or refreshing an instance").

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use leanvm_rec::circuit::compile::{Inputs, LOG_WIDTH, pi2};
use leanvm_rec::pi2::adapt;
use leanvm_rec::pi2::contract::{self, Instance, record_verifier};
use leanvm_rec::pi2::prover::{self, Setup, claims_hold, open, prove, verify_openings};
use leanvm_rec::pi2::verifier::Spec;
use leanvm_statement::shapes::PROGRAM_IV;
use leanvm_univariate::Shape;
use leanvm_univariate::contract::{SetupRoots, record_verifier_with};
use lpevm_ir::format::{self, Oracle, ProofFixture};
use lpevm_ir::hex::{B32, B40, Bytes};
use pcs_claim::lean_pcs::PcsClaim;
use primitives::field::F192;

/// π1's proof as leanPCS's vector file holds it.
struct Vector {
    config: String,
    shape: Shape,
    public: [u8; 32],
    /// The selector of `verify(bytes32,bytes)`, the public input, π1's stream.
    calldata: Vec<u8>,
    /// π1's three PCS claims, encoded.
    claims: Vec<Vec<u8>>,
}

/// The SHA-256 of `keccak128_rec4.txt` at the pinned commit: the export is of that vector alone.
const VECTOR_SHA256: &str = "3a058b71cec86d8db3f18ee2ae1fde4711fe6c1e53c28c99cc947da2710de9cd";

/// leanPCS's pins of π2 over this vector in D8t's rows (`crates/leanvm/rec/tests/pi2_real.rs`, `PINS`): the
/// Keccak-256 of the stream, the two roots, the Keccak-256 of the openings and of the contract's bytecode; the proof
/// frame's `limits.execution`, standard and paid gas.
const PINS: [&str; 5] = [
    "f2a6c49755a4183d09f50450290271a76c27281a22664be805855e42447b4f56",
    "fd526a0c80b40453e9185f74ddfbfec6f32bfb9ef594858ccb89aa6e1fb8f6e2910b7b6be3690934",
    "4dc0ebe334df098aa7e65f22b427aef48a77399c38e29e026570bac5efe83a29710d1f46f29c477e",
    "03cc85254b9ba7e96d23cf65c8966389c7991d1bc59228a42d09a9c72b2ab185",
    "a31a475070ecbd5fe0198d24782924aab651a7a283be6c82b2332e378a9c34f3",
];
const PINNED_GAS: (u64, u64, u64) = (24_626, 38_602, 41_480);

/// Where π1's stream starts in the vector's calldata: after the selector and the public input.
const PI1_STREAM_AT: usize = 4 + 32;

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "whole bytes");
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn read_vector(text: &str) -> Vector {
    let mut v = Vector {
        config: String::new(),
        shape: Shape {
            log_memory: 0,
            log_bytecode: 0,
            table_rows: [0; 6],
        },
        public: [0; 32],
        calldata: Vec::new(),
        claims: Vec::new(),
    };
    for line in text.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let (key, value) = line.split_once(' ').expect("key value");
        match key {
            "config" => v.config = value.to_string(),
            "shape" => {
                let n: Vec<u64> = value.split(' ').map(|x| x.parse().expect("a number")).collect();
                v.shape = Shape {
                    log_memory: n[0] as usize,
                    log_bytecode: n[1] as usize,
                    table_rows: n[2..8].try_into().expect("six counts"),
                };
            }
            "public" => v.public = unhex(value).try_into().expect("32 bytes"),
            "calldata" => v.calldata = unhex(value),
            "claim" => v.claims.push(unhex(value)),
            "accepts" | "gas_straight" => {}
            other => panic!("no key {other}"),
        }
    }
    v
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(args.len(), 3, "export_reference_pi2 <keccak128_rec4.txt> <out-dir>");
    let (vector, out) = (PathBuf::from(&args[1]), PathBuf::from(&args[2]));
    // The recorder's and the circuit compiler's recursion need a deep stack.
    std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(move || run(&vector, &out))
        .expect("a thread")
        .join()
        .expect("the export");
}

fn run(vector: &Path, out: &Path) {
    let name = vector.file_stem().expect("a file").to_string_lossy().into_owned();
    let text = std::fs::read_to_string(vector).expect("the vector");
    let sha = lpevm_ir::hex::encode(&<sha2::Sha256 as sha2::Digest>::digest(text.as_bytes()));
    assert_eq!(sha, VECTOR_SHA256, "the vector keccak128_rec4.txt at the pinned commit");
    let v = read_vector(&text);
    assert_eq!(v.config, "keccak_rec4", "π2 is over π1-rec4");
    assert_eq!(
        v.calldata[4..PI1_STREAM_AT],
        v.public,
        "the vector's calldata carries its public input"
    );

    // π2's circuit, in D8t's rows, over π1's recorded verifier, on π1's proof.
    let setup_claim = PcsClaim::decode(&v.claims[2]).expect("a well-formed setup claim");
    let roots = SetupRoots {
        f: setup_claim.root,
        f_ood: setup_claim.ood.into(),
    };
    let recorded1 = record_verifier_with(&v.shape, leanvm_rec::PI1, &roots);
    let c = pi2(
        &recorded1,
        &Inputs {
            program_iv: PROGRAM_IV,
            public: v.public,
            stream: &v.calldata[PI1_STREAM_AT..],
        },
        LOG_WIDTH,
    );
    assert_eq!(
        c.finished.circuit.check(&c.finished.witness, &c.public),
        Ok(()),
        "π2's circuit holds"
    );
    let circuit = adapt::adapt(&c.finished.circuit);
    let witness = adapt::witness(&c.finished.witness);
    let (public_input, values) = adapt::public_values(&c.public);
    let pi1_calls = c.finished.circuit.calls.clone();
    let pi1_iv = c.pi1_iv;
    drop(c);
    circuit
        .check(
            &witness,
            &prover::public_scalars(&public_input, &values),
            F192::new(3, 5, 7),
        )
        .expect("the adapted circuit holds");
    let spec = Spec::of(&circuit);
    let setup = Setup::new(&circuit);
    let inst = Instance::new(&circuit, &spec, setup.root(), setup.ood(), &pi1_iv, &pi1_calls);
    assert_eq!(
        inst.iv,
        prover::iv(&pi1_iv, &circuit.digest(), &setup.root(), setup.ood(), circuit.log_n),
        "the instance's IV"
    );

    // π2's proof, its seed over the proof frame's resolved claim, and its three claims, opened and verified.
    let t = std::time::Instant::now();
    let claim = contract::claim_of(&public_input);
    let proved = prove(&circuit, &spec, &setup, &inst.iv, &claim, &values, &witness);
    assert_eq!(
        claims_hold(&proved, &setup),
        vec![true; spec.claims()],
        "π2's claims hold on its stacks"
    );
    let stream = proved.stream.clone();
    let (reduced, roots, openings) = open(proved, &setup);
    assert_eq!(
        verify_openings(circuit.log_n, &reduced, &roots, &setup.root(), setup.ood(), &openings),
        Ok(())
    );
    println!(
        "EXPORT pi2 proved, opened and verified in {:.1} s; log_n {}, stream {} B",
        t.elapsed().as_secs_f64(),
        circuit.log_n,
        stream.len()
    );

    // The statement's claims: π1's three (the vector's), then π2's three. Those π2's circuit hashes start its stream.
    let recorded = record_verifier(&spec);
    let pi1: Vec<PcsClaim> = v
        .claims
        .iter()
        .map(|c| PcsClaim::decode(c).expect("a well-formed claim"))
        .collect();
    let pi2_claims = prover::claims(circuit.log_n, &reduced, &roots, &setup.root(), setup.ood());
    let block: Vec<PcsClaim> = pi1.iter().chain(pi2_claims.iter()).cloned().collect();
    let claims: Vec<Vec<u8>> = block.iter().map(PcsClaim::encode).collect();
    assert_eq!(claims[..3], v.claims[..], "π1's claims round-trip");
    let expected = contract::expected_claims(&inst, &recorded, &reduced, &stream);
    let given = block.len() - expected.len();
    assert_eq!(
        block[given..],
        expected[..],
        "the claims the contract encodes are the block's last"
    );
    assert_eq!(given, lpevm_leanpcs::pi2::given_hashes(&spec), "the given claim hashes");

    // leanPCS's contract returns their statement, and its proof frame is accepted with exactly the gas it needs: the
    // oracle. The proof, the contract and the gas are leanPCS's pinned ones.
    let data = contract::calldata(&claim, &stream);
    let statement = contract::run(&inst, &recorded, &data).expect("leanPCS's contract returns a statement");
    assert_eq!(
        statement,
        lpevm_ir::hash::pcs_statement(&claims),
        "the statement of the six claims"
    );
    let framed = contract::frame(&data, &statement);
    let (accepted, execution) = contract::frame_execution(&inst, &recorded, &framed);
    assert!(accepted, "LEANPCS_VERIFIER accepts leanPCS's frame with its exact gas");
    let gas = contract::transaction_of(&framed, execution);
    let code = lpevm_leanpcs::pi2::oracle_code(&inst, &recorded);
    let hex = lpevm_ir::hex::encode;
    let keccak = |b: &[u8]| hex(&lpevm_ir::keccak256(b));
    assert_eq!(
        [
            keccak(&stream),
            hex(&roots[0]),
            hex(&roots[1]),
            keccak(&openings.proofs.concat()),
            keccak(&code),
        ],
        PINS.map(String::from),
        "leanPCS's pinned proof and contract"
    );
    assert_eq!((execution, gas.standard, gas.total), PINNED_GAS, "leanPCS's pinned gas");
    let piop_execution = execution - lpevm_machine::COLD_ACCOUNT_ACCESS;
    println!(
        "EXPORT leanPCS's contract: statement returned, PIOP {piop_execution}, frame {} B, paid {} (pinned)",
        framed.len(),
        gas.total
    );

    // This toolbox's program, and its evaluator on the same proof.
    let program = lpevm_leanpcs::pi2::program(&inst, &recorded).expect("π2 translates");
    let e = lpevm_ir::eval::evaluate(
        &program,
        &lpevm_ir::eval::Inputs {
            public: public_input,
            claim: &claim,
            stream: &stream,
        },
    )
    .expect("the inputs fit");
    assert!(e.holds(), "the evaluator accepts");
    assert_eq!(e.claims, claims[given..], "the evaluator's claims");
    assert_eq!(e.statement, Some(statement), "the evaluator's statement");
    println!(
        "EXPORT program: {} nodes, {} checks, {given} claim hashes given, {} claims encoded",
        program.nodes.len(),
        program.checks.len(),
        program.claims().len(),
    );

    let digest = B32(program.digest());
    let mut params = BTreeMap::new();
    params.insert("vector".to_string(), name.clone());
    params.insert("vector_sha256".to_string(), VECTOR_SHA256.to_string());
    params.insert("pi2_rows".to_string(), format!("D8t (2^{LOG_WIDTH} positions a row)"));
    params.insert("pi2_log_n".to_string(), circuit.log_n.to_string());
    params.insert("stream_bytes".to_string(), stream.len().to_string());
    let description = format!(
        "leanPCS's pi2 in D8t's rows over its reference pi1-rec4 proof (vector {name}: the Keccak VM, 128 signatures)"
    );
    let instance = lpevm_leanpcs::pi2::instance_params(&description, &program, "raw", params.clone());
    let fixture = ProofFixture {
        description,
        program_sha256: digest,
        key: Bytes(contract::PIOP.to_vec()),
        statement: None,
        root: None,
        public_input: B32(public_input),
        stream: Bytes(stream),
        claims: claims.into_iter().map(Bytes).collect(),
        pcs_statement: B40(statement),
        params,
    };
    let oracle = Oracle {
        description: "leanPCS's pi2 PIOP contract (evm_link), verifying build".into(),
        program_sha256: digest,
        code: Bytes(code),
        execution_gas: piop_execution,
        params: BTreeMap::from([("leanpcs_rev".to_string(), lpevm_leanpcs::pi2::LEANPCS_REV.to_string())]),
    };
    std::fs::create_dir_all(out).expect("the output directory");
    let write = |file: &str, text: String| std::fs::write(out.join(file), text).expect("a write");
    write("program.json", format::write(format::IR, &program));
    write("instance.json", format::write(format::INSTANCE, &instance));
    write("proof.json", format::write(format::PROOF, &fixture));
    write("oracle.json", format::write(format::ORACLE, &oracle));
    println!("EXPORT written to {}", out.display());
}
