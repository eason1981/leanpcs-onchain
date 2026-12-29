//! Every π2 instance under `fixtures/` end to end, from its exported files (`LPEVM_FIXTURES=<dir>` runs these tests on
//! the instances of another directory instead, with its own `SHA256SUMS`):
//!
//! - the fixture's files are pinned (`SHA256SUMS`) and of one program;
//! - the Rust side: the instance's adapter gives the fixture's public input, the evaluator accepts the proof and
//!   computes the claims and the statement the proof records;
//! - the contract (the instance's adapter, as deployed) returns the statement, `LEANPCS_VERIFIER` accepts its proof
//!   frame with exactly the gas it needs, and every tampering below is rejected;
//! - the differential: the same program compiled with the `raw` layout, and leanPCS's own contract for the instance
//!   (the oracle), return the same on the same input, on this toolbox's machine and on leanPCS's, and their gas is
//!   within 15%;
//! - the `statement-root` binding, for the instances that take it;
//! - the measuring build returns every claim field and checked value, word for word the evaluator's.

use std::path::{Path, PathBuf};

use lpevm_cli::Fixture;
use lpevm_codegen::{Options, PublicInputAdapter, Raw, StatementRootBinding, compile};
use lpevm_ir::eval::{Inputs, evaluate};
use lpevm_ir::hash::pcs_statement;
use lpevm_ir::{Ending, Node, Word, keccak256};
use lpevm_machine::{Config, Frame, TX_MAX_GAS_LIMIT};
use sha2::{Digest, Sha256};

/// `LPEVM_FIXTURES` (a relative path from the workspace's root), or the workspace's `fixtures/`.
fn fixtures_dir() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    match std::env::var_os("LPEVM_FIXTURES") {
        Some(dir) => root.join(dir),
        None => root.join("fixtures"),
    }
}

/// The instance directories (hidden ones aside), sorted.
fn instance_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(fixtures_dir())
        .expect("the fixtures directory")
        .map(|e| e.expect("an entry").path())
        .filter(|p| p.is_dir() && !p.file_name().unwrap().to_string_lossy().starts_with('.'))
        .collect();
    dirs.sort();
    assert!(!dirs.is_empty(), "an instance at least");
    dirs
}

/// Every instance, by name.
fn fixtures() -> Vec<(String, Fixture)> {
    instance_dirs()
        .iter()
        .map(|d| {
            let name = d.file_name().unwrap().to_string_lossy().into_owned();
            let f = Fixture::read(d).unwrap_or_else(|e| panic!("{name}: {e}"));
            (name, f)
        })
        .collect()
}

/// `SHA256SUMS` pins exactly each instance's four files.
#[test]
fn the_fixtures_are_pinned() {
    let dir = fixtures_dir();
    let sums = std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
    let mut pinned = std::collections::BTreeSet::new();
    for line in sums.lines().filter(|l| !l.is_empty()) {
        let (hash, file) = line.split_once("  ").expect("`hash  file`");
        let bytes = std::fs::read(dir.join(file)).unwrap();
        assert_eq!(lpevm_ir::hex::encode(&Sha256::digest(&bytes)), hash, "{file}");
        assert!(pinned.insert(file.to_string()), "{file} pinned twice");
    }
    let mut expected = std::collections::BTreeSet::new();
    for d in instance_dirs() {
        let name = d.file_name().unwrap().to_string_lossy().into_owned();
        for file in ["instance", "oracle", "program", "proof"] {
            expected.insert(format!("{name}/{file}.json"));
        }
    }
    assert_eq!(pinned, expected, "each instance's four files pinned");
}

/// The Rust side: the binding, the evaluator, the claims and the statement.
#[test]
fn rust_side() {
    for (name, f) in fixtures() {
        let adapter = f.adapter();
        let msg = lpevm_gas::msg_of(adapter.as_ref(), &f.proof);
        assert_eq!(
            adapter.public_input(&msg),
            f.proof.public_input.0,
            "{name}: the adapter's public input"
        );
        if adapter.name() == "statement-root" {
            let (s, r) = (f.proof.statement.unwrap().0, f.proof.root.unwrap().0);
            let mut digest = keccak256(&[&s[..], &r[..], &[0u8; 64]].concat());
            digest.chunks_mut(8).for_each(|c| c.reverse());
            assert_eq!(
                digest, f.proof.public_input.0,
                "{name}: Keccak-256(S ‖ R ‖ 0^64), each 8 bytes reversed"
            );
        }
        let input = f.input(adapter.as_ref());
        let e = evaluate(
            &f.program,
            &Inputs {
                public: f.proof.public_input.0,
                claim: &input[..input.len() - f.proof.stream.0.len()],
                stream: &f.proof.stream.0,
            },
        )
        .unwrap();
        assert!(e.holds(), "{name}: the evaluator accepts");
        assert!(!f.program.claims().is_empty(), "{name}: claims encoded");
        let given = f.program.given();
        let encoded: Vec<&Vec<u8>> = f.proof.claims[given..].iter().map(|c| &c.0).collect();
        assert_eq!(
            e.claims.iter().collect::<Vec<_>>(),
            encoded,
            "{name}: the claims the contract encodes"
        );
        assert_eq!(e.statement, Some(f.proof.pcs_statement.0), "{name}: the statement");
    }
}

/// The three contracts and the two machines.
struct Runs<'a> {
    f: &'a Fixture,
    /// Ours with the instance's adapter, as deployed.
    deployed: Vec<u8>,
    raw: Vec<u8>,
    oracle: Vec<u8>,
    config: Config,
}

impl<'a> Runs<'a> {
    fn new(f: &'a Fixture) -> Self {
        Self {
            f,
            deployed: f.contract(f.adapter().as_ref(), false).code,
            raw: f.contract(&Raw, false).code,
            oracle: f.oracle.as_ref().expect("an oracle").code.0.clone(),
            config: Config::default(),
        }
    }

    fn statement(&self) -> Option<Vec<u8>> {
        Some(self.f.proof.pcs_statement.0.to_vec())
    }

    /// Ours as deployed, in the pure context: what it returns.
    fn deployed(&self, input: &[u8]) -> Option<Vec<u8>> {
        let chain = self.f.chain(self.config, &self.deployed);
        chain.execute_pure(self.f.address(), input, TX_MAX_GAS_LIMIT).output
    }

    /// Ours and the oracle with the raw layout, on both machines: they must return the same. What they return, and
    /// their gas.
    fn raw(&self, input: &[u8]) -> (Option<Vec<u8>>, u64, u64) {
        let at = self.f.address();
        let ours = self
            .f
            .chain(self.config, &self.raw)
            .execute_pure(at, input, TX_MAX_GAS_LIMIT);
        let theirs = self
            .f
            .chain(self.config, &self.oracle)
            .execute_pure(at, input, TX_MAX_GAS_LIMIT);
        let up = |code: &[u8]| {
            let mut chain = evm_link::machine::Chain::default();
            chain.install(at, code);
            chain.execute_pure(at, input, TX_MAX_GAS_LIMIT)
        };
        let (ours_up, theirs_up) = (up(&self.raw), up(&self.oracle));
        let outputs = [&ours.output, &theirs.output, &ours_up.output, &theirs_up.output];
        assert!(outputs.iter().all(|o| *o == outputs[0]), "all four agree");
        if ours.output.is_some() {
            assert_eq!(ours.execution, ours_up.execution, "the machines' gas");
            assert_eq!(theirs.execution, theirs_up.execution, "the machines' gas");
        }
        (ours.output, ours.execution, theirs.execution)
    }

    /// `LEANPCS_VERIFIER` with ample gas on frame `data` (the deployed layout) and `raw` (the raw layout's, the three
    /// raw-layout PIOP contracts' verdicts on both machines agreeing): the two layouts must agree.
    fn verify(&self, data: &[u8], raw: &[u8]) -> bool {
        let a = self
            .f
            .chain(self.config, &self.deployed)
            .leanpcs_verifier(data, TX_MAX_GAS_LIMIT)
            .accepted;
        let at = self.f.address();
        let mut verdicts = Vec::new();
        for code in [&self.raw, &self.oracle] {
            verdicts.push(
                self.f
                    .chain(self.config, code)
                    .leanpcs_verifier(raw, TX_MAX_GAS_LIMIT)
                    .accepted,
            );
            let mut up = evm_link::machine::Chain::default();
            up.install(at, code);
            verdicts.push(up.leanpcs_verifier(raw, TX_MAX_GAS_LIMIT).accepted);
        }
        assert!(
            verdicts.iter().all(|&v| v == verdicts[0]),
            "the raw layout's four agree: {verdicts:?}"
        );
        assert_eq!(a, verdicts[0], "the two layouts agree");
        a
    }
}

#[test]
fn accepts_the_proof_and_matches_the_oracle() {
    for (name, f) in fixtures() {
        let runs = Runs::new(&f);
        let adapter = f.adapter();
        assert_eq!(
            runs.deployed(&f.input(adapter.as_ref())),
            runs.statement(),
            "{name}: the contract's statement"
        );
        let (out, ours, theirs) = runs.raw(&f.input(&Raw));
        assert_eq!(
            out,
            runs.statement(),
            "{name}: the raw build and the oracle return the statement"
        );
        let delta = 100.0 * (ours as f64 - theirs as f64) / theirs as f64;
        println!("{name}: execution: ours (raw) {ours}, leanPCS {theirs}: {delta:+.2}%");
        assert!(delta.abs() <= 15.0, "{name}: within 15%");
        assert_eq!(
            theirs,
            f.oracle.as_ref().unwrap().execution_gas,
            "{name}: the oracle's gas is the exporter's"
        );
        // `LEANPCS_VERIFIER` accepts the frame with exactly the gas it needs, not one less.
        let data = lpevm_gas::frame_data(adapter.as_ref(), &f.proof);
        let chain = f.chain(runs.config, &runs.deployed);
        let need = chain.proof_frame_execution(&data).expect("a proof frame");
        assert!(chain.leanpcs_verifier(&data, need).accepted, "{name}: exactly the gas");
        assert!(
            !chain.leanpcs_verifier(&data, need - 1).accepted,
            "{name}: one gas short"
        );
        let proof = chain.prove(
            &[Frame::leanpcs(
                &f.key(),
                &lpevm_gas::msg_of(adapter.as_ref(), &f.proof),
                &f.proof.pcs_statement.0,
                &f.proof.stream.0,
                need,
            )],
            0,
        );
        assert!(
            proof.failure.is_none(),
            "{name}: the proof frame holds: {:?}",
            proof.failure
        );
        println!("{name}: limits.execution ({}) {need}", adapter.name());
    }
}

/// No field element is read as a padded word whose extra bits nothing binds (the `MULFIELD` draft's rule on
/// non-canonical high bits): in each program, every stream read is at most an element wide (the compiler shifts the
/// rest of its word out) and the transcript absorbs the whole stream, in order.
#[test]
fn elements_are_read_at_their_width_and_the_stream_is_absorbed() {
    for (name, f) in fixtures() {
        let p = &f.program;
        let mut absorbed = 0;
        for (at, node) in p.nodes.iter().enumerate() {
            match *node {
                Node::Input { len, .. } => {
                    assert!(len as usize <= p.field.bytes(), "{name}: input {at} of {len} bytes")
                }
                Node::Absorb { from, to, .. } => {
                    assert_eq!(from, absorbed, "{name}: absorb {at}");
                    absorbed = to;
                }
                _ => {}
            }
        }
        assert_eq!(absorbed, p.stream_len, "{name}: the stream absorbed");
    }
}

#[test]
fn every_input_byte_flipped_is_rejected() {
    for (name, f) in fixtures() {
        let runs = Runs::new(&f);
        let adapter = f.adapter();
        let statement = runs.statement();
        let input = f.input(adapter.as_ref());
        let raw_input = f.input(&Raw);
        // Every byte, at bits 0 and 7: the resolved claim and the stream.
        if adapter.name() != "raw" {
            for at in 0..input.len() {
                for bit in [0, 7] {
                    let mut bad = input.clone();
                    bad[at] ^= 1 << bit;
                    assert_ne!(
                        runs.deployed(&bad),
                        statement,
                        "{name}: claim ‖ stream byte {at} bit {bit}"
                    );
                }
            }
        }
        for at in 0..raw_input.len() {
            for bit in [0, 7] {
                let mut bad = raw_input.clone();
                bad[at] ^= 1 << bit;
                assert_ne!(
                    runs.raw(&bad).0,
                    statement,
                    "{name}: claim ‖ stream byte {at} bit {bit}"
                );
            }
        }
        println!("{name}: every input byte flipped at 2 bits: rejected");
    }
}

/// The `statement-root` binding, on the instances that take it (the toy differential test in `crates/leanpcs` covers
/// the adapter without one).
#[test]
fn the_binding_is_enforced() {
    let mut checked = 0;
    for (name, f) in fixtures() {
        if f.adapter().name() != "statement-root" {
            continue;
        }
        checked += 1;
        let runs = Runs::new(&f);
        let (s, r) = (f.proof.statement.unwrap().0, f.proof.root.unwrap().0);
        let input = |msg: &[u8]| lpevm_codegen::calldata(&f.key(), msg, &f.proof.stream.0);
        let statement = runs.statement();
        assert_eq!(runs.deployed(&input(&[s, r].concat())), statement, "{name}");
        assert_ne!(
            runs.deployed(&input(&[r, s].concat())),
            statement,
            "{name}: S and R swapped"
        );
        // The digest without the byte reversal, given as the public input, and a contract that skips the reversal.
        let unflipped = StatementRootBinding { flip: false }.bind(&s, &r);
        assert_ne!(
            runs.raw(&input(&unflipped)).0,
            statement,
            "{name}: the unreversed digest"
        );
        let skip = f.contract(&StatementRootBinding { flip: false }, false).code;
        let ran = f
            .chain(runs.config, &skip)
            .execute_pure(f.address(), &input(&[s, r].concat()), TX_MAX_GAS_LIMIT);
        assert_ne!(ran.output, statement, "{name}: no reversal");
        // The public input itself in place of S ‖ R.
        let p = f.proof.public_input.0;
        assert_ne!(
            runs.deployed(&input(&[p, [0; 32]].concat())),
            statement,
            "{name}: the public input as S"
        );
    }
    println!("the binding checked on {checked} statement-root instance(s)");
}

/// Every instance records the leanPCS commit the workspace pins.
#[test]
fn the_fixtures_record_the_pinned_rev() {
    let manifest = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml")).unwrap();
    for (name, f) in fixtures() {
        let rev = f.instance.params.get("leanpcs_rev").expect("a leanpcs_rev");
        assert!(
            manifest.contains(&format!("rev = \"{rev}\"")),
            "{name}: leanPCS {rev} is not the pinned commit"
        );
        if let Some(o) = &f.oracle {
            assert_eq!(o.params.get("leanpcs_rev"), Some(rev), "{name}: the oracle's commit");
        }
    }
}

/// `LEANPCS_VERIFIER` accepts the frame of exactly the proof's statement: not of its claims tampered, reordered, short
/// of one or with one more, nor a frame whose claim or transcript is not the proof's.
#[test]
fn the_statement_is_enforced() {
    for (name, f) in fixtures() {
        let runs = Runs::new(&f);
        let adapter = f.adapter();
        let (msg, raw_msg) = (
            lpevm_gas::msg_of(adapter.as_ref(), &f.proof),
            f.proof.public_input.0.to_vec(),
        );
        let stream = &f.proof.stream.0;
        let frames = |statement: &[u8; 40], stream: &[u8]| {
            (
                Frame::leanpcs(&f.key(), &msg, statement, stream, 0).data,
                Frame::leanpcs(&f.key(), &raw_msg, statement, stream, 0).data,
            )
        };
        let of = |claims: &[Vec<u8>]| {
            let (d, r) = frames(&pcs_statement(claims), stream);
            runs.verify(&d, &r)
        };
        let claims: Vec<Vec<u8>> = f.proof.claims.iter().map(|c| c.0.clone()).collect();
        assert!(of(&claims), "{name}: the proof's statement");
        let eb = f.program.field.bytes();
        // Each claim: its value, its first coordinate and another, its root's two ends, its header.
        for k in 0..claims.len() {
            let len = claims[k].len();
            for (what, at) in [
                ("value", len - 1),
                ("first coordinate", 2 + 40 + 5),
                ("second coordinate", 2 + 40 + eb + 3),
                ("root's first byte", 2),
                ("root's last byte", 2 + 39),
                ("n", 1),
                ("version", 0),
            ] {
                let mut c = claims.clone();
                c[k][at] ^= 1;
                assert!(!of(&c), "{name}: claim {k}'s {what}");
            }
        }
        for i in 0..claims.len() {
            for j in i + 1..claims.len() {
                let mut c = claims.clone();
                c.swap(i, j);
                assert!(!of(&c), "{name}: claims {i} and {j} swapped");
            }
        }
        for k in 0..claims.len() {
            let mut c = claims.clone();
            c.remove(k);
            assert!(!of(&c), "{name}: claim {k} missing");
        }
        let mut c = claims.clone();
        c.push(claims[0].clone());
        assert!(!of(&c), "{name}: a claim more");
        // The transcript one byte longer or shorter.
        let statement = f.proof.pcs_statement.0;
        let longer = [&stream[..], &[0]].concat();
        let (d, r) = frames(&statement, &longer);
        assert!(!runs.verify(&d, &r), "{name}: a transcript one byte longer");
        let (d, r) = frames(&statement, &stream[..stream.len() - 1]);
        assert!(!runs.verify(&d, &r), "{name}: a transcript one byte shorter");
        // The claim: its lengths, a nonzero piop_key, a zero message (the signature hash).
        let (d, r) = frames(&statement, stream);
        for (what, at, value) in [("k", 0, 52u8), ("m", 1, 40), ("piop_key", 30, 1)] {
            let (mut d, mut r) = (d.clone(), r.clone());
            d[at] = value;
            r[at] = value;
            assert!(!runs.verify(&d, &r), "{name}: {what}");
        }
        let zero = |data: &[u8], m: usize| [&data[..34], &vec![0; m], &data[34 + m..]].concat();
        assert!(
            !runs.verify(&zero(&d, msg.len()), &zero(&r, 32)),
            "{name}: a zero message"
        );
        // An ordinary call with value.
        let mut chain = lpevm_machine::Chain::new(runs.config);
        chain.install(f.address(), &runs.deployed);
        let paid = chain.call_with_value(
            f.address(),
            &f.input(adapter.as_ref()),
            lpevm_machine::U256::from(1u64),
            &[],
        );
        assert_eq!(paid.output, None, "{name}: a call with value");
    }
}

/// The measuring build of the program returning every claim field and checked value: word for word the evaluator's,
/// on the real stream and on tampered ones.
#[test]
fn parity_with_the_evaluator() {
    for (name, f) in fixtures() {
        let mut program = f.program.clone();
        let mut words: Vec<Word> = Vec::new();
        for c in f.program.claims() {
            words.extend(c.root);
            words.extend(c.elements());
        }
        words.extend(f.program.checks.iter().map(|c| Word::Node(c.node)));
        program.ending = Ending::Return(words);
        let deployed = f.adapter();
        let mut adapters: Vec<&dyn PublicInputAdapter> = vec![&Raw];
        if deployed.name() != "raw" {
            adapters.push(deployed.as_ref());
        }
        let last = f.proof.stream.0.len() - 1;
        for adapter in adapters {
            let code = compile(&program, &Options { adapter, measure: true }).code;
            for tamper in [None, Some(0usize), Some(100), Some(last)] {
                let mut stream = f.proof.stream.0.clone();
                if let Some(at) = tamper {
                    stream[at] ^= 0x41;
                }
                let msg = lpevm_gas::msg_of(adapter, &f.proof);
                let input = lpevm_codegen::calldata(&f.key(), &msg, &stream);
                let e = evaluate(
                    &program,
                    &Inputs {
                        public: adapter.public_input(&msg),
                        claim: &input[..input.len() - stream.len()],
                        stream: &stream,
                    },
                )
                .unwrap();
                let out = f
                    .chain(Config::default(), &code)
                    .execute_pure(f.address(), &input, TX_MAX_GAS_LIMIT);
                assert_eq!(
                    out.output.as_deref(),
                    Some(&e.outputs.concat()[..]),
                    "{name}: {} tamper {tamper:?}",
                    adapter.name()
                );
            }
        }
    }
}

/// `FIELD_MUL`'s price is a parameter: the execution moves by the price's change times the products executed.
#[test]
fn field_mul_price_is_configurable() {
    for (name, f) in fixtures() {
        let adapter = f.adapter();
        let code = f.contract(adapter.as_ref(), false).code;
        let at = |price| {
            let c = Config {
                field_mul_gas: price,
                ..Config::default()
            };
            let o = f.run(c, &code, adapter.as_ref());
            assert!(o.output.is_some(), "{name}");
            o
        };
        let (ten, hundred) = (at(10), at(100));
        let executed = lpevm_gas::opcodes::by_opcode(&code, &ten.gas_by_pc)
            .into_iter()
            .find(|o| o.opcode == "FIELD_MUL")
            .expect("products")
            .count;
        assert_eq!(hundred.execution - ten.execution, 90 * executed, "{name}");
    }
}
