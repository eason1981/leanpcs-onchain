//! Every π2 instance under `fixtures/` end to end, from its exported files (`LPEVM_FIXTURES=<dir>` runs these tests on
//! the instances of another directory instead, with its own `SHA256SUMS`):
//!
//! - the fixture's files are pinned (`SHA256SUMS`) and of one program;
//! - the Rust side: the instance's adapter gives the fixture's public input, the evaluator accepts the proof and
//!   computes the claims the frame declares;
//! - the contract (the instance's adapter, as deployed) accepts it, and rejects every tampering below;
//! - the differential: the same program compiled with the `raw` layout, and leanPCS's own contract for the instance
//!   (the oracle), accept and reject the same calldata and frames, on this toolbox's machine and on leanPCS's, and
//!   their gas is within 15%;
//! - the `statement-root` binding, for the instances that take it;
//! - the measuring build returns every claim field and checked value, word for word the evaluator's.

use std::path::{Path, PathBuf};

use lpevm_cli::Fixture;
use lpevm_codegen::{Options, PublicInputAdapter, Raw, StatementRootBinding, compile};
use lpevm_ir::eval::{Inputs, evaluate};
use lpevm_ir::{Ending, Node, Word, keccak256};
use lpevm_machine::{Config, Frame, PcsFrame};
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

/// The Rust side: the binding, the evaluator, the claims.
#[test]
fn rust_side() {
    for (name, f) in fixtures() {
        let adapter = f.adapter();
        let prefix = lpevm_gas::prefix_of(adapter.as_ref(), &f.proof);
        assert_eq!(
            adapter.public_input(&prefix),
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
        let words = frame_words(&f, &claims_of(&f));
        let e = evaluate(
            &f.program,
            &Inputs {
                public: f.proof.public_input.0,
                stream: &f.proof.stream.0,
                frame_words: &words,
            },
        )
        .unwrap();
        assert!(e.holds(), "{name}: the evaluator accepts");
        assert!(!f.program.claims().is_empty(), "{name}: claims checked");
        assert_eq!(
            e.claims.len(),
            f.program.claims().len(),
            "{name}: the evaluator computes every claim"
        );
        for (c, bytes) in f.program.claims().iter().zip(&e.claims) {
            assert_eq!(
                &f.proof.frame[c.payload as usize].0, bytes,
                "{name}: payload {}",
                c.payload
            );
        }
    }
}

fn claims_of(f: &Fixture) -> Vec<Vec<u8>> {
    f.proof.frame.iter().map(|c| c.0.clone()).collect()
}

fn frame_words(f: &Fixture, frame: &[Vec<u8>]) -> Vec<[u8; 32]> {
    f.program
        .frame_reads
        .iter()
        .map(|&p| keccak256(&frame[p as usize]))
        .collect()
}

/// The three contracts and the two machines.
struct Runs {
    /// Ours with the instance's adapter, as deployed.
    deployed: Vec<u8>,
    raw: Vec<u8>,
    oracle: Vec<u8>,
    config: Config,
}

impl Runs {
    fn new(f: &Fixture) -> Self {
        Self {
            deployed: f.contract(f.adapter().as_ref(), false).code,
            raw: f.contract(&Raw, false).code,
            oracle: f.oracle.as_ref().expect("an oracle").code.0.clone(),
            config: Config::default(),
        }
    }

    /// Ours as deployed, with the adapter's calldata.
    fn deployed(&self, data: &[u8], frame: &PcsFrame) -> bool {
        lpevm_machine::call(self.config, &self.deployed, data, frame).attests()
    }

    /// Ours and the oracle with the raw layout, on both machines: they must agree. Their verdict and gas.
    fn raw(&self, data: &[u8], frame: &PcsFrame) -> (bool, u64, u64) {
        let up = up_frame(frame);
        let ours = lpevm_machine::call(self.config, &self.raw, data, frame);
        let theirs = lpevm_machine::call(self.config, &self.oracle, data, frame);
        let ours_up = evm_link::machine::call(&self.raw, &[], data, &up);
        let theirs_up = evm_link::machine::call(&self.oracle, &[], data, &up);
        let verdicts = [ours.attests(), theirs.attests(), ours_up.attests(), theirs_up.attests()];
        assert!(
            verdicts.iter().all(|&v| v == verdicts[0]),
            "all four agree: {verdicts:?}"
        );
        if verdicts[0] {
            assert_eq!(ours.execution, ours_up.execution, "the machines' gas");
            assert_eq!(theirs.execution, theirs_up.execution, "the machines' gas");
        }
        (verdicts[0], ours.execution, theirs.execution)
    }

    /// The deployed build and the raw layout's four runs on the same frame: they must agree.
    fn both(&self, frame: &PcsFrame, deployed: &[u8], raw: &[u8]) -> bool {
        let a = self.deployed(deployed, frame);
        let b = self.raw(raw, frame).0;
        assert_eq!(a, b, "the two layouts agree");
        a
    }
}

fn up_frame(f: &PcsFrame) -> evm_link::machine::PcsFrame {
    let mut up = evm_link::machine::PcsFrame::of(f.claims.iter().cloned());
    up.before = f
        .before
        .iter()
        .map(|b| evm_link::machine::Frame {
            mode: b.mode,
            data: b.data.clone(),
        })
        .collect();
    up.mode = f.mode;
    up.scheme = f.scheme;
    up
}

#[test]
fn accepts_the_proof_and_matches_the_oracle() {
    for (name, f) in fixtures() {
        let runs = Runs::new(&f);
        let frame = f.frame();
        let adapter = f.adapter();
        let data = f.calldata(adapter.as_ref());
        let raw_data = f.calldata(&Raw);
        assert!(runs.deployed(&data, &frame), "{name}: the contract accepts the proof");
        let (ok, ours, theirs) = runs.raw(&raw_data, &frame);
        assert!(ok, "{name}: the raw build and the oracle accept it");
        let delta = 100.0 * (ours as f64 - theirs as f64) / theirs as f64;
        println!("{name}: execution: ours (raw) {ours}, leanPCS {theirs}: {delta:+.2}%");
        assert!(delta.abs() <= 15.0, "{name}: within 15%");
        assert_eq!(
            theirs,
            f.oracle.as_ref().unwrap().execution_gas,
            "{name}: the oracle's gas is the exporter's"
        );
        let deployed = lpevm_machine::call(runs.config, &runs.deployed, &data, &frame).execution;
        println!(
            "{name}: execution: ours ({}) {deployed}: the adapter adds {}",
            adapter.name(),
            deployed as i64 - ours as i64
        );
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
fn every_calldata_byte_flipped_is_rejected() {
    for (name, f) in fixtures() {
        let runs = Runs::new(&f);
        let frame = f.frame();
        let adapter = f.adapter();
        let data = f.calldata(adapter.as_ref());
        let raw_data = f.calldata(&Raw);
        // Every byte but the frame's index (below), at bits 0 and 7: the adapter's prefix and the stream.
        if adapter.name() != "raw" {
            for at in 0..data.len() - 1 {
                for bit in [0, 7] {
                    let mut bad = data.clone();
                    bad[at] ^= 1 << bit;
                    assert!(
                        !runs.deployed(&bad, &frame),
                        "{name}: prefix ‖ stream byte {at} bit {bit}"
                    );
                }
            }
        }
        for at in 0..raw_data.len() - 1 {
            for bit in [0, 7] {
                let mut bad = raw_data.clone();
                bad[at] ^= 1 << bit;
                assert!(!runs.raw(&bad, &frame).0, "{name}: public ‖ stream byte {at} bit {bit}");
            }
        }
        println!("{name}: every calldata byte flipped at 2 bits: rejected");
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
        let frame = f.frame();
        let (s, r) = (f.proof.statement.unwrap().0, f.proof.root.unwrap().0);
        let stream = &f.proof.stream.0;
        let data = |prefix: &[u8]| lpevm_codegen::calldata(prefix, stream, 0);
        assert!(runs.deployed(&data(&[s, r].concat()), &frame), "{name}");
        assert!(
            !runs.deployed(&data(&[r, s].concat()), &frame),
            "{name}: S and R swapped"
        );
        // The digest without the byte reversal, given as the public input, and a contract that skips the reversal.
        let unflipped = StatementRootBinding { flip: false }.bind(&s, &r);
        assert!(!runs.raw(&data(&unflipped), &frame).0, "{name}: the unreversed digest");
        let skip = f.contract(&StatementRootBinding { flip: false }, false).code;
        assert!(
            !lpevm_machine::call(runs.config, &skip, &data(&[s, r].concat()), &frame).attests(),
            "{name}: no reversal"
        );
        // The public input itself in place of S ‖ R.
        let p = f.proof.public_input.0;
        assert!(
            !runs.deployed(&data(&[p, [0; 32]].concat()), &frame),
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

#[test]
fn the_frame_is_enforced() {
    for (name, f) in fixtures() {
        let runs = Runs::new(&f);
        let claims = claims_of(&f);
        let data = f.calldata(f.adapter().as_ref());
        let raw_data = f.calldata(&Raw);
        let both = |frame: &PcsFrame, d: &[u8], raw: &[u8]| runs.both(frame, d, raw);
        let eb = f.program.field.bytes();
        // Each claim: its value, a coordinate, its out-of-domain answer, its root, its header.
        for k in 0..claims.len() {
            let len = claims[k].len();
            for (what, at) in [
                ("value", len - 1),
                ("a coordinate", 2 + 32 + eb + 3),
                ("ood", 2 + 32 + 5),
                ("root", 2 + 7),
                ("n", 1),
                ("version", 0),
            ] {
                let mut c = claims.clone();
                c[k][at] ^= 1;
                assert!(!both(&PcsFrame::of(c), &data, &raw_data), "{name}: claim {k}'s {what}");
            }
        }
        for i in 0..claims.len() {
            for j in i + 1..claims.len() {
                let mut c = claims.clone();
                c.swap(i, j);
                assert!(
                    !both(&PcsFrame::of(c), &data, &raw_data),
                    "{name}: payloads {i} and {j} swapped"
                );
            }
        }
        for k in 0..claims.len() {
            let mut c = claims.clone();
            c.remove(k);
            assert!(!both(&PcsFrame::of(c), &data, &raw_data), "{name}: claim {k} missing");
        }
        let mut c = claims.clone();
        c.push(claims[0].clone());
        assert!(
            both(&PcsFrame::of(c), &data, &raw_data),
            "{name}: an extra claim appended"
        );
        for (mode, scheme) in [(3, 0x12), (1, 0x12), (4, 0x11), (4, 0x00)] {
            let mut fr = PcsFrame::of(claims.clone());
            fr.mode = mode;
            fr.scheme = scheme;
            assert!(!both(&fr, &data, &raw_data), "{name}: mode {mode} scheme {scheme:#x}");
        }
        // A frame before the PCS frame: index 0 names it (rejected), index 1 the PCS frame (accepted); a mode-1 frame
        // carrying the right payloads (rejected).
        let mut fr = PcsFrame::of(claims.clone());
        fr.before = vec![Frame::new(4, [&[0x13u8][..], &[7u8; 64]].concat())];
        assert!(!both(&fr, &data, &raw_data), "{name}: index 0 names a non-PCS frame");
        let moved = |d: &[u8], idx: u8| [&d[..d.len() - 1], &[idx]].concat();
        assert!(
            both(&fr, &moved(&data, 1), &moved(&raw_data, 1)),
            "{name}: index 1 names the PCS frame"
        );
        let mut fr = PcsFrame::of(claims.clone());
        fr.before = vec![Frame::new(1, PcsFrame::of(claims.clone()).data())];
        assert!(
            !both(&fr, &data, &raw_data),
            "{name}: a mode-1 frame with the right payloads"
        );
        assert!(
            !both(&PcsFrame::of(claims.clone()), &moved(&data, 1), &moved(&raw_data, 1)),
            "{name}: an index past the frames"
        );
        // Calldata one byte longer or shorter, and a call with value.
        let frame = PcsFrame::of(claims.clone());
        for (d, raw) in [
            ([&data[..], &[0]].concat(), [&raw_data[..], &[0]].concat()),
            (data[..data.len() - 1].to_vec(), raw_data[..raw_data.len() - 1].to_vec()),
        ] {
            assert!(!both(&frame, &d, &raw), "{name}: calldata of another length");
        }
        let mut chain = lpevm_machine::Chain::new(runs.config);
        chain.install(lpevm_machine::VERIFIER, &runs.deployed);
        let paid = chain.call_with_value(lpevm_machine::VERIFIER, &data, lpevm_machine::U256::from(1u64), &frame);
        assert!(!paid.attests(), "{name}: a call with value");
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
            words.push(c.root);
            words.extend(c.elements());
        }
        words.extend(f.program.checks.iter().map(|c| Word::Node(c.node)));
        program.ending = Ending::Return(words);
        let claims = claims_of(&f);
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
                let prefix = lpevm_gas::prefix_of(adapter, &f.proof);
                let data = lpevm_codegen::calldata(&prefix, &stream, 0);
                let public = adapter.public_input(&prefix);
                let e = evaluate(
                    &program,
                    &Inputs {
                        public,
                        stream: &stream,
                        frame_words: &frame_words(&f, &claims),
                    },
                )
                .unwrap();
                let out = lpevm_machine::call(Config::default(), &code, &data, &PcsFrame::of(claims.clone()));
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
        let code = f.contract(adapter.as_ref(), false);
        let data = f.calldata(adapter.as_ref());
        let at = |price| {
            let c = Config {
                field_mul_gas: price,
                ..Config::default()
            };
            let o = lpevm_machine::call(c, &code.code, &data, &f.frame());
            assert!(o.attests(), "{name}");
            o.execution
        };
        let (ten, hundred) = (at(10), at(100));
        let executed = lpevm_gas::opcodes::by_opcode(
            &code.code,
            &lpevm_machine::call(Config::default(), &code.code, &data, &f.frame()).gas_by_pc,
        )
        .into_iter()
        .find(|o| o.opcode == "FIELD_MUL")
        .expect("products")
        .count;
        assert_eq!(hundred - ten, 90 * executed, "{name}");
    }
}
