//! The differential oracle without fixtures: a small verifier, written once over leanPCS's scalar and channel, is
//! recorded by leanPCS's recorder; leanPCS compiles the graph to its PIOP contract, this toolbox translates it to its
//! IR and compiles that. On honest and on tampered proofs, both contracts on both test machines (in EIP-8141's pure
//! context, and through `LEANPCS_VERIFIER`), this toolbox's evaluator and leanPCS's Rust verifier agree on the
//! statement, and the gas is within 15%.

use evm_link::LeanClaim;
use evm_link::wire::{claim_hash, statement_of_hashes};
use leanvm_statement::VerifierError;
use leanvm_statement::evm::codegen::{Ending as UpEnd, Entry as UpEntry, Word as UpWord, compile as up_compile};
use leanvm_statement::evm::record::{Recorder as UpRecorder, Sym as UpSym, record};
use leanvm_statement::field::E;
use leanvm_statement::scalar::Scalar;
use leanvm_statement::transcript::{ChainChannel, Channel, Checks, chain_seed};
use lpevm_codegen::{Options, PublicInputAdapter, Raw, StatementRootBinding, compile, key_of, resolved_claim};
use lpevm_ir::Program;
use lpevm_ir::eval::{Inputs, evaluate};
use lpevm_leanpcs::{Entry, UpEnding, from_graph, from_graph_mapped};
use lpevm_machine::{Config, Frame, VERIFIER};
use pcs_claim::lean_pcs::PcsClaim;

const NAME: &[u8] = b"toy-differential";
const IV: [u8; 40] = [7; 40];
/// The claim hashes the stream starts with, which the statement takes as given.
const GIVEN: usize = 1;

/// The proof frame's key: the PIOP contract's address (both machines install it there), then 12 zero bytes.
fn key() -> [u8; 32] {
    key_of(&VERIFIER.0.0)
}

/// The toy: a given claim hash, reads, a challenge, a root, a bit field, a wide draw, the public input; one zero check
/// (which does not depend on the wide draw, so that an honest stream can solve it), one nonzero check; its claim
/// fields.
fn toy<S: Scalar, C: Channel<S>>(ch: &mut C, words: [S; 4]) -> Result<Vec<S>, VerifierError> {
    let hash: Vec<S> = (0..5).map(|_| ch.next_integer(8)).collect::<Result<_, _>>()?;
    let a = ch.next_scalar()?;
    let b = ch.next_scalar()?;
    let r = ch.sample();
    let root = ch.next_root()?;
    let n = ch.next_integer(4)?;
    let bits = n.bits(3, 5);
    let c = ch.next_scalar()?;
    let w = ch.sample_wide(5);
    let d = ch.next_scalar()?;
    let lhs = a * r + b + c + words[0] + words[3] * r + root[1] * n + hash[2];
    ch.require_zero(lhs, VerifierError::TableRows)?;
    let e = a * w[0] + bits + root[0] + d * d * d + words[1] + w[1] * w[2];
    ch.require_nonzero(e, VerifierError::TableRows)?;
    Ok(vec![r, w[0], a * b + c, d, e.square(), w[2], w[3] + w[4] * a])
}

/// Where `c` is in the stream: after the hash, a, b, the root and the integer.
const C_AT: usize = 40 + 24 + 24 + 40 + 4;

struct Recorded {
    graph: leanvm_statement::evm::record::Graph,
    outs: Vec<UpSym>,
    stream_len: usize,
    root_at: usize,
}

fn recorded() -> Recorded {
    let ((outs, stream_len, roots), graph) = record(|| {
        let mut rec = UpRecorder::new();
        let w = UpRecorder::statement();
        let outs = toy(&mut rec, w).expect("the recorder accepts");
        (outs, rec.cursor as usize, rec.roots.clone())
    });
    Recorded {
        graph,
        outs,
        stream_len,
        root_at: roots[0] as usize,
    }
}

/// The claims the contract encodes: one with the stream's root, one with constants.
fn claims(r: &Recorded) -> Vec<LeanClaim<UpWord>> {
    let n = |s: UpSym| UpWord::Node(s.0);
    let mut coordinate = [0u8; 32];
    coordinate[31] = 9;
    vec![
        LeanClaim {
            root: [UpWord::Stream(r.root_at), UpWord::Stream(r.root_at + 32)],
            point: vec![n(r.outs[0]), n(r.outs[1]), n(r.outs[3])],
            value: n(r.outs[2]),
        },
        LeanClaim {
            root: [UpWord::Const([0x44; 32]), UpWord::Const([0x45; 32])],
            point: vec![UpWord::Const(coordinate), n(r.outs[2]), n(r.outs[4])],
            value: n(r.outs[5]),
        },
    ]
}

fn entry(r: &Recorded, measure: bool) -> UpEntry {
    UpEntry {
        name: NAME,
        iv: IV,
        stream_len: r.stream_len,
        measure,
        claim_key: Some(32),
    }
}

fn ours_entry(r: &Recorded) -> Entry {
    Entry {
        name: NAME.to_vec(),
        iv: IV,
        stream_len: r.stream_len,
    }
}

fn xorshift(state: &mut u64) -> u8 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    (*state >> 24) as u8
}

/// An honest proof for the resolved claim `claim` (whose message gives `public`): a random stream with `c` solving the
/// zero check, and the statement it returns.
fn honest(program: &Program, public: &[u8; 32], claim: &[u8], seed: u64) -> (Vec<u8>, [u8; 40]) {
    let mut s = seed | 1;
    let mut stream: Vec<u8> = (0..program.stream_len).map(|_| xorshift(&mut s)).collect();
    stream[C_AT..C_AT + 24].fill(0);
    let run = |stream: &[u8]| {
        evaluate(
            program,
            &Inputs {
                public: *public,
                claim,
                stream,
            },
        )
        .unwrap()
    };
    let lhs = run(&stream).values[program.checks[0].node as usize];
    stream[C_AT..C_AT + 24].copy_from_slice(&lhs[8..]);
    let e = run(&stream);
    assert!(e.holds(), "the honest stream");
    (stream, e.statement.expect("a statement"))
}

fn rust_verifier(public: &[u8; 32], claim: &[u8], stream: &[u8]) -> Result<Vec<E>, VerifierError> {
    let seed = chain_seed(&[NAME, &IV, claim]);
    let mut ch = ChainChannel::new(seed, stream, Checks::Enforce);
    let words = leanvm_statement::transcript::statement_words(public);
    let out = toy(&mut ch, words)?;
    ch.finish()?;
    Ok(out)
}

fn word(x: E) -> [u8; 32] {
    evm_link::op::word([x.c0, x.c1, x.c2])
}

/// The statement of the Rust verifier's fields: leanPCS's own claim encoding and hashes, independent of this toolbox.
fn rust_statement(r: &Recorded, fields: &[E], stream: &[u8]) -> [u8; 40] {
    let value = |w: &UpWord| match *w {
        UpWord::Node(id) => word(fields[r.outs.iter().position(|s| s.0 == id).expect("an output")]),
        UpWord::Const(c) => c,
        UpWord::Stream(at) => std::array::from_fn(|i| stream.get(at + i).copied().unwrap_or(0)),
    };
    let given: [u8; 40] = stream[..40].try_into().unwrap();
    let mut hashes = vec![given];
    for c in claims(r) {
        let words = LeanClaim {
            root: [value(&c.root[0]), value(&c.root[1])],
            point: c.point.iter().map(value).collect(),
            value: value(&c.value),
        };
        hashes.push(claim_hash(&PcsClaim::of_words(&words).encode()));
    }
    statement_of_hashes(&hashes)
}

/// Both machines run `code` in the pure context on `input`: the same output and gas.
fn run(config: Config, code: &[u8], input: &[u8]) -> (Option<Vec<u8>>, u64) {
    let a = lpevm_machine::call_pure(config, code, input);
    let mut up = evm_link::machine::Chain::default();
    up.install(VERIFIER, code);
    let b = up.execute_pure(VERIFIER, input, 16_777_216);
    assert_eq!(a.output, b.output, "the two machines");
    if a.output.is_some() {
        assert_eq!(a.execution, b.execution, "the two machines' gas");
    }
    (a.output, a.execution)
}

#[test]
fn both_compilers_both_machines_agree() {
    let r = recorded();
    let up_claims = claims(&r);
    let up_ending = UpEnd::Statement {
        given: GIVEN,
        claims: up_claims.clone(),
    };
    let up_code = up_compile(&r.graph, &[], &up_ending, &entry(&r, false)).code;
    let ending = UpEnding::Statement {
        given: GIVEN,
        claims: &up_claims,
    };
    let (program, map) = from_graph_mapped(&r.graph, &ours_entry(&r), ending).expect("a program");
    let ours = compile(
        &program,
        &Options {
            adapter: &Raw,
            measure: false,
        },
    );
    let config = Config::default();

    let public = [0x3cu8; 32];
    let claim = resolved_claim(&key(), &public);
    for seed in [1u64, 2, 3] {
        let (stream, statement) = honest(&program, &public, &claim, seed);
        // leanPCS's Rust verifier accepts the same proof, computes the same values and, with leanPCS's own claim
        // encoding, the same statement.
        let fields = rust_verifier(&public, &claim, &stream).expect("leanPCS's verifier accepts");
        let e = evaluate(
            &program,
            &Inputs {
                public,
                claim: &claim,
                stream: &stream,
            },
        )
        .unwrap();
        for (k, s) in r.outs.iter().enumerate() {
            assert_eq!(e.values[map[s.0 as usize] as usize], word(fields[k]), "output {k}");
        }
        assert_eq!(rust_statement(&r, &fields, &stream), statement, "leanPCS's statement");

        let input = [&claim[..], &stream].concat();
        let (out_up, gas_up) = run(config, &up_code, &input);
        let (out_ours, gas_ours) = run(config, &ours.code, &input);
        assert_eq!(
            out_up.as_deref(),
            Some(&statement[..]),
            "leanPCS's contract returns the statement"
        );
        assert_eq!(out_ours.as_deref(), Some(&statement[..]), "ours returns the statement");
        let delta = 100.0 * (gas_ours as f64 - gas_up as f64) / gas_up as f64;
        println!(
            "toy: execution ours {gas_ours}, leanPCS {gas_up} ({delta:+.2}%); code {} / {} B",
            ours.code.len(),
            up_code.len()
        );
        assert!(delta.abs() <= 15.0, "gas within 15%");

        // `LEANPCS_VERIFIER` accepts the frame of the statement on both machines, and not of another.
        let frame = Frame::leanpcs(&key(), &public, &statement, &stream, 0).data;
        let mut ours_chain = lpevm_machine::Chain::new(config);
        ours_chain.install(VERIFIER, &ours.code);
        let mut up_chain = evm_link::machine::Chain::default();
        up_chain.install(VERIFIER, &ours.code);
        assert!(ours_chain.leanpcs_verifier(&frame, 16_777_216).accepted);
        assert!(up_chain.leanpcs_verifier(&frame, 16_777_216).accepted);
        let mut other = frame.clone();
        other[66] ^= 1;
        assert!(!ours_chain.leanpcs_verifier(&other, 16_777_216).accepted);
        assert!(!up_chain.leanpcs_verifier(&other, 16_777_216).accepted);

        // Every byte of the input flipped at bits 0 and 7: neither contract returns the statement, and neither does
        // the evaluator (a check fails or the statement changes).
        for at in 0..input.len() {
            for bit in [0, 7] {
                let mut bad = input.clone();
                bad[at] ^= 1 << bit;
                assert_ne!(
                    run(config, &up_code, &bad).0.as_deref(),
                    Some(&statement[..]),
                    "leanPCS's, byte {at} bit {bit}"
                );
                assert_ne!(
                    run(config, &ours.code, &bad).0.as_deref(),
                    Some(&statement[..]),
                    "ours, byte {at} bit {bit}"
                );
                let p: [u8; 32] = bad[34..66].try_into().unwrap();
                let e = evaluate(
                    &program,
                    &Inputs {
                        public: p,
                        claim: &bad[..66],
                        stream: &bad[66..],
                    },
                )
                .unwrap();
                assert!(
                    !e.holds() || e.statement != Some(statement),
                    "the evaluator, byte {at} bit {bit}"
                );
            }
        }
        // Calldata one byte longer or shorter, and a call with value, revert.
        let longer = [&input[..], &[0]].concat();
        assert_eq!(run(config, &ours.code, &longer).0, None);
        assert_eq!(run(config, &ours.code, &input[..input.len() - 1]).0, None);
        let mut chain = lpevm_machine::Chain::new(config);
        chain.install(VERIFIER, &ours.code);
        let paid = chain.call_with_value(VERIFIER, &input, lpevm_machine::U256::from(1u64), &[]);
        assert_eq!(paid.output, None, "a call with value");

        // An honest proof over a claim the entry refuses: another key length (the first 66 bytes of a 52-byte key's
        // claim), or a nonzero piop_key byte. Neither contract runs it.
        let mut k52 = claim.clone();
        k52[0] = 52;
        let mut keyed = claim.clone();
        keyed[25] = 1;
        for (what, bad) in [("k 52", k52), ("piop_key", keyed)] {
            let (stream, statement) = honest(&program, &public, &bad, seed);
            let input = [&bad[..], &stream].concat();
            assert_ne!(
                run(config, &ours.code, &input).0.as_deref(),
                Some(&statement[..]),
                "ours, {what}"
            );
            assert_ne!(
                run(config, &up_code, &input).0.as_deref(),
                Some(&statement[..]),
                "leanPCS's, {what}"
            );
        }
        // The frame's gas is leanPCS's.
        assert_eq!(lpevm_gas::PCS_GAS, evm_link::frame::PCS_GAS);
        let (ours_gas, up_gas) = (
            lpevm_gas::proof_frame_gas(&frame, 22_000),
            evm_link::frame::proof_frame_gas(&frame, 22_000),
        );
        assert_eq!((ours_gas.standard, ours_gas.floor), (up_gas.standard, up_gas.floor));
    }
}

/// The parity build: both compilers' measuring builds return every check's value and every claim field, word for
/// word the evaluator's, on random streams that fail the checks.
#[test]
fn parity_on_random_streams() {
    let r = recorded();
    let up_claims = claims(&r);
    let mut words: Vec<UpWord> = up_claims.iter().flat_map(|c| c.words()).collect();
    words.extend(
        r.graph
            .zero
            .iter()
            .chain(&r.graph.nonzero)
            .map(|&(id, _)| UpWord::Node(id)),
    );
    let up_code = up_compile(&r.graph, &words, &UpEnd::Return, &entry(&r, true)).code;
    let program = from_graph(&r.graph, &ours_entry(&r), UpEnding::Return(&words)).expect("a program");
    let ours = compile(
        &program,
        &Options {
            adapter: &Raw,
            measure: true,
        },
    );
    let config = Config::default();
    for seed in 10..14u64 {
        let mut s = seed;
        let public: [u8; 32] = std::array::from_fn(|_| xorshift(&mut s));
        let claim = resolved_claim(&key(), &public);
        let stream: Vec<u8> = (0..r.stream_len).map(|_| xorshift(&mut s)).collect();
        let e = evaluate(
            &program,
            &Inputs {
                public,
                claim: &claim,
                stream: &stream,
            },
        )
        .unwrap();
        assert!(!e.holds(), "a random stream fails");
        let want: Vec<u8> = e.outputs.concat();
        let input = [&claim[..], &stream].concat();
        assert_eq!(
            run(config, &ours.code, &input).0.as_deref(),
            Some(&want[..]),
            "ours, word for word"
        );
        assert_eq!(
            run(config, &up_code, &input).0.as_deref(),
            Some(&want[..]),
            "leanPCS's, word for word"
        );
    }
}

/// The `statement-root` adapter: the message `S ‖ R` runs with the public input it binds (the seed hashes the claim as
/// it is); `R ‖ S`, any flipped message byte, the public input given as `S`, the digest without the byte reversal
/// (given to the raw build) and a build that skips the reversal do not return the statement.
#[test]
fn statement_root_adapter() {
    let r = recorded();
    let up_claims = claims(&r);
    let ending = || UpEnding::Statement {
        given: GIVEN,
        claims: &up_claims,
    };
    let program = from_graph(&r.graph, &ours_entry(&r), ending()).expect("a program");
    let sr = StatementRootBinding::default();
    let config = Config::default();
    let (s, root) = ([0x11u8; 32], [0x22u8; 32]);
    let msg = [s, root].concat();
    let public = sr.bind(&s, &root);
    assert_eq!(public, sr.public_input(&msg));
    let claim = resolved_claim(&key(), &msg);
    let (stream, statement) = honest(&program, &public, &claim, 5);
    let build = |adapter: &dyn PublicInputAdapter| {
        compile(
            &program,
            &Options {
                adapter,
                measure: false,
            },
        )
        .code
    };
    let code = build(&sr);
    let returns = |code: &[u8], msg: &[u8]| {
        let input = [&resolved_claim(&key(), msg)[..], &stream].concat();
        lpevm_machine::call_pure(config, code, &input).output == Some(statement.to_vec())
    };
    assert!(returns(&code, &msg), "S ‖ R");
    assert!(!returns(&code, &[root, s].concat()), "R ‖ S");
    for at in 0..64 {
        let mut bad = msg.clone();
        bad[at] ^= 1;
        assert!(!returns(&code, &bad), "message byte {at} flipped");
    }
    assert!(!returns(&code, &[public, [0; 32]].concat()), "the public input as S");
    let digest = StatementRootBinding { flip: false }.bind(&s, &root);
    assert!(
        !returns(&build(&Raw), &digest),
        "the unreversed digest as the public input"
    );
    assert!(
        !returns(&build(&StatementRootBinding { flip: false }), &msg),
        "no byte reversal"
    );
}

/// The IR's limits and claim length are leanPCS's.
#[test]
fn the_drafts_constants_are_leanpcs() {
    use evm_link::wire;
    assert_eq!(
        lpevm_ir::hash::MAX_PCS_CLAIMS_PER_STATEMENT,
        wire::MAX_PCS_CLAIMS_PER_STATEMENT
    );
    assert_eq!(lpevm_ir::claim::MAX_PCS_VARIABLES, wire::MAX_PCS_VARIABLES);
    for n in 1..=wire::MAX_PCS_VARIABLES {
        let ours = lpevm_ir::claim::claim_len(lpevm_field::FieldId::Gf2_192, n);
        assert_eq!(ours, wire::lean_claim_len(n), "{n} variables");
    }
}

/// `LEANPCS_REV`, which the exports record, is the rev the workspace locks.
#[test]
fn rev_matches_the_lock() {
    let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock")).expect("Cargo.lock");
    let sources: Vec<&str> = lock.lines().filter(|l| l.contains("leanEthereum/leanPCS")).collect();
    assert!(!sources.is_empty(), "no leanPCS source in Cargo.lock");
    for s in sources {
        assert!(
            s.ends_with(&format!("#{}\"", lpevm_leanpcs::pi2::LEANPCS_REV)),
            "Cargo.lock locks {s}, not LEANPCS_REV"
        );
    }
}
