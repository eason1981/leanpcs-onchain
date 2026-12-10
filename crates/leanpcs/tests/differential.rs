//! The differential oracle without fixtures: a small verifier, written once over leanPCS's scalar and channel, is
//! recorded by leanPCS's recorder; leanPCS compiles the graph to its contract, this toolbox translates it to its IR and
//! compiles that. On honest and on tampered proofs, both contracts on both test machines, this toolbox's evaluator
//! and leanPCS's Rust verifier agree, and the gas is within 15%.

use evm_link::Claim as UpClaim;
use leanvm_statement::VerifierError;
use leanvm_statement::evm::codegen::{Ending as UpEnd, Entry as UpEntry, Word as UpWord, compile as up_compile};
use leanvm_statement::evm::record::{Recorder as UpRecorder, Sym as UpSym, record};
use leanvm_statement::field::E;
use leanvm_statement::scalar::Scalar;
use leanvm_statement::transcript::{Channel, Checks, KeccakChannel};
use lpevm_codegen::{Options, PublicInputAdapter, Raw, StatementRootBinding, compile};
use lpevm_ir::eval::{Inputs, evaluate};
use lpevm_ir::{Program, keccak256};
use lpevm_leanpcs::{Entry, UpEnding, from_graph, from_graph_mapped};
use lpevm_machine::{Config, PcsFrame};

const NAME: [u8; 16] = *b"toy-differential";
const IV: [u8; 32] = [7; 32];
/// The payload the toy reads as public data; its claims are payloads 0 and 1.
const READ: u8 = 2;

/// The toy: reads, challenges of both widths, a bit field, a frame word, the public input; one zero check, one
/// nonzero check; its claim fields.
fn toy<S: Scalar, C: Channel<S>>(ch: &mut C, words: [S; 4]) -> Result<Vec<S>, VerifierError> {
    let f = ch.next_frame()?;
    let a = ch.next_scalar()?;
    let b = ch.next_scalar()?;
    let r = ch.sample();
    let root = ch.next_root()?;
    let n = ch.next_integer(4)?;
    let bits = n.bits(3, 5);
    let c = ch.next_scalar()?;
    let r2 = ch.sample_narrow();
    let d = ch.next_scalar()?;
    let lhs = a * r + b + c + words[0] + words[3] * r + f[1] * f[2];
    ch.require_zero(lhs, VerifierError::FieldElementLength)?;
    let e = a * r2 + bits + root[0] + d * d * d + words[1];
    ch.require_nonzero(e, VerifierError::FieldElementLength)?;
    Ok(vec![r, r2, a * b + c, d, e.square()])
}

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

fn claims(r: &Recorded) -> Vec<UpClaim<UpWord>> {
    let n = |s: UpSym| UpWord::Node(s.0);
    let mut setup_ood = [0u8; 32];
    setup_ood[31] = 9;
    vec![
        UpClaim {
            root: UpWord::Stream(r.root_at),
            ood: n(r.outs[1]),
            point: vec![n(r.outs[0]), n(r.outs[1]), n(r.outs[3])],
            value: n(r.outs[2]),
            index: 0,
        },
        UpClaim {
            root: UpWord::Const([0x44; 32]),
            ood: UpWord::Const(setup_ood),
            point: vec![n(r.outs[2]), n(r.outs[4])],
            value: n(r.outs[0]),
            index: 1,
        },
    ]
}

fn entry(r: &Recorded, measure: bool) -> UpEntry {
    UpEntry {
        name: NAME,
        iv: IV,
        stream_len: r.stream_len,
        measure,
        frame: vec![READ],
    }
}

fn ours_entry(r: &Recorded) -> Entry {
    Entry {
        name: NAME,
        iv: IV,
        stream_len: r.stream_len,
        frame: vec![READ],
    }
}

/// The frame: payloads 0 and 1 the claims, payload 2 the claim read as public data (any bytes; its hash is read).
fn frame(claims: &[Vec<u8>]) -> PcsFrame {
    PcsFrame::of([claims[0].clone(), claims[1].clone(), b"read as public data".to_vec()])
}

fn up_frame(claims: &[Vec<u8>]) -> evm_link::machine::PcsFrame {
    let mut f =
        evm_link::machine::PcsFrame::of([claims[0].clone(), claims[1].clone(), b"read as public data".to_vec()]);
    f.read = vec![READ as usize];
    f
}

fn frame_word() -> [u8; 32] {
    keccak256(b"read as public data")
}

fn xorshift(state: &mut u64) -> u8 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    (*state >> 24) as u8
}

/// An honest proof: a random stream with `c` (bytes 80..104: after a, b, the root and the integer) solving the zero
/// check, and the claims it makes.
fn honest(program: &Program, public: &[u8; 32], seed: u64) -> (Vec<u8>, Vec<Vec<u8>>) {
    let mut s = seed | 1;
    let mut stream: Vec<u8> = (0..program.stream_len).map(|_| xorshift(&mut s)).collect();
    let fw = [frame_word()];
    let c_at = 24 + 24 + 32 + 4;
    stream[c_at..c_at + 24].fill(0);
    let e = evaluate(
        program,
        &Inputs {
            public: *public,
            stream: &stream,
            frame_words: &fw,
        },
    )
    .unwrap();
    let lhs = e.values[program.checks[0].node as usize];
    stream[c_at..c_at + 24].copy_from_slice(&lhs[8..]);
    let e = evaluate(
        program,
        &Inputs {
            public: *public,
            stream: &stream,
            frame_words: &fw,
        },
    )
    .unwrap();
    assert!(e.holds(), "the honest stream");
    (stream, e.claims)
}

fn rust_verifier(public: &[u8; 32], stream: &[u8]) -> Result<Vec<E>, VerifierError> {
    let seed = keccak256(&[&NAME[..], &IV, public, &frame_word()].concat());
    let mut ch = KeccakChannel::new(seed, stream, Checks::Enforce);
    ch.frame = vec![frame_word()];
    let words = leanvm_statement::transcript::statement_words(public);
    let out = toy(&mut ch, words)?;
    ch.finish()?;
    Ok(out)
}

#[test]
fn both_compilers_both_machines_agree() {
    let r = recorded();
    let up_claims = claims(&r);
    let up_code = up_compile(&r.graph, &[], &UpEnd::Claims(up_claims.clone()), &entry(&r, false)).code;
    let (program, map) = from_graph_mapped(&r.graph, &ours_entry(&r), UpEnding::Claims(&up_claims)).expect("a program");
    let ours = compile(
        &program,
        &Options {
            adapter: &Raw,
            measure: false,
        },
    );
    let config = Config::default();

    let public = [0x3cu8; 32];
    for seed in [1u64, 2, 3] {
        let (stream, made) = honest(&program, &public, seed);
        // leanPCS's Rust verifier accepts the same proof and computes the same claim fields.
        let fields = rust_verifier(&public, &stream).expect("leanPCS's verifier accepts");
        let e = evaluate(
            &program,
            &Inputs {
                public,
                stream: &stream,
                frame_words: &[frame_word()],
            },
        )
        .unwrap();
        for (k, s) in r.outs.iter().enumerate() {
            let want = fields[k];
            let w = e.values[map[s.0 as usize] as usize];
            assert_eq!(w, evm_link::op::word([want.c0, want.c1, want.c2]), "output {k}");
        }
        let data = [&public[..], &stream, &[0]].concat();
        let accepts = |code: &[u8], data: &[u8], made: &[Vec<u8>]| {
            let a = lpevm_machine::call(config, code, data, &frame(made));
            let b = evm_link::machine::call(code, &[], data, &up_frame(made));
            assert_eq!(a.attests(), b.attests(), "the two machines");
            if a.attests() {
                assert_eq!(a.execution, b.execution, "the two machines' gas");
            }
            (a.attests(), a.execution)
        };
        let (ok_up, gas_up) = accepts(&up_code, &data, &made);
        let (ok_ours, gas_ours) = accepts(&ours.code, &data, &made);
        assert!(ok_up && ok_ours, "both contracts accept the honest proof");
        let delta = 100.0 * (gas_ours as f64 - gas_up as f64) / gas_up as f64;
        println!(
            "toy: execution ours {gas_ours}, leanPCS {gas_up} ({delta:+.2}%); code {} / {} B",
            ours.code.len(),
            up_code.len()
        );
        assert!(delta.abs() <= 15.0, "gas within 15%");

        // Every byte of calldata but the frame's index, flipped at bits 0 and 7: both reject, and so does the
        // evaluator (a check fails or a claim changes).
        for at in 0..data.len() - 1 {
            for bit in [0, 7] {
                let mut bad = data.clone();
                bad[at] ^= 1 << bit;
                assert!(
                    !accepts(&up_code, &bad, &made).0,
                    "leanPCS's contract, byte {at} bit {bit}"
                );
                assert!(!accepts(&ours.code, &bad, &made).0, "ours, byte {at} bit {bit}");
                let (p, st) = (bad[..32].try_into().unwrap(), &bad[32..bad.len() - 1]);
                let e = evaluate(
                    &program,
                    &Inputs {
                        public: p,
                        stream: st,
                        frame_words: &[frame_word()],
                    },
                )
                .unwrap();
                assert!(!e.holds() || e.claims != made, "the evaluator, byte {at} bit {bit}");
            }
        }
        // A claim changed, the claims swapped, the public-data payload changed, the frame's mode or scheme.
        for k in 0..2 {
            let mut m = made.clone();
            let last = m[k].len() - 1;
            m[k][last] ^= 1;
            assert!(
                !accepts(&up_code, &data, &m).0 && !accepts(&ours.code, &data, &m).0,
                "claim {k} changed"
            );
        }
        let swapped = vec![made[1].clone(), made[0].clone()];
        assert!(!accepts(&up_code, &data, &swapped).0 && !accepts(&ours.code, &data, &swapped).0);
        let mut f = frame(&made);
        f.claims[2] = b"another".to_vec();
        assert!(
            !lpevm_machine::call(config, &ours.code, &data, &f).attests(),
            "the public-data payload"
        );
        for (mode, scheme) in [(3, 0x12), (4, 0x11)] {
            let mut f = frame(&made);
            f.mode = mode;
            f.scheme = scheme;
            assert!(
                !lpevm_machine::call(config, &ours.code, &data, &f).attests(),
                "mode {mode} scheme {scheme}"
            );
            assert!(
                !lpevm_machine::call(config, &up_code, &data, &f).attests(),
                "mode {mode} scheme {scheme}"
            );
        }
        // Calldata one byte longer or shorter, and a call with value.
        let longer = [&data[..], &[0]].concat();
        assert!(!accepts(&ours.code, &longer, &made).0 && !accepts(&ours.code, &data[..data.len() - 1], &made).0);
        let mut chain = lpevm_machine::Chain::new(config);
        chain.install(lpevm_machine::VERIFIER, &ours.code);
        let paid = chain.call_with_value(
            lpevm_machine::VERIFIER,
            &data,
            lpevm_machine::U256::from(1u64),
            &frame(&made),
        );
        assert!(!paid.attests(), "a call with value");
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
        let stream: Vec<u8> = (0..r.stream_len).map(|_| xorshift(&mut s)).collect();
        let data = [&public[..], &stream, &[0]].concat();
        let e = evaluate(
            &program,
            &Inputs {
                public,
                stream: &stream,
                frame_words: &[frame_word()],
            },
        )
        .unwrap();
        assert!(!e.holds(), "a random stream fails");
        let want: Vec<u8> = e.outputs.concat();
        let f = frame(&[vec![1], vec![2]]);
        let a = lpevm_machine::call(config, &ours.code, &data, &f);
        let b = lpevm_machine::call(config, &up_code, &data, &f);
        assert_eq!(a.output.as_deref(), Some(&want[..]), "ours, word for word");
        assert_eq!(b.output.as_deref(), Some(&want[..]), "leanPCS's, word for word");
    }
}

/// The `statement-root` adapter: calldata `S ‖ R` runs as the raw layout with the public input it binds; `R ‖ S`, any
/// flipped prefix byte, the public input given as `S`, the digest without the byte reversal (given to the raw build)
/// and a build that skips the reversal are rejected.
#[test]
fn statement_root_adapter() {
    let r = recorded();
    let up_claims = claims(&r);
    let program = from_graph(&r.graph, &ours_entry(&r), UpEnding::Claims(&up_claims)).expect("a program");
    let sr = StatementRootBinding::default();
    let config = Config::default();
    let (s, root) = ([0x11u8; 32], [0x22u8; 32]);
    let public = sr.bind(&s, &root);
    assert_eq!(public, sr.public_input(&[s, root].concat()));
    let (stream, made) = honest(&program, &public, 5);
    let code = compile(
        &program,
        &Options {
            adapter: &sr,
            measure: false,
        },
    )
    .code;
    let data = [&s[..], &root, &stream, &[0]].concat();
    assert!(
        lpevm_machine::call(config, &code, &data, &frame(&made)).attests(),
        "S ‖ R"
    );
    let swapped = [&root[..], &s, &stream, &[0]].concat();
    assert!(
        !lpevm_machine::call(config, &code, &swapped, &frame(&made)).attests(),
        "R ‖ S"
    );
    for at in 0..64 {
        let mut bad = data.clone();
        bad[at] ^= 1;
        assert!(
            !lpevm_machine::call(config, &code, &bad, &frame(&made)).attests(),
            "prefix byte {at} flipped"
        );
    }
    let as_s = [&public[..], &[0u8; 32], &stream, &[0]].concat();
    assert!(
        !lpevm_machine::call(config, &code, &as_s, &frame(&made)).attests(),
        "the public input as S"
    );
    let raw = compile(
        &program,
        &Options {
            adapter: &Raw,
            measure: false,
        },
    )
    .code;
    let digest = StatementRootBinding { flip: false }.bind(&s, &root);
    let unreversed = [&digest[..], &stream, &[0]].concat();
    assert!(
        !lpevm_machine::call(config, &raw, &unreversed, &frame(&made)).attests(),
        "the unreversed digest as the public input"
    );
    let unflipped = StatementRootBinding { flip: false };
    let code = compile(
        &program,
        &Options {
            adapter: &unflipped,
            measure: false,
        },
    )
    .code;
    assert!(
        !lpevm_machine::call(config, &code, &data, &frame(&made)).attests(),
        "no byte reversal"
    );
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
