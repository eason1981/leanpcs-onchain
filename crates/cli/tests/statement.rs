//! A statement of the most claims a statement may have, with every wide challenge: the contract returns what the
//! evaluator, the draft's `pcs_statement` and leanPCS's compute; and the programs `Program::validate` refuses.

use lpevm_codegen::{Options, PublicInputAdapter, Raw, compile};
use lpevm_field::FieldId;
use lpevm_ir::claim::MAX_PCS_VARIABLES;
use lpevm_ir::eval::{Inputs, evaluate};
use lpevm_ir::hash::{H40_BYTES, MAX_PCS_CLAIMS_PER_STATEMENT, claim_hash, statement_of_hashes};
use lpevm_ir::hex::{B40, Bytes};
use lpevm_ir::{Claim, Ending, Node, Program, Transcript, Word};
use lpevm_machine::Config;

const GIVEN: u8 = 3;
const ELEMENTS: u32 = 6;

/// A program of the most claims, the first `given` of them hashes its stream starts with; the first it encodes has the
/// most coordinates, the others 1 to 4.
fn program(given: u8) -> Program {
    let elements_at = given as u32 * H40_BYTES as u32;
    let root_at = elements_at + 24 * ELEMENTS;
    let stream_len = root_at + 64;
    let mut nodes = vec![
        Node::Seed,
        Node::Absorb {
            state: 0,
            from: 0,
            to: stream_len,
        },
        Node::Low { state: 1, bits: 192 },
    ];
    nodes.extend((1..5).map(|k| Node::Wide { state: 1, k }));
    let first = nodes.len() as u32;
    for i in 0..ELEMENTS {
        nodes.push(Node::Input {
            offset: elements_at + 24 * i,
            len: 24,
        });
    }
    // Products of the challenges (nodes 2..7) and the stream's elements.
    let mut values: Vec<u32> = (2..first).chain(first..first + ELEMENTS).collect();
    for i in 0..ELEMENTS {
        let at = nodes.len() as u32;
        nodes.push(Node::Mul(first + i, 2 + i % 5));
        values.push(at);
    }
    let encoded = MAX_PCS_CLAIMS_PER_STATEMENT - given as usize;
    let claims = (0..encoded)
        .map(|c| {
            let at = |j: usize| Word::Node(values[(c * 3 + j) % values.len()]);
            let n = if c == 0 { MAX_PCS_VARIABLES } else { 1 + c % 4 };
            Claim {
                root: [Word::Stream(root_at), Word::Stream(root_at + 32)],
                point: (0..n).map(at).collect(),
                value: at(5),
            }
        })
        .collect();
    let n = nodes.len();
    Program {
        field: FieldId::Gf2_192,
        transcript: Transcript {
            name: Bytes(b"statement-test".to_vec()),
            iv: B40([7; 40]),
        },
        stream_len,
        node_phase: vec![0; n],
        phases: vec!["all".into()],
        nodes,
        checks: vec![],
        ending: Ending::Statement { given, claims },
    }
}

#[test]
fn the_largest_statement_is_the_drafts() {
    for given in [0, GIVEN, MAX_PCS_CLAIMS_PER_STATEMENT as u8] {
        check(given);
    }
}

fn check(given: u8) {
    let program = program(given);
    program.validate().expect("a valid program");
    let stream: Vec<u8> = (0..program.stream_len)
        .map(|b| (b as u8).wrapping_mul(29).wrapping_add(5))
        .collect();
    let msg = [9u8; 32];
    let input = lpevm_codegen::calldata(&lpevm_codegen::key_of(&[0x11; 20]), &msg, &stream);
    let e = evaluate(
        &program,
        &Inputs {
            public: Raw.public_input(&msg),
            claim: &input[..66],
            stream: &stream,
        },
    )
    .expect("the inputs fit");
    let mut hashes: Vec<[u8; H40_BYTES]> = stream[..given as usize * H40_BYTES]
        .chunks(H40_BYTES)
        .map(|h| h.try_into().unwrap())
        .collect();
    hashes.extend(e.claims.iter().map(|c| claim_hash(c)));
    assert_eq!(hashes.len(), MAX_PCS_CLAIMS_PER_STATEMENT);
    let statement = statement_of_hashes(&hashes);
    assert_eq!(e.statement, Some(statement));
    assert_eq!(evm_link::wire::statement_of_hashes(&hashes), statement, "leanPCS's");
    let code = compile(
        &program,
        &Options {
            adapter: &Raw,
            measure: false,
        },
    )
    .code;
    let out = lpevm_machine::call_pure(Config::default(), &code, &input);
    assert_eq!(out.output.as_deref(), Some(&statement[..]));
}

#[test]
fn validate_refuses() {
    let refused = |what: &str, change: &dyn Fn(&mut Program)| {
        let mut p = program(GIVEN);
        change(&mut p);
        assert!(p.validate().is_err(), "{what}");
    };
    refused("a claim too many", &|p| {
        if let Ending::Statement { claims, .. } = &mut p.ending {
            claims.push(claims[0].clone());
        }
    });
    refused("no claim", &|p| {
        p.ending = Ending::Statement {
            given: 0,
            claims: vec![],
        }
    });
    refused("a given hash too many", &|p| {
        *p = program(MAX_PCS_CLAIMS_PER_STATEMENT as u8);
        p.ending = Ending::Statement {
            given: MAX_PCS_CLAIMS_PER_STATEMENT as u8 + 1,
            claims: vec![],
        }
    });
    refused("given hashes past the stream", &|p| {
        p.ending = Ending::Statement {
            given: 16,
            claims: vec![],
        }
    });
    refused("wide challenge 0", &|p| p.nodes[3] = Node::Wide { state: 1, k: 0 });
    refused("wide challenge 5", &|p| p.nodes[3] = Node::Wide { state: 1, k: 5 });
    refused("a wide challenge of the seed", &|p| {
        p.nodes[3] = Node::Wide { state: 0, k: 1 }
    });
    refused("a 33-byte name", &|p| p.transcript.name = Bytes(vec![1; 33]));
}
