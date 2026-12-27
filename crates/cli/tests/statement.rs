//! A statement of the most claims a statement may have, with every wide challenge: the contract returns what the
//! evaluator and the draft's `pcs_statement` compute; and the programs `Program::validate` refuses.

use lpevm_codegen::{Options, PublicInputAdapter, Raw, compile};
use lpevm_field::FieldId;
use lpevm_ir::eval::{Inputs, evaluate};
use lpevm_ir::hash::{H40_BYTES, MAX_PCS_CLAIMS_PER_STATEMENT, claim_hash, statement_of_hashes};
use lpevm_ir::hex::{B40, Bytes};
use lpevm_ir::{Claim, Ending, Node, Program, Transcript, Word};
use lpevm_machine::Config;

const GIVEN: u8 = 3;
const ELEMENTS: u32 = 6;
const ROOT_AT: u32 = GIVEN as u32 * H40_BYTES as u32 + 24 * ELEMENTS;
const STREAM: u32 = ROOT_AT + 64;

fn program() -> Program {
    let mut nodes = vec![
        Node::Seed,
        Node::Absorb {
            state: 0,
            from: 0,
            to: STREAM,
        },
        Node::Low { state: 1, bits: 192 },
    ];
    nodes.extend((1..5).map(|k| Node::Wide { state: 1, k }));
    let first = nodes.len() as u32;
    for i in 0..ELEMENTS {
        nodes.push(Node::Input {
            offset: GIVEN as u32 * H40_BYTES as u32 + 24 * i,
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
    let encoded = MAX_PCS_CLAIMS_PER_STATEMENT - GIVEN as usize;
    let claims = (0..encoded)
        .map(|c| {
            let at = |j: usize| Word::Node(values[(c * 3 + j) % values.len()]);
            Claim {
                root: [Word::Stream(ROOT_AT), Word::Stream(ROOT_AT + 32)],
                ood: at(0),
                point: (0..1 + c % 4).map(|j| at(j + 1)).collect(),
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
        stream_len: STREAM,
        node_phase: vec![0; n],
        phases: vec!["all".into()],
        nodes,
        checks: vec![],
        ending: Ending::Statement { given: GIVEN, claims },
    }
}

#[test]
fn the_largest_statement_is_the_drafts() {
    let program = program();
    program.validate().expect("a valid program");
    let stream: Vec<u8> = (0..STREAM)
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
    let mut hashes: Vec<[u8; H40_BYTES]> = stream[..GIVEN as usize * H40_BYTES]
        .chunks(H40_BYTES)
        .map(|h| h.try_into().unwrap())
        .collect();
    hashes.extend(e.claims.iter().map(|c| claim_hash(c)));
    assert_eq!(hashes.len(), MAX_PCS_CLAIMS_PER_STATEMENT);
    let statement = statement_of_hashes(&hashes);
    assert_eq!(e.statement, Some(statement));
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
        let mut p = program();
        change(&mut p);
        assert!(p.validate().is_err(), "{what}");
    };
    refused("17 claims", &|p| {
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
