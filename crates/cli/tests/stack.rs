//! A long accumulation over shared terms: the code computes the accumulator before each term, so the stack stays
//! shallow however long the chain (computing the terms first would leave one per step on the stack).

use lpevm_codegen::{Options, PublicInputAdapter, Raw, compile};
use lpevm_field::FieldId;
use lpevm_ir::eval::{Inputs, evaluate};
use lpevm_ir::hex::{B32, Bytes};
use lpevm_ir::{Check, CheckKind, Ending, Node, Program, Transcript, Word};
use lpevm_machine::{Config, PcsFrame};

/// `acc_i = acc_{i-1} + (in0 + c_i)(in1 + c_i)`, each product also returned (so shared); checks `acc != 0`.
fn chain(len: u32) -> Program {
    let mut nodes = vec![Node::Input { offset: 0, len: 24 }, Node::Input { offset: 24, len: 24 }];
    let mut terms = Vec::new();
    let mut acc = 0u32;
    for i in 0..len {
        let mut c = [0u8; 32];
        c[24..].copy_from_slice(&(i as u64 + 2).to_be_bytes());
        let base = nodes.len() as u32;
        nodes.push(Node::Const(B32(c)));
        nodes.push(Node::Add(0, base));
        nodes.push(Node::Add(1, base));
        nodes.push(Node::Mul(base + 1, base + 2));
        terms.push(base + 3);
        nodes.push(Node::Add(acc, base + 3));
        acc = base + 4;
    }
    let n = nodes.len();
    let mut words = vec![Word::Node(acc)];
    words.extend(terms.iter().map(|&t| Word::Node(t)));
    let program = Program {
        field: FieldId::Gf2_192,
        transcript: Transcript {
            name: Bytes(vec![]),
            iv: B32([0; 32]),
        },
        stream_len: 48,
        frame_reads: vec![],
        node_phase: vec![0; n],
        phases: vec!["chain".into()],
        nodes,
        checks: vec![Check {
            node: acc,
            kind: CheckKind::Nonzero,
        }],
        ending: Ending::Return(words),
    };
    program.validate().expect("a valid program");
    program
}

#[test]
fn long_accumulation_fits_the_stack() {
    let stream: Vec<u8> = (0..48u8).map(|b| b.wrapping_mul(37).wrapping_add(11)).collect();
    let prefix = [5u8; 32];
    for len in [100, 2000] {
        let program = chain(len);
        let e = evaluate(
            &program,
            &Inputs {
                public: Raw.public_input(&prefix),
                stream: &stream,
                frame_words: &[],
            },
        )
        .expect("the inputs fit");
        assert!(e.holds());
        let code = compile(
            &program,
            &Options {
                adapter: &Raw,
                measure: false,
            },
        )
        .code;
        let out = lpevm_machine::call(
            Config::default(),
            &code,
            &lpevm_codegen::calldata(&prefix, &stream, 0),
            &PcsFrame::default(),
        );
        assert_eq!(
            out.output.as_deref(),
            Some(&e.outputs.concat()[..]),
            "chain {len}: {:?}",
            out.failure
        );
    }
}
