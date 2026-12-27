//! The sponge's code (`lpevm_codegen::sponge`) on the test machine against SHAKE256 and leanPCS's chain (its own
//! `chain_rate`), at every padding case up to three blocks: messages of constants, calldata and memory, with and
//! without a kept chain state.

use lpevm_codegen::op::{MSTORE, PUSH0, RETURN, push, push_usize};
use lpevm_codegen::sponge::{self, Piece};
use lpevm_ir::hash::{CHAIN_DOMAIN, RATE, SHAKE_DOMAIN};
use lpevm_machine::Config;

const STATE: usize = 0;
const STAGE: usize = 224;
const MEMORY: usize = 448;

/// Code storing `bytes` from `at`, a word at a time (zeros past them, to the word's end).
fn store(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut code = Vec::new();
    for (i, chunk) in bytes.chunks(32).enumerate() {
        let mut word = [0u8; 32];
        word[..chunk.len()].copy_from_slice(chunk);
        code.extend(push(&word));
        code.extend(push_usize(at + 32 * i));
        code.push(MSTORE);
    }
    code
}

/// The rate the sponge's code leaves for `message`, its first `kept` bytes already in the state and the rest split in
/// a constant, calldata and memory.
fn run(message: &[u8], kept: usize, domain: u8) -> Vec<u8> {
    let rest = &message[kept..];
    let (a, b) = (rest.len() / 3, 2 * rest.len() / 3);
    let (constant, calldata, memory) = (&rest[..a], &rest[a..b], &rest[b..]);
    // Garbage in the state past the kept bytes, as a permutation leaves it.
    let mut code = store(&[0xa5; 224], STATE);
    code.extend(store(&message[..kept], STATE));
    code.extend(store(&[0x5a; 192], STAGE));
    code.extend(store(memory, MEMORY));
    let pieces = [
        Piece::Const(constant),
        Piece::Calldata {
            offset: 0,
            len: calldata.len(),
        },
        Piece::Memory {
            offset: MEMORY,
            len: memory.len(),
        },
    ];
    code.extend(sponge::hash(STATE, Some(STAGE), kept, &pieces, domain));
    code.extend(push_usize(RATE));
    code.extend([PUSH0, RETURN]);
    lpevm_machine::call_pure(Config::default(), &code, calldata)
        .output
        .expect("the code runs")
}

#[test]
fn the_sponge_is_shake256_and_leanpcs_chain() {
    for len in 0..=3 * RATE + 3 {
        let message: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
        for kept in [0, 40] {
            if kept > len {
                continue;
            }
            let shake = lpevm_ir::hash::sponge(&[&message], SHAKE_DOMAIN);
            assert_eq!(
                run(&message, kept, SHAKE_DOMAIN),
                shake,
                "SHAKE256, {len} bytes, {kept} kept"
            );
            let chain = evm_link::chain::chain_rate(&[&message]);
            assert_eq!(
                run(&message, kept, CHAIN_DOMAIN),
                chain,
                "the chain, {len} bytes, {kept} kept"
            );
        }
    }
}
