//! SHAKE256's sponge (and the transcript chain's, its domain byte changed) as straight-line code on EIP-8563's
//! `KECCAKF1600`, which permutes 200 bytes of memory in place.
//!
//! A hash's message is laid out a block (136 bytes, the rate) at a time. The first block is written into the state
//! itself, which the permutation has not touched yet: constants by `MSTORE`, calldata and memory by exact copies; the
//! padding and the capacity are then zero-filled (a `CALLDATACOPY` from past the calldata) and the padding bytes set.
//! A later block is written the same way into a staging buffer, whose words the data reaches are then XORed into the
//! state's rate, and the last block's `0x80` with one constant word. A chain step's message starts with the previous
//! state, which is already the state's first 40 bytes, so it is kept in place, not written ([`hash`]'s `kept`).
//!
//! A word stored for a constant may spill up to 31 zero bytes past its data; the message is written in increasing
//! order, so a spill is overwritten by the bytes after it or by the padding. The capacity (bytes `136 .. 200`) only
//! ever receives zeros before the first permutation, and nothing after it: the staging buffer's bytes `136 .. 168`,
//! XORed into the state's bytes `128 .. 160` with the rate's last 8 bytes, are zero.

use crate::op::*;

/// The rate, in bytes.
pub const RATE: usize = 136;
/// The bytes of a Keccak-f\[1600\] state.
pub const STATE_BYTES: usize = 200;
/// The bytes of the staging buffer: a block, and zeros to the end of the last word XORed.
pub const STAGE_BYTES: usize = 168;

/// Part of a message.
#[derive(Clone, Copy, Debug)]
pub enum Piece<'a> {
    Const(&'a [u8]),
    Calldata { offset: usize, len: usize },
    Memory { offset: usize, len: usize },
}

impl Piece<'_> {
    fn len(&self) -> usize {
        match self {
            Piece::Const(bytes) => bytes.len(),
            Piece::Calldata { len, .. } | Piece::Memory { len, .. } => *len,
        }
    }
}

/// The bytes of a message: `kept` bytes, then the pieces.
pub fn message_len(kept: usize, pieces: &[Piece]) -> usize {
    kept + pieces.iter().map(Piece::len).sum::<usize>()
}

/// Whether a message of `len` bytes needs the staging buffer: more than one block.
pub fn needs_stage(len: usize) -> bool {
    len >= RATE
}

fn mstore(code: &mut Vec<u8>, value: &[u8], at: usize) {
    code.extend(push(value));
    code.extend(push_usize(at));
    code.push(MSTORE);
}

fn mstore8(code: &mut Vec<u8>, value: u8, at: usize) {
    code.extend(push_usize(value as usize));
    code.extend(push_usize(at));
    code.push(MSTORE8);
}

/// Write the message's bytes `lo .. hi` (of pieces starting at `kept`) to `dest + (byte - lo)`.
fn write(code: &mut Vec<u8>, kept: usize, pieces: &[Piece], lo: usize, hi: usize, dest: usize) {
    let mut start = kept;
    for piece in pieces {
        let end = start + piece.len();
        let (a, b) = (start.max(lo), end.min(hi));
        if a < b {
            let (skip, len, to) = (a - start, b - a, dest + a - lo);
            match *piece {
                Piece::Const(bytes) => {
                    for i in (0..len).step_by(32) {
                        let w = (len - i).min(32);
                        let mut word = [0u8; 32];
                        word[..w].copy_from_slice(&bytes[skip + i..skip + i + w]);
                        mstore(code, &word, to + i);
                    }
                }
                Piece::Calldata { offset, .. } => {
                    code.extend(push_usize(len));
                    code.extend(push_usize(offset + skip));
                    code.extend(push_usize(to));
                    code.push(CALLDATACOPY);
                }
                Piece::Memory { offset, .. } => {
                    code.extend(push_usize(len));
                    code.extend(push_usize(offset + skip));
                    code.extend(push_usize(to));
                    code.push(MCOPY);
                }
            }
        }
        start = end;
    }
}

/// The code hashing `kept ‖ pieces` with the padding byte `domain` (SHAKE256's `0x1F`, or the chain's): `kept`
/// bytes already at `state` (a chain's previous state), the pieces after them. It leaves the sponge's state after the
/// last permutation at `state .. state + 200` (the digest its first bytes), and the stack as it found it. `stage` is
/// the staging buffer ([`STAGE_BYTES`]), which a message of more than one block needs ([`needs_stage`]).
pub fn hash(state: usize, stage: Option<usize>, kept: usize, pieces: &[Piece], domain: u8) -> Vec<u8> {
    assert!(kept < RATE, "kept bytes within the first block");
    assert!((1..0x80).contains(&domain), "a domain byte below 0x80");
    let total = message_len(kept, pieces);
    let blocks = total / RATE + 1;
    let stage = match stage {
        Some(at) => at,
        None => {
            assert!(!needs_stage(total), "a message of {total} bytes with no staging buffer");
            0
        }
    };
    let mut code = Vec::new();
    for b in 0..blocks {
        let (lo, hi) = (b * RATE, ((b + 1) * RATE).min(total));
        let dest = if b == 0 { state } else { stage };
        write(&mut code, kept, pieces, lo.max(kept), hi, dest + lo.max(kept) - lo);
        let last = b + 1 == blocks;
        let p = hi - lo;
        if b == 0 {
            if last {
                // The padding: zeros from the message's end to the state's (bytes past the calldata are zeros), its
                // first byte the domain, `0x80` in the block's last byte.
                code.extend(push_usize(STATE_BYTES - p));
                code.push(CALLDATASIZE);
                code.extend(push_usize(state + p));
                code.push(CALLDATACOPY);
                if p == RATE - 1 {
                    mstore8(&mut code, domain | 0x80, state + p);
                } else {
                    mstore8(&mut code, domain, state + p);
                    mstore8(&mut code, 0x80, state + RATE - 1);
                }
            } else {
                // The capacity, zero before the first permutation.
                mstore(&mut code, &[], state + RATE);
                mstore(&mut code, &[], state + STATE_BYTES - 32);
            }
        } else {
            // The staged words XORed in: those the data (and, in the last block, the domain byte) reaches; the
            // words past them would XOR zeros. The staged bytes past the data, up to the last word XORed, are zeroed.
            let words = if last {
                (p + 1).next_multiple_of(32)
            } else {
                RATE.next_multiple_of(32)
            };
            if last {
                code.extend(push_usize(words - p));
                code.push(CALLDATASIZE);
                code.extend(push_usize(stage + p));
                code.push(CALLDATACOPY);
                mstore8(&mut code, domain, stage + p);
            } else {
                mstore(&mut code, &[], stage + RATE);
            }
            for o in (0..words).step_by(32) {
                code.extend(push_usize(stage + o));
                code.push(MLOAD);
                code.extend(push_usize(state + o));
                code.push(MLOAD);
                code.push(XOR);
                code.extend(push_usize(state + o));
                code.push(MSTORE);
            }
            if last {
                // `0x80` into the block's last byte: the low byte of the state's word at `RATE - 32`.
                code.extend(push_usize(0x80));
                code.extend(push_usize(state + RATE - 32));
                code.push(MLOAD);
                code.push(XOR);
                code.extend(push_usize(state + RATE - 32));
                code.push(MSTORE);
            }
        }
        code.extend(push_usize(state));
        code.push(KECCAKF1600);
    }
    code
}
