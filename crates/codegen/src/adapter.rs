//! Public-input adapters: what the proof frame's message (`msg`, in the resolved claim the contract's calldata starts
//! with) holds, and how the program's 32-byte public input is computed from it. The program reads the public input's
//! words through the adapter alone (the seed hashes the resolved claim as it is), so a claim can carry the public
//! input's preimage instead of the public input.

use lpevm_ir::keccak256;

use crate::op::*;

/// Computes the public input from the message ([`PublicInputAdapter::prefix_len`] bytes, at calldata offset `msg_at`),
/// in Rust and in EVM code. The code may keep the public input in its memory word `slot`
/// ([`PublicInputAdapter::memory_words`]), and use memory `0 .. buffer_bytes()` in its entry code.
pub trait PublicInputAdapter: Sync {
    /// The name instance files record.
    fn name(&self) -> &'static str;
    /// The message's bytes (32 to 64, the proof frame's `m`).
    fn prefix_len(&self) -> usize;
    /// Memory words it keeps (0 or 1).
    fn memory_words(&self) -> usize;
    /// Memory from 0 its entry code uses as scratch.
    fn buffer_bytes(&self) -> usize;
    /// The public input of a message.
    fn public_input(&self, prefix: &[u8]) -> [u8; 32];
    /// Code run once, first (memory is fresh: zero everywhere), that computes what the other methods' code reads.
    fn entry_code(&self, msg_at: usize, slot: usize) -> Vec<u8>;
    /// Code that pushes word `k` of the public input (bytes `8k .. 8k + 8`, a number).
    fn word_code(&self, k: u8, msg_at: usize, slot: usize) -> Vec<u8>;
}

/// The message is the public input (the layout leanPCS's contracts take): the caller gives it.
pub struct Raw;

impl PublicInputAdapter for Raw {
    fn name(&self) -> &'static str {
        "raw"
    }
    fn prefix_len(&self) -> usize {
        32
    }
    fn memory_words(&self) -> usize {
        0
    }
    fn buffer_bytes(&self) -> usize {
        0
    }
    fn public_input(&self, prefix: &[u8]) -> [u8; 32] {
        prefix.try_into().expect("32 bytes")
    }
    fn entry_code(&self, _msg_at: usize, _slot: usize) -> Vec<u8> {
        Vec::new()
    }
    fn word_code(&self, k: u8, msg_at: usize, _slot: usize) -> Vec<u8> {
        [
            &push_usize(msg_at + 8 * k as usize)[..],
            &[CALLDATALOAD],
            &push_usize(192),
            &[SHR],
        ]
        .concat()
    }
}

/// The message is a statement's digest `S` and a root `R` (32 bytes each); the public input is
/// `Keccak-256(S ‖ R ‖ 0^64)` with the bytes of each 8-byte group reversed (the verifier reads its four big-endian
/// words; the digest's are little-endian). The contract computes it, so a caller cannot give a public input that is
/// not the hash of a pair in this order.
///
/// It does not prove where `R` comes from, and the hash carries no domain tag: see the README.
pub struct StatementRootBinding {
    /// Whether the bytes of each 8-byte group are reversed: always, but for the negative test that shows the reversal
    /// is needed.
    pub flip: bool,
}

impl Default for StatementRootBinding {
    fn default() -> Self {
        Self { flip: true }
    }
}

/// Reverse the bytes of each 8-byte group of a word.
pub fn flip8(w: &[u8; 32]) -> [u8; 32] {
    let mut out = *w;
    out.chunks_mut(8).for_each(|c| c.reverse());
    out
}

/// Code reversing the bytes of each 8-byte group of the word on top of the stack: swap adjacent bytes, pairs, then
/// quads.
pub fn flip8_code() -> Vec<u8> {
    let mut code = Vec::new();
    for shift in [8usize, 16, 32] {
        // The low `shift` bits of every group of `2 shift` bits.
        let mut mask = [0u8; 32];
        for (i, byte) in mask.iter_mut().enumerate() {
            let bit = 8 * (31 - i);
            *byte = if bit % (2 * shift) < shift { 0xff } else { 0 };
        }
        let push_mask = [&[PUSH32][..], &mask].concat();
        code.extend([DUP1]);
        code.extend(push_usize(shift));
        code.push(SHR);
        code.extend(&push_mask);
        code.extend([AND, SWAP1]);
        code.extend(&push_mask);
        code.push(AND);
        code.extend(push_usize(shift));
        code.extend([SHL, OR]);
    }
    code
}

impl StatementRootBinding {
    /// The public input of `S` and `R`.
    pub fn bind(&self, s: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
        let digest = keccak256(&[&s[..], &r[..], &[0u8; 64]].concat());
        if self.flip { flip8(&digest) } else { digest }
    }
}

impl PublicInputAdapter for StatementRootBinding {
    fn name(&self) -> &'static str {
        if self.flip {
            "statement-root"
        } else {
            "statement-root-unflipped"
        }
    }
    fn prefix_len(&self) -> usize {
        64
    }
    fn memory_words(&self) -> usize {
        1
    }
    fn buffer_bytes(&self) -> usize {
        128
    }
    fn public_input(&self, prefix: &[u8]) -> [u8; 32] {
        let s: [u8; 32] = prefix[..32].try_into().expect("S");
        let r: [u8; 32] = prefix[32..64].try_into().expect("R");
        self.bind(&s, &r)
    }
    fn entry_code(&self, msg_at: usize, slot: usize) -> Vec<u8> {
        // S ‖ R to memory 0..64; 64..128 are fresh zeros.
        let mut code = [&push_usize(64)[..], &push_usize(msg_at), &[PUSH0, CALLDATACOPY]].concat();
        code.extend([&push_usize(128)[..], &[PUSH0, KECCAK256]].concat());
        if self.flip {
            code.extend(flip8_code());
        }
        code.extend([&push_usize(slot)[..], &[MSTORE]].concat());
        code
    }
    fn word_code(&self, k: u8, _msg_at: usize, slot: usize) -> Vec<u8> {
        [
            &push_usize(slot + 8 * k as usize)[..],
            &[MLOAD],
            &push_usize(192),
            &[SHR],
        ]
        .concat()
    }
}
