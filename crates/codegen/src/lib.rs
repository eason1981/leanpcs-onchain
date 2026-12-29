// SPDX-License-Identifier: MIT OR Apache-2.0
// The scheduling and the claim packing follow leanPCS (https://github.com/leanEthereum/leanPCS, commits 38432076 and
// e1314509, crates/evm_link/src/{front,assemble}.rs; Copyright (c) 2026 leanEthereum, MIT OR Apache-2.0); the code is this
// toolbox's own, over its own IR.
//! A recorded verifier ([`lpevm_ir::Program`]) compiled to one straight-line EVM contract: the `FIELD_MUL` backend.
//!
//! The contract is the PIOP contract of a leanPCS proof frame (the leanPCS EIP draft): `LEANPCS_VERIFIER` runs it in
//! EIP-8141's pure context on the frame's resolved claim and transcript, and accepts the frame if it returns exactly
//! the frame's statement.
//!
//! The code computes each value where it is first needed, from its operands on the stack: a value read once stays
//! there for its reader, one read again is also kept in a memory slot, which is reused after its last read. Of the two
//! operands of a sum or a product the deeper is computed first, so the other is computed above one word, not many.
//! The transcript is a SHAKE256 chain ([`sponge`], on EIP-8563's `KECCAKF1600`) whose state stays in one sponge in
//! memory: the program's chain is linear, so each step finds the state the step before left. The code then checks
//! what the verifier requires (zero, nonzero), writes the claims' fields once each, packs and hashes each claim, and
//! returns the statement of the given claim hashes and the claims'. Any failed check reverts.
//!
//! The public input comes through a [`PublicInputAdapter`]. The differential tests check these contracts against
//! leanPCS's own compiler.
//!
//! **Calldata** (no selector): the resolved claim `k ‖ m ‖ key ‖ msg` (`k = 32`: the key is the contract's address
//! and 12 zero bytes; `m` the adapter's message, the public input or its preimage), then the stream. Calldata of
//! another length, other `k` or `m`, a nonzero `piop_key` or a call with value revert.

pub mod adapter;
pub mod natspec;
pub mod op;
pub mod sponge;

use std::collections::{BinaryHeap, HashMap};

use lpevm_ir::hash::{CHAIN_DOMAIN, CLAIM_TAG, H40_BYTES, SHAKE_DOMAIN, STATE_BYTES, STATEMENT_TAG, tag32};
use lpevm_ir::{CheckKind, Ending, Node, Program, Word};

pub use adapter::{PublicInputAdapter, Raw, StatementRootBinding};
use op::*;

/// EIP-170's limit on a contract's code.
pub const MAX_CODE: usize = 24_576;
/// EIP-3860's limit on a creation's init code.
pub const MAX_INIT_CODE: usize = 49_152;

/// The proof frame's key: the PIOP contract's 20-byte address, then 12 zero bytes (the draft's `k = 32`, no
/// `piop_key`).
pub const KEY_BYTES: usize = 32;
/// The bytes of a PIOP contract's address, the key's first.
pub const PIOP_BYTES: usize = 20;

/// The phases of what is not a node's: the entry, the public input's computation, the claims and the statement,
/// the measuring build's jump destinations, the ending.
pub const ENTRY: &str = "entry: lengths, no piop_key, no value";
pub const PUBLIC: &str = "public input (adapter)";
pub const CLAIMS: &str = "claims: written, hashed, the statement";
pub const MEASURE: &str = "measurement only (JUMPDEST after each check)";
pub const ENDING: &str = "ending";

/// How to compile.
pub struct Options<'a> {
    pub adapter: &'a dyn PublicInputAdapter,
    /// A failed check jumps to the next instruction instead of reverting, so any calldata runs the whole code: a valid
    /// proof's gas plus one per check (its `JUMPDEST`). For gas breakdowns and parity runs, never for deployment.
    pub measure: bool,
}

/// What the code computes, counted in IR nodes (the gas report counts instructions).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub field_muls: usize,
    pub xors: usize,
    /// Hashes of the transcript (the seed included) and of the public-input adapter; not the claims'.
    pub hashes: usize,
    pub checks: usize,
    /// The claims the contract encodes and hashes, and the claim hashes the stream gives.
    pub claims: usize,
    pub given: usize,
    /// Memory slots kept for shared values.
    pub slots: usize,
    /// Words of memory the code touches.
    pub memory_words: usize,
}

/// A contract's runtime code.
#[derive(Clone, Debug)]
pub struct Contract {
    pub code: Vec<u8>,
    /// The phase of each byte of code: an index of [`Contract::phases`].
    pub phase_of: Vec<u16>,
    pub phases: Vec<String>,
    pub calldata_len: usize,
    pub stats: Stats,
    /// The adapter's name.
    pub public_input: &'static str,
}

/// A proof frame's resolved claim: `k ‖ m ‖ key ‖ msg`.
pub fn resolved_claim(key: &[u8; KEY_BYTES], msg: &[u8]) -> Vec<u8> {
    assert!((32..=64).contains(&msg.len()), "a message of 32 to 64 bytes");
    [&[KEY_BYTES as u8, msg.len() as u8][..], key, msg].concat()
}

/// The key of a PIOP contract at `address` that takes no `piop_key`: the address, then 12 zero bytes.
pub fn key_of(address: &[u8; PIOP_BYTES]) -> [u8; KEY_BYTES] {
    let mut key = [0u8; KEY_BYTES];
    key[..PIOP_BYTES].copy_from_slice(address);
    key
}

/// The calldata of a call: the resolved claim of `key` and the adapter's message `msg`, then the stream.
pub fn calldata(key: &[u8; KEY_BYTES], msg: &[u8], stream: &[u8]) -> Vec<u8> {
    [&resolved_claim(key, msg)[..], stream].concat()
}

enum Item {
    Code(Vec<u8>),
    /// Keep the top of the stack in the node's slot too.
    Store(u32),
    /// Push the node's value from its slot.
    Load(u32),
    /// Pop into output word `k`.
    Output(usize),
    /// Pop; fail if nonzero.
    Fail,
    /// Pack the claim from its fields' output words and keep its hash for the statement.
    Claim(usize),
    /// Hash the statement into the sponge, to be returned.
    Statement,
}

/// The EVM's stack limit, and the words a node's code may take above its operands.
const STACK_LIMIT: usize = 1024;
const NODE_WORDS: usize = 4;

struct Compiler<'a> {
    program: &'a Program,
    adapter: &'a dyn PublicInputAdapter,
    shared: Vec<bool>,
    done: Vec<bool>,
    depth: Vec<u32>,
    /// The words on the stack, and the most it holds.
    height: usize,
    max_height: usize,
    items: Vec<(Item, u16)>,
    phase: u16,
    /// Memory: the public input's word (the adapter's), the chain's sponge and staging buffer, each wide
    /// challenge's word (by node).
    public_slot: usize,
    sponge: usize,
    stage: Option<usize>,
    wides: HashMap<u32, usize>,
    /// Where calldata holds the message and the stream.
    msg_at: usize,
    stream_at: usize,
}

impl Compiler<'_> {
    fn code(&mut self, bytes: Vec<u8>) {
        self.items.push((Item::Code(bytes), self.phase));
    }

    fn item(&mut self, item: Item) {
        self.items.push((item, self.phase));
    }

    /// The node's own code, its operands on the stack.
    fn node_code(&self, id: u32) -> Vec<u8> {
        let p = self.program;
        match p.nodes[id as usize] {
            Node::Const(w) => push(&w.0),
            Node::Public(k) => self.adapter.word_code(k, self.msg_at, self.public_slot),
            Node::Input { offset, len } => {
                let mut code = [&push_usize(self.stream_at + offset as usize)[..], &[CALLDATALOAD]].concat();
                if len < 32 {
                    code.extend([&push_usize(256 - 8 * len as usize)[..], &[SHR]].concat());
                }
                code
            }
            Node::Add(..) => vec![XOR],
            Node::Mul(..) => vec![FIELD_MUL],
            // The name and the IV, constants, then the resolved claim, calldata's bytes before the stream.
            Node::Seed => {
                let t = &p.transcript;
                let head = [&t.name.0[..], &t.iv.0[..]].concat();
                let pieces = [
                    sponge::Piece::Const(&head),
                    sponge::Piece::Calldata {
                        offset: 0,
                        len: self.stream_at,
                    },
                ];
                let mut code = sponge::hash(self.sponge, self.stage, 0, &pieces, CHAIN_DOMAIN);
                code.extend(self.state_word());
                code
            }
            // The state's word is dropped: its 40 bytes are the sponge's first, where the step before left them (the
            // chain is linear), kept in place as the message's start. Then the step's wide challenges are copied out
            // of the sponge, which the next step overwrites, to their own words.
            Node::Absorb { from, to, .. } => {
                let piece = sponge::Piece::Calldata {
                    offset: self.stream_at + from as usize,
                    len: (to - from) as usize,
                };
                let mut code = vec![POP];
                code.extend(sponge::hash(
                    self.sponge,
                    self.stage,
                    STATE_BYTES,
                    &[piece],
                    CHAIN_DOMAIN,
                ));
                let mut wides: Vec<(u8, usize)> = (p.nodes.iter().enumerate())
                    .filter_map(|(at, node)| match *node {
                        Node::Wide { state, k } if state == id => Some((k, self.wides[&(at as u32)])),
                        _ => None,
                    })
                    .collect();
                wides.sort();
                for (k, at) in wides {
                    code.extend(push_usize(self.sponge + 8 + 24 * k as usize));
                    code.push(MLOAD);
                    code.extend(push_usize(at));
                    code.push(MSTORE);
                }
                code.extend(self.state_word());
                code
            }
            // Its step's word dropped, its copy read.
            Node::Wide { .. } => [
                &[POP][..],
                &push_usize(self.wides[&id]),
                &[MLOAD],
                &push(&low_mask(192)),
                &[AND],
            ]
            .concat(),
            Node::Low { bits, .. } => {
                if bits as usize >= 256 {
                    vec![]
                } else {
                    [&push(&low_mask(bits as usize))[..], &[AND]].concat()
                }
            }
            Node::Bits { shift, width, .. } => {
                let mut code = Vec::new();
                if shift > 0 {
                    code.extend([&push_usize(shift as usize)[..], &[SHR]].concat());
                }
                code.extend([&push(&low_mask(width as usize))[..], &[AND]].concat());
                code
            }
            Node::Shr { shift, .. } => {
                if shift == 0 {
                    vec![]
                } else {
                    [&push_usize(shift as usize)[..], &[SHR]].concat()
                }
            }
        }
    }

    /// Code pushing the state's word: the sponge's bytes `8 .. 40`.
    fn state_word(&self) -> Vec<u8> {
        [&push_usize(self.sponge + 8)[..], &[MLOAD]].concat()
    }

    /// Leave the node's value on the stack.
    fn eval(&mut self, id: u32) {
        let at = id as usize;
        let below = self.height;
        if self.shared[at] && self.done[at] {
            self.item(Item::Load(id));
            self.push_height(below + 1);
            return;
        }
        let outer = self.phase;
        if !matches!(self.program.nodes[at], Node::Const(_)) {
            self.phase = self.program.node_phase[at];
        }
        let node = self.program.nodes[at];
        match node.operands()[..] {
            [a, b] if a == b => {
                self.eval(a);
                self.code(vec![DUP1]);
            }
            [a, b] if node.commutative() && self.pending(a) < self.pending(b) => {
                self.eval(b);
                self.eval(a);
            }
            ref ops => ops.iter().for_each(|&op| self.eval(op)),
        }
        // The node's code works on its operands with at most a few words of its own above them.
        self.push_height(self.height + NODE_WORDS);
        let code = self.node_code(id);
        self.code(code);
        self.height = below + 1;
        if self.shared[at] {
            self.done[at] = true;
            self.item(Item::Store(id));
        }
        self.phase = outer;
    }

    fn word(&mut self, w: &Word) {
        match *w {
            Word::Node(id) => self.eval(id),
            Word::Const(b) => self.code(push(&b.0)),
            Word::Stream(at) => self.code([&push_usize(self.stream_at + at as usize)[..], &[CALLDATALOAD]].concat()),
        }
    }

    /// The stack words computing `id` from here takes: one if it is in memory.
    fn pending(&self, id: u32) -> u32 {
        if self.shared[id as usize] && self.done[id as usize] {
            1
        } else {
            self.depth[id as usize]
        }
    }

    fn push_height(&mut self, height: usize) {
        self.height = self.height.max(height);
        self.max_height = self.max_height.max(height);
    }
}

/// The distinct words of the claims' fields, in order of first appearance, and each claim's fields as their indices.
fn claim_outputs(program: &Program) -> (Vec<Word>, Vec<Vec<usize>>) {
    let mut words: Vec<Word> = Vec::new();
    let fields = program
        .claims()
        .iter()
        .map(|c| {
            c.root
                .iter()
                .copied()
                .chain(c.elements())
                .map(|w| match words.iter().position(|x| *x == w) {
                    Some(k) => k,
                    None => {
                        words.push(w);
                        words.len() - 1
                    }
                })
                .collect()
        })
        .collect();
    (words, fields)
}

/// How many coordinates the claim of `fields` ([`claim_outputs`]) has: all its words but the root's two and the value.
fn coordinates(fields: &[usize]) -> usize {
    fields.len() - 3
}

/// Compile `program`. Panics on a program that does not validate.
pub fn compile(program: &Program, options: &Options) -> Contract {
    program.validate().expect("a valid program");
    // The recursion follows the graph's depth: run it on a stack that fits any verifier's.
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(1 << 28)
            .spawn_scoped(s, || compile_on(program, options))
            .expect("a thread")
            .join()
            .expect("the compilation")
    })
}

fn compile_on(program: &Program, options: &Options) -> Contract {
    let n = program.nodes.len();
    let adapter = options.adapter;
    let msg_len = adapter.prefix_len();
    assert!((32..=64).contains(&msg_len), "a message of 32 to 64 bytes");
    let msg_at = 2 + KEY_BYTES;
    let stream_at = msg_at + msg_len;
    let calldata_len = stream_at + program.stream_len as usize;
    let (outputs, claim_fields): (Vec<Word>, Vec<Vec<usize>>) = match &program.ending {
        Ending::Statement { .. } => claim_outputs(program),
        Ending::Return(words) => (words.clone(), Vec::new()),
    };
    let field = program.field;
    let given = program.given();

    // How often each value is read: a check or an output once, an operand once per reader that is read.
    let mut uses = vec![0u32; n];
    for c in &program.checks {
        uses[c.node as usize] += 1;
    }
    for w in &outputs {
        if let Word::Node(id) = w {
            uses[*id as usize] += 1;
        }
    }
    for at in (0..n).rev() {
        if uses[at] > 0 {
            let mut ops = program.nodes[at].operands();
            ops.dedup();
            ops.into_iter().for_each(|op| uses[op as usize] += 1);
        }
    }
    let is_const = |at: usize| matches!(program.nodes[at], Node::Const(_));
    let shared: Vec<bool> = (0..n).map(|at| uses[at] > 1 && !is_const(at)).collect();
    // The stack words computing a node takes, its shared operands computed too (once one is in memory, `pending`
    // counts it as one word).
    let mut depth = vec![1u32; n];
    for at in 0..n {
        let of = |id: u32| depth[id as usize];
        let node = program.nodes[at];
        let mut ops = node.operands();
        ops.dedup();
        depth[at] = match ops[..] {
            [] => 1,
            [a] => of(a).max(4),
            [a, b] if node.commutative() => {
                if of(a) == of(b) {
                    of(a) + 1
                } else {
                    of(a).max(of(b))
                }
            }
            ref ops => ops.iter().zip(0..).map(|(&id, below)| of(id) + below).max().unwrap() + 2,
        };
    }

    // Memory: the adapter's scratch from 0, the sponge, its staging buffer (if a message is longer than a block), a
    // word for each wide challenge, the adapter's word, the slots, the outputs, then the buffer a claim is packed in
    // (after a word of room: its header's first bytes are stored by a word ending there) and the claims' hashes.
    let messages = (program.nodes.iter())
        .map(|node| match node {
            Node::Seed => program.transcript.name.0.len() + STATE_BYTES + stream_at,
            Node::Absorb { from, to, .. } => STATE_BYTES + (to - from) as usize,
            _ => 0,
        })
        .chain(
            claim_fields
                .iter()
                .map(|f| 32 + lpevm_ir::claim::claim_len(field, coordinates(f))),
        )
        .chain([32 + H40_BYTES * (given + claim_fields.len()) + 1]);
    let staged = messages.max().is_some_and(sponge::needs_stage);
    let sponge_at = adapter.buffer_bytes().next_multiple_of(32);
    let stage_at = sponge_at + sponge::STATE_BYTES.next_multiple_of(32);
    let wides_at = stage_at
        + if staged {
            sponge::STAGE_BYTES.next_multiple_of(32)
        } else {
            0
        };
    let wides: HashMap<u32, usize> = (program.nodes.iter().enumerate())
        .filter(|(_, node)| matches!(node, Node::Wide { .. }))
        .enumerate()
        .map(|(i, (at, _))| (at as u32, wides_at + 32 * i))
        .collect();
    let public_slot = wides_at + 32 * wides.len();

    let mut phases = program.phases.clone();
    let mut phase_index = |name: &str| -> u16 {
        match phases.iter().position(|p| p == name) {
            Some(at) => at as u16,
            None => {
                phases.push(name.to_string());
                (phases.len() - 1) as u16
            }
        }
    };
    let (entry, public, claims_phase, measure, ending) = (
        phase_index(ENTRY),
        phase_index(PUBLIC),
        phase_index(CLAIMS),
        phase_index(MEASURE),
        phase_index(ENDING),
    );

    let mut c = Compiler {
        program,
        adapter,
        shared,
        done: vec![false; n],
        depth,
        height: 0,
        max_height: 0,
        items: Vec::new(),
        phase: entry,
        public_slot,
        sponge: sponge_at,
        stage: staged.then_some(stage_at),
        wides,
        msg_at,
        stream_at,
    };
    // Not a call of the verifier: calldata of another length, a resolved claim whose lengths are not `k = 32` and the
    // adapter's `m`, a nonzero `piop_key` (the key's 12 bytes after the address), or value.
    c.code(
        [
            &[CALLDATASIZE][..],
            &push_usize(calldata_len),
            &[XOR, CALLVALUE, OR, PUSH0, CALLDATALOAD],
            &push_usize(240),
            &[SHR],
            &push_usize((KEY_BYTES << 8) | msg_len),
            &[XOR, OR],
            &push_usize(2 + PIOP_BYTES),
            &[CALLDATALOAD],
            &push_usize(256 - 8 * (KEY_BYTES - PIOP_BYTES)),
            &[SHR, OR],
        ]
        .concat(),
    );
    c.item(Item::Fail);
    c.phase = public;
    let entry_code = adapter.entry_code(msg_at, public_slot);
    c.code(entry_code);
    for check in &program.checks {
        c.phase = program.node_phase[check.node as usize];
        c.eval(check.node);
        c.phase = program.node_phase[check.node as usize];
        if check.kind == CheckKind::Nonzero {
            c.code(vec![ISZERO]);
        }
        c.item(Item::Fail);
        c.height = 0;
        c.phase = entry;
    }
    c.phase = claims_phase;
    for (k, w) in outputs.iter().enumerate() {
        if *w == Word::Const(lpevm_ir::hex::B32([0; 32])) {
            continue; // fresh memory
        }
        c.word(w);
        c.phase = claims_phase;
        c.item(Item::Output(k));
        c.height = 0;
    }
    // A layout past the EVM's stack would halt on every proof.
    assert!(
        c.max_height <= STACK_LIMIT,
        "the code needs {} stack words, past the EVM's {STACK_LIMIT}",
        c.max_height
    );
    if let Ending::Statement { .. } = program.ending {
        for k in 0..claim_fields.len() {
            c.item(Item::Claim(k));
        }
        c.item(Item::Statement);
    }

    // Slots: a value's slot is free again after its last read.
    let mut reads: HashMap<u32, u32> = HashMap::new();
    for (item, _) in &c.items {
        if let Item::Load(id) = item {
            *reads.entry(*id).or_default() += 1;
        }
    }
    let mut slot_of: HashMap<u32, usize> = HashMap::new();
    let (mut free, mut slots) = (BinaryHeap::new(), 0usize);
    for (item, _) in &c.items {
        match item {
            Item::Store(id) => {
                let s = match free.pop() {
                    Some(std::cmp::Reverse(s)) => s,
                    None => {
                        slots += 1;
                        slots - 1
                    }
                };
                slot_of.insert(*id, s);
            }
            Item::Load(id) => {
                let left = reads.get_mut(id).expect("a read");
                *left -= 1;
                if *left == 0 {
                    free.push(std::cmp::Reverse(slot_of[id]));
                }
            }
            _ => {}
        }
    }
    let slots_at = public_slot + 32 * adapter.memory_words();
    let out_at = slots_at + 32 * slots;
    // The claim's tag at `pack`, its bytes from `pack + 32`; the claims' hashes from `hashes`.
    let pack = out_at + 32 * outputs.len() + 32;
    let eb = field.bytes();
    let longest = (claim_fields.iter())
        .map(|f| lpevm_ir::claim::claim_len(field, coordinates(f)))
        .max()
        .unwrap_or(0);
    let hashes = (pack + 32 + longest).next_multiple_of(32);
    let count = given + claim_fields.len();
    let buffer = if claim_fields.is_empty() {
        0
    } else {
        hashes + H40_BYTES * claim_fields.len() - out_at - 32 * outputs.len()
    };
    let (sponge_at, stage_at) = (c.sponge, c.stage);

    let too_wide = std::cell::Cell::new(false);
    let lay = |width: usize| -> (Vec<u8>, Vec<u16>) {
        let mut code: Vec<u8> = Vec::new();
        let mut tag: Vec<u16> = Vec::new();
        let put = |code: &mut Vec<u8>, tag: &mut Vec<u16>, bytes: &[u8], t: u16| {
            code.extend_from_slice(bytes);
            tag.resize(code.len(), t);
        };
        // The revert every failed check jumps to, near the start so that its address is one byte; the code jumps over it.
        let fail = 3usize;
        put(
            &mut code,
            &mut tag,
            &[PUSH1, 7, JUMP, JUMPDEST, PUSH0, PUSH0, REVERT, JUMPDEST],
            entry,
        );
        let check = |code: &mut Vec<u8>, tag: &mut Vec<u16>, t: u16| {
            if options.measure {
                let next = code.len() + width + 2;
                // Past what `width` bytes address: a placeholder, and the layout is redone with wider jumps.
                let next = if next >> (8 * width) == 0 {
                    next
                } else {
                    too_wide.set(true);
                    0
                };
                put(code, tag, &[&push_fixed(next, width)[..], &[JUMPI]].concat(), t);
                put(code, tag, &[JUMPDEST], measure);
            } else {
                put(code, tag, &[&push_usize(fail)[..], &[JUMPI]].concat(), t);
            }
        };
        for (item, t) in &c.items {
            let t = *t;
            match item {
                Item::Code(bytes) => put(&mut code, &mut tag, bytes, t),
                Item::Store(id) => put(
                    &mut code,
                    &mut tag,
                    &[&[DUP1][..], &push_usize(slots_at + 32 * slot_of[id]), &[MSTORE]].concat(),
                    t,
                ),
                Item::Load(id) => put(
                    &mut code,
                    &mut tag,
                    &[&push_usize(slots_at + 32 * slot_of[id])[..], &[MLOAD]].concat(),
                    t,
                ),
                Item::Output(k) => put(
                    &mut code,
                    &mut tag,
                    &[&push_usize(out_at + 32 * k)[..], &[MSTORE]].concat(),
                    t,
                ),
                Item::Fail => check(&mut code, &mut tag, t),
                Item::Claim(k) => {
                    // `tag32("leanPCS-claim") ‖ VERSION ‖ n ‖ root ‖ elements` from `pack`: the claim's bytes from
                    // `pack + 32`, the root at `pack + 34` (its first word, then its last 8 bytes, the second word's
                    // top 8), each element's low bytes from `pack + 74` on. An element's word is stored `32 - eb`
                    // bytes before its place, its zero top bytes over the previous element's tail: the elements last
                    // first; the first element shares its word with the root's tail (masked to its top 8 bytes);
                    // then the root's first word, the tag's last 30 bytes with the header, and the tag's first 2 in
                    // the low bytes of the word before `pack`. Then its hash `h40("leanPCS-claim", claim)`.
                    let f = &claim_fields[*k];
                    let n = coordinates(f);
                    let len = lpevm_ir::claim::claim_len(field, n);
                    let elements_at = pack + 32 + 2 + lpevm_ir::claim::ROOT_BYTES;
                    let mut bytes = Vec::new();
                    for (e, &o) in f[2..].iter().enumerate().skip(1).rev() {
                        bytes.extend(push_usize(out_at + 32 * o));
                        bytes.push(MLOAD);
                        bytes.extend(push_usize(elements_at + eb * e - (32 - eb)));
                        bytes.push(MSTORE);
                    }
                    let mut tail = [0u8; 32];
                    tail[..32 - eb].fill(0xff);
                    bytes.extend(push_usize(out_at + 32 * f[1]));
                    bytes.push(MLOAD);
                    bytes.extend(push(&tail));
                    bytes.push(AND);
                    bytes.extend(push_usize(out_at + 32 * f[2]));
                    bytes.extend([MLOAD, OR]);
                    bytes.extend(push_usize(elements_at - (32 - eb)));
                    bytes.push(MSTORE);
                    bytes.extend(push_usize(out_at + 32 * f[0]));
                    bytes.push(MLOAD);
                    bytes.extend(push_usize(pack + 34));
                    bytes.push(MSTORE);
                    let claim_tag = tag32(CLAIM_TAG);
                    let mut header = [0u8; 32];
                    header[..30].copy_from_slice(&claim_tag[2..]);
                    header[30] = lpevm_ir::claim::VERSION;
                    header[31] = n as u8;
                    bytes.extend(push(&header));
                    bytes.extend(push_usize(pack + 2));
                    bytes.push(MSTORE);
                    bytes.extend(push(&claim_tag[..2]));
                    bytes.extend(push_usize(pack - 30));
                    bytes.push(MSTORE);
                    let message = [sponge::Piece::Memory {
                        offset: pack,
                        len: 32 + len,
                    }];
                    bytes.extend(sponge::hash(sponge_at, stage_at, 0, &message, SHAKE_DOMAIN));
                    bytes.extend(push_usize(H40_BYTES));
                    bytes.extend(push_usize(sponge_at));
                    bytes.extend(push_usize(hashes + H40_BYTES * k));
                    bytes.push(MCOPY);
                    put(&mut code, &mut tag, &bytes, t);
                }
                Item::Statement => {
                    // `h40("leanPCS-statement", given ‖ hashes ‖ count)`: the given hashes from the stream's start,
                    // the claims' from memory, the count a constant.
                    let statement_tag = tag32(STATEMENT_TAG);
                    let count = [count as u8];
                    let mut message = vec![sponge::Piece::Const(&statement_tag)];
                    if given > 0 {
                        message.push(sponge::Piece::Calldata {
                            offset: stream_at,
                            len: H40_BYTES * given,
                        });
                    }
                    if !claim_fields.is_empty() {
                        message.push(sponge::Piece::Memory {
                            offset: hashes,
                            len: H40_BYTES * claim_fields.len(),
                        });
                    }
                    message.push(sponge::Piece::Const(&count));
                    let bytes = sponge::hash(sponge_at, stage_at, 0, &message, SHAKE_DOMAIN);
                    put(&mut code, &mut tag, &bytes, t);
                }
            }
        }
        let tail = match &program.ending {
            Ending::Statement { .. } => [&push_usize(H40_BYTES)[..], &push_usize(sponge_at), &[RETURN]].concat(),
            Ending::Return(_) => [&push_usize(32 * outputs.len())[..], &push_usize(out_at), &[RETURN]].concat(),
        };
        put(&mut code, &mut tag, &tail, ending);
        (code, tag)
    };
    let (mut code, mut tag) = lay(2);
    if too_wide.get() || code.len() >= 1 << 16 {
        (code, tag) = lay(3);
    }

    let used = |at: usize| uses[at] > 0;
    let count = |f: &dyn Fn(&Node) -> bool| (0..n).filter(|&at| used(at) && f(&program.nodes[at])).count();
    let stats = Stats {
        field_muls: count(&|x| matches!(x, Node::Mul(..))),
        xors: count(&|x| matches!(x, Node::Add(..))),
        hashes: count(&|x| matches!(x, Node::Absorb { .. } | Node::Seed)) + usize::from(adapter.memory_words() > 0),
        checks: program.checks.len(),
        claims: claim_fields.len(),
        given,
        slots,
        memory_words: (out_at + 32 * outputs.len() + buffer).div_ceil(32),
    };
    Contract {
        code,
        phase_of: tag,
        phases,
        calldata_len,
        stats,
        public_input: adapter.name(),
    }
}

/// Creation code that deploys `runtime` (no constructor arguments; it reverts on value).
pub fn creation_code(runtime: &[u8]) -> Vec<u8> {
    // CALLVALUE: revert on value. Then CODECOPY(0, prefix, len); RETURN(0, len).
    let build = |prefix: usize| {
        let mut code = vec![CALLVALUE];
        code.extend(push_fixed(prefix - 4, 2));
        code.push(JUMPI);
        code.extend(push_fixed(runtime.len(), 3));
        code.extend(push_fixed(prefix, 2));
        code.extend([PUSH0, CODECOPY]);
        code.extend(push_fixed(runtime.len(), 3));
        code.extend([PUSH0, RETURN, JUMPDEST, PUSH0, PUSH0, REVERT]);
        code
    };
    let prefix = build(4).len();
    [build(prefix), runtime.to_vec()].concat()
}
