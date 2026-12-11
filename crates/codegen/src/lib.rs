// SPDX-License-Identifier: MIT OR Apache-2.0
// The scheduling and the claim packing follow leanPCS (https://github.com/leanEthereum/leanPCS, commit 38432076,
// crates/evm_link/src/{front,assemble}.rs; Copyright (c) 2026 leanEthereum, MIT OR Apache-2.0); the code is this
// toolbox's own, over its own IR.
//! A recorded verifier ([`lpevm_ir::Program`]) compiled to one straight-line EVM contract: the `FIELD_MUL` backend.
//!
//! The code computes each value where it is first needed, from its operands on the stack: a value read once stays
//! there for its reader, one read again is also kept in a memory slot, which is reused after its last read. Of the two
//! operands of a sum or a product the deeper is computed first, so the other is computed above one word, not many.
//! The code then checks what the verifier requires (zero, nonzero), writes the claims' fields once each, and checks
//! that the transaction's frame of PCS claims declares each claim (the leanPCS EIP draft before its PR #15:
//! `PCS_SCHEME`, then each claim's Keccak-256, read with EIP-8141's `FRAMEDATALOAD`), and returns the word 1. Any
//! failed check reverts.
//!
//! The public input comes through a [`PublicInputAdapter`]. The differential tests check these contracts against
//! leanPCS's own compiler.
//!
//! **Calldata** (no selector): the adapter's prefix, the stream, then one byte, the index of the transaction's frame of
//! PCS claims. Calldata of another length, or a call with value, reverts.

pub mod adapter;
pub mod natspec;
pub mod op;

use std::collections::{BinaryHeap, HashMap};

use lpevm_ir::{CheckKind, Ending, Node, Program, Word};

pub use adapter::{PublicInputAdapter, Raw, StatementRootBinding};
use op::*;

/// EIP-170's limit on a contract's code.
pub const MAX_CODE: usize = 24_576;
/// EIP-3860's limit on a creation's init code.
pub const MAX_INIT_CODE: usize = 49_152;

/// The phases of what is not a node's: the entry, the public input's computation, the claims' fields and checks,
/// the measuring build's jump destinations, the ending.
pub const ENTRY: &str = "entry: length, no value";
pub const PUBLIC: &str = "public input (adapter)";
pub const CLAIMS: &str = "claims: written, hashed, checked declared in the frame";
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
    /// Keccak-256 calls of the transcript (the seed included) and of the public-input adapter; not the claims'.
    pub hashes: usize,
    pub checks: usize,
    pub claims: usize,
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

/// The calldata of a call: the adapter's prefix, the stream, the frame's index.
pub fn calldata(prefix: &[u8], stream: &[u8], frame_index: u8) -> Vec<u8> {
    [prefix, stream, &[frame_index]].concat()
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
    /// The claim (its fields' output words) checked declared: pack, hash, compare with its payload.
    Claim(usize),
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
    /// Memory: the public input's word (the adapter's), the claims' output region.
    public_slot: usize,
    prefix: usize,
    calldata_len: usize,
}

impl Compiler<'_> {
    fn code(&mut self, bytes: Vec<u8>) {
        self.items.push((Item::Code(bytes), self.phase));
    }

    fn item(&mut self, item: Item) {
        self.items.push((item, self.phase));
    }

    fn frame_index(&self) -> Vec<u8> {
        [
            &push_usize(self.calldata_len - 1)[..],
            &[CALLDATALOAD],
            &push_usize(248),
            &[SHR],
        ]
        .concat()
    }

    /// Code pushing frame payload `payload`'s word.
    fn payload(&self, payload: u8) -> Vec<u8> {
        [
            &self.frame_index()[..],
            &push_usize(1 + 32 * payload as usize),
            &[FRAMEDATALOAD],
        ]
        .concat()
    }

    /// The node's own code, its operands on the stack.
    fn node_code(&self, id: u32) -> Vec<u8> {
        let p = self.program;
        match p.nodes[id as usize] {
            Node::Const(w) => push(&w.0),
            Node::Public(k) => self.adapter.word_code(k, self.public_slot),
            Node::Frame(j, l) => {
                let mut code = self.payload(p.frame_reads[j as usize]);
                let shift = 64 * (3 - l as usize);
                if shift > 0 {
                    code.extend([&push_usize(shift)[..], &[SHR]].concat());
                }
                if l > 0 {
                    code.extend([&push(&[0xff; 8])[..], &[AND]].concat());
                }
                code
            }
            Node::Input { offset, len } => {
                let mut code = [&push_usize(self.prefix + offset as usize)[..], &[CALLDATALOAD]].concat();
                if len < 32 {
                    code.extend([&push_usize(256 - 8 * len as usize)[..], &[SHR]].concat());
                }
                code
            }
            Node::Add(..) => vec![XOR],
            Node::Mul(..) => vec![FIELD_MUL],
            Node::Seed => self.seed_code(),
            Node::Absorb { from, to, .. } => {
                let len = (to - from) as usize;
                let mut code = vec![PUSH0, MSTORE];
                if len > 0 {
                    code.extend(push_usize(len));
                    code.extend(push_usize(self.prefix + from as usize));
                    code.extend(push_usize(32));
                    code.push(CALLDATACOPY);
                }
                code.extend([&push_usize(32 + len)[..], &[PUSH0, KECCAK256]].concat());
                code
            }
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

    /// The seed: the name and IV (constants), the public input, the frame words read, hashed from memory 0.
    fn seed_code(&self) -> Vec<u8> {
        let t = &self.program.transcript;
        let head: Vec<u8> = [&t.name.0[..], &t.iv.0[..]].concat();
        let mut code = Vec::new();
        let mut at = 0;
        while at + 32 <= head.len() {
            code.extend([&push(&head[at..at + 32])[..], &push_usize(at), &[MSTORE]].concat());
            at += 32;
        }
        if at < head.len() {
            let last = head.len() - 32;
            code.extend([&push(&head[last..])[..], &push_usize(last), &[MSTORE]].concat());
        }
        let public_at = head.len();
        code.extend(self.adapter.copy_code(public_at, self.public_slot));
        for (j, &payload) in self.program.frame_reads.iter().enumerate() {
            code.extend(self.payload(payload));
            code.extend([&push_usize(public_at + 32 + 32 * j)[..], &[MSTORE]].concat());
        }
        let len = public_at + 32 + 32 * self.program.frame_reads.len();
        code.extend([&push_usize(len)[..], &[PUSH0, KECCAK256]].concat());
        code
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
            Word::Stream(at) => self.code([&push_usize(self.prefix + at as usize)[..], &[CALLDATALOAD]].concat()),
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
            std::iter::once(c.root)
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
    let prefix = adapter.prefix_len();
    let calldata_len = prefix + program.stream_len as usize + 1;
    let (outputs, claim_fields): (Vec<Word>, Vec<Vec<usize>>) = match &program.ending {
        Ending::Claims(_) => claim_outputs(program),
        Ending::Return(words) => (words.clone(), Vec::new()),
    };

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

    // Memory: the hashing scratch from 0 (a state and the longest run absorbed; the seed's preimage), the adapter's
    // word, the slots, the outputs, then the buffer a claim is packed in.
    let absorbed = program.nodes.iter().map(|node| match node {
        Node::Absorb { from, to, .. } => 32 + (to - from) as usize,
        _ => 0,
    });
    let seed_len = program.transcript.name.0.len() + 64 + 32 * program.frame_reads.len();
    let scratch = absorbed.max().unwrap_or(0).max(seed_len).max(128).next_multiple_of(32);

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
        public_slot: scratch,
        prefix,
        calldata_len,
    };
    // Not a call of the verifier: calldata of another length, or value.
    c.code([&[CALLDATASIZE][..], &push_usize(calldata_len), &[XOR, CALLVALUE, OR]].concat());
    c.item(Item::Fail);
    c.phase = public;
    let entry_code = adapter.entry_code(scratch);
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
    if !claim_fields.is_empty() {
        // The frame the caller names is a dependency verification frame whose data starts with PCS_SCHEME.
        let idx = c.frame_index();
        let check = [
            &idx[..],
            &push_usize(FRAMEPARAM_MODE.into()),
            &[DUP2, FRAMEPARAM],
            &push_usize(DEP_VERIFY_FRAME_MODE.into()),
            &[XOR, SWAP1, PUSH0, FRAMEDATALOAD],
            &push_usize(248),
            &[SHR],
            &push_usize(PCS_SCHEME.into()),
            &[XOR, OR],
        ]
        .concat();
        // `idx` is pushed, then `2` above it: `DUP2` brings the index over the parameter, as FRAMEPARAM takes them.
        c.code(check);
        c.item(Item::Fail);
        for k in 0..claim_fields.len() {
            c.item(Item::Claim(k));
        }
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
    let slots_at = scratch + 32 * adapter.memory_words();
    let out_at = slots_at + 32 * slots;
    let pack = out_at + 32 * outputs.len();
    let field = program.field;
    let eb = field.bytes();
    let buffer = claim_fields.iter().map(|f| 64 + eb * (f.len() - 1)).max().unwrap_or(0);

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
                    // The claim's bytes at `pack + 30`: `VERSION ‖ n` (the low two bytes of the word at `pack`), the
                    // root (the word at `pack + 32`), each element's low bytes from `pack + 64` on. An element's word
                    // is stored `32 - eb` bytes before its place, its zero top bytes over the previous element's tail:
                    // the elements last first, then the root, then the header.
                    let f = &claim_fields[*k];
                    let n = f.len() - 3;
                    let payload = program.claims()[*k].payload;
                    let mut bytes = Vec::new();
                    for (e, &o) in f[1..].iter().enumerate().rev() {
                        bytes.extend(push_usize(out_at + 32 * o));
                        bytes.push(MLOAD);
                        bytes.extend(push_usize(pack + 64 + eb * e - (32 - eb)));
                        bytes.push(MSTORE);
                    }
                    bytes.extend(push_usize(out_at + 32 * f[0]));
                    bytes.push(MLOAD);
                    bytes.extend(push_usize(pack + 32));
                    bytes.push(MSTORE);
                    bytes.extend(push_usize(((lpevm_ir::claim::VERSION as usize) << 8) | n));
                    bytes.extend(push_usize(pack));
                    bytes.push(MSTORE);
                    bytes.extend(push_usize(lpevm_ir::claim::claim_len(field, n)));
                    bytes.extend(push_usize(pack + 30));
                    bytes.push(KECCAK256);
                    bytes.extend(c.payload(payload));
                    bytes.push(XOR);
                    put(&mut code, &mut tag, &bytes, t);
                    check(&mut code, &mut tag, t);
                }
            }
        }
        let tail = match &program.ending {
            Ending::Claims(_) => [&push_usize(1)[..], &[PUSH0, MSTORE], &push_usize(32), &[PUSH0, RETURN]].concat(),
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
        slots,
        memory_words: (pack + buffer).div_ceil(32),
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
