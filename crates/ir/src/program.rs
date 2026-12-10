//! The graph and what a program does with it.

use lpevm_field::FieldId;
use serde::{Deserialize, Serialize};

use crate::hex::{B32, Bytes};

/// Bytes of the public input: four 64-bit words, big-endian, word 0 first.
pub const PUBLIC_INPUT_BYTES: usize = 32;

/// One recorded value; operands are indices of earlier nodes. A value is an EVM word: a field element (top bytes
/// zero), a 64-bit number, or a 32-byte hash state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Node {
    /// A field element, as its word.
    Const(B32),
    /// Word `k` (bytes `8k .. 8k + 8`, a 64-bit number) of the public input.
    Public(u8),
    /// Word `l` (bytes `8l .. 8l + 8`) of the `j`-th frame payload the program reads ([`Program::frame_reads`]`[j]`).
    Frame(u8, u8),
    /// The stream's bytes `offset .. offset + len`, a big-endian number (`len <= 32`).
    Input { offset: u32, len: u8 },
    /// The field sum: `XOR`.
    Add(u32, u32),
    /// The field product: `FIELD_MUL`.
    Mul(u32, u32),
    /// The transcript's first state: Keccak-256 of the name, the IV, the public input and the frame words read
    /// ([`Transcript`]).
    Seed,
    /// The next state: Keccak-256 of a state's 32 bytes and of the stream's bytes `from .. to`.
    Absorb { state: u32, from: u32, to: u32 },
    /// A challenge: the low `bits` bits of a state.
    Low { state: u32, bits: u16 },
    /// `(v >> shift) mod 2^width` of a value.
    Bits { of: u32, shift: u8, width: u8 },
    /// `v >> shift` of a value (the limbs of an element above the lowest).
    Shr { of: u32, shift: u8 },
}

impl Node {
    /// The operands, in the order the code finds them on the stack (the last on top).
    pub fn operands(&self) -> Vec<u32> {
        match *self {
            Node::Add(a, b) | Node::Mul(a, b) => vec![a, b],
            Node::Absorb { state, .. } | Node::Low { state, .. } => vec![state],
            Node::Bits { of, .. } | Node::Shr { of, .. } => vec![of],
            _ => vec![],
        }
    }

    pub fn commutative(&self) -> bool {
        matches!(self, Node::Add(..) | Node::Mul(..))
    }
}

/// What a check requires of a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckKind {
    Zero,
    Nonzero,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub node: u32,
    pub kind: CheckKind,
}

/// A word a program writes: a recorded value, a constant, or 32 bytes of the stream as they are (a commitment's root).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Word {
    Node(u32),
    Const(B32),
    Stream(u32),
}

/// A PCS claim the program checks is declared (leanPCS's prototype encoding, [`crate::claim`]): its commitment's
/// root (32 bytes) and out-of-domain answer, its point's coordinates, its value; and the index of its payload in the
/// transaction's frame of PCS claims.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub root: Word,
    pub ood: Word,
    pub point: Vec<Word>,
    pub value: Word,
    pub payload: u8,
}

impl Claim {
    /// The element words: the out-of-domain answer, the point, the value.
    pub fn elements(&self) -> Vec<Word> {
        std::iter::once(self.ood)
            .chain(self.point.iter().copied())
            .chain([self.value])
            .collect()
    }
}

/// How the transcript is seeded: `Keccak-256(name ‖ iv ‖ public input ‖ frame words read)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transcript {
    pub name: Bytes,
    pub iv: B32,
}

/// What the program does once its checks pass.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ending {
    /// Revert unless the transaction declares every claim; return the word 1.
    Claims(Vec<Claim>),
    /// Return these words (a fragment, or a parity build).
    Return(Vec<Word>),
}

/// A recorded verifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Program {
    pub field: FieldId,
    pub transcript: Transcript,
    /// Bytes of the proof's stream.
    pub stream_len: u32,
    /// The frame payloads the program reads as public data, in the order [`Node::Frame`] numbers them; the seed
    /// hashes them after the public input.
    pub frame_reads: Vec<u8>,
    pub nodes: Vec<Node>,
    /// What each node computes, for the gas breakdown: an index of [`Program::phases`].
    pub node_phase: Vec<u16>,
    pub phases: Vec<String>,
    /// In order: the code checks them in this order.
    pub checks: Vec<Check>,
    pub ending: Ending,
}

/// A program that is not well formed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invalid(pub String);

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid program: {}", self.0)
    }
}

impl std::error::Error for Invalid {}

impl Program {
    /// The claims it checks declared (none for a returning program).
    pub fn claims(&self) -> &[Claim] {
        match &self.ending {
            Ending::Claims(c) => c,
            Ending::Return(_) => &[],
        }
    }

    /// Whether `node` is certainly a field element. Claims' element words must be: the contract would pack only their
    /// low bytes (consistently with the evaluator), so the rule keeps a claim from hiding high bytes it never declares.
    pub fn is_element(&self, node: u32) -> bool {
        let field = self.field;
        match self.nodes[node as usize] {
            Node::Const(w) => field.is_element(&w.0),
            Node::Public(_) | Node::Frame(..) => true,
            Node::Input { len, .. } => len as usize <= field.bytes(),
            Node::Add(a, b) => self.is_element(a) && self.is_element(b),
            Node::Mul(..) => true,
            Node::Low { bits, .. } => bits as usize <= field.bits(),
            Node::Bits { width, .. } => width as usize <= field.bits(),
            Node::Shr { of, .. } => self.is_element(of),
            Node::Seed | Node::Absorb { .. } => false,
        }
    }

    /// Check that the program is well formed: operands precede their nodes, reads are within the stream and the
    /// frame reads, the transcript's states are states, claims' elements are elements.
    pub fn validate(&self) -> Result<(), Invalid> {
        let bad = |s: String| Err(Invalid(s));
        let n = self.nodes.len();
        if self.node_phase.len() != n {
            return bad(format!("{} phases for {n} nodes", self.node_phase.len()));
        }
        if self.node_phase.iter().any(|&p| p as usize >= self.phases.len()) {
            return bad("a node's phase is not a phase".into());
        }
        if self.frame_reads.len() > 256 {
            return bad(format!("{} frame reads, past 256", self.frame_reads.len()));
        }
        if self.transcript.name.0.len() > 64 {
            return bad("a transcript name longer than 64 bytes".into());
        }
        let is_state = |id: u32| matches!(self.nodes[id as usize], Node::Seed | Node::Absorb { .. });
        let mut seeds = 0;
        for (at, node) in self.nodes.iter().enumerate() {
            for op in node.operands() {
                if op as usize >= at {
                    return bad(format!("node {at} reads node {op}, not an earlier one"));
                }
            }
            match *node {
                Node::Public(k) if k >= 4 => return bad(format!("public word {k}")),
                Node::Frame(j, l) if j as usize >= self.frame_reads.len() || l >= 4 => {
                    return bad(format!("frame word ({j}, {l})"));
                }
                Node::Input { offset, len }
                    if len == 0 || len > 32 || offset as u64 + len as u64 > self.stream_len as u64 =>
                {
                    return bad(format!("input {offset}+{len} past a stream of {}", self.stream_len));
                }
                Node::Absorb { state, from, to } if !is_state(state) || from > to || to > self.stream_len => {
                    return bad(format!("absorb of {state}, {from}..{to}"));
                }
                Node::Low { state, bits } if !is_state(state) || bits == 0 || bits > 256 => {
                    return bad(format!("challenge of {state}, {bits} bits"));
                }
                Node::Bits { width: 0, .. } => return bad("a zero-width bit field".into()),
                Node::Const(w) if !self.field.is_element(&w.0) => return bad(format!("constant {at} is no element")),
                Node::Seed => seeds += 1,
                _ => {}
            }
        }
        if seeds > 1 {
            return bad("two seeds".into());
        }
        for c in &self.checks {
            if c.node as usize >= n {
                return bad(format!("a check of node {}", c.node));
            }
        }
        let word_ok = |w: &Word, element: bool| match *w {
            Word::Node(id) => (id as usize) < n && (!element || self.is_element(id)),
            Word::Const(b) => !element || self.field.is_element(&b.0),
            Word::Stream(at) => !element && at as u64 + 32 <= self.stream_len as u64,
        };
        match &self.ending {
            Ending::Claims(claims) => {
                if claims.is_empty() {
                    return bad("a claims ending without claims".into());
                }
                for (k, c) in claims.iter().enumerate() {
                    if c.point.is_empty() || c.point.len() > 255 {
                        return bad(format!("claim {k} has {} coordinates", c.point.len()));
                    }
                    if !word_ok(&c.root, false) || !c.elements().iter().all(|w| word_ok(w, true)) {
                        return bad(format!("claim {k}'s words"));
                    }
                    if self.frame_reads.contains(&c.payload) {
                        return bad(format!("claim {k}'s payload {} is read as public data", c.payload));
                    }
                }
            }
            Ending::Return(words) => {
                if !words.iter().all(|w| word_ok(w, false)) {
                    return bad("an output word".into());
                }
            }
        }
        Ok(())
    }

    /// The SHA-256 of the program's canonical encoding (its file body).
    pub fn digest(&self) -> [u8; 32] {
        crate::format::body_digest(self)
    }
}
