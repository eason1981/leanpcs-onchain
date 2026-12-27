//! The graph and what a program does with it.

use lpevm_field::FieldId;
use serde::{Deserialize, Serialize};

use crate::hash::{H40_BYTES, MAX_PCS_CLAIMS_PER_STATEMENT, WIDE_MAX};
use crate::hex::{B32, B40, Bytes};

/// Bytes of the public input: four 64-bit words, big-endian, word 0 first.
pub const PUBLIC_INPUT_BYTES: usize = 32;

/// One recorded value; operands are indices of earlier nodes. A value is an EVM word: a field element (top bytes
/// zero), a 64-bit number, or a transcript state's bytes `8 .. 40` (the state's 40 bytes live in the transcript's
/// sponge: see [`Node::Seed`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Node {
    /// A field element, as its word.
    Const(B32),
    /// Word `k` (bytes `8k .. 8k + 8`, a 64-bit number) of the public input.
    Public(u8),
    /// The stream's bytes `offset .. offset + len`, a big-endian number (`len <= 32`).
    Input { offset: u32, len: u8 },
    /// The field sum: `XOR`.
    Add(u32, u32),
    /// The field product: `FIELD_MUL`.
    Mul(u32, u32),
    /// The transcript's first state: the chain's seed of the name, the IV and the resolved claim ([`Transcript`]). Its
    /// value is the word of the state's bytes `8 .. 40`.
    Seed,
    /// The next state: the chain's step from `state` (the state before it: the transcript is one chain, see
    /// [`Program::validate`]) on the stream's bytes `from .. to`. Its value is the word of the state's bytes `8 .. 40`.
    Absorb { state: u32, from: u32, to: u32 },
    /// A challenge: the low `bits` bits of a state's word (192 bits: the step's challenge 0).
    Low { state: u32, bits: u16 },
    /// Challenge `k` (`1 <= k < 5`) of the step `state` (an [`Node::Absorb`]): its rate's bytes
    /// `16 + 24 k .. 40 + 24 k`.
    Wide { state: u32, k: u8 },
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
            Node::Absorb { state, .. } | Node::Low { state, .. } | Node::Wide { state, .. } => vec![state],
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

/// A word a program writes: a recorded value, a constant, or 32 bytes of the stream as they are (a commitment's root,
/// in two words).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Word {
    Node(u32),
    Const(B32),
    Stream(u32),
}

/// A PCS claim whose hash the program's statement includes ([`crate::claim`]): its commitment's root (40 bytes: the
/// first word's 32, then the second word's top 8, its other bytes ignored) and out-of-domain answer, its point's
/// coordinates, its value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub root: [Word; 2],
    pub ood: Word,
    pub point: Vec<Word>,
    pub value: Word,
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

/// How the transcript is seeded: the chain's seed of `name ‖ iv ‖ the resolved claim` (the proof frame's `k ‖ m ‖ key ‖
/// msg`, which the PIOP contract receives before the stream). The name is at most 32 bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transcript {
    pub name: Bytes,
    pub iv: B40,
}

/// What the program does once its checks pass.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ending {
    /// Return the statement (40 bytes, the leanPCS EIP draft's `pcs_statement`): of the `given` claim hashes the stream
    /// starts with (40 bytes each, unchecked: a recursion's inner claims, hashed in its circuit), then of each claim's
    /// hash, its bytes computed from its words.
    Statement { given: u8, claims: Vec<Claim> },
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
    /// The claims whose hashes its statement includes after the given ones (none for a returning program).
    pub fn claims(&self) -> &[Claim] {
        match &self.ending {
            Ending::Statement { claims, .. } => claims,
            Ending::Return(_) => &[],
        }
    }

    /// The claim hashes the stream starts with, which the statement includes first (none for a returning program).
    pub fn given(&self) -> usize {
        match &self.ending {
            Ending::Statement { given, .. } => *given as usize,
            Ending::Return(_) => 0,
        }
    }

    /// Whether `node` is certainly a field element. Claims' element words must be: the contract would pack only their
    /// low bytes (consistently with the evaluator), so the rule keeps a claim from hiding high bytes it never declares.
    pub fn is_element(&self, node: u32) -> bool {
        let field = self.field;
        match self.nodes[node as usize] {
            Node::Const(w) => field.is_element(&w.0),
            Node::Public(_) | Node::Wide { .. } => true,
            Node::Input { len, .. } => len as usize <= field.bytes(),
            Node::Add(a, b) => self.is_element(a) && self.is_element(b),
            Node::Mul(..) => true,
            Node::Low { bits, .. } => bits as usize <= field.bits(),
            Node::Bits { width, .. } => width as usize <= field.bits(),
            Node::Shr { of, .. } => self.is_element(of),
            Node::Seed | Node::Absorb { .. } => false,
        }
    }

    /// Check that the program is well formed: operands precede their nodes, reads are within the stream, the
    /// transcript is one chain (one seed before every step, each step of the state before it, so that each state is
    /// stepped from once: the contract keeps the chain's state in one sponge), claims' elements are elements.
    pub fn validate(&self) -> Result<(), Invalid> {
        let bad = |s: String| Err(Invalid(s));
        let n = self.nodes.len();
        if self.node_phase.len() != n {
            return bad(format!("{} phases for {n} nodes", self.node_phase.len()));
        }
        if self.node_phase.iter().any(|&p| p as usize >= self.phases.len()) {
            return bad("a node's phase is not a phase".into());
        }
        if self.transcript.name.0.len() > 32 {
            return bad("a transcript name longer than 32 bytes".into());
        }
        let is_state = |id: u32| matches!(self.nodes[id as usize], Node::Seed | Node::Absorb { .. });
        // The last state of the chain, in the nodes' order.
        let mut last: Option<u32> = None;
        for (at, node) in self.nodes.iter().enumerate() {
            for op in node.operands() {
                if op as usize >= at {
                    return bad(format!("node {at} reads node {op}, not an earlier one"));
                }
            }
            match *node {
                Node::Public(k) if k >= 4 => return bad(format!("public word {k}")),
                Node::Input { offset, len }
                    if len == 0 || len > 32 || offset as u64 + len as u64 > self.stream_len as u64 =>
                {
                    return bad(format!("input {offset}+{len} past a stream of {}", self.stream_len));
                }
                Node::Absorb { state, from, to } => {
                    if last != Some(state) || from > to || to > self.stream_len {
                        return bad(format!(
                            "absorb {at} of {state}, {from}..{to}: not the chain's next step"
                        ));
                    }
                    last = Some(at as u32);
                }
                Node::Low { state, bits } if !is_state(state) || bits == 0 || bits > 256 => {
                    return bad(format!("challenge of {state}, {bits} bits"));
                }
                Node::Wide { state, k }
                    if !matches!(self.nodes[state as usize], Node::Absorb { .. })
                        || k == 0
                        || k as usize >= WIDE_MAX =>
                {
                    return bad(format!("wide challenge {k} of {state}"));
                }
                Node::Bits { width: 0, .. } => return bad("a zero-width bit field".into()),
                Node::Const(w) if !self.field.is_element(&w.0) => return bad(format!("constant {at} is no element")),
                Node::Seed => {
                    if last.is_some() {
                        return bad("a second seed, or a seed after a step".into());
                    }
                    last = Some(at as u32);
                }
                _ => {}
            }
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
            Ending::Statement { given, claims } => {
                let count = *given as usize + claims.len();
                if !(1..=MAX_PCS_CLAIMS_PER_STATEMENT).contains(&count) {
                    return bad(format!("a statement of {count} claims"));
                }
                if H40_BYTES * *given as usize > self.stream_len as usize {
                    return bad(format!("{given} claim hashes past a stream of {}", self.stream_len));
                }
                for (k, c) in claims.iter().enumerate() {
                    if c.point.is_empty() || c.point.len() > crate::claim::MAX_PCS_VARIABLES {
                        return bad(format!("claim {k} has {} coordinates", c.point.len()));
                    }
                    if !c.root.iter().all(|w| word_ok(w, false)) || !c.elements().iter().all(|w| word_ok(w, true)) {
                        return bad(format!("claim {k}'s words"));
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
