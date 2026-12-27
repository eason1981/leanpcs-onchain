//! The recorder: how a verifier, or an adapter translating another recorder's graph, builds a [`Program`].

use std::collections::HashMap;

use lpevm_field::FieldId;

use crate::hex::{B32, B40, Bytes};
use crate::program::*;

/// A recorded value: its node's index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Sym(pub u32);

/// Builds a [`Program`]. Equal nodes are recorded once. The arithmetic methods ([`Recorder::add`], [`Recorder::mul`])
/// fold constants and the identities `x + 0`, `x + x`, `x · 0`, `x · 1`; [`Recorder::node`] records a node as it is,
/// for adapters that translate a graph already folded.
///
/// The channel methods keep the transcript: [`Recorder::input`] reads the next bytes of the stream, and
/// [`Recorder::challenge`] (or [`Recorder::challenges`], a wide draw) steps the chain on the bytes read since the last
/// challenge.
pub struct Recorder {
    field: FieldId,
    transcript: Transcript,
    nodes: Vec<Node>,
    node_phase: Vec<u16>,
    phases: Vec<String>,
    phase: u16,
    index: HashMap<Node, u32>,
    checks: Vec<Check>,
    /// Bytes of the stream read, and absorbed by the last challenge.
    pub cursor: u32,
    absorbed: u32,
    state: Option<Sym>,
}

impl Recorder {
    /// A recorder for a verifier over `field`, its transcript seeded with `name` (at most 32 bytes), `iv` and the
    /// resolved claim.
    pub fn new(field: FieldId, name: &[u8], iv: [u8; 40]) -> Self {
        Self {
            field,
            transcript: Transcript {
                name: Bytes(name.to_vec()),
                iv: B40(iv),
            },
            nodes: Vec::new(),
            node_phase: Vec::new(),
            phases: vec!["verifier".into()],
            phase: 0,
            index: HashMap::new(),
            checks: Vec::new(),
            cursor: 0,
            absorbed: 0,
            state: None,
        }
    }

    pub fn field(&self) -> FieldId {
        self.field
    }

    /// Nodes recorded from now on compute `name` (the gas report's phases).
    pub fn set_phase(&mut self, name: &str) {
        self.phase = match self.phases.iter().position(|p| p == name) {
            Some(at) => at as u16,
            None => {
                self.phases.push(name.to_string());
                (self.phases.len() - 1) as u16
            }
        };
    }

    /// Record `node` as it is (no folding); equal nodes once.
    pub fn node(&mut self, node: Node) -> Sym {
        let next = self.nodes.len() as u32;
        let id = *self.index.entry(node).or_insert(next);
        if id == next {
            self.nodes.push(node);
            self.node_phase.push(self.phase);
        }
        Sym(id)
    }

    fn value(&self, s: Sym) -> Option<[u8; 32]> {
        match self.nodes[s.0 as usize] {
            Node::Const(w) => Some(w.0),
            _ => None,
        }
    }

    pub fn constant(&mut self, word: [u8; 32]) -> Sym {
        assert!(self.field.is_element(&word), "a constant is a field element");
        self.node(Node::Const(B32(word)))
    }

    pub fn zero(&mut self) -> Sym {
        self.constant([0; 32])
    }

    pub fn add(&mut self, a: Sym, b: Sym) -> Sym {
        match (self.value(a), self.value(b)) {
            (Some(x), Some(y)) => self.constant(std::array::from_fn(|i| x[i] ^ y[i])),
            (Some(x), _) if x == [0; 32] => b,
            (_, Some(y)) if y == [0; 32] => a,
            _ if a == b => self.zero(),
            _ => self.node(Node::Add(a.0.min(b.0), a.0.max(b.0))),
        }
    }

    /// A product. One times `x` is not folded to `x`: `FIELD_MUL` keeps only the element bytes of `x`, so the fold
    /// would be wrong for a word that is no element (a hash state, a wide input).
    pub fn mul(&mut self, a: Sym, b: Sym) -> Sym {
        match (self.value(a), self.value(b)) {
            (Some(x), Some(y)) => {
                let p = self.field.mul_words(&x, &y);
                self.constant(p)
            }
            (Some(x), _) | (_, Some(x)) if x == [0; 32] => self.zero(),
            _ => self.node(Node::Mul(a.0.min(b.0), a.0.max(b.0))),
        }
    }

    /// Word `k` of the public input.
    pub fn public_word(&mut self, k: u8) -> Sym {
        self.node(Node::Public(k))
    }

    /// The next `len` bytes of the stream, a big-endian number (an element when `len` is the field's bytes).
    pub fn input(&mut self, len: u8) -> Sym {
        let s = self.node(Node::Input {
            offset: self.cursor,
            len,
        });
        self.cursor += len as u32;
        s
    }

    /// The transcript's next state: the current one (the seed at first) hashed with the bytes read since.
    pub fn absorb(&mut self) -> Sym {
        let state = match self.state {
            Some(s) => s,
            None => self.node(Node::Seed),
        };
        let next = self.node(Node::Absorb {
            state: state.0,
            from: self.absorbed,
            to: self.cursor,
        });
        self.absorbed = self.cursor;
        self.state = Some(next);
        next
    }

    /// A challenge of `bits` bits (the field's bits for a full one).
    pub fn challenge(&mut self, bits: u16) -> Sym {
        let state = self.absorb();
        self.node(Node::Low { state: state.0, bits })
    }

    /// A wide draw of `count` full challenges from one step (`1 <= count <= 5`): challenge 0, then [`Node::Wide`] 1 ..
    /// `count - 1`.
    pub fn challenges(&mut self, count: usize) -> Vec<Sym> {
        assert!(
            (1..=crate::hash::WIDE_MAX).contains(&count),
            "one to five challenges a step"
        );
        let state = self.absorb();
        let bits = self.field.bits() as u16;
        let mut out = vec![self.node(Node::Low { state: state.0, bits })];
        out.extend((1..count).map(|k| {
            self.node(Node::Wide {
                state: state.0,
                k: k as u8,
            })
        }));
        out
    }

    pub fn bits(&mut self, of: Sym, shift: u8, width: u8) -> Sym {
        self.node(Node::Bits { of: of.0, shift, width })
    }

    pub fn shr(&mut self, of: Sym, shift: u8) -> Sym {
        self.node(Node::Shr { of: of.0, shift })
    }

    pub fn require_zero(&mut self, x: Sym) {
        self.checks.push(Check {
            node: x.0,
            kind: CheckKind::Zero,
        });
    }

    pub fn require_nonzero(&mut self, x: Sym) {
        self.checks.push(Check {
            node: x.0,
            kind: CheckKind::Nonzero,
        });
    }

    /// The program, once the verifier has run: `stream_len` bytes of stream (at least what it read) and `ending`.
    pub fn finish(self, stream_len: u32, ending: Ending) -> Result<Program, Invalid> {
        let program = Program {
            field: self.field,
            transcript: self.transcript,
            stream_len,
            nodes: self.nodes,
            node_phase: self.node_phase,
            phases: self.phases,
            checks: self.checks,
            ending,
        };
        program.validate()?;
        Ok(program)
    }
}
