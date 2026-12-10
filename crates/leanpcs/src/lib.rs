//! The leanPCS adapter: the only crate that depends on leanPCS (pinned at the workspace root).
//!
//! leanPCS records its verifiers on a symbolic scalar into a graph (`leanvm_statement::evm::record::Graph`) and
//! compiles that graph with its own `evm_link`. [`from_graph`] translates such a graph, node for node, through this
//! toolbox's [`Recorder`], into a [`Program`] this toolbox compiles; [`pi2`] does it for leanPCS's π2 verifier of an
//! instance, and gives leanPCS's own contract for the same instance, the differential oracle.
//!
//! The translation keeps every node's meaning as leanPCS's code generator gives it:
//!
//! | leanPCS node | IR node |
//! |---|---|
//! | `Const`, `Add`, `Mul`, `Input`, `Seed` | the same |
//! | `Statement(k)` | `Public(k)` |
//! | `Frame(j, l)` | `Frame(j, l)`, `j` the `j`-th payload read |
//! | `Hash(s, from, to)` | `Absorb` |
//! | `Low(s)` / `Narrow(s)` | `Low` of 192 / 160 bits |
//! | `Bits(x, shift, width)` | `Bits` if `width < 64`, else `Shr(x, shift)` (leanPCS masks only below 64 bits) |
//! | `Wide`, `RingWeight` | not supported (no contract of leanPCS's computes them) |

pub mod pi2;

use leanvm_statement::evm::codegen::Word as UpWord;
use leanvm_statement::evm::record::{Graph, Node as UpNode};
use lpevm_field::{BinaryField, E192, FieldId};
use lpevm_ir::hex::B32;
use lpevm_ir::{Claim, Ending, Node, Program, Recorder, Word};

/// A graph leanPCS's code generator cannot give this toolbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unsupported(pub String);

impl std::fmt::Display for Unsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "unsupported: {}", self.0)
    }
}

impl std::error::Error for Unsupported {}

/// How leanPCS's contract of a graph is entered (`leanvm_statement::evm::codegen::Entry`, without its build flag).
#[derive(Clone, Debug)]
pub struct Entry {
    pub name: [u8; 16],
    pub iv: [u8; 32],
    pub stream_len: usize,
    /// The frame payloads read as public data, in order.
    pub frame: Vec<u8>,
}

/// What leanPCS's contract does once its checks pass.
pub enum UpEnding<'a> {
    Claims(&'a [evm_link::Claim<UpWord>]),
    Return(&'a [UpWord]),
}

fn word(map: &[u32], w: &UpWord) -> Result<Word, Unsupported> {
    Ok(match *w {
        UpWord::Node(id) => Word::Node(map[id as usize]),
        UpWord::Const(bytes) => Word::Const(B32(bytes)),
        UpWord::Stream(at) => Word::Stream(at as u32),
        UpWord::Stored(slot) => return Err(Unsupported(format!("a word in storage slot {slot}"))),
    })
}

/// The program of leanPCS's graph `graph`, entered as `entry`, ending as `ending`: the same computation, the same
/// checks in the same order (every zero check, then every nonzero one), the same claims.
pub fn from_graph(graph: &Graph, entry: &Entry, ending: UpEnding) -> Result<Program, Unsupported> {
    from_graph_mapped(graph, entry, ending).map(|(program, _)| program)
}

/// [`from_graph`], and our node of each of the graph's nodes (equal nodes are recorded once, so the indices differ).
pub fn from_graph_mapped(graph: &Graph, entry: &Entry, ending: UpEnding) -> Result<(Program, Vec<u32>), Unsupported> {
    let mut rec = Recorder::new(FieldId::Gf2_192, &entry.name, entry.iv);
    for &payload in &entry.frame {
        rec.read_frame(payload);
    }
    let mut map: Vec<u32> = Vec::with_capacity(graph.nodes.len());
    for (at, node) in graph.nodes.iter().enumerate() {
        rec.set_phase(graph.phases[at]);
        let m = |id: u32| map[id as usize];
        let ours = match *node {
            UpNode::Const([c0, c1, c2]) => Node::Const(B32(E192::new(c0, c1, c2).to_word())),
            UpNode::Statement(k) => Node::Public(k),
            UpNode::Frame(j, l) => Node::Frame(j, l),
            UpNode::Input { offset, len } => Node::Input { offset, len },
            UpNode::Add(a, b) => Node::Add(m(a), m(b)),
            UpNode::Mul(a, b) => Node::Mul(m(a), m(b)),
            UpNode::Seed => Node::Seed,
            UpNode::Hash(s, from, to) => Node::Absorb { state: m(s), from, to },
            UpNode::Low(s) => Node::Low { state: m(s), bits: 192 },
            UpNode::Narrow(s) => Node::Low { state: m(s), bits: 160 },
            UpNode::Bits(x, shift, width) if width >= 64 => Node::Shr { of: m(x), shift },
            UpNode::Bits(x, shift, width) => Node::Bits { of: m(x), shift, width },
            UpNode::Wide(..) => return Err(Unsupported("a wide challenge".into())),
            UpNode::RingWeight(..) => return Err(Unsupported("the ring switch's kernel".into())),
        };
        map.push(rec.node(ours).0);
    }
    for &(id, _) in &graph.zero {
        rec.require_zero(lpevm_ir::Sym(map[id as usize]));
    }
    for &(id, _) in &graph.nonzero {
        rec.require_nonzero(lpevm_ir::Sym(map[id as usize]));
    }
    let ending = match ending {
        UpEnding::Claims(claims) => Ending::Claims(
            claims
                .iter()
                .map(|c| {
                    Ok(Claim {
                        root: word(&map, &c.root)?,
                        ood: word(&map, &c.ood)?,
                        point: c.point.iter().map(|w| word(&map, w)).collect::<Result<_, _>>()?,
                        value: word(&map, &c.value)?,
                        payload: u8::try_from(c.index).map_err(|_| Unsupported("a payload past 255".into()))?,
                    })
                })
                .collect::<Result<_, Unsupported>>()?,
        ),
        UpEnding::Return(words) => Ending::Return(words.iter().map(|w| word(&map, w)).collect::<Result<_, _>>()?),
    };
    let program = rec
        .finish(entry.stream_len as u32, ending)
        .map_err(|e| Unsupported(e.to_string()))?;
    Ok((program, map))
}
