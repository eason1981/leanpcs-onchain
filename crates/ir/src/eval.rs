//! The program computed in Rust: the reference the generated contract is checked against, word for word.

use lpevm_field::FieldId;

use crate::claim;
use crate::hash::{self, H40_BYTES, RATE};
use crate::program::*;

/// What a program is run on: the public input, the resolved claim the seed hashes (the proof frame's `k ‖ m ‖ key ‖
/// msg`, whose message gives the public input through the contract's adapter), and the stream.
pub struct Inputs<'a> {
    pub public: [u8; 32],
    pub claim: &'a [u8],
    pub stream: &'a [u8],
}

/// A run of a program.
#[derive(Clone, Debug)]
pub struct Evaluation {
    /// Every node's value.
    pub values: Vec<[u8; 32]>,
    /// The checks that do not hold, by their index in [`Program::checks`].
    pub failed: Vec<usize>,
    /// The claims its statement hashes after the given ones, encoded, in order.
    pub claims: Vec<Vec<u8>>,
    /// The statement it returns (a statement program).
    pub statement: Option<[u8; H40_BYTES]>,
    /// The words it returns (a returning program).
    pub outputs: Vec<[u8; 32]>,
}

impl Evaluation {
    /// Whether every check holds.
    pub fn holds(&self) -> bool {
        self.failed.is_empty()
    }
}

/// A run's inputs do not fit the program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mismatch(pub String);

fn shr(w: &[u8; 32], shift: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    if shift >= 256 {
        return out;
    }
    let (bytes, bits) = (shift / 8, shift % 8);
    for i in (0..32).rev() {
        if i < bytes {
            break;
        }
        let src = i - bytes;
        let mut v = w[src] >> bits;
        if bits > 0 && src > 0 {
            v |= w[src - 1] << (8 - bits);
        }
        out[i] = v;
    }
    out
}

fn mask_low(w: &[u8; 32], bits: usize) -> [u8; 32] {
    let mut out = *w;
    for (i, byte) in out.iter_mut().enumerate() {
        // Byte `i` holds bits `8 (31 - i) .. 8 (32 - i)`.
        let low = 8 * (31 - i);
        if low >= bits {
            *byte = 0;
        } else if low + 8 > bits {
            *byte &= (1u16 << (bits - low)) as u8 - 1;
        }
    }
    out
}

fn u64_word(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

/// The seed's chain hash: of `name ‖ iv ‖ claim` (its whole rate).
pub fn seed(program: &Program, claim: &[u8]) -> [u8; RATE] {
    hash::chain_rate(&[&program.transcript.name.0, &program.transcript.iv.0, claim])
}

/// The word of a state's bytes `8 .. 40`: a state node's value.
fn state_word(rate: &[u8; RATE]) -> [u8; 32] {
    rate[8..40].try_into().expect("32 bytes")
}

/// A 24-byte challenge as a word.
fn element_word(bytes: &[u8; 24]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[8..].copy_from_slice(bytes);
    w
}

/// Run `program` on `inputs`.
pub fn evaluate(program: &Program, inputs: &Inputs) -> Result<Evaluation, Mismatch> {
    if inputs.stream.len() != program.stream_len as usize {
        return Err(Mismatch(format!(
            "a stream of {} bytes, not {}",
            inputs.stream.len(),
            program.stream_len
        )));
    }
    let field: FieldId = program.field;
    let mut values: Vec<[u8; 32]> = Vec::with_capacity(program.nodes.len());
    // Each state node's rate: the next step hashes its first 40 bytes, a wide challenge reads it.
    let mut rates: Vec<Option<[u8; RATE]>> = vec![None; program.nodes.len()];
    for node in &program.nodes {
        let v = |id: u32| values[id as usize];
        let value = match *node {
            Node::Const(w) => w.0,
            Node::Public(k) => {
                let k = k as usize;
                u64_word(u64::from_be_bytes(inputs.public[8 * k..8 * k + 8].try_into().unwrap()))
            }
            Node::Input { offset, len } => {
                let mut w = [0u8; 32];
                let (offset, len) = (offset as usize, len as usize);
                w[32 - len..].copy_from_slice(&inputs.stream[offset..offset + len]);
                w
            }
            Node::Add(a, b) => {
                let (x, y) = (v(a), v(b));
                std::array::from_fn(|i| x[i] ^ y[i])
            }
            Node::Mul(a, b) => field.mul_words(&v(a), &v(b)),
            Node::Seed => {
                let rate = seed(program, inputs.claim);
                rates[values.len()] = Some(rate);
                state_word(&rate)
            }
            Node::Absorb { state, from, to } => {
                let before = rates[state as usize].expect("a state's hash");
                let data = &inputs.stream[from as usize..to as usize];
                let rate = hash::chain_rate(&[&hash::state_of(&before), data]);
                rates[values.len()] = Some(rate);
                state_word(&rate)
            }
            Node::Low { state, bits } => mask_low(&v(state), bits as usize),
            Node::Wide { state, k } => {
                let rate = rates[state as usize].expect("a step's hash");
                element_word(&hash::challenge(&rate, k as usize))
            }
            Node::Bits { of, shift, width } => mask_low(&shr(&v(of), shift as usize), width as usize),
            Node::Shr { of, shift } => shr(&v(of), shift as usize),
        };
        values.push(value);
    }
    let failed = (program.checks.iter().enumerate())
        .filter(|(_, c)| {
            let zero = values[c.node as usize] == [0u8; 32];
            match c.kind {
                CheckKind::Zero => !zero,
                CheckKind::Nonzero => zero,
            }
        })
        .map(|(k, _)| k)
        .collect();
    let word = |w: &Word| match *w {
        Word::Node(id) => values[id as usize],
        Word::Const(b) => b.0,
        Word::Stream(at) => inputs.stream[at as usize..at as usize + 32].try_into().unwrap(),
    };
    let (claims, statement, outputs) = match &program.ending {
        Ending::Statement { given, claims } => {
            let claims: Vec<Vec<u8>> = claims
                .iter()
                .map(|c| {
                    let point: Vec<[u8; 32]> = c.point.iter().map(word).collect();
                    let root = claim::root_bytes(&[word(&c.root[0]), word(&c.root[1])]);
                    claim::encode(field, &root, &word(&c.ood), &point, &word(&c.value))
                })
                .collect();
            let mut hashes: Vec<[u8; H40_BYTES]> = inputs.stream[..H40_BYTES * *given as usize]
                .chunks(H40_BYTES)
                .map(|h| h.try_into().expect("40 bytes"))
                .collect();
            hashes.extend(claims.iter().map(|c| hash::claim_hash(c)));
            let statement = hash::statement_of_hashes(&hashes);
            (claims, Some(statement), Vec::new())
        }
        Ending::Return(ws) => (Vec::new(), None, ws.iter().map(word).collect()),
    };
    Ok(Evaluation {
        values,
        failed,
        claims,
        statement,
        outputs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shifts_and_masks() {
        let mut w = [0u8; 32];
        w[31] = 0xab;
        w[30] = 0xcd;
        assert_eq!(shr(&w, 8)[31], 0xcd);
        assert_eq!(shr(&w, 4)[31], 0xda);
        assert_eq!(mask_low(&w, 4)[31], 0x0b);
        assert_eq!(mask_low(&w, 12)[30], 0x0d);
        let ones = [0xffu8; 32];
        let m = mask_low(&ones, 192);
        assert!(m[..8].iter().all(|&b| b == 0) && m[8..].iter().all(|&b| b == 0xff));
        assert_eq!(mask_low(&ones, 256), ones);
    }
}
