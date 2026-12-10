//! The program computed in Rust: the reference the generated contract is checked against, word for word.

use lpevm_field::FieldId;

use crate::claim;
use crate::program::*;

/// What a program is run on: the public input, the stream, and the frame payloads it reads as public data (their
/// 32-byte words, in [`Program::frame_reads`] order).
pub struct Inputs<'a> {
    pub public: [u8; 32],
    pub stream: &'a [u8],
    pub frame_words: &'a [[u8; 32]],
}

/// A run of a program.
#[derive(Clone, Debug)]
pub struct Evaluation {
    /// Every node's value.
    pub values: Vec<[u8; 32]>,
    /// The checks that do not hold, by their index in [`Program::checks`].
    pub failed: Vec<usize>,
    /// The claims it checks declared, encoded, in order (a claims program).
    pub claims: Vec<Vec<u8>>,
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

/// The seed: `Keccak-256(name ‖ iv ‖ public ‖ frame words)`.
pub fn seed(program: &Program, public: &[u8; 32], frame_words: &[[u8; 32]]) -> [u8; 32] {
    let mut pre = program.transcript.name.0.clone();
    pre.extend_from_slice(&program.transcript.iv.0);
    pre.extend_from_slice(public);
    frame_words.iter().for_each(|w| pre.extend_from_slice(w));
    crate::keccak256(&pre)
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
    if inputs.frame_words.len() != program.frame_reads.len() {
        return Err(Mismatch(format!(
            "{} frame words, not {}",
            inputs.frame_words.len(),
            program.frame_reads.len()
        )));
    }
    let field: FieldId = program.field;
    let mut values: Vec<[u8; 32]> = Vec::with_capacity(program.nodes.len());
    for node in &program.nodes {
        let v = |id: u32| values[id as usize];
        let value = match *node {
            Node::Const(w) => w.0,
            Node::Public(k) => {
                let k = k as usize;
                u64_word(u64::from_be_bytes(inputs.public[8 * k..8 * k + 8].try_into().unwrap()))
            }
            Node::Frame(j, l) => {
                let (w, l) = (&inputs.frame_words[j as usize], l as usize);
                u64_word(u64::from_be_bytes(w[8 * l..8 * l + 8].try_into().unwrap()))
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
            Node::Seed => seed(program, &inputs.public, inputs.frame_words),
            Node::Absorb { state, from, to } => {
                let mut pre = v(state).to_vec();
                pre.extend_from_slice(&inputs.stream[from as usize..to as usize]);
                crate::keccak256(&pre)
            }
            Node::Low { state, bits } => mask_low(&v(state), bits as usize),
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
    let (claims, outputs) = match &program.ending {
        Ending::Claims(cs) => {
            let claims = cs
                .iter()
                .map(|c| {
                    let point: Vec<[u8; 32]> = c.point.iter().map(word).collect();
                    claim::encode(field, &word(&c.root), &word(&c.ood), &point, &word(&c.value))
                })
                .collect();
            (claims, Vec::new())
        }
        Ending::Return(ws) => (Vec::new(), ws.iter().map(word).collect()),
    };
    Ok(Evaluation {
        values,
        failed,
        claims,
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
