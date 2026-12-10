//! The binary fields a verifier is compiled for.
//!
//! A field element lives in an EVM word as a big-endian number in the word's low [`FieldId::bytes`] bytes, the top
//! bytes zero. Addition is `XOR` of words; the product is the `FIELD_MUL` instruction, which multiplies the low bytes
//! of its two operands and leaves the top bytes of the result zero ([`FieldId::mul_words`]).
//!
//! Only [`FieldId::Gf2_192`] exists today: the field leanPCS's pinned prototype commits over. The code generator and
//! the test machine take the field as a parameter. The EIP draft's 128-bit field is more than a new variant: the draft
//! at the pinned commit also commits with two out-of-domain answers and 16-byte elements, so the IR's claim and its
//! encoding change with it.

use serde::{Deserialize, Serialize};

mod gf2_192;

pub use gf2_192::E192;

/// An EVM word.
pub type Word = [u8; 32];

/// A field the toolbox compiles for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FieldId {
    /// `GF(2^192) = K[y]/(y^3 + y + 1)`, `K = GF(2)[x]/(x^64 + x^4 + x^3 + x + 1)`; an element `c0 + c1 y + c2 y^2` is
    /// the word whose bytes `8..16` are `c2`, `16..24` `c1`, `24..32` `c0`, each big-endian.
    #[serde(rename = "gf2_192")]
    Gf2_192,
}

impl FieldId {
    /// Bytes of an element: the low bytes of its word, and its size in a PCS claim's encoding.
    pub const fn bytes(self) -> usize {
        match self {
            FieldId::Gf2_192 => 24,
        }
    }

    pub const fn bits(self) -> usize {
        8 * self.bytes()
    }

    /// A human-readable description, for reports.
    pub const fn label(self) -> &'static str {
        match self {
            FieldId::Gf2_192 => "GF(2^192) = GF(2^64)[y]/(y^3+y+1), GF(2^64) = GF(2)[x]/(x^64+x^4+x^3+x+1)",
        }
    }

    /// `FIELD_MUL`: the product of the low [`FieldId::bytes`] bytes of `a` and `b`, the result's top bytes zero.
    pub fn mul_words(self, a: &Word, b: &Word) -> Word {
        match self {
            FieldId::Gf2_192 => (E192::from_word(a) * E192::from_word(b)).to_word(),
        }
    }

    /// The word of the field's one.
    pub fn one(self) -> Word {
        let mut w = [0u8; 32];
        w[31] = 1;
        w
    }

    /// Whether `w` is an element: its top bytes zero.
    pub fn is_element(self, w: &Word) -> bool {
        w[..32 - self.bytes()].iter().all(|&b| b == 0)
    }

    /// The element's bytes as a PCS claim encodes them: the word's low [`FieldId::bytes`] bytes.
    pub fn element_bytes(self, w: &Word) -> Vec<u8> {
        w[32 - self.bytes()..].to_vec()
    }

    /// The word of an element from its encoded bytes.
    pub fn word_of(self, bytes: &[u8]) -> Word {
        assert_eq!(bytes.len(), self.bytes(), "an element's bytes");
        let mut w = [0u8; 32];
        w[32 - bytes.len()..].copy_from_slice(bytes);
        w
    }
}

/// A binary field's element, for code that computes with it natively (provers of test vectors, references).
pub trait BinaryField:
    Copy + Eq + std::fmt::Debug + std::ops::Add<Output = Self> + std::ops::Mul<Output = Self>
{
    const ID: FieldId;
    const ZERO: Self;
    const ONE: Self;
    fn from_word(w: &Word) -> Self;
    fn to_word(self) -> Word;
}
