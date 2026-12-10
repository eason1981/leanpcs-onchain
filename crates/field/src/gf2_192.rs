//! `GF(2^192)` as a cubic extension of `GF(2^64)`, computed in software: carry-less products of 64-bit limbs, the
//! `y`-fold (`y^3 = y + 1`, `y^4 = y^2 + y`), then the reduction modulo `x^64 + x^4 + x^3 + x + 1`. It is the field of
//! leanPCS's pinned prototype; the test against its implementation is below.

use std::ops::{Add, Mul};

use crate::{BinaryField, FieldId, Word};

/// `c0 + c1 y + c2 y^2`, bit `i` of a limb its coefficient of `x^i`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct E192 {
    pub c0: u64,
    pub c1: u64,
    pub c2: u64,
}

/// The carry-less product of two 64-bit polynomials.
fn clmul(a: u64, b: u64) -> u128 {
    let mut acc = 0u128;
    let a = a as u128;
    let mut b = b;
    let mut shift = 0;
    while b != 0 {
        if b & 1 == 1 {
            acc ^= a << shift;
        }
        b >>= 1;
        shift += 1;
    }
    acc
}

/// A 128-bit polynomial modulo `x^64 + x^4 + x^3 + x + 1`: `hi x^64 = hi (x^4 + x^3 + x + 1)`, a 68-bit value whose
/// spill past bit 63 folds once more, exactly.
fn reduce(p: u128) -> u64 {
    let (lo, hi) = (p as u64, (p >> 64) as u64);
    let fold = |h: u128| h ^ (h << 1) ^ (h << 3) ^ (h << 4);
    let t = fold(hi as u128);
    let spill = fold(t >> 64);
    lo ^ (t as u64) ^ (spill as u64)
}

impl E192 {
    pub const fn new(c0: u64, c1: u64, c2: u64) -> Self {
        Self { c0, c1, c2 }
    }
}

impl Add for E192 {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self::new(self.c0 ^ rhs.c0, self.c1 ^ rhs.c1, self.c2 ^ rhs.c2)
    }
}

impl Mul for E192 {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        let (a, b) = ([self.c0, self.c1, self.c2], [rhs.c0, rhs.c1, rhs.c2]);
        let mut d = [0u128; 5];
        for i in 0..3 {
            for j in 0..3 {
                d[i + j] ^= clmul(a[i], b[j]);
            }
        }
        // y^3 = y + 1, y^4 = y^2 + y.
        let c0 = d[0] ^ d[3];
        let c1 = d[1] ^ d[3] ^ d[4];
        let c2 = d[2] ^ d[4];
        Self::new(reduce(c0), reduce(c1), reduce(c2))
    }
}

impl BinaryField for E192 {
    const ID: FieldId = FieldId::Gf2_192;
    const ZERO: Self = Self::new(0, 0, 0);
    const ONE: Self = Self::new(1, 0, 0);

    /// The low 24 bytes of the word; the top 8 are ignored, as `FIELD_MUL` ignores them.
    fn from_word(w: &Word) -> Self {
        let limb = |at: usize| u64::from_be_bytes(w[at..at + 8].try_into().expect("8 bytes"));
        Self::new(limb(24), limb(16), limb(8))
    }

    fn to_word(self) -> Word {
        let mut w = [0u8; 32];
        w[8..16].copy_from_slice(&self.c2.to_be_bytes());
        w[16..24].copy_from_slice(&self.c1.to_be_bytes());
        w[24..32].copy_from_slice(&self.c0.to_be_bytes());
        w
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use primitives::field::F192;

    fn xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    /// The product is leanPCS's `F192` product, on random elements and on the edges (zero, one, all ones).
    #[test]
    fn product_matches_leanpcs() {
        let mut s = 0x9E37_79B9_7F4A_7C15u64;
        let mut cases: Vec<([u64; 3], [u64; 3])> = (0..4000)
            .map(|_| {
                let a = [xorshift(&mut s), xorshift(&mut s), xorshift(&mut s)];
                let b = [xorshift(&mut s), xorshift(&mut s), xorshift(&mut s)];
                (a, b)
            })
            .collect();
        let edges = [[0, 0, 0], [1, 0, 0], [u64::MAX; 3], [0, 0, 1 << 63]];
        for a in edges {
            for b in edges {
                cases.push((a, b));
            }
        }
        for (a, b) in cases {
            let ours = E192::new(a[0], a[1], a[2]) * E192::new(b[0], b[1], b[2]);
            let theirs = F192::new(a[0], a[1], a[2]) * F192::new(b[0], b[1], b[2]);
            assert_eq!([ours.c0, ours.c1, ours.c2], [theirs.c0, theirs.c1, theirs.c2]);
        }
    }

    #[test]
    fn word_round_trip_and_top_bytes_ignored() {
        let x = E192::new(1, 2, 3);
        let mut w = x.to_word();
        assert!(FieldId::Gf2_192.is_element(&w));
        assert_eq!(E192::from_word(&w), x);
        w[0] = 0xff;
        assert_eq!(E192::from_word(&w), x);
        assert_eq!(FieldId::Gf2_192.mul_words(&w, &FieldId::Gf2_192.one()), x.to_word());
    }
}
