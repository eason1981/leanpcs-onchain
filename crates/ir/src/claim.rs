//! A PCS claim on the wire, as the leanPCS EIP draft encodes it: `version ‖ n ‖ root ‖ ood ‖ point ‖ value`, the root
//! 40 bytes, each element its field's bytes (`90 + 24 n` bytes over the 192-bit field).

use lpevm_field::FieldId;

/// The PCS version a claim's first byte names (the draft's version 1).
pub const VERSION: u8 = 1;

/// The bytes of a claim's root.
pub const ROOT_BYTES: usize = 40;

/// The draft's `MAX_PCS_VARIABLES`: a claim has 1 to this many coordinates.
pub const MAX_PCS_VARIABLES: usize = 32;

/// The bytes of a claim on `n` variables.
pub fn claim_len(field: FieldId, n: usize) -> usize {
    2 + ROOT_BYTES + field.bytes() * (n + 2)
}

/// A root's 40 bytes from its two words: the first word's 32 bytes, then the second word's top 8.
pub fn root_bytes(words: &[[u8; 32]; 2]) -> [u8; ROOT_BYTES] {
    let mut root = [0u8; ROOT_BYTES];
    root[..32].copy_from_slice(&words[0]);
    root[32..].copy_from_slice(&words[1][..8]);
    root
}

/// The claim's bytes, from its words (elements with their top bytes zero).
pub fn encode(
    field: FieldId,
    root: &[u8; ROOT_BYTES],
    ood: &[u8; 32],
    point: &[[u8; 32]],
    value: &[u8; 32],
) -> Vec<u8> {
    assert!((1..=MAX_PCS_VARIABLES).contains(&point.len()), "a claim's coordinates");
    let mut out = vec![VERSION, point.len() as u8];
    out.extend_from_slice(root);
    for w in std::iter::once(ood).chain(point).chain([value]) {
        out.extend(field.element_bytes(w));
    }
    debug_assert_eq!(out.len(), claim_len(field, point.len()));
    out
}

/// A claim's words, decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decoded {
    pub root: [u8; ROOT_BYTES],
    pub ood: [u8; 32],
    pub point: Vec<[u8; 32]>,
    pub value: [u8; 32],
}

/// A claim's words from its bytes, if they are a well-formed claim (the draft's version, `1 <= n <=
/// MAX_PCS_VARIABLES`, its length).
pub fn decode(field: FieldId, bytes: &[u8]) -> Option<Decoded> {
    let (&version, &n) = (bytes.first()?, bytes.get(1)?);
    let n = n as usize;
    if version != VERSION || !(1..=MAX_PCS_VARIABLES).contains(&n) || bytes.len() != claim_len(field, n) {
        return None;
    }
    let root: [u8; ROOT_BYTES] = bytes[2..2 + ROOT_BYTES].try_into().ok()?;
    let elements: Vec<[u8; 32]> = bytes[2 + ROOT_BYTES..]
        .chunks(field.bytes())
        .map(|c| field.word_of(c))
        .collect();
    Some(Decoded {
        root,
        ood: elements[0],
        point: elements[1..=n].to_vec(),
        value: elements[n + 1],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let field = FieldId::Gf2_192;
        let mut e = [0u8; 32];
        e[8..].fill(0x5a);
        let root: [u8; 40] = std::array::from_fn(|i| i as u8);
        let bytes = encode(field, &root, &e, &[e, e], &e);
        assert_eq!(bytes.len(), 90 + 24 * 2);
        let d = decode(field, &bytes).unwrap();
        assert_eq!((d.root, d.point.len()), (root, 2));
        assert!(decode(field, &bytes[..bytes.len() - 1]).is_none());
        let mut words = [[0u8; 32]; 2];
        words[0].copy_from_slice(&root[..32]);
        words[1][..8].copy_from_slice(&root[32..]);
        words[1][8..].fill(0xee);
        assert_eq!(root_bytes(&words), root);
    }
}
