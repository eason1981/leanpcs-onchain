//! A PCS claim on the wire, in the encoding of leanPCS's prototype (`evm_link`): `version ‖ n ‖ root ‖ ood ‖ point ‖
//! value`, the root 32 bytes, each element its field's bytes (`82 + 24 n` bytes over the 192-bit field). The EIP draft
//! at the pinned commit differs: two out-of-domain answers and 16-byte elements.

use lpevm_field::FieldId;

/// The PCS version a claim's first byte names (the draft's version 1).
pub const VERSION: u8 = 1;

/// The bytes of a claim on `n` variables.
pub fn claim_len(field: FieldId, n: usize) -> usize {
    2 + 32 + field.bytes() * (n + 2)
}

/// The claim's bytes, from its words (elements with their top bytes zero).
pub fn encode(field: FieldId, root: &[u8; 32], ood: &[u8; 32], point: &[[u8; 32]], value: &[u8; 32]) -> Vec<u8> {
    assert!((1..=255).contains(&point.len()), "a claim's coordinates");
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
    pub root: [u8; 32],
    pub ood: [u8; 32],
    pub point: Vec<[u8; 32]>,
    pub value: [u8; 32],
}

/// A claim's words from its bytes, if they are a well-formed claim.
pub fn decode(field: FieldId, bytes: &[u8]) -> Option<Decoded> {
    let (&version, &n) = (bytes.first()?, bytes.get(1)?);
    let n = n as usize;
    if version != VERSION || n == 0 || bytes.len() != claim_len(field, n) {
        return None;
    }
    let root: [u8; 32] = bytes[2..34].try_into().ok()?;
    let elements: Vec<[u8; 32]> = bytes[34..].chunks(field.bytes()).map(|c| field.word_of(c)).collect();
    Some(Decoded {
        root,
        ood: elements[0],
        point: elements[1..=n].to_vec(),
        value: elements[n + 1],
    })
}
