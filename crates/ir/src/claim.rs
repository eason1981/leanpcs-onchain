//! A PCS claim on the wire, as the leanPCS EIP draft encodes it: `version ‖ n ‖ root ‖ point ‖ value`, the root 40
//! bytes, each element its field's bytes (`66 + 24 n` bytes over the 192-bit field).

use lpevm_field::FieldId;

/// The PCS version a claim's first byte names (the draft's version 1).
pub const VERSION: u8 = 1;

/// The bytes of a claim's root.
pub const ROOT_BYTES: usize = 40;

/// The draft's `MAX_PCS_VARIABLES`: a claim has 1 to this many coordinates.
pub const MAX_PCS_VARIABLES: usize = 32;

/// The bytes of a claim on `n` variables.
pub fn claim_len(field: FieldId, n: usize) -> usize {
    2 + ROOT_BYTES + field.bytes() * (n + 1)
}

/// A root's 40 bytes from its two words: the first word's 32 bytes, then the second word's top 8.
pub fn root_bytes(words: &[[u8; 32]; 2]) -> [u8; ROOT_BYTES] {
    let mut root = [0u8; ROOT_BYTES];
    root[..32].copy_from_slice(&words[0]);
    root[32..].copy_from_slice(&words[1][..8]);
    root
}

/// The claim's bytes, from its words (elements with their top bytes zero).
pub fn encode(field: FieldId, root: &[u8; ROOT_BYTES], point: &[[u8; 32]], value: &[u8; 32]) -> Vec<u8> {
    assert!((1..=MAX_PCS_VARIABLES).contains(&point.len()), "a claim's coordinates");
    let mut out = vec![VERSION, point.len() as u8];
    out.extend_from_slice(root);
    for w in point.iter().chain([value]) {
        out.extend(field.element_bytes(w));
    }
    debug_assert_eq!(out.len(), claim_len(field, point.len()));
    out
}

/// A claim's words, decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decoded {
    pub root: [u8; ROOT_BYTES],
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
        point: elements[..n].to_vec(),
        value: elements[n],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let field = FieldId::Gf2_192;
        let [a, b, c] = [0x5a, 0x5b, 0x5c].map(|byte| {
            let mut e = [0u8; 32];
            e[8..].fill(byte);
            e
        });
        let root: [u8; 40] = std::array::from_fn(|i| i as u8);
        let bytes = encode(field, &root, &[a, b], &c);
        assert_eq!(bytes.len(), 66 + 24 * 2);
        let d = decode(field, &bytes).unwrap();
        assert_eq!((d.root, d.point, d.value), (root, vec![a, b], c));
        assert!(decode(field, &bytes[..bytes.len() - 1]).is_none());
        let mut words = [[0u8; 32]; 2];
        words[0].copy_from_slice(&root[..32]);
        words[1][..8].copy_from_slice(&root[32..]);
        words[1][8..].fill(0xee);
        assert_eq!(root_bytes(&words), root);
    }

    /// The EIP draft's test cases: claims on one variable, the point 0 or 1, the value 0; then all-zero claims on 7, 24
    /// and 32 variables.
    #[test]
    fn the_drafts_vectors() {
        use crate::hash::{claim_hash, pcs_statement};
        let root = "cfb91657fdb6811fc595cea5c2faf48aa6afa670677db0e7b54387a138d65625a90be13cba746d91";
        let root: [u8; 40] = crate::hex::decode(root).unwrap().try_into().unwrap();
        let claims = [0u8, 1].map(|i| {
            let mut point = [0u8; 32];
            point[31] = i;
            encode(FieldId::Gf2_192, &root, &[point], &[0; 32])
        });
        assert_eq!(
            claims.each_ref().map(|c| crate::hex::encode(&claim_hash(c))),
            [
                "216e28a72fb4119c7f78f67d1dbfb9a99876cdd6d23eb0c23ed8823d1ad95aab3179d4f4bc221282",
                "cdd49cacd9ac7d4d5c3cc55b7b597f313e79670489eeb71f043c2f60f11d71b01f110f4e5b15866d",
            ]
        );
        assert_eq!(
            crate::hex::encode(&pcs_statement(&claims)),
            "fbeb5dd013e4b4b471722c8991a01f47d446eee089206b2bc3217e5ad15cd5321885a84edcd6f45b"
        );
        let [c0, c1] = &claims;
        assert_eq!(
            crate::hex::encode(&pcs_statement(&[c1, c0])),
            "784421a5fab121871622ba3a2b477f8bf63fddf923239fe952ec6488f3f27301450ee10f7c67c65c"
        );
        for (n, hash) in [
            (
                7,
                "e010b498406741f08848556a0ad92911efa9b045cbcb9c4d1aa53e86607e9e39c87de616f127206a",
            ),
            (
                24,
                "4e0630e5aae8b71b748eaf8b557917dc953cee838abb9d75007f57a9eefc6a059c043fe2979d6a7e",
            ),
            (
                32,
                "3aefa646ecc35969276cf80e93659fdfe8000b2a048956f1fc6514d74e1cd7d7efec294be0081e0f",
            ),
        ] {
            let claim = encode(FieldId::Gf2_192, &[0; ROOT_BYTES], &vec![[0; 32]; n], &[0; 32]);
            assert_eq!(crate::hex::encode(&claim_hash(&claim)), hash, "{n} variables");
        }
    }
}
