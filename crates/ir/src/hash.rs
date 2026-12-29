//! The hashes a program computes: the transcript's chain and the statement's `h40`, both SHAKE256's sponge
//! (Keccak-f\[1600\] at a rate of 136 bytes), as the leanPCS EIP draft and leanPCS's PIOPs define them.
//!
//! - **The chain** ([`chain_rate`]): the sponge with the domain byte [`CHAIN_DOMAIN`] (`0x02`) in place of SHAKE256's
//!   `0x1F`, read as its whole rate after the last permutation. A seed is the first [`STATE_BYTES`] of the chain hash
//!   of its parts; a step hashes the 40-byte state and the bytes sent since, its next state the rate's first 40 bytes
//!   and challenge `k` the rate's bytes `16 + 24 k .. 40 + 24 k` (challenge 0 the state's last 24 bytes).
//! - **`h40(tag, x)`** ([`h40`]): the first 40 bytes of SHAKE256 of the tag padded with zeros to 32 bytes, then `x`;
//!   a claim's hash and a statement ([`claim_hash`], [`statement_of_hashes`]).

/// The sponge's rate, in bytes (SHAKE256's).
pub const RATE: usize = 136;

/// The chain's domain byte (SHAKE256's is `0x1F`).
pub const CHAIN_DOMAIN: u8 = 0x02;

/// SHAKE256's domain byte.
pub const SHAKE_DOMAIN: u8 = 0x1f;

/// The chain's state: the first 40 bytes of a chain hash.
pub const STATE_BYTES: usize = 40;

/// The most challenges one chain step gives: five of 24 bytes in the rate's bytes `16 .. 136`.
pub const WIDE_MAX: usize = 5;

/// The bytes of `h40`: a claim's hash, a statement.
pub const H40_BYTES: usize = 40;

/// The leanPCS EIP draft's `MAX_PCS_CLAIMS_PER_STATEMENT`.
pub const MAX_PCS_CLAIMS_PER_STATEMENT: usize = 64;

/// The tag of a claim's hash.
pub const CLAIM_TAG: &[u8] = b"leanPCS-claim";

/// The tag of a statement.
pub const STATEMENT_TAG: &[u8] = b"leanPCS-statement";

/// The sponge of `parts` concatenated with the padding byte `domain` (then `0x80` in the block's last byte): its whole
/// rate after the last permutation.
pub fn sponge(parts: &[&[u8]], domain: u8) -> [u8; RATE] {
    let mut state = [0u64; 25];
    let mut block = [0u8; RATE];
    let mut pos = 0;
    let absorb = |state: &mut [u64; 25], block: &[u8; RATE]| {
        for (lane, bytes) in state.iter_mut().zip(block.as_chunks::<8>().0) {
            *lane ^= u64::from_le_bytes(*bytes);
        }
        keccak::f1600(state);
    };
    for &byte in parts.iter().flat_map(|part| part.iter()) {
        block[pos] = byte;
        pos += 1;
        if pos == RATE {
            absorb(&mut state, &block);
            pos = 0;
        }
    }
    block[pos..].fill(0);
    block[pos] ^= domain;
    block[RATE - 1] ^= 0x80;
    absorb(&mut state, &block);
    let mut out = [0u8; RATE];
    for (bytes, lane) in out.as_chunks_mut::<8>().0.iter_mut().zip(state) {
        *bytes = lane.to_le_bytes();
    }
    out
}

/// The chain's hash of `parts` concatenated: its whole rate.
pub fn chain_rate(parts: &[&[u8]]) -> [u8; RATE] {
    sponge(parts, CHAIN_DOMAIN)
}

/// The state a chain hash leaves: its rate's first 40 bytes.
pub fn state_of(rate: &[u8; RATE]) -> [u8; STATE_BYTES] {
    rate[..STATE_BYTES].try_into().expect("40 bytes")
}

/// The chain's seed of `parts` concatenated.
pub fn chain_seed(parts: &[&[u8]]) -> [u8; STATE_BYTES] {
    state_of(&chain_rate(parts))
}

/// Challenge `k < WIDE_MAX` of a chain hash's rate: its bytes `16 + 24 k .. 40 + 24 k`.
pub fn challenge(rate: &[u8; RATE], k: usize) -> [u8; 24] {
    assert!(k < WIDE_MAX, "five challenges a step");
    rate[16 + 24 * k..40 + 24 * k].try_into().expect("24 bytes")
}

/// A tag of at most 32 bytes, then zeros to 32 bytes.
pub fn tag32(tag: &[u8]) -> [u8; 32] {
    assert!(tag.len() <= 32, "a tag of at most 32 bytes");
    let mut out = [0u8; 32];
    out[..tag.len()].copy_from_slice(tag);
    out
}

/// `h40(tag, x)`: the first 40 bytes of SHAKE256 of `tag32(tag) ‖ x`.
pub fn h40(tag: &[u8], x: &[u8]) -> [u8; H40_BYTES] {
    sponge(&[&tag32(tag), x], SHAKE_DOMAIN)[..H40_BYTES]
        .try_into()
        .expect("40 bytes")
}

/// A claim's hash: `h40("leanPCS-claim", claim)`.
pub fn claim_hash(claim: &[u8]) -> [u8; H40_BYTES] {
    h40(CLAIM_TAG, claim)
}

/// The statement of claims' hashes, in order: `h40("leanPCS-statement", hash_1 ‖ … ‖ hash_k ‖ k)`, `k` one byte.
/// Panics unless `1 <= k <= MAX_PCS_CLAIMS_PER_STATEMENT`.
pub fn statement_of_hashes(hashes: &[[u8; H40_BYTES]]) -> [u8; H40_BYTES] {
    assert!(
        (1..=MAX_PCS_CLAIMS_PER_STATEMENT).contains(&hashes.len()),
        "a statement of 1 to {MAX_PCS_CLAIMS_PER_STATEMENT} claims, not {}",
        hashes.len()
    );
    h40(STATEMENT_TAG, &[hashes.concat(), vec![hashes.len() as u8]].concat())
}

/// The leanPCS EIP draft's `pcs_statement(claims)`: the statement of each claim's hash, in order, duplicates kept.
pub fn pcs_statement<C: AsRef<[u8]>>(claims: &[C]) -> [u8; H40_BYTES] {
    let hashes: Vec<[u8; H40_BYTES]> = claims.iter().map(|c| claim_hash(c.as_ref())).collect();
    statement_of_hashes(&hashes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::digest::{ExtendableOutput, Update, XofReader};

    /// With SHAKE256's domain byte the sponge is SHAKE256, at every padding case; with the chain's it differs.
    #[test]
    fn the_sponge_is_shake256() {
        for len in [0usize, 1, 39, 40, 95, 96, 134, 135, 136, 137, 271, 272, 273, 1000] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let mut shake = sha3::Shake256::default();
            shake.update(&data);
            let mut want = [0u8; RATE];
            shake.finalize_xof().read(&mut want);
            let (head, tail) = data.split_at(len / 3);
            assert_eq!(sponge(&[head, tail], SHAKE_DOMAIN), want, "{len} bytes");
            assert_ne!(chain_rate(&[&data]), want, "{len} bytes: not SHAKE256");
        }
    }

    #[test]
    fn challenge_zero_is_the_states_tail() {
        let rate = chain_rate(&[b"chain test", &[7; 40]]);
        assert_eq!(challenge(&rate, 0)[..], state_of(&rate)[16..]);
    }
}
