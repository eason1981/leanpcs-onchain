//! Opcodes, and pushes of numbers.

pub const FIELD_MUL: u8 = 0x1f;
pub const ISZERO: u8 = 0x15;
pub const AND: u8 = 0x16;
pub const OR: u8 = 0x17;
pub const XOR: u8 = 0x18;
pub const SHL: u8 = 0x1b;
pub const SHR: u8 = 0x1c;
pub const KECCAK256: u8 = 0x20;
/// EIP-8563's `KECCAKF1600` (a draft; unassigned on mainnet): Keccak-f\[1600\] in place on the 200 bytes of memory at
/// the offset it pops, its lanes little-endian.
pub const KECCAKF1600: u8 = 0x21;
pub const CALLVALUE: u8 = 0x34;
pub const CALLDATALOAD: u8 = 0x35;
pub const CALLDATASIZE: u8 = 0x36;
pub const CALLDATACOPY: u8 = 0x37;
pub const CODECOPY: u8 = 0x39;
pub const POP: u8 = 0x50;
pub const MLOAD: u8 = 0x51;
pub const MSTORE: u8 = 0x52;
pub const MSTORE8: u8 = 0x53;
pub const JUMP: u8 = 0x56;
pub const JUMPI: u8 = 0x57;
pub const JUMPDEST: u8 = 0x5b;
pub const MCOPY: u8 = 0x5e;
pub const PUSH0: u8 = 0x5f;
pub const PUSH1: u8 = 0x60;
pub const PUSH32: u8 = 0x7f;
pub const DUP1: u8 = 0x80;
pub const SWAP1: u8 = 0x90;
pub const RETURN: u8 = 0xf3;
pub const REVERT: u8 = 0xfd;

/// `PUSH` of a big-endian number in as few bytes as it takes (`PUSH0` for zero).
pub fn push(bytes: &[u8]) -> Vec<u8> {
    let trimmed = &bytes[bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len())..];
    assert!(trimmed.len() <= 32, "a word");
    if trimmed.is_empty() {
        return vec![PUSH0];
    }
    let mut code = vec![PUSH0 + trimmed.len() as u8];
    code.extend_from_slice(trimmed);
    code
}

pub fn push_usize(v: usize) -> Vec<u8> {
    push(&v.to_be_bytes())
}

/// `PUSH` of `v` in exactly `width` bytes (a jump target laid out before its value is known).
pub fn push_fixed(v: usize, width: usize) -> Vec<u8> {
    assert!((1..=4).contains(&width) && v < 1 << (8 * width), "{v} in {width} bytes");
    let mut code = vec![PUSH0 + width as u8];
    code.extend_from_slice(&v.to_be_bytes()[8 - width..]);
    code
}

/// The word whose low `bits` bits are set.
pub fn low_mask(bits: usize) -> [u8; 32] {
    let mut w = [0u8; 32];
    for (i, byte) in w.iter_mut().enumerate() {
        let low = 8 * (31 - i);
        if low + 8 <= bits {
            *byte = 0xff;
        } else if low < bits {
            *byte = ((1u16 << (bits - low)) - 1) as u8;
        }
    }
    w
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pushes() {
        assert_eq!(push_usize(0), [PUSH0]);
        assert_eq!(push_usize(0x80), [0x60, 0x80]);
        assert_eq!(push_usize(0x1234), [0x61, 0x12, 0x34]);
        assert_eq!(push_fixed(3, 2), [0x61, 0, 3]);
        assert_eq!(low_mask(12)[30..], [0x0f, 0xff]);
        assert_eq!(low_mask(256), [0xff; 32]);
    }
}
