//! Gas by instruction: the code decoded, the sum of each instruction's gas by mnemonic.

/// The mnemonic of an opcode.
pub fn name(op: u8) -> String {
    let fixed = match op {
        0x00 => "STOP",
        0x15 => "ISZERO",
        0x16 => "AND",
        0x17 => "OR",
        0x18 => "XOR",
        0x1b => "SHL",
        0x1c => "SHR",
        0x1f => "FIELD_MUL",
        0x20 => "KECCAK256",
        0x21 => "KECCAKF1600",
        0x34 => "CALLVALUE",
        0x35 => "CALLDATALOAD",
        0x36 => "CALLDATASIZE",
        0x37 => "CALLDATACOPY",
        0x38 => "CODESIZE",
        0x39 => "CODECOPY",
        0x50 => "POP",
        0x51 => "MLOAD",
        0x52 => "MSTORE",
        0x53 => "MSTORE8",
        0x54 => "SLOAD",
        0x55 => "SSTORE",
        0x56 => "JUMP",
        0x57 => "JUMPI",
        0x5b => "JUMPDEST",
        0x5e => "MCOPY",
        0x5f => "PUSH0",
        0xf3 => "RETURN",
        0xfd => "REVERT",
        _ => "",
    };
    if !fixed.is_empty() {
        return fixed.to_string();
    }
    match op {
        0x60..=0x7f => format!("PUSH{}", op - 0x5f),
        0x80..=0x8f => format!("DUP{}", op - 0x7f),
        0x90..=0x9f => format!("SWAP{}", op - 0x8f),
        _ => format!("0x{op:02x}"),
    }
}

/// The sum of each instruction's executions and gas by mnemonic, the costliest first.
pub fn by_opcode(code: &[u8], gas_by_pc: &[u64]) -> Vec<crate::OpcodeGas> {
    let mut out: Vec<crate::OpcodeGas> = Vec::new();
    let mut pc = 0;
    while pc < code.len() {
        let op = code[pc];
        let gas = gas_by_pc.get(pc).copied().unwrap_or(0);
        if gas > 0 {
            let n = name(op);
            match out.iter_mut().find(|o| o.opcode == n) {
                Some(o) => {
                    o.count += 1;
                    o.gas += gas;
                }
                None => out.push(crate::OpcodeGas {
                    opcode: n,
                    count: 1,
                    gas,
                }),
            }
        }
        pc += 1 + if (0x60..=0x7f).contains(&op) {
            (op - 0x5f) as usize
        } else {
            0
        };
    }
    out.sort_by_key(|o| std::cmp::Reverse(o.gas));
    out
}
