// SPDX-License-Identifier: MIT OR Apache-2.0
// Adapted from leanPCS (https://github.com/leanEthereum/leanPCS, commits 38432076 and e1314509,
// crates/evm_link/src/machine.rs; Copyright (c) 2026 leanEthereum, MIT OR Apache-2.0): revm with `FIELD_MUL`,
// `KECCAKF1600`, EIP-8141's proof frames and pure context, the leanPCS EIP draft's `LEANPCS_VERIFIER`, and each
// instruction's gas. Here the field and `FIELD_MUL`'s gas are parameters, and the gas is attributed by
// `step`/`step_end`.
//! The EVM verifier contracts run on in tests: the official revm, unforked, with instructions added through
//! `insert_instruction`:
//!
//! - `FIELD_MUL` (`0x1f`, the leanPCS EIP drafts' `MULFIELD`, unassigned on mainnet): pops two words, pushes the
//!   product of their low bytes in the configured field ([`Config::field`]); its gas is [`Config::field_mul_gas`]. It
//!   runs in EIP-8141's pure context too, unless [`Config::field_mul_in_pure_context`] is off.
//! - EIP-8563's `KECCAKF1600` (`0x21`, a draft; 60 gas and the memory's expansion): pops an offset and applies
//!   Keccak-f\[1600\] in place to the 200 bytes of memory there, its lanes little-endian. Allowed in the pure context.
//! - EIP-8141's `FRAMEPARAM` (`0xb3`, 2 gas): the frame's index on top, the parameter below (`0x00` its target,
//!   `0x01` its execution gas limit, `0x02` its mode, `0x04` the length of its `data`; others halt). A frame's target
//!   is the test's, zero by default, not the sender.
//! - EIP-8141's `FRAMEDATALOAD` (`0xb1`, 3 gas): the offset on top, the frame's index below; the word of the frame's
//!   `data` at the offset, zero past its end. A proof frame's `data` cannot be read: it halts.
//! - EIP-8141's `TXPARAM` (`0xb0`, 2 gas), as far as the tests need: `0x00` the type (6), `0x08` the signature hash
//!   (the first 32 bytes of the fixed [`SIG_HASH_40`]), `0x09` the number of frames, `0x10` the 40-byte signature
//!   hash's last 32 bytes; any other parameter halts.
//! - EIP-8141's `HASCLAIM` (`0xb4`): `verifier`, `offset`, `length` from the top; 1 if a proof frame of the
//!   transaction has `verifier` as its target and memory `offset .. offset + length` as its resolved claim, else 0.
//!   A length outside 66 ..= 130 costs 3 gas and returns 0; otherwise `3 + 3 · ceil(length / 32)` and the memory's
//!   expansion. Every proof frame listed counts as proven: run [`Chain::prove`] to check one.
//!
//! EIP-8141 is read at the commit the leanPCS EIP draft builds on (soispoke/EIPs 3930777c). The operand order of
//! `FRAMEPARAM` and `FRAMEDATALOAD` is the one leanPCS's earlier test machine used. A transaction's frames are the
//! test's: a proof frame (mode [`PROOF_FRAME_MODE`], its `data` a claim `k ‖ m ‖ key ‖ msg` and a proof) is checked by
//! [`Chain::prove`]: a contract verifier runs in EIP-8141's pure context on the resolved claim and the proof, and the
//! leanPCS EIP draft's protocol verifier [`LEANPCS_VERIFIER`] runs the frame's PIOP contract there
//! ([`Chain::leanpcs_verifier`]).
//!
//! Gas: transactions run under Cancun rules (no calldata floor), so the gas revm reports separates into the base cost,
//! the calldata at the standard rate, and the execution ([`Outcome::execution`]); the pricing of frame transactions and
//! of the EIP-7976 floor is applied on top by `lpevm-gas`.

use std::cell::RefCell;

use lpevm_field::FieldId;
use revm::bytecode::Bytecode;
use revm::context::result::{EVMError, ExecutionResult, Output};
use revm::context::{Context, TxEnv};
use revm::database::{CacheDB, EmptyDB};
use revm::handler::{MainBuilder, MainContext};
use revm::inspector::{InspectCommitEvm, Inspector};
use revm::interpreter::interpreter_types::{InterpreterTypes, Jumps, MemoryTr, StackTr};
use revm::interpreter::{Host, InstructionContext, InstructionResult, Interpreter, gas};
use revm::precompile::{PrecompileSpecId, Precompiles};
use revm::primitives::hardfork::SpecId;
use revm::primitives::{Bytes, TxKind};
use revm::state::AccountInfo;

pub use revm::primitives::{Address, U256};

pub const FIELD_MUL: u8 = 0x1f;
pub const KECCAKF1600: u8 = 0x21;
pub const APPROVE: u8 = 0xaa;
pub const TXPARAM: u8 = 0xb0;
pub const FRAMEDATALOAD: u8 = 0xb1;
pub const FRAMEPARAM: u8 = 0xb3;
pub const HASCLAIM: u8 = 0xb4;
const FRAMEPARAM_TARGET: u8 = 0x00;
const FRAMEPARAM_EXECUTION: u8 = 0x01;
const FRAMEPARAM_MODE: u8 = 0x02;
const FRAMEPARAM_LEN: u8 = 0x04;
const TXPARAM_TYPE: u8 = 0x00;
const TXPARAM_SIG_HASH: u8 = 0x08;
const TXPARAM_FRAME_COUNT: u8 = 0x09;
const TXPARAM_SIG_HASH_LAST32: u8 = 0x10;
const FRAMEDATALOAD_GAS: u64 = 3;
const FRAMEPARAM_GAS: u64 = 2;
const TXPARAM_GAS: u64 = 2;
const HASCLAIM_GAS: u64 = 3;
/// EIP-8563's gas of `KECCAKF1600`, before the memory's expansion.
pub const KECCAKF1600_GAS: u64 = 60;
/// The bytes `KECCAKF1600` permutes.
const KECCAK_STATE_BYTES: usize = 200;
/// EIP-8141's frame transaction type.
pub const FRAME_TX_TYPE: u8 = 0x06;
/// EIP-8141's mode of a proof frame.
pub const PROOF_FRAME_MODE: u8 = 3;
/// The 40-byte signature hash every transaction of this machine has: a fixed test value, not computed.
pub const SIG_HASH_40: [u8; 40] = [0x5a; 40];
/// EIP-2929's cold account access, which a proof frame always charges for its verifier on entry.
pub const COLD_ACCOUNT_ACCESS: u64 = 2_600;
/// EIP-7825's cap on a transaction's gas.
pub const TX_MAX_GAS_LIMIT: u64 = 16_777_216;
/// EIP-8141's caller of a proof frame.
pub const ENTRY_POINT: Address = Address::with_last_byte(0xaa);
/// Where the leanPCS EIP draft's protocol verifier is (TBD there; leanPCS's test machine's address).
pub const LEANPCS_VERIFIER: Address = Address::with_last_byte(0x12);
/// The bytes of a leanPCS proof's statement, its first.
pub const STATEMENT_BYTES: usize = 40;

/// Where [`call`] installs a contract (leanPCS's test machine's: its PIOP contracts' proofs bind it), who calls, who
/// deploys.
pub const VERIFIER: Address = Address::new([0x11; 20]);
pub const CALLER: Address = Address::with_last_byte(0xca);
pub const DEPLOYER: Address = Address::with_last_byte(0xde);

/// The machine's parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// The field `FIELD_MUL` multiplies in.
    pub field: FieldId,
    /// `FIELD_MUL`'s gas: the leanPCS EIP draft's provisional 10 by default.
    pub field_mul_gas: u64,
    /// Whether `FIELD_MUL` runs in EIP-8141's pure context: on by default, as the `MULFIELD` draft permits it there
    /// (leanPCS commit e1314509); off, it halts there.
    pub field_mul_in_pure_context: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            field: FieldId::Gf2_192,
            field_mul_gas: 10,
            field_mul_in_pure_context: true,
        }
    }
}

/// A frame as EIP-8141's introspection shows it: its mode, its `data`, its resolved target and its execution gas limit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Frame {
    pub mode: u8,
    pub data: Vec<u8>,
    pub target: Address,
    pub execution: u64,
}

/// EIP-8141's `claim_length(data)`: the claim's bytes, if `data` starts with a claim `k ‖ m ‖ key ‖ msg` (`k` and `m`
/// of 32 to 64 bytes, a nonzero key).
pub fn claim_length(data: &[u8]) -> Option<usize> {
    let (&[k, m], _) = data.split_first_chunk::<2>()?;
    let (k, m) = (k as usize, m as usize);
    let end = 2 + k + m;
    let ok =
        (32..=64).contains(&k) && (32..=64).contains(&m) && data.len() >= end && data[2..2 + k].iter().any(|&b| b != 0);
    ok.then_some(end)
}

/// EIP-8141's `resolve_claim(data, sig_hash_40)`: the claim, a `msg` of exactly 32 or 40 zero bytes replaced by the
/// signature hash of that length.
pub fn resolve_claim(data: &[u8]) -> Option<Vec<u8>> {
    let end = claim_length(data)?;
    let (start, m) = (2 + data[0] as usize, data[1] as usize);
    let mut claim = data[..end].to_vec();
    if (m == 32 || m == 40) && data[start..end].iter().all(|&b| b == 0) {
        claim[start..].copy_from_slice(&SIG_HASH_40[..m]);
    }
    Some(claim)
}

/// The leanPCS EIP draft's `proof_start(data)`: the claim's bytes, if `data` is a leanPCS proof frame's (`k` of 32, 52
/// or 60 bytes, `m` of 32 to 64, a nonzero key, and room for the 40-byte statement after the claim).
pub fn proof_start(data: &[u8]) -> Option<usize> {
    let end = claim_length(data)?;
    ([32, 52, 60].contains(&data[0]) && data.len() >= end + STATEMENT_BYTES).then_some(end)
}

impl Frame {
    /// A frame of `mode` with `data`, no target and no gas.
    pub fn new(mode: u8, data: Vec<u8>) -> Self {
        Self {
            mode,
            data,
            ..Self::default()
        }
    }

    /// A proof frame claiming `(verifier, key, msg)`: `data = k ‖ m ‖ key ‖ msg ‖ proof`.
    pub fn proof(verifier: Address, key: &[u8], msg: &[u8], proof: &[u8], execution: u64) -> Self {
        let lengths = [
            u8::try_from(key.len()).expect("a key's length"),
            u8::try_from(msg.len()).expect("a msg's length"),
        ];
        Self {
            mode: PROOF_FRAME_MODE,
            data: [&lengths[..], key, msg, proof].concat(),
            target: verifier,
            execution,
        }
    }

    /// A leanPCS proof frame: [`LEANPCS_VERIFIER`]'s, its proof `statement ‖ transcript`.
    pub fn leanpcs(
        key: &[u8],
        msg: &[u8],
        statement: &[u8; STATEMENT_BYTES],
        transcript: &[u8],
        execution: u64,
    ) -> Self {
        Self::proof(
            LEANPCS_VERIFIER,
            key,
            msg,
            &[&statement[..], transcript].concat(),
            execution,
        )
    }

    /// A proof frame's resolved claim, if its `data` starts with a claim.
    pub fn claim(&self) -> Option<Vec<u8>> {
        if self.mode != PROOF_FRAME_MODE {
            return None;
        }
        resolve_claim(&self.data)
    }
}

#[derive(Default)]
struct Running {
    config: Config,
    frames: Vec<Frame>,
}

fn keccakf1600<W: InterpreterTypes, H: ?Sized>(context: InstructionContext<'_, H, W>) {
    gas!(context.interpreter, KECCAKF1600_GAS);
    let Some([offset]) = context.interpreter.stack.popn() else {
        context.interpreter.halt(InstructionResult::StackUnderflow);
        return;
    };
    // An offset past 2^32 asks for memory no gas pays for.
    let offset = match offset.as_limbs() {
        &[low, 0, 0, 0] if low < 1 << 32 => low as usize,
        _ => {
            context.interpreter.halt(InstructionResult::MemoryOOG);
            return;
        }
    };
    if !context.interpreter.resize_memory(offset, KECCAK_STATE_BYTES) {
        context.interpreter.halt(InstructionResult::MemoryOOG);
        return;
    }
    let mut lanes = [0u64; 25];
    {
        let bytes = context.interpreter.memory.slice_len(offset, KECCAK_STATE_BYTES);
        for (lane, chunk) in lanes.iter_mut().zip(bytes.as_chunks::<8>().0) {
            *lane = u64::from_le_bytes(*chunk);
        }
    }
    keccak::f1600(&mut lanes);
    let bytes: Vec<u8> = lanes.iter().flat_map(|lane| lane.to_le_bytes()).collect();
    context.interpreter.memory.set(offset, &bytes);
}

/// How [`Chain::run`] runs a transaction: its frames, its gas limit, and whether in EIP-8141's pure context.
struct Mode {
    frames: Vec<Frame>,
    gas_limit: u64,
    pure: bool,
}

thread_local! {
    static RUNNING: RefCell<Running> = RefCell::default();
}

fn field_mul<W: InterpreterTypes, H: ?Sized>(context: InstructionContext<'_, H, W>) {
    let (field, cost) = RUNNING.with_borrow(|r| (r.config.field, r.config.field_mul_gas));
    gas!(context.interpreter, cost);
    let Some(([a], b)) = context.interpreter.stack.popn_top() else {
        context.interpreter.halt(InstructionResult::StackUnderflow);
        return;
    };
    let product = field.mul_words(&a.to_be_bytes::<32>(), &b.to_be_bytes::<32>());
    *b = U256::from_be_bytes(product);
}

fn frame_param<W: InterpreterTypes, H: ?Sized>(context: InstructionContext<'_, H, W>) {
    gas!(context.interpreter, FRAMEPARAM_GAS);
    let Some(([index], param)) = context.interpreter.stack.popn_top() else {
        context.interpreter.halt(InstructionResult::StackUnderflow);
        return;
    };
    let value = RUNNING.with_borrow(|r| {
        let frame = r.frames.get(usize::try_from(index).ok()?)?;
        match u8::try_from(*param).ok()? {
            FRAMEPARAM_TARGET => Some(U256::from_be_slice(frame.target.as_slice())),
            FRAMEPARAM_EXECUTION => Some(U256::from(frame.execution)),
            FRAMEPARAM_MODE => Some(U256::from(frame.mode)),
            FRAMEPARAM_LEN => Some(U256::from(frame.data.len())),
            _ => None,
        }
    });
    match value {
        Some(v) => *param = v,
        None => context.interpreter.halt(InstructionResult::InvalidFEOpcode),
    }
}

fn frame_data_load<W: InterpreterTypes, H: ?Sized>(context: InstructionContext<'_, H, W>) {
    gas!(context.interpreter, FRAMEDATALOAD_GAS);
    let Some(([offset], index)) = context.interpreter.stack.popn_top() else {
        context.interpreter.halt(InstructionResult::StackUnderflow);
        return;
    };
    let offset = usize::try_from(offset).unwrap_or(usize::MAX);
    let word = RUNNING.with_borrow(|r| {
        let frame = r.frames.get(usize::try_from(*index).ok()?)?;
        if frame.mode == PROOF_FRAME_MODE {
            return None;
        }
        let data = &frame.data;
        let mut word = [0u8; 32];
        if offset < data.len() {
            let n = 32.min(data.len() - offset);
            word[..n].copy_from_slice(&data[offset..offset + n]);
        }
        Some(U256::from_be_bytes(word))
    });
    match word {
        Some(w) => *index = w,
        None => context.interpreter.halt(InstructionResult::InvalidFEOpcode),
    }
}

fn tx_param<W: InterpreterTypes, H: ?Sized>(context: InstructionContext<'_, H, W>) {
    gas!(context.interpreter, TXPARAM_GAS);
    let Some(param) = context.interpreter.stack.top() else {
        context.interpreter.halt(InstructionResult::StackUnderflow);
        return;
    };
    let value = match u8::try_from(*param) {
        Ok(TXPARAM_TYPE) => Some(U256::from(FRAME_TX_TYPE)),
        Ok(TXPARAM_SIG_HASH) => Some(U256::from_be_slice(&SIG_HASH_40[..32])),
        Ok(TXPARAM_FRAME_COUNT) => Some(U256::from(RUNNING.with_borrow(|r| r.frames.len()))),
        Ok(TXPARAM_SIG_HASH_LAST32) => Some(U256::from_be_slice(&SIG_HASH_40[8..])),
        _ => None,
    };
    match value {
        Some(v) => *param = v,
        None => context.interpreter.halt(InstructionResult::InvalidFEOpcode),
    }
}

fn has_claim<W: InterpreterTypes, H: ?Sized>(context: InstructionContext<'_, H, W>) {
    gas!(context.interpreter, HASCLAIM_GAS);
    let Some([verifier, offset, length]) = context.interpreter.stack.popn() else {
        context.interpreter.halt(InstructionResult::StackUnderflow);
        return;
    };
    let len = match usize::try_from(length) {
        Ok(len) if (66..=130).contains(&len) => len,
        _ => {
            let _ = context.interpreter.stack.push(U256::ZERO);
            return;
        }
    };
    gas!(context.interpreter, 3 * len.div_ceil(32) as u64);
    let offset = match offset.as_limbs() {
        &[low, 0, 0, 0] if low < 1 << 32 => low as usize,
        _ => {
            context.interpreter.halt(InstructionResult::MemoryOOG);
            return;
        }
    };
    if !context.interpreter.resize_memory(offset, len) {
        context.interpreter.halt(InstructionResult::MemoryOOG);
        return;
    }
    let want = context.interpreter.memory.slice_len(offset, len).to_vec();
    let held = RUNNING.with_borrow(|r| {
        r.frames
            .iter()
            .any(|f| U256::from_be_slice(f.target.as_slice()) == verifier && f.claim().as_deref() == Some(&want[..]))
    });
    let _ = context.interpreter.stack.push(U256::from(held));
}

/// An instruction the pure context forbids: an exceptional halt.
fn forbidden<W: InterpreterTypes, H: ?Sized>(context: InstructionContext<'_, H, W>) {
    context.interpreter.halt(InstructionResult::InvalidFEOpcode);
}

/// `STATICCALL` in the pure context: only to an active precompile.
fn pure_static_call<W: InterpreterTypes, H: Host + ?Sized>(context: InstructionContext<'_, H, W>) {
    let Some([gas_limit, to]) = context.interpreter.stack.popn() else {
        context.interpreter.halt(InstructionResult::StackUnderflow);
        return;
    };
    let _ = context.interpreter.stack.push(to);
    let _ = context.interpreter.stack.push(gas_limit);
    if !is_precompile(to) {
        context.interpreter.halt(InstructionResult::InvalidFEOpcode);
        return;
    }
    revm::interpreter::instructions::contract::static_call(context);
}

/// Whether `address` is a precompile's in the leanPCS EIP draft's sense (`0x00 ..= 0x11` and P256VERIFY's `0x100`):
/// never a verifier.
fn is_verifier_precompile(address: Address) -> bool {
    let a = address.0;
    a[..18] == [0; 18] && ((a[18] == 0 && a[19] <= 0x11) || a[18..] == [0x01, 0x00])
}

/// Whether `word` is the address of a precompile active under the machine's rules (Cancun).
/// The address is the word's low 20 bytes, as calls truncate it. KZG's point evaluation (`0x0a`) is not built into
/// this machine, so it does not count.
fn is_precompile(word: U256) -> bool {
    let address = Address::from_word(word.into());
    address != Address::with_last_byte(0x0a) && Precompiles::new(PrecompileSpecId::CANCUN).contains(&address)
}

/// The opcodes EIP-8141's pure context halts on, beyond `STATICCALL`'s own rules: those reading the call's context,
/// other accounts, the chain, the block or the transaction; `APPROVE` and the introspection; every call but
/// `STATICCALL`. The state-changing ones, which `STATICCALL` already forbids, halt too.
const PURE_FORBIDDEN: &[std::ops::RangeInclusive<u8>] = &[
    0x30..=0x33, // ADDRESS, BALANCE, ORIGIN, CALLER
    0x3a..=0x3c, // GASPRICE, EXTCODESIZE, EXTCODECOPY
    0x3f..=0x3f, // EXTCODEHASH
    0x40..=0x4b, // BLOCKHASH .. SLOTNUM
    0x54..=0x55, // SLOAD, SSTORE
    0x5c..=0x5d, // TLOAD, TSTORE
    0xa0..=0xa4, // LOG0 .. LOG4
    0xaa..=0xaa, // APPROVE
    0xb0..=0xb4, // TXPARAM .. HASCLAIM
    0xf0..=0xf2, // CREATE, CALL, CALLCODE
    0xf4..=0xf5, // DELEGATECALL, CREATE2
    0xff..=0xff, // SELFDESTRUCT
];

/// Each instruction's gas, by program counter, of the outermost code: the gas left before it less the gas left after.
#[derive(Default)]
struct GasByPc {
    depth: usize,
    last: Option<(usize, u64)>,
    gas: Vec<u64>,
}

impl<CTX, INTR: InterpreterTypes> Inspector<CTX, INTR> for GasByPc {
    fn step(&mut self, interp: &mut Interpreter<INTR>, _context: &mut CTX) {
        if self.depth <= 1 {
            self.last = Some((interp.bytecode.pc(), interp.gas.remaining()));
        }
    }

    fn step_end(&mut self, interp: &mut Interpreter<INTR>, _context: &mut CTX) {
        if let Some((pc, before)) = self.last.take() {
            if self.gas.len() <= pc {
                self.gas.resize(pc + 1, 0);
            }
            self.gas[pc] += before - interp.gas.remaining();
        }
    }

    fn call(
        &mut self,
        _context: &mut CTX,
        _inputs: &mut revm::interpreter::CallInputs,
    ) -> Option<revm::interpreter::CallOutcome> {
        self.depth += 1;
        None
    }

    fn call_end(
        &mut self,
        _context: &mut CTX,
        _inputs: &revm::interpreter::CallInputs,
        _outcome: &mut revm::interpreter::CallOutcome,
    ) {
        self.depth -= 1;
    }
}

/// What a transaction did.
#[derive(Clone, Debug)]
pub struct Outcome {
    /// What it returned (a creation: the deployed code), or `None` if it reverted or halted.
    pub output: Option<Vec<u8>>,
    /// Gas used less the base cost (21,000) and the calldata at the standard rate (16 a nonzero byte, 4 a zero byte).
    /// A creation's includes its 32,000, its init code's 2 a word and its code deposit, 200 a byte.
    pub execution: u64,
    /// Each instruction's gas by program counter, of the code called (empty for a creation).
    pub gas_by_pc: Vec<u64>,
    /// Why it did not succeed, if it did not.
    pub failure: Option<String>,
}

/// What [`LEANPCS_VERIFIER`] did with a proof frame ([`Chain::leanpcs_verifier`]).
#[derive(Clone, Debug)]
pub struct Verification {
    /// Whether the PIOP contract returned exactly the frame's statement.
    pub accepted: bool,
    /// The PIOP contract's run in the pure context, if the frame got that far.
    pub outcome: Option<Outcome>,
}

/// Calldata at the standard rate.
pub fn calldata_gas(data: &[u8]) -> u64 {
    data.iter().map(|&b| if b == 0 { 4 } else { 16 }).sum()
}

/// Accounts kept across transactions.
#[derive(Clone)]
pub struct Chain {
    db: CacheDB<EmptyDB>,
    pub config: Config,
}

impl Chain {
    pub fn new(config: Config) -> Self {
        Self {
            db: CacheDB::default(),
            config,
        }
    }

    /// Put `code` at `address`, as if deployed.
    pub fn install(&mut self, address: Address, code: &[u8]) {
        let account = AccountInfo::default().with_code(Bytecode::new_raw(Bytes::copy_from_slice(code)));
        self.db.insert_account_info(address, account);
    }

    /// The code at `address`.
    pub fn code(&self, address: Address) -> Vec<u8> {
        let account = self.db.cache.accounts.get(&address);
        let code = account.and_then(|a| a.info.code.as_ref());
        code.map_or_else(Vec::new, |c| c.original_byte_slice().to_vec())
    }

    /// Deploy `init_code` from [`DEPLOYER`] (EIP-170's and EIP-3860's limits enforced): the address, unless it failed.
    pub fn deploy(&mut self, init_code: &[u8]) -> (Option<Address>, Outcome) {
        let (outcome, created) = self.run(DEPLOYER, TxKind::Create, init_code, U256::ZERO, &[]);
        (created, outcome)
    }

    /// Call `to` with `calldata` from [`CALLER`], no value, in a transaction of `frames`, leaving the chain as it was.
    pub fn call(&self, to: Address, calldata: &[u8], frames: &[Frame]) -> Outcome {
        self.clone()
            .run(CALLER, TxKind::Call(to), calldata, U256::ZERO, frames)
            .0
    }

    /// The same with `value` wei.
    pub fn call_with_value(&self, to: Address, calldata: &[u8], value: U256, frames: &[Frame]) -> Outcome {
        self.clone().run(CALLER, TxKind::Call(to), calldata, value, frames).0
    }

    /// EIP-8141's pure context: `piop`'s code run on `input`, from [`ENTRY_POINT`], with exactly `gas`; the
    /// instructions reading the call's context, other accounts, the chain, the block, the transaction or storage halt,
    /// and `STATICCALL` reaches precompiles only. [`Outcome::execution`] is the code's gas. The chain is left as it
    /// was.
    pub fn execute_pure(&self, piop: Address, input: &[u8], gas: u64) -> Outcome {
        self.execute_pure_in(piop, input, gas, Vec::new())
    }

    fn execute_pure_in(&self, piop: Address, input: &[u8], gas: u64, frames: Vec<Frame>) -> Outcome {
        let mode = Mode {
            frames,
            gas_limit: 21_000 + calldata_gas(input) + gas,
            pure: true,
        };
        self.clone()
            .run_in(ENTRY_POINT, TxKind::Call(piop), input, U256::ZERO, mode)
            .0
    }

    /// The leanPCS EIP draft's `LEANPCS_VERIFIER` on a leanPCS proof frame's `data` (`claim ‖ statement ‖ transcript`)
    /// with the frame's gas `gas`: [`proof_start`], then the PIOP contract `data[2..22]` (not a precompile nor the
    /// verifier, not empty nor delegated code) charged [`COLD_ACCOUNT_ACCESS`] and run in the pure context on the
    /// resolved claim and the transcript with the rest of the gas; it accepts iff the run succeeds and returns exactly
    /// the 40 bytes of the statement. Whether the statement's claims open is the block's to prove, not this machine's.
    pub fn leanpcs_verifier(&self, data: &[u8], gas: u64) -> Verification {
        self.leanpcs_verifier_in(data, gas, Vec::new())
    }

    fn leanpcs_verifier_in(&self, data: &[u8], gas: u64, frames: Vec<Frame>) -> Verification {
        let rejected = Verification {
            accepted: false,
            outcome: None,
        };
        let (Some(end), Some(claim)) = (proof_start(data), resolve_claim(data)) else {
            return rejected;
        };
        let piop = Address::from_slice(&data[2..22]);
        let code = self.code(piop);
        let delegated = code.starts_with(&[0xef, 0x01, 0x00]);
        if is_verifier_precompile(piop)
            || piop == LEANPCS_VERIFIER
            || gas < COLD_ACCOUNT_ACCESS
            || code.is_empty()
            || delegated
        {
            return rejected;
        }
        let (statement, transcript) = data[end..].split_at(STATEMENT_BYTES);
        let input = [&claim[..], transcript].concat();
        let mut outcome = self.execute_pure_in(piop, &input, gas - COLD_ACCOUNT_ACCESS, frames);
        outcome.execution += COLD_ACCOUNT_ACCESS;
        Verification {
            accepted: outcome.output.as_deref() == Some(statement),
            outcome: Some(outcome),
        }
    }

    /// The execution gas a leanPCS proof frame of `data` needs (its `limits.execution`): [`COLD_ACCOUNT_ACCESS`] and
    /// what its PIOP contract spends given ample gas, if [`Self::leanpcs_verifier`] gets as far as running it.
    pub fn proof_frame_execution(&self, data: &[u8]) -> Option<u64> {
        self.leanpcs_verifier(data, TX_MAX_GAS_LIMIT)
            .outcome
            .map(|o| o.execution)
    }

    /// Check proof frame `index` of `frames` (which must all precede any other frame): a contract verifier is called
    /// in the pure context on the resolved claim and the proof, and the claim holds iff it succeeds; for
    /// [`LEANPCS_VERIFIER`], iff [`Self::leanpcs_verifier`] accepts. A verifier is charged [`COLD_ACCOUNT_ACCESS`]
    /// first, within the frame's execution gas. The chain is left as it was. [`Outcome::execution`] is the gas the
    /// frame used, its access included; the transaction pays the frame's limit.
    pub fn prove(&self, frames: &[Frame], index: usize) -> Outcome {
        let Some(frame) = frames.get(index) else {
            return Outcome {
                output: None,
                execution: 0,
                gas_by_pc: Vec::new(),
                failure: Some("invalid: no such frame".into()),
            };
        };
        let fail = |why: &str| Outcome {
            output: None,
            execution: frame.execution,
            gas_by_pc: Vec::new(),
            failure: Some(why.to_string()),
        };
        if frame.execution > TX_MAX_GAS_LIMIT {
            return fail("invalid: past EIP-7825's transaction gas cap");
        }
        let Some(claim) = frame.claim() else {
            return fail("invalid: not a proof frame with a claim");
        };
        if frames[..index].iter().any(|f| f.mode != PROOF_FRAME_MODE) {
            return fail("invalid: a proof frame after another frame");
        }
        if frame.target == LEANPCS_VERIFIER {
            let v = self.leanpcs_verifier_in(&frame.data, frame.execution, frames.to_vec());
            return match (v.accepted, v.outcome) {
                (true, Some(out)) => out,
                (false, Some(mut out)) => {
                    out.failure
                        .get_or_insert_with(|| "invalid: not the frame's statement".into());
                    out
                }
                (_, None) => fail("invalid: LEANPCS_VERIFIER rejects the frame"),
            };
        }
        let code = self.code(frame.target);
        if is_verifier_precompile(frame.target) || code.starts_with(&[0xef, 0x01, 0x00]) {
            return fail("halt: a precompile or delegated verifier");
        }
        if code.is_empty() {
            return fail("revert: an account without code is not a verifier");
        }
        // The machine sends from the entry point, and a sender with code is refused (EIP-3607).
        if frame.target == ENTRY_POINT {
            return fail("not emulated: a verifier at the entry point");
        }
        let Some(left) = frame.execution.checked_sub(COLD_ACCOUNT_ACCESS) else {
            return fail("halt: out of gas for the verifier's access");
        };
        let input = [&claim[..], &frame.data[claim.len()..]].concat();
        let mut out = self.execute_pure_in(frame.target, &input, left, frames.to_vec());
        out.execution += COLD_ACCOUNT_ACCESS;
        out
    }

    /// Run a transaction of `frames` and keep what it changes. Each starts cold (EIP-2929).
    pub fn run(
        &mut self,
        from: Address,
        to: TxKind,
        data: &[u8],
        value: U256,
        frames: &[Frame],
    ) -> (Outcome, Option<Address>) {
        let mode = Mode {
            frames: frames.to_vec(),
            gas_limit: 100_000_000,
            pure: false,
        };
        self.run_in(from, to, data, value, mode)
    }

    fn run_in(
        &mut self,
        from: Address,
        to: TxKind,
        data: &[u8],
        value: U256,
        mode: Mode,
    ) -> (Outcome, Option<Address>) {
        let nonce = self.db.cache.accounts.get(&from).map_or(0, |a| a.info.nonce);
        let balance = U256::from(10u64.pow(18));
        self.db
            .insert_account_info(from, AccountInfo::from_balance(balance).with_nonce(nonce));
        let tx = TxEnv::builder()
            .caller(from)
            .nonce(nonce)
            .kind(to)
            .value(value)
            .data(Bytes::copy_from_slice(data))
            .gas_limit(mode.gas_limit)
            .build()
            .expect("a transaction");
        RUNNING.set(Running {
            config: self.config,
            frames: mode.frames,
        });
        let mut evm = Context::mainnet()
            .with_db(&mut self.db)
            .modify_cfg_chained(|cfg| cfg.spec = SpecId::CANCUN)
            .modify_block_chained(|block| block.gas_limit = u64::MAX)
            .build_mainnet_with_inspector(GasByPc::default());
        evm.instruction.insert_instruction(FIELD_MUL, field_mul);
        evm.instruction.insert_instruction(KECCAKF1600, keccakf1600);
        evm.instruction.insert_instruction(FRAMEPARAM, frame_param);
        evm.instruction.insert_instruction(FRAMEDATALOAD, frame_data_load);
        evm.instruction.insert_instruction(TXPARAM, tx_param);
        evm.instruction.insert_instruction(HASCLAIM, has_claim);
        if mode.pure {
            for op in PURE_FORBIDDEN.iter().cloned().flatten() {
                evm.instruction.insert_instruction(op, forbidden);
            }
            evm.instruction.insert_instruction(0xfa, pure_static_call);
            if !self.config.field_mul_in_pure_context {
                evm.instruction.insert_instruction(FIELD_MUL, forbidden);
            }
        }
        let result = evm.inspect_tx_commit(tx);
        let inspector = std::mem::take(&mut evm.inspector);
        RUNNING.take();
        let result = match result {
            Ok(result) => result,
            Err(EVMError::Transaction(error)) => panic!("an invalid transaction: {error:?}"),
            // A fatal error in the call, such as KZG's point evaluation, which is not built into this machine.
            Err(error) => {
                let failure = Some(format!("error: {error:?}"));
                let outcome = Outcome {
                    output: None,
                    execution: 0,
                    gas_by_pc: Vec::new(),
                    failure,
                };
                return (outcome, None);
            }
        };
        let execution = result.gas_used() - 21_000 - calldata_gas(data);
        let (output, created, failure) = match result {
            ExecutionResult::Success {
                output: Output::Call(out),
                ..
            } => (Some(out.to_vec()), None, None),
            ExecutionResult::Success {
                output: Output::Create(out, created),
                ..
            } => (Some(out.to_vec()), created, None),
            ExecutionResult::Revert { .. } => (None, None, Some("revert".to_string())),
            ExecutionResult::Halt { reason, .. } => (None, None, Some(format!("halt: {reason:?}"))),
        };
        let gas_by_pc = match to {
            TxKind::Call(_) => inspector.gas,
            TxKind::Create => Vec::new(),
        };
        (
            Outcome {
                output,
                execution,
                gas_by_pc,
                failure,
            },
            created,
        )
    }
}

/// Call `code`, installed at [`VERIFIER`], with `calldata`, in a transaction of `frames`.
pub fn call(config: Config, code: &[u8], calldata: &[u8], frames: &[Frame]) -> Outcome {
    let mut chain = Chain::new(config);
    chain.install(VERIFIER, code);
    chain.call(VERIFIER, calldata, frames)
}

/// Run `code`, installed at [`VERIFIER`], in the pure context on `input` with ample gas.
pub fn call_pure(config: Config, code: &[u8], input: &[u8]) -> Outcome {
    let mut chain = Chain::new(config);
    chain.install(VERIFIER, code);
    chain.execute_pure(VERIFIER, input, TX_MAX_GAS_LIMIT)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `FIELD_MUL` multiplies, at the configured price; the instructions' gas adds up to the execution.
    #[test]
    fn field_mul_and_gas_by_pc() {
        // PUSH1 3 PUSH1 2 FIELD_MUL PUSH0 MSTORE PUSH1 32 PUSH0 RETURN
        let code = [0x60, 3, 0x60, 2, FIELD_MUL, 0x5f, 0x52, 0x60, 32, 0x5f, 0xf3];
        for price in [10, 100] {
            let config = Config {
                field_mul_gas: price,
                ..Config::default()
            };
            let out = call(config, &code, &[], &[]);
            let mut want = [0u8; 32];
            want[31] = 6; // x · (x + 1) = x^2 + x
            assert_eq!(out.output.as_deref(), Some(&want[..]));
            assert_eq!(out.gas_by_pc[4], price);
            assert_eq!(out.gas_by_pc.iter().sum::<u64>(), out.execution);
        }
    }

    fn hex(text: &str) -> Vec<u8> {
        let text: String = text.split_whitespace().collect();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// `KECCAKF1600` at `offset` after `setup`, then memory's first `out` bytes returned; the instruction's gas.
    fn permute(setup: &[u8], offset: u16, out: u8) -> (Option<Vec<u8>>, u64) {
        let at = setup.len() + 3;
        let [hi, lo] = offset.to_be_bytes();
        let code = [setup, &[0x61, hi, lo, KECCAKF1600, 0x60, out, 0x5f, 0xf3]].concat();
        let outcome = call(Config::default(), &code, &[], &[]);
        (outcome.output, outcome.gas_by_pc.get(at).copied().unwrap_or(0))
    }

    /// EIP-8563's vectors: the permutation of zeros and of SHA3-256's padded empty message, little-endian lanes, and
    /// the gas (60 and the memory's expansion); the bytes around the state unchanged; in the pure context too.
    #[test]
    fn keccakf1600_is_eip_8563s() {
        let zeros = hex("e7dde140798f25f18a47c033f9ccd584eea95aa61e2698d54d49806f304715bd
             57d05362054e288bd46f8e7f2da497ffc44746a4a0e5fe90762e19d60cda5b8c
             9c05191bf7a630ad64fc8fd0b75a933035d617233fa95aeb0321710d26e6a6a9
             5f55cfdb167ca58126c84703cd31b8439f56a5111a2ff20161aed9215a63e505
             f270c98cf2febe641166c47b95703661cb0ed04f555a7cb8c832cf1c8ae83e8c
             14263aae22790c94e409c5a224f94118c26504e72635f5163ba1307fe944f675
             49a2ec5c7bfff1ea");
        assert_eq!(permute(&[], 0, 200), (Some(zeros), 81));
        let sha3_empty = hex("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
        // `B[0] = 0x06`, `B[135] = 0x80`: memory of 160 bytes before.
        let setup = [0x60, 6, 0x5f, 0x53, 0x60, 0x80, 0x60, 135, 0x53];
        let (out, gas) = permute(&setup, 0, 200);
        assert_eq!((&out.unwrap()[..32], gas), (&sha3_empty[..], 66));
        assert_eq!(permute(&[], 24, 0).1, 81);
        assert_eq!(permute(&[], 25, 0).1, 84);
        // 0xff at 0 .. 256, the state at 25: the bytes outside 25 .. 225 unchanged.
        let ones: Vec<u8> = (0..256u16)
            .flat_map(|at| {
                let [hi, lo] = at.to_be_bytes();
                [0x60, 0xff, 0x61, hi, lo, 0x53]
            })
            .collect();
        let out = permute(&ones, 25, 0xff).0.unwrap();
        assert!(out[..25].iter().chain(&out[225..]).all(|&b| b == 0xff));
        let mut lanes = [u64::MAX; 25];
        keccak::f1600(&mut lanes);
        let want: Vec<u8> = lanes.iter().flat_map(|l| l.to_le_bytes()).collect();
        assert_eq!(out[25..225], want[..]);
        assert!(
            call(Config::default(), &[KECCAKF1600], &[], &[]).output.is_none(),
            "stack underflow"
        );
        // PUSH0 (2) and 81: exactly enough in the pure context, one short halts.
        let mut chain = Chain::new(Config::default());
        chain.install(VERIFIER, &[0x5f, KECCAKF1600]);
        assert!(chain.execute_pure(VERIFIER, &[], 83).failure.is_none());
        assert!(chain.execute_pure(VERIFIER, &[], 82).failure.is_some());
    }

    #[test]
    fn frames() {
        // PUSH0 (frame 0) PUSH0 (offset 0) FRAMEDATALOAD, then return the word.
        let code = [0x5f, 0x5f, FRAMEDATALOAD, 0x5f, 0x52, 0x60, 32, 0x5f, 0xf3];
        let frame = Frame::new(0, (1..=40).collect());
        let out = call(Config::default(), &code, &[], std::slice::from_ref(&frame));
        assert_eq!(&out.output.unwrap()[..], &frame.data[..32]);
        // A frame the transaction does not have halts.
        let code = [0x5f, 0x60, 5, 0x90, FRAMEDATALOAD, 0x00];
        assert!(call(Config::default(), &code, &[], &[frame]).output.is_none());
    }

    const RET: [u8; 6] = [0x5f, 0x52, 0x60, 32, 0x5f, 0xf3]; // PUSH0 MSTORE PUSH1 32 PUSH0 RETURN

    fn push32(word: &[u8]) -> Vec<u8> {
        [&[0x7f][..], word].concat()
    }

    fn word(out: &Outcome) -> U256 {
        U256::from_be_slice(out.output.as_deref().expect("a word"))
    }

    const KEY: [u8; 32] = [0x11; 32];
    const MSG: [u8; 32] = [0x22; 32];
    const V: Address = Address::with_last_byte(0x77);

    #[test]
    fn claims_resolve_as_eip_8141_says() {
        let frame = Frame::proof(V, &KEY, &MSG, &[1, 2], 0);
        assert_eq!(claim_length(&frame.data), Some(66));
        assert_eq!(frame.claim().unwrap(), frame.data[..66]);
        for (k, m) in [(31, 32), (65, 32), (32, 31), (32, 65)] {
            let mut data = frame.data.clone();
            data[..2].copy_from_slice(&[k, m]);
            assert_eq!(claim_length(&data), None, "{k} {m}");
        }
        assert_eq!(claim_length(&frame.data[..65]), None, "short");
        assert_eq!(
            claim_length(&Frame::proof(V, &[0; 32], &MSG, &[], 0).data),
            None,
            "a zero key"
        );
        // A zero msg of 32 or 40 bytes is the signature hash; of other lengths, literal.
        for m in [32usize, 40] {
            let claim = Frame::proof(V, &KEY, &vec![0; m], &[], 0).claim().unwrap();
            assert_eq!(claim[34..], SIG_HASH_40[..m]);
        }
        let claim = Frame::proof(V, &KEY, &[0; 33], &[], 0).claim().unwrap();
        assert_eq!(claim[34..], [0; 33]);
        let mut not_proof = frame.clone();
        not_proof.mode = 0;
        assert_eq!(not_proof.claim(), None);
    }

    #[test]
    fn tx_param() {
        let frames = [Frame::proof(V, &KEY, &MSG, &[], 0), Frame::new(0, vec![])];
        for (param, want) in [
            (0x00, U256::from(FRAME_TX_TYPE)),
            (0x08, U256::from_be_slice(&SIG_HASH_40[..32])),
            (0x09, U256::from(2)),
            (0x10, U256::from_be_slice(&SIG_HASH_40[8..])),
        ] {
            let code = [&[0x60, param, TXPARAM][..], &RET].concat();
            let out = call(Config::default(), &code, &[], &frames);
            assert_eq!(word(&out), want, "param {param:#x}");
            assert_eq!(out.gas_by_pc[2], 2);
        }
        let code = [&[0x60, 0x05, TXPARAM][..], &RET].concat();
        assert!(
            call(Config::default(), &code, &[], &frames).output.is_none(),
            "a parameter not emulated halts"
        );
    }

    /// `HASCLAIM(verifier, 0, length)` with `memory` at 0: the result and the instruction's gas.
    fn has_claim_of(verifier: U256, memory: &[u8], length: u8, frames: &[Frame]) -> (bool, u64) {
        let mut code = Vec::new();
        for (i, chunk) in memory.chunks(32).enumerate() {
            let mut w = [0u8; 32];
            w[..chunk.len()].copy_from_slice(chunk);
            code.extend(push32(&w));
            code.extend([0x60, 32 * i as u8, 0x52]);
        }
        code.extend([0x60, length, 0x5f]);
        code.extend(push32(&verifier.to_be_bytes::<32>()));
        let at = code.len();
        code.push(HASCLAIM);
        code.extend(RET);
        let out = call(Config::default(), &code, &[], frames);
        (word(&out) == U256::from(1), out.gas_by_pc[at])
    }

    #[test]
    fn has_claim() {
        let msg40 = [0x44; 40];
        let frames = [
            Frame::proof(V, &KEY, &MSG, &[1, 2, 3], 0),
            Frame::proof(V, &[0x33; 32], &[0; 40], &[9; 40], 0),
            Frame::proof(V, &[0x55; 32], &msg40, &[], 0),
        ];
        let v = U256::from_be_slice(V.as_slice());
        let claim = |key: &[u8; 32], msg: &[u8]| [&[32, msg.len() as u8][..], key, msg].concat();
        // 66 bytes: 3 + 3 · 3 gas; memory already 96 bytes.
        assert_eq!(has_claim_of(v, &claim(&KEY, &MSG), 66, &frames), (true, 12));
        assert!(
            !has_claim_of(v + U256::from(1), &claim(&KEY, &MSG), 66, &frames).0,
            "another verifier"
        );
        assert!(
            !has_claim_of(v | (U256::from(1) << 200), &claim(&KEY, &MSG), 66, &frames).0,
            "upper bytes set"
        );
        assert!(
            !has_claim_of(v, &claim(&[0x12; 32], &MSG), 66, &frames).0,
            "another key"
        );
        assert!(
            !has_claim_of(v, &claim(&KEY, &[0x23; 32]), 66, &frames).0,
            "another msg"
        );
        assert!(!has_claim_of(v, &claim(&KEY, &MSG), 67, &frames).0, "another length");
        assert_eq!(has_claim_of(v, &claim(&[0x55; 32], &msg40), 74, &frames), (true, 12));
        // A zero msg in the frame is the signature hash; a zero msg in memory is literal.
        assert!(has_claim_of(v, &claim(&[0x33; 32], &SIG_HASH_40), 74, &frames).0);
        assert!(!has_claim_of(v, &claim(&[0x33; 32], &[0; 40]), 74, &frames).0);
        // A length outside 66 ..= 130: 3 gas, 0, memory untouched.
        assert_eq!(has_claim_of(v, &[], 65, &frames), (false, 3));
        assert_eq!(has_claim_of(v, &[], 131, &frames), (false, 3));
        // 130 bytes from 0, memory empty: 3 + 3 · 5, and five words' expansion (15).
        assert_eq!(has_claim_of(v, &[], 130, &frames), (false, 33));
        // Only proof frames claim.
        let mut not_proof = frames[0].clone();
        not_proof.mode = 0;
        assert!(!has_claim_of(v, &claim(&KEY, &MSG), 66, &[not_proof]).0);
    }

    #[test]
    fn a_proof_frames_data_cannot_be_read() {
        let frames = [Frame::proof(V, &KEY, &MSG, &[5; 10], 12_345), Frame::new(0, vec![1])];
        // FRAMEDATALOAD(frame 0, offset 0) halts; frame 1 is read.
        let load = |index: u8| [&[0x5f, 0x60, index, 0x90, FRAMEDATALOAD][..], &RET].concat();
        assert!(call(Config::default(), &load(0), &[], &frames).output.is_none());
        assert!(call(Config::default(), &load(1), &[], &frames).output.is_some());
        // FRAMEPARAM reads its length, mode, target and execution gas limit.
        for (param, want) in [
            (0x04, U256::from(76)),
            (0x02, U256::from(PROOF_FRAME_MODE)),
            (0x00, U256::from_be_slice(V.as_slice())),
            (0x01, U256::from(12_345)),
        ] {
            let code = [&[0x60, param, 0x5f, FRAMEPARAM][..], &RET].concat();
            assert_eq!(
                word(&call(Config::default(), &code, &[], &frames)),
                want,
                "param {param:#x}"
            );
        }
    }

    /// A verifier accepting `32 ‖ 32 ‖ key ‖ msg ‖ proof` when `msg` is `want` and the proof is one byte, `0x01`.
    fn verifier(want: [u8; 32]) -> Vec<u8> {
        // CALLDATASIZE PUSH1 67 XOR, PUSH1 34 CALLDATALOAD PUSH32 want XOR OR, PUSH1 66 CALLDATALOAD PUSH1 248 SHR
        // PUSH1 1 XOR OR; PUSH1 <revert> JUMPI STOP JUMPDEST PUSH0 PUSH0 REVERT
        let mut c = vec![0x36, 0x60, 67, 0x18, 0x60, 34, 0x35];
        c.extend(push32(&want));
        c.extend([0x18, 0x17, 0x60, 66, 0x35, 0x60, 248, 0x1c, 0x60, 1, 0x18, 0x17]);
        let dest = c.len() as u8 + 4;
        c.extend([0x60, dest, 0x57, 0x00, 0x5b, 0x5f, 0x5f, 0xfd]);
        c
    }

    fn chain_with(verifier_code: &[u8]) -> Chain {
        let mut chain = Chain::new(Config::default());
        chain.install(V, verifier_code);
        chain
    }

    fn proof(proof: &[u8], execution: u64) -> [Frame; 1] {
        [Frame::proof(V, &KEY, &MSG, proof, execution)]
    }

    #[test]
    fn prove_runs_the_verifier_on_the_resolved_claim_and_proof() {
        let chain = chain_with(&verifier(MSG));
        let ok = chain.prove(&proof(&[1], 50_000), 0);
        assert!(ok.failure.is_none(), "{:?}", ok.failure);
        assert!(chain.prove(&proof(&[2], 50_000), 0).failure.is_some());
        assert!(chain.prove(&proof(&[1, 0], 50_000), 0).failure.is_some());
        // A zero msg reaches the verifier as the signature hash.
        let chain = chain_with(&verifier(SIG_HASH_40[..32].try_into().unwrap()));
        let zero = [Frame::proof(V, &KEY, &[0; 32], &[1], 50_000)];
        assert!(chain.prove(&zero, 0).failure.is_none());
        assert!(chain.prove(&proof(&[1], 50_000), 0).failure.is_some());
    }

    #[test]
    fn prove_charges_the_cold_access_and_its_gas() {
        let chain = chain_with(&[0x00]);
        let out = chain.prove(&proof(&[], COLD_ACCOUNT_ACCESS), 0);
        assert!(out.failure.is_none());
        assert_eq!(out.execution, COLD_ACCOUNT_ACCESS);
        assert!(chain.prove(&proof(&[], COLD_ACCOUNT_ACCESS - 1), 0).failure.is_some());
        // A verifier needing more than the frame's gas fails: PUSH0 PUSH0 STOP is 4 gas.
        let chain = chain_with(&[0x5f, 0x5f, 0x00]);
        assert!(chain.prove(&proof(&[], COLD_ACCOUNT_ACCESS + 3), 0).failure.is_some());
        assert!(chain.prove(&proof(&[], COLD_ACCOUNT_ACCESS + 4), 0).failure.is_none());
    }

    #[test]
    fn prove_rejects_invalid_frames() {
        let chain = chain_with(&[0x00]);
        let [good] = proof(&[], 10_000);
        assert!(chain.prove(std::slice::from_ref(&good), 0).failure.is_none());
        let zero_key = Frame::proof(V, &[0; 32], &MSG, &[], 10_000);
        assert!(chain.prove(&[zero_key], 0).failure.is_some(), "a zero key");
        let mut short = good.clone();
        short.data.truncate(65);
        assert!(
            chain.prove(&[short], 0).failure.is_some(),
            "data shorter than the claim"
        );
        let first = Frame::new(0, vec![]);
        assert!(
            chain.prove(&[first, good.clone()], 1).failure.is_some(),
            "after a non-proof frame"
        );
        assert!(
            chain.prove(&[good.clone(), good.clone()], 1).failure.is_none(),
            "after a proof frame"
        );
        assert!(
            chain.prove(std::slice::from_ref(&good), 1).failure.is_some(),
            "no such frame"
        );
        let mut huge = good.clone();
        huge.execution = u64::MAX;
        assert!(chain.prove(&[huge], 0).failure.is_some(), "past the gas cap");
        let empty = Chain::new(Config::default());
        assert!(empty.prove(std::slice::from_ref(&good), 0).failure.is_some(), "no code");
        // A verifier at the entry point, the frame's caller, is not emulated: never accepted.
        let mut at_entry = Chain::new(Config::default());
        at_entry.install(ENTRY_POINT, &[0x00]);
        let frame = Frame::proof(ENTRY_POINT, &KEY, &MSG, &[], 10_000);
        assert!(
            at_entry.prove(&[frame], 0).failure.is_some(),
            "a verifier at the entry point"
        );
        // A precompile (identity succeeds on any input) and a delegated account.
        let identity = Frame::proof(Address::with_last_byte(4), &KEY, &MSG, &[], 10_000);
        assert!(chain.prove(&[identity], 0).failure.is_some(), "a precompile");
        let mut delegated = Chain::new(Config::default());
        delegated.install(V, &[&[0xef, 0x01, 0x00][..], &[0xc0; 20]].concat());
        assert!(delegated.prove(&[good], 0).failure.is_some(), "a delegation indicator");
    }

    /// A PIOP contract returning the 40 bytes at calldata offset 66 (the first after a 66-byte claim).
    const ECHO: [u8; 11] = [0x60, 40, 0x60, 66, 0x5f, 0x37, 0x60, 40, 0x5f, 0xf3, 0x00];

    fn leanpcs_frame(statement: &[u8; 40], transcript: &[u8], execution: u64) -> Frame {
        Frame::leanpcs(
            &KEY[..20].iter().copied().chain([0; 12]).collect::<Vec<u8>>(),
            &MSG,
            statement,
            transcript,
            execution,
        )
    }

    #[test]
    fn proof_start_is_the_drafts() {
        let data = leanpcs_frame(&[9; 40], &[3; 5], 0).data;
        let end = 2 + 32 + MSG.len();
        assert_eq!(proof_start(&data), Some(end));
        assert_eq!(proof_start(&data[..end + 39]), None, "no room for the statement");
        assert_eq!(proof_start(&data[..end + 40]), Some(end), "an empty transcript");
        let mut zero_key = data.clone();
        zero_key[2..34].fill(0);
        assert_eq!(proof_start(&zero_key), None, "a zero key");
        for (k, m) in [(0, 32), (20, 32), (21, 32), (33, 32), (32, 31), (32, 65)] {
            let mut other = data.clone();
            other[..2].copy_from_slice(&[k, m]);
            assert_eq!(proof_start(&other), None, "k {k}, m {m}");
        }
        assert_eq!(proof_start(&[32]), None);
        for k in [52, 60] {
            let key: Vec<u8> = KEY[..20].iter().copied().chain(vec![0; k - 20]).collect();
            let data = Frame::leanpcs(&key, &MSG, &[9; 40], &[], 0).data;
            assert_eq!(proof_start(&data), Some(2 + k + MSG.len()), "k {k}");
        }
    }

    #[test]
    fn leanpcs_verifier_accepts_exactly_the_statement() {
        let mut chain = Chain::new(Config::default());
        chain.install(Address::new([0x11; 20]), &ECHO);
        let s = [0x77; 40];
        let frame = leanpcs_frame(&s, &s, 100_000);
        let v = chain.leanpcs_verifier(&frame.data, 100_000);
        assert!(v.accepted);
        let execution = v.outcome.unwrap().execution;
        assert_eq!(chain.proof_frame_execution(&frame.data), Some(execution));
        assert!(chain.prove(std::slice::from_ref(&frame), 0).failure.is_none());
        assert!(
            chain.leanpcs_verifier(&frame.data, execution).accepted,
            "exactly enough gas"
        );
        assert!(
            !chain.leanpcs_verifier(&frame.data, execution - 1).accepted,
            "one short"
        );
        let other = leanpcs_frame(&s, &[0x78; 40], 100_000);
        assert!(
            !chain.leanpcs_verifier(&other.data, 100_000).accepted,
            "another statement"
        );
        assert!(chain.prove(&[other], 0).failure.is_some());
        let longer = leanpcs_frame(&s, &[&s[..], &[0]].concat(), 100_000);
        assert!(
            chain.leanpcs_verifier(&longer.data, 100_000).accepted,
            "the PIOP contract decides what it reads"
        );
        // The draft's `proof_start`: `k` of 32, 52 or 60 bytes and room for the statement.
        let mut bad_k = frame.data.clone();
        bad_k[0] = 33;
        assert!(!chain.leanpcs_verifier(&bad_k, 100_000).accepted);
        assert!(!chain.leanpcs_verifier(&frame.data[..66 + 39], 100_000).accepted);
        assert!(!chain.leanpcs_verifier(&frame.data, COLD_ACCOUNT_ACCESS - 1).accepted);
        // A PIOP contract that is a precompile, the verifier itself, empty, or delegated.
        for piop in [
            Address::with_last_byte(4),
            Address::with_last_byte(0x11),
            LEANPCS_VERIFIER,
            V,
        ] {
            let key: Vec<u8> = piop.0.iter().copied().chain([0; 12]).collect();
            let data = Frame::leanpcs(&key, &MSG, &s, &s, 100_000).data;
            assert!(!chain.leanpcs_verifier(&data, 100_000).accepted, "{piop}");
        }
        // A precompile's address is refused even with code there.
        for piop in [4, 0x11, 0x100].map(|a: u16| Address::left_padding_from(&a.to_be_bytes())) {
            let mut coded = Chain::new(Config::default());
            coded.install(piop, &ECHO);
            let key: Vec<u8> = piop.0.iter().copied().chain([0; 12]).collect();
            let data = Frame::leanpcs(&key, &MSG, &s, &s, 100_000).data;
            assert!(!coded.leanpcs_verifier(&data, 100_000).accepted, "{piop} with code");
        }
        // A zero message reaches the PIOP contract as the signature hash.
        let echo_msg = [0x60, 40, 0x60, 34, 0x5f, 0x37, 0x60, 40, 0x5f, 0xf3];
        let piop = Address::new([0x13; 20]);
        let mut resolved = Chain::new(Config::default());
        resolved.install(piop, &echo_msg);
        let key: Vec<u8> = piop.0.iter().copied().chain([0; 12]).collect();
        let data = Frame::leanpcs(&key, &[0; 40], &SIG_HASH_40, &[], 100_000).data;
        assert!(resolved.leanpcs_verifier(&data, 100_000).accepted, "the resolved claim");
        let data = Frame::leanpcs(&key, &[0; 40], &[0; 40], &[], 100_000).data;
        assert!(
            !resolved.leanpcs_verifier(&data, 100_000).accepted,
            "not the literal zeros"
        );
        let mut delegated = Chain::new(Config::default());
        delegated.install(
            Address::new([0x11; 20]),
            &[&[0xef, 0x01, 0x00][..], &[0xc0; 20]].concat(),
        );
        assert!(!delegated.leanpcs_verifier(&frame.data, 100_000).accepted);
    }

    /// Each instruction the pure context forbids halts in a proof frame, though it runs in an ordinary call.
    #[test]
    fn the_pure_context_halts() {
        // SLOTNUM is not in Cancun, APPROVE and FRAMEDATACOPY are not emulated: they halt in an ordinary call too.
        let not_in_ordinary = [0x4b, APPROVE, 0xb2];
        // A transaction of one frame, for the introspection to read.
        let frames = [Frame::new(0, vec![])];
        for op in PURE_FORBIDDEN.iter().cloned().flatten() {
            let code = [&[0x5f; 7][..], &[op, 0x00]].concat();
            let ordinary = call(Config::default(), &code, &[], &frames);
            assert_eq!(
                ordinary.failure.is_none(),
                !not_in_ordinary.contains(&op),
                "{op:#x} in an ordinary call: {:?}",
                ordinary.failure
            );
            let out = chain_with(&code).prove(&proof(&[], 100_000), 0);
            assert!(out.failure.is_some(), "{op:#x} in the pure context");
        }
        // Allowed: the call's value, calldata, code, gas, memory, hashing.
        for op in [0x34, 0x35, 0x36, 0x38, 0x5a, 0x51, 0x20, 0x3d] {
            let code = [&[0x5f; 7][..], &[op, 0x00]].concat();
            let out = chain_with(&code).prove(&proof(&[], 100_000), 0);
            assert!(out.failure.is_none(), "{op:#x}: {:?}", out.failure);
        }
    }

    #[test]
    fn the_pure_context_staticcalls_precompiles_only() {
        // STATICCALL(gas, to, 0, 0, 0, 0) then STOP.
        let static_call = |to: u8| vec![0x5f, 0x5f, 0x5f, 0x5f, 0x60, to, 0x5a, 0xfa, 0x00];
        let run = |code: &[u8]| chain_with(code).prove(&proof(&[], 100_000), 0);
        assert!(run(&static_call(0x04)).failure.is_none(), "identity");
        assert!(run(&static_call(0x02)).failure.is_none(), "SHA-256");
        assert!(run(&static_call(0xc1)).failure.is_some(), "an account");
        assert!(run(&static_call(0x00)).failure.is_some(), "address zero");
        assert!(run(&static_call(0x0a)).failure.is_some(), "KZG, not built in");
        // The address is truncated to 20 bytes: identity with upper bits set.
        let high = [
            &[0x5f; 4][..],
            &push32(&((U256::from(1u8) << 200usize) | U256::from(4u8)).to_be_bytes::<32>()),
            &[0x5a, 0xfa, 0x00],
        ]
        .concat();
        assert!(run(&high).failure.is_none(), "identity, upper bits set");
        assert!(call(Config::default(), &static_call(0xc1), &[], &[]).failure.is_none());
        // An ordinary call to KZG fails rather than panics.
        assert!(
            call(Config::default(), &static_call(0x0a), &[], &[]).failure.is_some(),
            "KZG, not built in"
        );
    }

    #[test]
    fn field_mul_in_the_pure_context_runs_by_default() {
        // PUSH1 3 PUSH1 2 FIELD_MUL STOP
        let code = [0x60, 3, 0x60, 2, FIELD_MUL, 0x00];
        let frame = proof(&[], 100_000);
        assert!(chain_with(&code).prove(&frame, 0).failure.is_none(), "runs by default");
        let mut chain = chain_with(&code);
        chain.config.field_mul_in_pure_context = false;
        assert!(chain.prove(&frame, 0).failure.is_some(), "halts when disabled");
    }
}
