// SPDX-License-Identifier: MIT OR Apache-2.0
// Adapted from leanPCS (https://github.com/leanEthereum/leanPCS, commit 38432076, crates/evm_link/src/machine.rs;
// Copyright (c) 2026 leanEthereum, MIT OR Apache-2.0): revm with `FIELD_MUL`, EIP-8141's frame introspection over a
// frame of PCS claims, and each instruction's gas. Here the field and `FIELD_MUL`'s gas are parameters, and the gas is
// attributed by `step`/`step_end`.
//! The EVM verifier contracts run on in tests: the official revm, unforked, with instructions added through
//! `insert_instruction`:
//!
//! - `FIELD_MUL` (`0x1f`, the leanPCS EIP drafts' `MULFIELD`, unassigned on mainnet): pops two words, pushes the
//!   product of their low bytes in the configured field ([`Config::field`]); its gas is [`Config::field_mul_gas`]. It
//!   runs in EIP-8141's pure context too, unless [`Config::field_mul_in_pure_context`] is off.
//! - EIP-8141's `FRAMEPARAM` (`0xb3`, 2 gas): the frame's index on top, the parameter below (`0x00` its target,
//!   `0x01` its execution gas limit, `0x02` its mode, `0x04` the length of its `data`; others halt). A frame's target
//!   is the test's, zero by default, not the sender.
//! - EIP-8141's `FRAMEDATALOAD` (`0xb1`, 3 gas): the offset on top, the frame's index below; the word of the frame's
//!   `data` at the offset, zero past its end. A proof frame's `data` cannot be read: it halts.
//! - EIP-8141's `TXPARAM` (`0xb0`, 2 gas), as far as the tests need: `0x00` the type (6), `0x08` the signature hash
//!   (the fixed [`SIG_HASH`]), `0x09` the number of frames; any other parameter halts.
//! - EIP-8141's `HASCLAIM` (`0xb4`, 3 gas): `verifier`, `key`, `msg` from the top; 1 if a proof frame of the
//!   transaction claims them, else 0. Every proof frame listed counts as proven: run [`Chain::prove`] to check one.
//!
//! EIP-8141 is read at ethereum/EIPs commit 8f98797088 (2026-12-09). The operand order of `FRAMEPARAM` and
//! `FRAMEDATALOAD` is the one leanPCS's test machine uses, so that its contracts and this toolbox's run on either.
//! A transaction's frames are the test's: a [`PcsFrame`] stands for a block that proves the claims it declares (its
//! `data` is `PCS_SCHEME`, then each claim's Keccak-256), and a proof frame (mode [`PROOF_FRAME_MODE`]) for a claim
//! that holds; [`Chain::prove`] runs a proof frame's contract verifier in EIP-8141's pure context.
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
use revm::interpreter::interpreter_types::{InterpreterTypes, Jumps, StackTr};
use revm::interpreter::{Host, InstructionContext, InstructionResult, Interpreter, gas};
use revm::precompile::{PrecompileSpecId, Precompiles};
use revm::primitives::hardfork::SpecId;
use revm::primitives::{Address, Bytes, TxKind, keccak256};
use revm::state::AccountInfo;

pub use revm::primitives::U256;

pub const FIELD_MUL: u8 = 0x1f;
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
const FRAMEDATALOAD_GAS: u64 = 3;
const FRAMEPARAM_GAS: u64 = 2;
const TXPARAM_GAS: u64 = 2;
const HASCLAIM_GAS: u64 = 3;
/// EIP-8141's frame transaction type.
pub const FRAME_TX_TYPE: u8 = 0x06;
/// EIP-8141's mode of a proof frame.
pub const PROOF_FRAME_MODE: u8 = 3;
/// EIP-8288's mode of a dependency verification frame.
pub const DEP_VERIFY_FRAME_MODE: u8 = 4;
/// The canonical signature hash every transaction of this machine has: a fixed test value, not computed.
pub const SIG_HASH: [u8; 32] = [0x5a; 32];
/// EIP-2929's cold account access, which a proof frame always charges for its verifier on entry.
pub const COLD_ACCOUNT_ACCESS: u64 = 2_600;
/// EIP-7825's cap on a transaction's gas.
pub const TX_MAX_GAS_LIMIT: u64 = 16_777_216;
/// EIP-8141's caller of a proof frame.
pub const ENTRY_POINT: Address = Address::with_last_byte(0xaa);
/// The scheme byte of a frame of PCS claims, in the leanPCS EIP draft before its PR #15.
pub const PCS_SCHEME: u8 = 0x12;

/// Where [`call`] installs a contract, who calls, who deploys.
pub const VERIFIER: Address = Address::with_last_byte(0xc0);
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
    /// (leanPCS commit 05399590); off, it halts there.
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

impl Frame {
    /// A frame of `mode` with `data`, no target and no gas.
    pub fn new(mode: u8, data: Vec<u8>) -> Self {
        Self {
            mode,
            data,
            ..Self::default()
        }
    }

    /// A proof frame claiming `(verifier, key, msg)`: `data = key ‖ msg ‖ proof`.
    pub fn proof(verifier: Address, key: [u8; 32], msg: [u8; 32], proof: &[u8], execution: u64) -> Self {
        Self {
            mode: PROOF_FRAME_MODE,
            data: [&key[..], &msg[..], proof].concat(),
            target: verifier,
            execution,
        }
    }

    /// A proof frame's claim `(key, msg)` resolved (a zero `msg` is the signature hash), if its `data` holds one.
    pub fn claim(&self) -> Option<([u8; 32], [u8; 32])> {
        if self.mode != PROOF_FRAME_MODE || self.data.len() < 64 || self.data[..32] == [0; 32] {
            return None;
        }
        let key: [u8; 32] = self.data[..32].try_into().unwrap();
        let mut msg: [u8; 32] = self.data[32..64].try_into().unwrap();
        if msg == [0; 32] {
            msg = SIG_HASH;
        }
        Some((key, msg))
    }
}

/// A transaction's frame of PCS claims: payload `j` of its `data` is the Keccak-256 of the `j`-th claim declared. It is
/// the transaction's frame [`PcsFrame::before`]`.len()`; [`PcsFrame::mode`] and [`PcsFrame::scheme`] make it another
/// kind of frame, for tests.
#[derive(Clone, Debug)]
pub struct PcsFrame {
    pub claims: Vec<Vec<u8>>,
    pub before: Vec<Frame>,
    pub mode: u8,
    pub scheme: u8,
}

impl Default for PcsFrame {
    fn default() -> Self {
        Self {
            claims: Vec::new(),
            before: Vec::new(),
            mode: DEP_VERIFY_FRAME_MODE,
            scheme: PCS_SCHEME,
        }
    }
}

impl PcsFrame {
    /// A frame declaring these encoded claims, in order.
    pub fn of(claims: impl IntoIterator<Item = Vec<u8>>) -> Self {
        Self {
            claims: claims.into_iter().collect(),
            ..Self::default()
        }
    }

    /// Its `data`: its scheme byte, then each claim's hash.
    pub fn data(&self) -> Vec<u8> {
        let mut data = vec![self.scheme];
        self.claims.iter().for_each(|c| data.extend(keccak256(c).0));
        data
    }

    pub fn frames(&self) -> Vec<Frame> {
        let mut frames = self.before.clone();
        frames.push(Frame::new(self.mode, self.data()));
        frames
    }
}

#[derive(Default)]
struct Running {
    config: Config,
    frames: Vec<Frame>,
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
        Ok(TXPARAM_SIG_HASH) => Some(U256::from_be_bytes(SIG_HASH)),
        Ok(TXPARAM_FRAME_COUNT) => Some(U256::from(RUNNING.with_borrow(|r| r.frames.len()))),
        _ => None,
    };
    match value {
        Some(v) => *param = v,
        None => context.interpreter.halt(InstructionResult::InvalidFEOpcode),
    }
}

fn has_claim<W: InterpreterTypes, H: ?Sized>(context: InstructionContext<'_, H, W>) {
    gas!(context.interpreter, HASCLAIM_GAS);
    let Some(([verifier, key], msg)) = context.interpreter.stack.popn_top() else {
        context.interpreter.halt(InstructionResult::StackUnderflow);
        return;
    };
    let (key, want) = (key.to_be_bytes::<32>(), msg.to_be_bytes::<32>());
    let held = RUNNING.with_borrow(|r| {
        r.frames
            .iter()
            .any(|f| U256::from_be_slice(f.target.as_slice()) == verifier && f.claim() == Some((key, want)))
    });
    *msg = U256::from(held);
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

impl Outcome {
    /// Whether it returned the word 1: a verifying contract's acceptance.
    pub fn attests(&self) -> bool {
        let mut one = [0u8; 32];
        one[31] = 1;
        self.output.as_deref() == Some(&one[..])
    }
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
        let (outcome, created) = self.run(DEPLOYER, TxKind::Create, init_code, U256::ZERO, &PcsFrame::default());
        (created, outcome)
    }

    /// Call `to` with `calldata` from [`CALLER`], no value, in a transaction whose frame of PCS claims is `pcs`,
    /// leaving the chain as it was.
    pub fn call(&self, to: Address, calldata: &[u8], pcs: &PcsFrame) -> Outcome {
        self.clone().run(CALLER, TxKind::Call(to), calldata, U256::ZERO, pcs).0
    }

    /// The same with `value` wei.
    pub fn call_with_value(&self, to: Address, calldata: &[u8], value: U256, pcs: &PcsFrame) -> Outcome {
        self.clone().run(CALLER, TxKind::Call(to), calldata, value, pcs).0
    }

    /// Run proof frame `index` of `frames`: its contract verifier, called from [`ENTRY_POINT`] in EIP-8141's pure
    /// context on `key ‖ msg ‖ proof` (a zero `msg` replaced by [`SIG_HASH`]), within the frame's execution gas, which
    /// first pays the verifier's cold access. The claim holds if and only if it succeeds. The chain is left as it was.
    /// [`Outcome::execution`] is the gas the frame used, its access included; the transaction pays the frame's limit.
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
        let Some((key, msg)) = frame.claim() else {
            return fail("invalid: not a proof frame with a claim");
        };
        if frames[..index].iter().any(|f| f.mode != PROOF_FRAME_MODE) {
            return fail("invalid: a proof frame after another frame");
        }
        let code = self.code(frame.target);
        if is_precompile(U256::from_be_slice(frame.target.as_slice())) || code.starts_with(&[0xef, 0x01, 0x00]) {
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
        let input = [&key[..], &msg[..], &frame.data[64..]].concat();
        let mode = Mode {
            frames: frames.to_vec(),
            gas_limit: 21_000 + calldata_gas(&input) + left,
            pure: true,
        };
        let mut out = self
            .clone()
            .run_in(ENTRY_POINT, TxKind::Call(frame.target), &input, U256::ZERO, mode)
            .0;
        out.execution += COLD_ACCOUNT_ACCESS;
        out
    }

    /// Run a transaction and keep what it changes. Each starts cold (EIP-2929).
    pub fn run(
        &mut self,
        from: Address,
        to: TxKind,
        data: &[u8],
        value: U256,
        pcs: &PcsFrame,
    ) -> (Outcome, Option<Address>) {
        let mode = Mode {
            frames: pcs.frames(),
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

/// Call `code`, installed at [`VERIFIER`], with `calldata`, in a transaction whose frame of PCS claims is `pcs`.
pub fn call(config: Config, code: &[u8], calldata: &[u8], pcs: &PcsFrame) -> Outcome {
    let mut chain = Chain::new(config);
    chain.install(VERIFIER, code);
    chain.call(VERIFIER, calldata, pcs)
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
            let out = call(config, &code, &[], &PcsFrame::default());
            let mut want = [0u8; 32];
            want[31] = 6; // x · (x + 1) = x^2 + x
            assert_eq!(out.output.as_deref(), Some(&want[..]));
            assert_eq!(out.gas_by_pc[4], price);
            assert_eq!(out.gas_by_pc.iter().sum::<u64>(), out.execution);
        }
    }

    #[test]
    fn frames() {
        // PUSH0 (frame 0) PUSH0 (offset 0) FRAMEDATALOAD, then return the word.
        let code = [0x5f, 0x5f, FRAMEDATALOAD, 0x5f, 0x52, 0x60, 32, 0x5f, 0xf3];
        let pcs = PcsFrame::of([vec![1, 2, 3]]);
        let out = call(Config::default(), &code, &[], &pcs);
        let data = pcs.data();
        assert_eq!(&out.output.unwrap()[..], &data[..32]);
        // A frame the transaction does not have halts.
        let code = [0x5f, 0x60, 5, 0x90, FRAMEDATALOAD, 0x00];
        assert!(call(Config::default(), &code, &[], &pcs).output.is_none());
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

    /// A transaction whose first frames are proof frames, then the frame of PCS claims.
    fn with_proofs(proofs: Vec<Frame>) -> PcsFrame {
        PcsFrame {
            before: proofs,
            ..PcsFrame::default()
        }
    }

    #[test]
    fn tx_param() {
        let pcs = with_proofs(vec![Frame::proof(V, KEY, MSG, &[], 0)]);
        for (param, want) in [
            (0x00, U256::from(FRAME_TX_TYPE)),
            (0x08, U256::from_be_bytes(SIG_HASH)),
            (0x09, U256::from(2)),
        ] {
            let code = [&[0x60, param, TXPARAM][..], &RET].concat();
            let out = call(Config::default(), &code, &[], &pcs);
            assert_eq!(word(&out), want, "param {param:#x}");
            assert_eq!(out.gas_by_pc[2], 2);
        }
        let code = [&[0x60, 0x05, TXPARAM][..], &RET].concat();
        assert!(
            call(Config::default(), &code, &[], &pcs).output.is_none(),
            "a parameter not emulated halts"
        );
    }

    #[test]
    fn has_claim() {
        let zero_msg = Frame::proof(V, [0x33; 32], [0; 32], &[9; 40], 0);
        let pcs = with_proofs(vec![Frame::proof(V, KEY, MSG, &[1, 2, 3], 0), zero_msg]);
        let has = |verifier: U256, key: [u8; 32], msg: [u8; 32], pcs: &PcsFrame| {
            let code = [
                push32(&msg),
                push32(&key),
                push32(&verifier.to_be_bytes::<32>()),
                vec![HASCLAIM],
                RET.to_vec(),
            ]
            .concat();
            let out = call(Config::default(), &code, &[], pcs);
            assert_eq!(out.gas_by_pc[99], 3);
            word(&out) == U256::from(1)
        };
        let v = U256::from_be_slice(V.as_slice());
        assert!(has(v, KEY, MSG, &pcs));
        assert!(!has(v + U256::from(1), KEY, MSG, &pcs), "another verifier");
        assert!(!has(v | (U256::from(1) << 200), KEY, MSG, &pcs), "upper bytes set");
        assert!(!has(v, [0x12; 32], MSG, &pcs), "another key");
        assert!(!has(v, KEY, [0x23; 32], &pcs), "another msg");
        // A zero msg in the frame is the signature hash; a zero operand is the digest zero.
        assert!(has(v, [0x33; 32], SIG_HASH, &pcs));
        assert!(!has(v, [0x33; 32], [0; 32], &pcs));
        // Only proof frames claim: the same data in another mode does not.
        let mut not_proof = Frame::proof(V, KEY, MSG, &[], 0);
        not_proof.mode = 0;
        assert!(!has(v, KEY, MSG, &with_proofs(vec![not_proof])));
    }

    #[test]
    fn a_proof_frames_data_cannot_be_read() {
        let pcs = with_proofs(vec![Frame::proof(V, KEY, MSG, &[5; 10], 12_345)]);
        // FRAMEDATALOAD(frame 0, offset 0) halts; frame 1, the frame of PCS claims, is read.
        let load = |index: u8| [&[0x60, index, 0x5f, FRAMEDATALOAD][..], &RET].concat();
        assert!(call(Config::default(), &load(0), &[], &pcs).output.is_none());
        assert!(call(Config::default(), &load(1), &[], &pcs).output.is_some());
        // FRAMEPARAM reads its length, mode, target and execution gas limit.
        for (param, want) in [
            (0x04, U256::from(74)),
            (0x02, U256::from(PROOF_FRAME_MODE)),
            (0x00, U256::from_be_slice(V.as_slice())),
            (0x01, U256::from(12_345)),
        ] {
            let code = [&[0x60, param, 0x5f, FRAMEPARAM][..], &RET].concat();
            assert_eq!(
                word(&call(Config::default(), &code, &[], &pcs)),
                want,
                "param {param:#x}"
            );
        }
    }

    /// A verifier accepting `key ‖ msg ‖ proof` when `msg` is `want` and the proof is one byte, `0x01`.
    fn verifier(want: [u8; 32]) -> Vec<u8> {
        // CALLDATASIZE PUSH1 65 XOR, PUSH1 32 CALLDATALOAD PUSH32 want XOR OR, PUSH1 64 CALLDATALOAD PUSH1 248 SHR
        // PUSH1 1 XOR OR; PUSH1 <revert> JUMPI STOP JUMPDEST PUSH0 PUSH0 REVERT
        let mut c = vec![0x36, 0x60, 65, 0x18, 0x60, 32, 0x35];
        c.extend(push32(&want));
        c.extend([0x18, 0x17, 0x60, 64, 0x35, 0x60, 248, 0x1c, 0x60, 1, 0x18, 0x17]);
        let dest = c.len() as u8 + 4;
        c.extend([0x60, dest, 0x57, 0x00, 0x5b, 0x5f, 0x5f, 0xfd]);
        c
    }

    fn chain_with(verifier_code: &[u8]) -> Chain {
        let mut chain = Chain::new(Config::default());
        chain.install(V, verifier_code);
        chain
    }

    #[test]
    fn prove_runs_the_verifier_on_key_msg_proof() {
        let chain = chain_with(&verifier(MSG));
        let ok = chain.prove(&[Frame::proof(V, KEY, MSG, &[1], 50_000)], 0);
        assert!(ok.failure.is_none(), "{:?}", ok.failure);
        assert!(
            chain
                .prove(&[Frame::proof(V, KEY, MSG, &[2], 50_000)], 0)
                .failure
                .is_some()
        );
        assert!(
            chain
                .prove(&[Frame::proof(V, KEY, MSG, &[1, 0], 50_000)], 0)
                .failure
                .is_some()
        );
        // A zero msg reaches the verifier as the signature hash.
        let chain = chain_with(&verifier(SIG_HASH));
        assert!(
            chain
                .prove(&[Frame::proof(V, KEY, [0; 32], &[1], 50_000)], 0)
                .failure
                .is_none()
        );
        assert!(
            chain
                .prove(&[Frame::proof(V, KEY, MSG, &[1], 50_000)], 0)
                .failure
                .is_some()
        );
    }

    #[test]
    fn prove_charges_the_cold_access_and_its_gas() {
        let chain = chain_with(&[0x00]);
        let out = chain.prove(&[Frame::proof(V, KEY, MSG, &[], COLD_ACCOUNT_ACCESS)], 0);
        assert!(out.failure.is_none());
        assert_eq!(out.execution, COLD_ACCOUNT_ACCESS);
        let out = chain.prove(&[Frame::proof(V, KEY, MSG, &[], COLD_ACCOUNT_ACCESS - 1)], 0);
        assert!(out.failure.is_some());
        // A verifier needing more than the frame's gas fails: PUSH0 PUSH0 STOP is 4 gas.
        let chain = chain_with(&[0x5f, 0x5f, 0x00]);
        assert!(
            chain
                .prove(&[Frame::proof(V, KEY, MSG, &[], COLD_ACCOUNT_ACCESS + 3)], 0)
                .failure
                .is_some()
        );
        assert!(
            chain
                .prove(&[Frame::proof(V, KEY, MSG, &[], COLD_ACCOUNT_ACCESS + 4)], 0)
                .failure
                .is_none()
        );
    }

    #[test]
    fn prove_rejects_invalid_frames() {
        let chain = chain_with(&[0x00]);
        let good = Frame::proof(V, KEY, MSG, &[], 10_000);
        assert!(chain.prove(std::slice::from_ref(&good), 0).failure.is_none());
        let zero_key = Frame::proof(V, [0; 32], MSG, &[], 10_000);
        assert!(chain.prove(&[zero_key], 0).failure.is_some(), "a zero key");
        let mut short = good.clone();
        short.data.truncate(63);
        assert!(
            chain.prove(&[short], 0).failure.is_some(),
            "data shorter than key ‖ msg"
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
        // A precompile (identity succeeds on any input) and a delegated account.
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
        let frame = Frame::proof(ENTRY_POINT, KEY, MSG, &[], 10_000);
        assert!(
            at_entry.prove(&[frame], 0).failure.is_some(),
            "a verifier at the entry point"
        );
        let identity = Frame::proof(Address::with_last_byte(4), KEY, MSG, &[], 10_000);
        assert!(chain.prove(&[identity], 0).failure.is_some(), "a precompile");
        let mut delegated = Chain::new(Config::default());
        delegated.install(V, &[&[0xef, 0x01, 0x00][..], &[0xc0; 20]].concat());
        assert!(delegated.prove(&[good], 0).failure.is_some(), "a delegation indicator");
    }

    /// Each instruction the pure context forbids halts in a proof frame, though it runs in an ordinary call.
    #[test]
    fn the_pure_context_halts() {
        // SLOTNUM is not in Cancun, APPROVE and FRAMEDATACOPY are not emulated: they halt in an ordinary call too.
        let not_in_ordinary = [0x4b, APPROVE, 0xb2];
        let pcs = PcsFrame::default();
        for op in PURE_FORBIDDEN.iter().cloned().flatten() {
            let code = [&[0x5f; 7][..], &[op, 0x00]].concat();
            let ordinary = call(Config::default(), &code, &[], &pcs);
            assert_eq!(
                ordinary.failure.is_none(),
                !not_in_ordinary.contains(&op),
                "{op:#x} in an ordinary call: {:?}",
                ordinary.failure
            );
            let out = chain_with(&code).prove(&[Frame::proof(V, KEY, MSG, &[], 100_000)], 0);
            assert!(out.failure.is_some(), "{op:#x} in the pure context");
        }
        // Allowed: the call's value, calldata, code, gas, memory, hashing.
        for op in [0x34, 0x35, 0x36, 0x38, 0x5a, 0x51, 0x20, 0x3d] {
            let code = [&[0x5f; 7][..], &[op, 0x00]].concat();
            let out = chain_with(&code).prove(&[Frame::proof(V, KEY, MSG, &[], 100_000)], 0);
            assert!(out.failure.is_none(), "{op:#x}: {:?}", out.failure);
        }
    }

    #[test]
    fn the_pure_context_staticcalls_precompiles_only() {
        // STATICCALL(gas, to, 0, 0, 0, 0) then STOP.
        let static_call = |to: u8| vec![0x5f, 0x5f, 0x5f, 0x5f, 0x60, to, 0x5a, 0xfa, 0x00];
        let proof = |code: &[u8]| chain_with(code).prove(&[Frame::proof(V, KEY, MSG, &[], 100_000)], 0);
        assert!(proof(&static_call(0x04)).failure.is_none(), "identity");
        assert!(proof(&static_call(0x02)).failure.is_none(), "SHA-256");
        assert!(proof(&static_call(0xc1)).failure.is_some(), "an account");
        assert!(proof(&static_call(0x00)).failure.is_some(), "address zero");
        assert!(proof(&static_call(0x0a)).failure.is_some(), "KZG, not built in");
        // The address is truncated to 20 bytes: identity with upper bits set.
        let high = [
            &[0x5f; 4][..],
            &push32(&((U256::from(1u8) << 200usize) | U256::from(4u8)).to_be_bytes::<32>()),
            &[0x5a, 0xfa, 0x00],
        ]
        .concat();
        assert!(proof(&high).failure.is_none(), "identity, upper bits set");
        let ordinary = call(Config::default(), &static_call(0xc1), &[], &PcsFrame::default());
        assert!(ordinary.failure.is_none());
        // An ordinary call to KZG fails rather than panics.
        let kzg = call(Config::default(), &static_call(0x0a), &[], &PcsFrame::default());
        assert!(kzg.failure.is_some(), "KZG, not built in");
    }

    #[test]
    fn field_mul_in_the_pure_context_runs_by_default() {
        // PUSH1 3 PUSH1 2 FIELD_MUL STOP
        let code = [0x60, 3, 0x60, 2, FIELD_MUL, 0x00];
        let frame = [Frame::proof(V, KEY, MSG, &[], 100_000)];
        assert!(chain_with(&code).prove(&frame, 0).failure.is_none(), "runs by default");
        let mut chain = chain_with(&code);
        chain.config.field_mul_in_pure_context = false;
        assert!(chain.prove(&frame, 0).failure.is_some(), "halts when disabled");
    }
}
