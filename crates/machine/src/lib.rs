// Adapted from leanPCS (https://github.com/leanEthereum/leanPCS, commit 38432076, crates/evm_link/src/machine.rs;
// Copyright (c) 2026 leanEthereum, MIT OR Apache-2.0): revm with `FIELD_MUL`, EIP-8141's frame introspection over a
// frame of PCS claims, and each instruction's gas. Here the field and `FIELD_MUL`'s gas are parameters, and the gas is
// attributed by `step`/`step_end`.
//! The EVM verifier contracts run on in tests: the official revm, unforked, with three instructions added through
//! `insert_instruction`:
//!
//! - `FIELD_MUL` (`0x1f`, the leanPCS EIP drafts' `MULFIELD`, unassigned on mainnet): pops two words, pushes the
//!   product of their low bytes in the configured field ([`Config::field`]); its gas is [`Config::field_mul_gas`].
//! - EIP-8141's `FRAMEPARAM` (`0xb3`, 2 gas): the frame's index on top, the parameter below (`0x02` its mode, `0x04`
//!   the length of its `data`).
//! - EIP-8141's `FRAMEDATALOAD` (`0xb1`, 3 gas): the offset on top, the frame's index below; the word of the frame's
//!   `data` at the offset, zero past its end.
//!
//! The operand order is the one leanPCS's test machine uses, so that its contracts and this toolbox's run on either.
//! A transaction's frames are the test's: a [`PcsFrame`] stands for a block that proves the claims it declares (its
//! `data` is `PCS_SCHEME`, then each claim's Keccak-256).
//!
//! Gas: transactions run under Cancun rules (no calldata floor), so the gas revm reports separates into the base cost,
//! the calldata at the standard rate, and the execution ([`Outcome::execution`]); the pricing of frame transactions and
//! of the EIP-7976 floor is applied on top by `lpevm-gas`.

use std::cell::RefCell;

use lpevm_field::FieldId;
use revm::bytecode::Bytecode;
use revm::context::result::{ExecutionResult, Output};
use revm::context::{Context, TxEnv};
use revm::database::{CacheDB, EmptyDB};
use revm::handler::{MainBuilder, MainContext};
use revm::inspector::{InspectCommitEvm, Inspector};
use revm::interpreter::interpreter_types::{InterpreterTypes, Jumps, StackTr};
use revm::interpreter::{InstructionContext, InstructionResult, Interpreter, gas};
use revm::primitives::hardfork::SpecId;
use revm::primitives::{Address, Bytes, TxKind, keccak256};
use revm::state::AccountInfo;

pub use revm::primitives::U256;

pub const FIELD_MUL: u8 = 0x1f;
pub const FRAMEDATALOAD: u8 = 0xb1;
pub const FRAMEPARAM: u8 = 0xb3;
const FRAMEPARAM_MODE: u8 = 0x02;
const FRAMEPARAM_LEN: u8 = 0x04;
const FRAMEDATALOAD_GAS: u64 = 3;
const FRAMEPARAM_GAS: u64 = 2;
/// EIP-8288's mode of a dependency verification frame.
pub const DEP_VERIFY_FRAME_MODE: u8 = 4;
/// The leanPCS EIP draft's scheme byte of a frame of PCS claims.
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
}

impl Default for Config {
    fn default() -> Self {
        Self {
            field: FieldId::Gf2_192,
            field_mul_gas: 10,
        }
    }
}

/// A frame as EIP-8141's introspection shows it: its mode and its `data`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub mode: u8,
    pub data: Vec<u8>,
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
        frames.push(Frame {
            mode: self.mode,
            data: self.data(),
        });
        frames
    }
}

#[derive(Default)]
struct Running {
    config: Config,
    frames: Vec<Frame>,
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
        let data = &r.frames.get(usize::try_from(*index).ok()?)?.data;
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

    /// Run a transaction and keep what it changes. Each starts cold (EIP-2929).
    pub fn run(
        &mut self,
        from: Address,
        to: TxKind,
        data: &[u8],
        value: U256,
        pcs: &PcsFrame,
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
            .gas_limit(100_000_000)
            .build()
            .expect("a transaction");
        RUNNING.set(Running {
            config: self.config,
            frames: pcs.frames(),
        });
        let mut evm = Context::mainnet()
            .with_db(&mut self.db)
            .modify_cfg_chained(|cfg| cfg.spec = SpecId::CANCUN)
            .modify_block_chained(|block| block.gas_limit = u64::MAX)
            .build_mainnet_with_inspector(GasByPc::default());
        evm.instruction.insert_instruction(FIELD_MUL, field_mul);
        evm.instruction.insert_instruction(FRAMEPARAM, frame_param);
        evm.instruction.insert_instruction(FRAMEDATALOAD, frame_data_load);
        let result = evm.inspect_tx_commit(tx).expect("a valid transaction");
        let inspector = std::mem::take(&mut evm.inspector);
        RUNNING.take();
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
}
