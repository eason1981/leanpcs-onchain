# Gas: pi2-reference

Field GF(2^192) = GF(2^64)[y]/(y^3+y+1), GF(2^64) = GF(2)[x]/(x^64+x^4+x^3+x+1); `FIELD_MUL` 10 gas (provisional). Public input: `raw`. Measured on the test machine (revm 27.1.0, Cancun rules, EIP-8141 frame introspection emulated). The `tx` rows leave out `FRAME_TX_INTRINSIC_COST` and the per-frame costs, as leanPCS's reports do.

| | |
|---|---:|
| execution | 31179 |
| calldata | 577 B (4 zero; stream 544 B): 9184 gas standard, 36928 floor |
| frame of PCS claims | 7 claims declared, 225 B; 4 checked by the contract |
| tx, pre-#15 draft (leanPCS 38432076, superseded), no frame | standard 40363 / floor 36928 → **40363** |
| tx, pre-#15 draft (leanPCS 38432076, superseded), with the frame and `pcs_gas` | standard 55963 / floor 63328 → **63328** |
| tx, ordinary call + `PCS_STATEMENT_GAS` (an early approximation of leanPCS PR #15) | standard 100363 / floor 96928 → **100363** |
| tx, EIP-8141 proof frame (contract verifier; bytes and execution only) | data 608 B, `limits.execution` 33779: standard 43507 / floor 38912 → **43507** |
| tx, merged design (leanPCS 05399590; estimate: proof frame + 84 B header + `PCS_STATEMENT_GAS`) | data 692 B, `limits.execution` 33779, `PCS_STATEMENT_GAS` 60000: standard 104851 / floor 104288 → **104851** (`PCS_VERIFY_GAS` 30000, mempool only, not counted) |
| code | 14278 B of 24576 (EIP-170) |
| deployment | init code 14302 B of 49152 (EIP-3860); execution 2891597; tx 3136293 (base and EIP-7976 floor included) |
| IR nodes computed | 798 products, 851 sums, 6 transcript and adapter hashes, 1 verifier check(s); memory 548 words |
| oracle | leanPCS's pi2 contract (evm_link), verifying build: 14328 B, execution 31212; ours on the same (`raw`) layout 31179, -0.11% |

## Execution by phase

| phase | gas |
|---|---:|
| pi2: indicators (denominators) | 8906 |
| pi2: push formulas | 8560 |
| claims: written, hashed, checked declared in the frame | 3397 |
| pi2: identity and claims | 2894 |
| pi2: the row's cells (fold) | 2296 |
| pi2: the inversion | 1208 |
| pi2: indicators (block vanishing polynomials) | 887 |
| pi2: digits | 831 |
| transcript (Keccak-256 chain) | 797 |
| calldata reads | 731 |
| pi2: public side (ports) | 502 |
| setup | 119 |
| entry: length, no value | 38 |
| ending | 13 |

## Execution by instruction

| instruction | count | gas |
|---|---:|---:|
| FIELD_MUL | 798 | 7980 |
| PUSH2 | 2243 | 6729 |
| MSTORE | 809 | 4654 |
| MLOAD | 1389 | 4167 |
| XOR | 858 | 2574 |
| DUP1 | 717 | 2151 |
| KECCAK256 | 10 | 1020 |
| PUSH8 | 216 | 648 |
| PUSH1 | 186 | 558 |
| SHR | 58 | 174 |
| CALLDATALOAD | 46 | 138 |
| CALLDATACOPY | 4 | 72 |
| JUMPI | 7 | 70 |
| FRAMEDATALOAD | 20 | 60 |
| AND | 14 | 42 |
| PUSH0 | 17 | 34 |
| PUSH9 | 8 | 24 |
| PUSH17 | 7 | 21 |
| PUSH24 | 6 | 18 |
| PUSH32 | 3 | 9 |
| JUMP | 1 | 8 |
| OR | 2 | 6 |
| PUSH7 | 2 | 6 |
| ISZERO | 1 | 3 |
| DUP2 | 1 | 3 |
| SWAP1 | 1 | 3 |
| CALLDATASIZE | 1 | 2 |
| CALLVALUE | 1 | 2 |
| FRAMEPARAM | 1 | 2 |
| JUMPDEST | 1 | 1 |
