# Gas: pi2-reference

Field GF(2^192) = GF(2^64)[y]/(y^3+y+1), GF(2^64) = GF(2)[x]/(x^64+x^4+x^3+x+1); `FIELD_MUL` 10 gas (provisional). Public input: `raw`. The contract is a leanPCS proof frame's PIOP contract, measured on the test machine (revm 27.1.0, Cancun rules, EIP-8141's pure context and EIP-8563's `KECCAKF1600` emulated). The frame's gas is the leanPCS EIP draft's (leanPCS 78afe640): a flat `PCS_GAS` of 5000 per proof frame and at most 16 claims a statement (the draft before had `PCS_STATEMENT_GAS` 60000 and up to 256 claims), without `FRAME_TX_INTRINSIC_COST` and the per-frame costs, as leanPCS's reports do.

| | |
|---|---:|
| execution (PIOP contract, pure context) | 22792 |
| proof frame data | 570 B: claim 66 B, statement 40 B, transcript 464 B |
| statement | 6 claims: 3 hashes given by the transcript, 3 encoded by the contract |
| proof frame gas | `limits.execution` 25392 (cold access 2600 included), `PCS_GAS` 5000: standard 39368 / floor 41480 → **41480** |
| code | 10272 B of 24576 (EIP-170) |
| deployment | init code 10296 B of 49152 (EIP-3860); execution 2089202; tx 2267834 (base and EIP-7976 floor included) |
| IR nodes computed | 521 products, 455 sums, 4 transcript and adapter hashes, 1 verifier check(s); memory 356 words |
| oracle | leanPCS's pi2 PIOP contract (evm_link), verifying build: 10571 B, execution 22026 (pure context); ours on the same (`raw`) layout 22792, +3.48% |

## Execution by phase

| phase | gas |
|---|---:|
| claims: written, hashed, the statement | 5864 |
| pi2: push formulas | 5004 |
| pi2: indicators (denominators) | 3843 |
| pi2: identity and claims | 2201 |
| pi2: the inversion | 1208 |
| transcript (the chain) | 1047 |
| pi2: indicators (block vanishing polynomials) | 915 |
| pi2: the row's cells (fold) | 843 |
| pi2: digits | 831 |
| pi2: public side (ports) | 550 |
| calldata reads | 408 |
| entry: lengths, no piop_key, no value | 73 |
| ending | 5 |

## Execution by instruction

| instruction | count | gas |
|---|---:|---:|
| FIELD_MUL | 521 | 5210 |
| PUSH2 | 1415 | 4245 |
| MSTORE | 621 | 3123 |
| MLOAD | 958 | 2874 |
| XOR | 542 | 1626 |
| KECCAKF1600 | 27 | 1620 |
| DUP1 | 457 | 1371 |
| PUSH1 | 387 | 1161 |
| MCOPY | 22 | 370 |
| PUSH8 | 122 | 366 |
| PUSH0 | 101 | 202 |
| CALLDATACOPY | 16 | 177 |
| CALLDATALOAD | 36 | 108 |
| SHR | 36 | 108 |
| PUSH32 | 12 | 36 |
| MSTORE8 | 10 | 30 |
| PUSH17 | 10 | 30 |
| AND | 7 | 21 |
| PUSH9 | 7 | 21 |
| JUMPI | 2 | 20 |
| CALLDATASIZE | 9 | 18 |
| OR | 6 | 18 |
| PUSH24 | 5 | 15 |
| JUMP | 1 | 8 |
| POP | 4 | 8 |
| ISZERO | 1 | 3 |
| CALLVALUE | 1 | 2 |
| JUMPDEST | 1 | 1 |
