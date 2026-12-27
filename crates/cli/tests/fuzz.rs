//! Differential fuzzing with a fixed seed: random mutations of a leanPCS proof frame (its bytes, its claim's lengths,
//! key and message, its statement, its length, its gas). On every input `LEANPCS_VERIFIER`, with this toolbox's
//! contract (the `raw` layout) or leanPCS's (the oracle) as the PIOP contract, must accept or reject alike, on this
//! toolbox's machine and on leanPCS's. `LPEVM_FUZZ_SEED` (hex, as a failure prints it) and `LPEVM_FUZZ_CASES` override
//! the seed and the number of cases.

use lpevm_cli::Fixture;
use lpevm_codegen::Raw;
use lpevm_ir::hash::pcs_statement;
use lpevm_machine::{Chain, Config, TX_MAX_GAS_LIMIT};

const SEED: u64 = 0x8141_0f15_ed5e_ed01;
const CASES: usize = 10_000;

/// SplitMix64: small, and the same on every platform.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform below `n`; 0 when `n` is 0.
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn byte(&mut self) -> u8 {
        self.next() as u8
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

/// One input: the frame's `data` and gas.
#[derive(Clone, Debug)]
struct Case {
    data: Vec<u8>,
    gas: u64,
}

/// What the mutations need of the honest frame: its claims, and the gas each PIOP contract needs (the larger and the
/// smaller).
struct Honest {
    claims: Vec<Vec<u8>>,
    most: u64,
    least: u64,
}

/// Where the statement is: after the 66-byte claim.
const STATEMENT_AT: usize = 66;

fn mutate(rng: &mut Rng, honest: &Honest, case: &mut Case) -> String {
    let len = case.data.len();
    match rng.below(12) {
        0 => {
            let at = rng.below(len);
            let bit = rng.below(8);
            case.data[at] ^= 1 << bit;
            format!("byte {at} bit {bit}")
        }
        1 => {
            let at = rng.below(len);
            case.data[at] = rng.byte();
            format!("byte {at} set")
        }
        2 => {
            let n = 1 + rng.below(40);
            case.data.truncate(len.saturating_sub(n));
            format!("{n} shorter")
        }
        3 => {
            let n = 1 + rng.below(40);
            let tail = rng.bytes(n);
            case.data.extend(tail);
            format!("{n} longer")
        }
        4 if len >= 2 => {
            let k = [32, 52, 60, 33, 31, 64][rng.below(6)];
            let m = [32, 40, 64, 31, 65][rng.below(5)];
            case.data[..2].copy_from_slice(&[k, m]);
            format!("k {k} m {m}")
        }
        5 if len >= 34 => {
            let at = 22 + rng.below(12);
            case.data[at] = 1 + rng.below(255) as u8;
            format!("piop_key byte {at} nonzero")
        }
        6 if len >= STATEMENT_AT => {
            case.data[34..STATEMENT_AT].fill(0);
            "a zero message (the signature hash)".into()
        }
        7 if len >= STATEMENT_AT + 40 => {
            // The statement of the claims reordered, one dropped, or one twice.
            let mut claims = honest.claims.clone();
            let what = match rng.below(3) {
                0 => {
                    let (i, j) = (rng.below(claims.len()), rng.below(claims.len()));
                    claims.swap(i, j);
                    format!("claims {i} and {j} swapped")
                }
                1 if claims.len() > 1 => {
                    let k = rng.below(claims.len());
                    claims.remove(k);
                    format!("claim {k} dropped")
                }
                _ => {
                    let k = rng.below(claims.len());
                    claims.push(claims[k].clone());
                    format!("claim {k} twice")
                }
            };
            case.data[STATEMENT_AT..STATEMENT_AT + 40].copy_from_slice(&pcs_statement(&claims));
            format!("the statement of the {what}")
        }
        8 if len >= STATEMENT_AT + 40 => {
            let random = rng.bytes(40);
            case.data[STATEMENT_AT..STATEMENT_AT + 40].copy_from_slice(&random);
            "a random statement".into()
        }
        9 => {
            case.gas = honest.most + rng.below(1_000) as u64;
            format!("gas {}, enough for both", case.gas)
        }
        10 => {
            case.gas = honest.least - 1 - rng.below(1_000) as u64;
            format!("gas {}, short for both", case.gas)
        }
        _ => "unchanged".into(),
    }
}

#[test]
fn ours_and_the_oracle_agree_on_random_inputs() {
    let seed = std::env::var("LPEVM_FUZZ_SEED").map_or(SEED, |s| {
        let hex = s.strip_prefix("0x").expect("a seed in hex, 0x…");
        u64::from_str_radix(hex, 16).expect("a seed in hex")
    });
    let cases = std::env::var("LPEVM_FUZZ_CASES").map_or(CASES, |s| s.parse().expect("a number"));
    let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let root = std::env::var_os("LPEVM_FIXTURES").map_or_else(|| workspace.join("fixtures"), |d| workspace.join(d));
    let mut fuzzed = 0;
    let mut dirs: Vec<_> = std::fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for dir in dirs {
        let f = Fixture::read(&dir).unwrap();
        let Some(oracle) = &f.oracle else { continue };
        let ours = f.contract(&Raw, false).code;
        let theirs = &oracle.code.0;
        let config = Config::default();
        let chains = [ours.as_slice(), theirs.as_slice()].map(|code| {
            let mut up = evm_link::machine::Chain::default();
            up.install(f.address(), code);
            (f.chain(config, code), up)
        });
        let data = lpevm_gas::frame_data(&Raw, &f.proof);
        let needs: Vec<u64> = chains
            .iter()
            .map(|(c, _)| c.proof_frame_execution(&data).expect("a proof frame"))
            .collect();
        let honest = Honest {
            claims: f.proof.claims.iter().map(|c| c.0.clone()).collect(),
            most: needs.iter().copied().max().unwrap(),
            least: needs.iter().copied().min().unwrap(),
        };
        let base = Case {
            data,
            gas: TX_MAX_GAS_LIMIT,
        };
        let mut rng = Rng(seed);
        let (mut accepted, mut mutated_accepted, mut rejected) = (0, 0, 0);
        for n in 0..cases {
            let mut case = base.clone();
            let what: Vec<String> = (0..1 + rng.below(3))
                .map(|_| mutate(&mut rng, &honest, &mut case))
                .collect();
            let verdicts: Vec<bool> = chains
                .iter()
                .flat_map(|(ours, up): &(Chain, evm_link::machine::Chain)| {
                    [
                        ours.leanpcs_verifier(&case.data, case.gas).accepted,
                        up.leanpcs_verifier(&case.data, case.gas).accepted,
                    ]
                })
                .collect();
            assert!(
                verdicts.iter().all(|&v| v == verdicts[0]),
                "case {n} (seed {seed:#x}): {what:?}: {verdicts:?}"
            );
            if !verdicts[0] {
                rejected += 1;
            } else {
                accepted += 1;
                if what.iter().any(|w| w != "unchanged") {
                    mutated_accepted += 1;
                }
            }
        }
        println!(
            "{}: {cases} cases, {accepted} accepted ({mutated_accepted} mutated), {rejected} rejected",
            dir.display()
        );
        assert!(
            mutated_accepted > 0 && rejected > 0,
            "mutated cases reach both verdicts"
        );
        fuzzed += 1;
    }
    assert!(fuzzed > 0, "no instance with an oracle under {}", root.display());
}
