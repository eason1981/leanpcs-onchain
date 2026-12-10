//! Differential fuzzing with a fixed seed: random mutations of the calldata, the claims and the frame (its mode,
//! scheme, index, the frames before it, the calldata's length, the call's value). On every input this toolbox's
//! contract (the `raw` layout) and leanPCS's (the oracle) must accept or reject alike, on this toolbox's machine and,
//! without value, on leanPCS's. `LPEVM_FUZZ_SEED` (hex, as a failure prints it) and `LPEVM_FUZZ_CASES` override the
//! seed and the number of cases.

use lpevm_cli::Fixture;
use lpevm_codegen::Raw;
use lpevm_machine::{Chain, Config, Frame, PcsFrame, U256, VERIFIER};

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

/// One input: calldata, the transaction's frames, the call's value.
#[derive(Clone, Debug)]
struct Case {
    data: Vec<u8>,
    frame: PcsFrame,
    value: u8,
}

fn mutate(rng: &mut Rng, case: &mut Case) -> String {
    let claims = &mut case.frame.claims;
    match rng.below(16) {
        0 => {
            let at = rng.below(case.data.len());
            let bit = rng.below(8);
            case.data[at] ^= 1 << bit;
            format!("calldata byte {at} bit {bit}")
        }
        1 => {
            let at = rng.below(case.data.len());
            case.data[at] = rng.byte();
            format!("calldata byte {at} set")
        }
        2 => {
            let n = 1 + rng.below(40);
            case.data.truncate(case.data.len().saturating_sub(n));
            format!("calldata {n} shorter")
        }
        3 => {
            let n = 1 + rng.below(40);
            let tail = rng.bytes(n);
            case.data.extend(tail);
            format!("calldata {n} longer")
        }
        4 => {
            let i = rng.below(3) as u8;
            *case.data.last_mut().unwrap() = i;
            format!("frame index {i}")
        }
        5 if claims.iter().any(|c| !c.is_empty()) => {
            let k = rng.below(claims.len());
            if claims[k].is_empty() {
                return "an empty claim left".into();
            }
            let at = rng.below(claims[k].len());
            claims[k][at] ^= 1 << rng.below(8);
            format!("claim {k} byte {at} flipped")
        }
        6 if claims.len() > 1 => {
            let (i, j) = (rng.below(claims.len()), rng.below(claims.len()));
            claims.swap(i, j);
            format!("claims {i} and {j} swapped")
        }
        7 if !claims.is_empty() => {
            let k = rng.below(claims.len());
            claims.remove(k);
            format!("claim {k} removed")
        }
        8 if !claims.is_empty() => {
            let k = rng.below(claims.len());
            claims.push(claims[k].clone());
            format!("claim {k} appended again")
        }
        9 if !claims.is_empty() => {
            let k = rng.below(claims.len());
            let len = claims[k].len();
            claims[k] = rng.bytes(len);
            format!("claim {k} random")
        }
        10 => {
            let k = rng.below(claims.len() + 1);
            let n = rng.below(200);
            let random = rng.bytes(n);
            claims.insert(k, random);
            format!("a random claim at {k}")
        }
        11 => {
            case.frame.mode = rng.below(6) as u8;
            format!("mode {}", case.frame.mode)
        }
        12 => {
            case.frame.scheme = if rng.below(2) == 0 {
                rng.byte()
            } else {
                0x12 ^ (1 << rng.below(8))
            };
            format!("scheme {:#x}", case.frame.scheme)
        }
        13 => {
            // A frame before the PCS frame, the index moved with it or not.
            let mode = rng.below(6) as u8;
            let data = match rng.below(3) {
                0 => case.frame.data(),
                1 => [&[0x12][..], &rng.bytes(64)].concat(),
                _ => {
                    let n = rng.below(100);
                    rng.bytes(n)
                }
            };
            case.frame.before.insert(0, Frame::new(mode, data));
            let moved = rng.below(2) == 0;
            if moved {
                let i = case.data.last_mut().unwrap();
                *i = i.wrapping_add(1);
            }
            format!("a mode-{mode} frame before, index moved: {moved}")
        }
        14 => {
            case.value = 1;
            "value 1".into()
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
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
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
        let base = Case {
            data: f.calldata(&Raw),
            frame: f.frame(),
            value: 0,
        };
        let mut rng = Rng(seed);
        let (mut accepted, mut mutated_accepted, mut rejected) = (0, 0, 0);
        for n in 0..cases {
            let mut case = base.clone();
            let what: Vec<String> = (0..1 + rng.below(3)).map(|_| mutate(&mut rng, &mut case)).collect();
            let run = |code: &[u8]| {
                let mut chain = Chain::new(Config::default());
                chain.install(VERIFIER, code);
                let value = U256::from(case.value);
                chain
                    .call_with_value(VERIFIER, &case.data, value, &case.frame)
                    .attests()
            };
            let mut verdicts = vec![run(&ours), run(theirs)];
            if case.value == 0 {
                let up = up_frame(&case.frame);
                verdicts.push(evm_link::machine::call(&ours, &[], &case.data, &up).attests());
                verdicts.push(evm_link::machine::call(theirs, &[], &case.data, &up).attests());
            }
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
    }
}

fn up_frame(f: &PcsFrame) -> evm_link::machine::PcsFrame {
    let mut up = evm_link::machine::PcsFrame::of(f.claims.iter().cloned());
    up.before = f
        .before
        .iter()
        .map(|b| evm_link::machine::Frame {
            mode: b.mode,
            data: b.data.clone(),
        })
        .collect();
    up.mode = f.mode;
    up.scheme = f.scheme;
    up
}
