//! `lpevm`: see `lpevm help`.

use std::path::{Path, PathBuf};

use lpevm_cli::{Fixture, adapter, read_thresholds};
use lpevm_codegen::{Options, compile, creation_code};
use lpevm_gas::Report;
use lpevm_ir::format;
use lpevm_machine::Config;

const HELP: &str = "lpevm: recorded verifiers to EVM contracts

  lpevm compile <program.json> [--adapter raw|statement-root] [--measure] [--deploy]
      (the adapter defaults to raw: leanPCS's calldata, the public input the proof frame's message)
      the contract's runtime code (or, with --deploy, its creation code) as hex on stdout
  lpevm adapter <fixture-dir>
      the public-input adapter the fixture's instance names, on stdout
  lpevm interface <fixture-dir> <name>
      a Solidity interface with NatSpec for the fixture's contract (calldata, checks, limitations) on stdout
  lpevm verify <fixture-dir> [--field-mul-gas N]
      run the fixture's leanPCS proof frame on the test machine (LEANPCS_VERIFIER, the contract its PIOP contract);
      exit 1 unless it is accepted
  lpevm report <fixture-dir> <name> <out-dir> [--field-mul-gas N]
      write <out-dir>/<name>.json and <out-dir>/<name>.md
  lpevm check-gas <fixture-dir> <name> <gas-dir> [--baseline <dir>]
      recompute the report and check it against <gas-dir>/thresholds.json and the committed <gas-dir>/<name>.json;
      the regression bound is taken against <dir>/<name>.json (the base branch's report) when it exists
";

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("lpevm: {msg}");
    std::process::exit(2)
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1).cloned())
}

fn config(args: &[String], field: lpevm_field::FieldId) -> Config {
    let mut c = Config {
        field,
        ..Config::default()
    };
    if let Some(v) = flag_value(args, "--field-mul-gas") {
        c.field_mul_gas = v.parse().unwrap_or_else(|_| fail("--field-mul-gas takes a number"));
    }
    c
}

fn fixture(dir: &str) -> Fixture {
    Fixture::read(Path::new(dir)).unwrap_or_else(|e| fail(e))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("compile") if args.len() >= 2 => {
            let text = std::fs::read_to_string(&args[1]).unwrap_or_else(|e| fail(e));
            let program = format::read_program(&text).unwrap_or_else(|e| fail(e));
            let name = flag_value(&args, "--adapter").unwrap_or_else(|| "raw".into());
            let adapter = adapter(&name).unwrap_or_else(|| fail(format!("no adapter {name}")));
            let measure = args.iter().any(|a| a == "--measure");
            let contract = compile(
                &program,
                &Options {
                    adapter: adapter.as_ref(),
                    measure,
                },
            );
            let code = if args.iter().any(|a| a == "--deploy") {
                creation_code(&contract.code)
            } else {
                contract.code
            };
            println!("{}", lpevm_ir::hex::encode(&code));
        }
        Some("adapter") if args.len() >= 2 => {
            println!("{}", fixture(&args[1]).instance.public_input);
        }
        Some("interface") if args.len() >= 3 => {
            let f = fixture(&args[1]);
            let adapter = f.adapter();
            print!(
                "{}",
                lpevm_codegen::natspec::interface(&args[2], &f.program, adapter.as_ref())
            );
        }
        Some("verify") if args.len() >= 2 => {
            let f = fixture(&args[1]);
            let adapter = f.adapter();
            let contract = f.contract(adapter.as_ref(), false);
            let v = f.verify(config(&args, f.program.field), &contract.code);
            match (v.accepted, v.outcome) {
                (true, Some(out)) => println!(
                    "accepted: limits.execution {} gas (the cold access included), code {} B",
                    out.execution,
                    contract.code.len()
                ),
                (_, out) => {
                    let why = out.map(|o| o.failure.unwrap_or_else(|| "another statement".into()));
                    println!(
                        "rejected: {}",
                        why.unwrap_or_else(|| "not a leanPCS proof frame".into())
                    );
                    std::process::exit(1);
                }
            }
        }
        Some("report") if args.len() >= 4 => {
            let f = fixture(&args[1]);
            let report = f
                .report(&args[2], config(&args, f.program.field))
                .unwrap_or_else(|e| fail(e));
            let out = PathBuf::from(&args[3]);
            std::fs::create_dir_all(&out).unwrap_or_else(|e| fail(e));
            let json = serde_json::to_string_pretty(&report).expect("a report") + "\n";
            std::fs::write(out.join(format!("{}.json", args[2])), json).unwrap_or_else(|e| fail(e));
            std::fs::write(out.join(format!("{}.md", args[2])), report.markdown()).unwrap_or_else(|e| fail(e));
            print!("{}", report.markdown());
        }
        Some("check-gas") if args.len() >= 4 => {
            let f = fixture(&args[1]);
            let name = &args[2];
            let gas = Path::new(&args[3]);
            let thresholds = read_thresholds(&gas.join("thresholds.json")).unwrap_or_else(|e| fail(e));
            let t = thresholds
                .get(name)
                .unwrap_or_else(|| fail(format!("no thresholds for {name}")));
            let text = std::fs::read_to_string(gas.join(format!("{name}.json"))).unwrap_or_else(|e| fail(e));
            let committed: Report = serde_json::from_str(&text).unwrap_or_else(|e| fail(e));
            let config = Config {
                field: f.program.field,
                field_mul_gas: t.field_mul_gas,
                ..Config::default()
            };
            let report = f.report(name, config).unwrap_or_else(|e| fail(e));
            // The regression is measured against the base branch's report: against the committed one it would always be
            // zero, since the committed report must be the current one (below).
            let baseline = match args.iter().position(|a| a == "--baseline") {
                Some(i) => {
                    let dir = args.get(i + 1).unwrap_or_else(|| fail("--baseline needs a directory"));
                    let path = Path::new(dir).join(format!("{name}.json"));
                    match std::fs::read_to_string(&path) {
                        Ok(text) => Some(serde_json::from_str::<Report>(&text).unwrap_or_else(|e| fail(e))),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            println!(
                                "no baseline report {}: a new instance, regression not checked",
                                path.display()
                            );
                            None
                        }
                        Err(e) => fail(e),
                    }
                }
                None => None,
            };
            let mut broken = lpevm_gas::check(&report, baseline.as_ref().unwrap_or(&committed), t);
            // The committed report must be the current one; compared as text, since the JSON parser does not
            // round-trip every float exactly.
            let md = std::fs::read_to_string(gas.join(format!("{name}.md"))).unwrap_or_default();
            let json = serde_json::to_string_pretty(&report).expect("a report") + "\n";
            if json != text || report.markdown() != md {
                broken.push(format!(
                    "{}/{name}.json or .md is stale (execution {} → {}): regenerate it with `lpevm report`",
                    gas.display(),
                    committed.execution,
                    report.execution
                ));
            }
            if broken.is_empty() {
                println!(
                    "gas within thresholds: execution {}, proof frame gas {}, code {} B",
                    report.execution, report.tx.total, report.code_bytes
                );
            } else {
                broken.iter().for_each(|b| println!("threshold broken: {b}"));
                std::process::exit(1);
            }
        }
        _ => {
            print!("{HELP}");
            if !matches!(args.first().map(String::as_str), Some("help") | None) {
                std::process::exit(2);
            }
        }
    }
}
