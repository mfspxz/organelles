//! guardwire CLI — run a scenario file through the wire.
//!   guardwire <scenario.json> [--out report.json] [--root sandbox-dir]
//! Exit 0 iff the verdict is COMPLETED. Prints a human summary, then the full report.
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let path = match args.get(1) { Some(p) => p.clone(), None => { eprintln!("usage: guardwire <scenario.json> [--out report.json]"); return ExitCode::from(64); } };
    let text = match std::fs::read_to_string(&path) { Ok(t) => t, Err(e) => { eprintln!("cannot read {path}: {e}"); return ExitCode::from(66); } };
    let sc: serde_json::Value = match serde_json::from_str(&text) { Ok(v) => v, Err(e) => { eprintln!("bad scenario JSON: {e}"); return ExitCode::from(65); } };
    let root = args.iter().position(|a| a == "--root").and_then(|i| args.get(i + 1).cloned())
        .unwrap_or_else(|| "guardwire-sandbox".to_string());
    let report = guardwire::run_scenario(&sc, std::path::Path::new(&root));
    println!("── guardwire · {} ─────────────────────────────", path);
    for s in report["steps"].as_array().unwrap() {
        println!("  {} {:<10} {}", if s["ok"].as_bool().unwrap_or(false) { "✓" } else { "✗" }, s["step"].as_str().unwrap_or(""), s["detail"].as_str().unwrap_or(""));
    }
    println!("  verdict: {} · llm_calls: {} · head: {}…", report["verdict"].as_str().unwrap_or("?"), report["llm_calls"], &report["head_hash"].as_str().unwrap_or("")[..12.min(report["head_hash"].as_str().unwrap_or("").len())]);
    if let Some(i) = args.iter().position(|a| a == "--out") {
        if let Some(out) = args.get(i + 1) {
            if let Err(e) = std::fs::write(out, serde_json::to_string_pretty(&report).unwrap()) {
                eprintln!("cannot write report to {out}: {e}");
                return ExitCode::from(74);
            }
        }
    } else {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    }
    if report["verdict"] == "COMPLETED" { ExitCode::SUCCESS } else { ExitCode::from(2) }
}
