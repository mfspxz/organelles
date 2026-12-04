//! Lane 9 (clean re-derivation) — bus probe process.
//!
//! Drives the six re-derived organelles through real governed hosts
//! with durable ORL1 receipt logs enabled, and writes the artifacts
//! an independent oracle verifies from disk:
//!   results.json     — one record per bus call (receipt id + output)
//!   a-receipts.orl1  — host A log: gates + fail-closed shells
//!   b-receipts.orl1  — host B log: provisioned broker cycle
//!   c-receipts.orl1  — host C log: provisioned model-call lane
//!   provider-requests.log — the fixture provider's own request log
//!   stats-feed.jsonl — evidence->statistics adapter records (S1-S3)
//!
//! Usage: lane9_bus_probe <out_dir> <provider_binary>

use organelle_equivalence::build_host;
use organelle_host::Host;
use organelle_manifest::Transport;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;

const SECRET: &str = "lane9-fixture-secret-7f3a";

fn call(
    host: &Host,
    caps: &[&str],
    codon: &str,
    op: &str,
    input: Value,
) -> Value {
    let grant = host.issue_grant(
        "lane9-probe",
        caps.iter().map(|s| s.to_string()).collect(),
        300,
    );
    match host.call_with_grant(&grant, Some("lane9-probe"), Transport::Native, codon, op, input) {
        Ok(ok) => json!({
            "receipt_id": ok.receipt_id,
            "verdict": "ok",
            "output": ok.output,
        }),
        Err(e) => json!({
            "receipt_id": e.receipt_id,
            "verdict": format!("{:?}", e.verdict).to_lowercase(),
            "error": e.reason,
        }),
    }
}

fn record(results: &mut Vec<Value>, log: &str, codon: &str, op: &str, r: Value) {
    let mut rec = r;
    rec["log"] = json!(log);
    rec["codon"] = json!(codon);
    rec["op"] = json!(op);
    results.push(rec);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let out = PathBuf::from(&args[1]);
    let provider_bin = &args[2];
    std::fs::create_dir_all(&out).unwrap();
    let mut results: Vec<Value> = Vec::new();

    // ---- Host A: gates + fail-closed shells via build_host --------
    let outbox = out.join("outbox");
    let cas = out.join("cas");
    std::fs::create_dir_all(&outbox).unwrap();
    std::fs::create_dir_all(&cas).unwrap();
    let host_a = build_host(
        outbox.to_str().unwrap(),
        cas.to_str().unwrap(),
    );
    host_a
        .enable_receipt_log(out.join("a-receipts.orl1").to_str().unwrap())
        .expect("host A receipt log");

    let ev_pos = call(
        &host_a,
        &[],
        "ev",
        "gate",
        json!({"claim": "golden path regression gate passes on the proof kernel", "status": "VERIFIED"}),
    );
    record(&mut results, "a", "ev", "gate", ev_pos.clone());
    let ev_neg = call(
        &host_a,
        &[],
        "ev",
        "gate",
        json!({"claim": "the whole system is 100% production ready", "status": "PASS"}),
    );
    record(&mut results, "a", "ev", "gate", ev_neg.clone());
    let eg_pos = call(
        &host_a,
        &[],
        "eg",
        "verify",
        json!({"artifact_hash_hex": "ab".repeat(32), "agent": "lane9-probe", "claim": "the canonical wiring reproduces at level 5"}),
    );
    record(&mut results, "a", "eg", "verify", eg_pos.clone());
    record(
        &mut results,
        "a",
        "eg",
        "verify",
        call(
            &host_a,
            &[],
            "eg",
            "verify",
            json!({"artifact_hash_hex": "ab".repeat(32), "agent": "lane9-probe", "claim": ""}),
        ),
    );
    record(
        &mut results,
        "a",
        "eg",
        "promote",
        call(
            &host_a,
            &[],
            "eg",
            "promote",
            json!({"artifact_hash_hex": "ab".repeat(32), "receipts": [], "quorum": 1}),
        ),
    );
    record(
        &mut results,
        "a",
        "cv",
        "gas_costs",
        call(&host_a, &[], "cv", "gas_costs", json!({})),
    );
    record(
        &mut results,
        "a",
        "cv",
        "execute",
        call(&host_a, &[], "cv", "execute", json!({})),
    );
    record(
        &mut results,
        "a",
        "ks",
        "roles",
        call(&host_a, &[], "ks", "roles", json!({})),
    );
    record(
        &mut results,
        "a",
        "cb",
        "receipts",
        call(&host_a, &["cred.broker"], "cb", "receipts", json!({})),
    );
    let ml_shell = call(
        &host_a,
        &["model.call"],
        "ml",
        "chat",
        json!({"messages": [{"role": "user", "content": "say hello"}]}),
    );
    record(&mut results, "a", "ml", "chat", ml_shell);

    // ---- Host B: provisioned broker cycle --------------------------
    use ref_credential_broker::{Broker, CredentialRef, MemoryBackend, Placement};
    let reference = CredentialRef::new("lane9-fixture-cred", "default").unwrap();
    let backend = MemoryBackend::new();
    backend.insert(reference, SECRET, Placement::BearerHeader);
    let broker = Arc::new(Broker::with_host_transport(backend));
    let host_b = Host::new();
    host_b
        .set_write_roots(vec![out.clone()])
        .expect("host B write roots");
    host_b
        .set_egress_policy(
            organelle_host::EgressPolicy::allowlist(&["127.0.0.1", "localhost"]).unwrap(),
        );
    host_b
        .enable_receipt_log(out.join("b-receipts.orl1").to_str().unwrap())
        .expect("host B receipt log");
    host_b
        .register(ref_credential_broker::organelle_with_broker(broker))
        .unwrap();
    let bcaps = &["cred.verify", "cred.grant", "cred.broker"];
    let ref_json = json!({"name": "lane9-fixture-cred", "scope": "default"});
    record(
        &mut results,
        "b",
        "cb",
        "verify",
        call(&host_b, bcaps, "cb", "verify", json!({"ref": ref_json, "presented": SECRET})),
    );
    record(
        &mut results,
        "b",
        "cb",
        "verify",
        call(&host_b, bcaps, "cb", "verify", json!({"ref": ref_json, "presented": "not-the-secret"})),
    );
    let granted = call(
        &host_b,
        bcaps,
        "cb",
        "grant",
        json!({"ref": ref_json, "scope_hosts": ["127.0.0.1"], "ttl_secs": 60, "max_uses": 1}),
    );
    let handle = granted["output"]["handle"]["id"].as_str().unwrap_or("").to_string();
    record(&mut results, "b", "cb", "grant", granted);
    record(
        &mut results,
        "b",
        "cb",
        "receipts",
        call(&host_b, bcaps, "cb", "receipts", json!({})),
    );
    record(
        &mut results,
        "b",
        "cb",
        "revoke",
        call(&host_b, bcaps, "cb", "revoke", json!({"handle": handle})),
    );
    record(
        &mut results,
        "b",
        "cb",
        "redeem",
        call(
            &host_b,
            bcaps,
            "cb",
            "redeem",
            json!({"handle": handle, "url": "http://127.0.0.1/", "method": "GET"}),
        ),
    );

    // ---- Host C: provisioned model-call lane -----------------------
    let port_file = out.join("provider.port");
    let request_log = out.join("provider-requests.log");
    let mut provider = std::process::Command::new(provider_bin)
        .arg(&port_file)
        .arg(&request_log)
        .spawn()
        .expect("spawn fixture provider");
    let mut port = 0u16;
    for _ in 0..100 {
        if let Ok(s) = std::fs::read_to_string(&port_file) {
            if let Ok(p) = s.trim().parse() {
                port = p;
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(port != 0, "fixture provider did not report a port");

    use ref_model_call_live::{
        FailoverPolicy, Lane, ModelCaller, ModelStrategy, NoCredentials, NoGuard, NoopSink,
        RouterConfig,
    };
    let config = RouterConfig {
        lanes: vec![Lane {
            name: "fixture".to_string(),
            base_url: format!("http://127.0.0.1:{port}/v1"),
            credential: None,
            models: vec!["fixture-model-1".to_string()],
            strategy: ModelStrategy::PoolOrder,
            timeout_ms: 5000,
            model_timeouts_ms: vec![],
            max_response_bytes: 1_000_000,
            allow_http: true,
            abort_lane_on_429: false,
            headers: vec![],
        }],
        aliases: vec![],
        failover: FailoverPolicy {
            failover_statuses: vec![401, 403, 404, 429],
            failover_on_5xx: true,
            failover_on_transport_error: true,
            max_attempts: Some(1),
        },
    };
    let caller = ModelCaller::host(config, NoCredentials, NoGuard, NoopSink).unwrap();
    let host_c = Host::new();
    host_c
        .set_write_roots(vec![out.clone()])
        .expect("host C write roots");
    host_c
        .set_egress_policy(
            organelle_host::EgressPolicy::allowlist(&["127.0.0.1", "localhost"]).unwrap(),
        );
    host_c
        .enable_receipt_log(out.join("c-receipts.orl1").to_str().unwrap())
        .expect("host C receipt log");
    host_c
        .register(ref_model_call_live::organelle_with_caller(Arc::new(caller)))
        .unwrap();
    let ml_live = call(
        &host_c,
        &["model.call"],
        "ml",
        "chat",
        json!({"messages": [{"role": "user", "content": "say hello"}], "model": "fixture/fixture-model-1"}),
    );
    record(&mut results, "c", "ml", "chat", ml_live.clone());
    let _ = provider.kill();

    // ---- Evidence -> statistics adapter records --------------------
    // The locked rule: transport success alone never proves a task.
    // ProvenOk requires gate verdicts as its basis.
    let http_status = ml_live["output"]["http_status"].as_i64().unwrap_or(0);
    let ev_admitted = ev_pos["output"]["admitted"].as_bool().unwrap_or(false);
    let ev_blocked = ev_neg["output"]["admitted"].as_bool().map(|a| !a).unwrap_or(false);
    let eg_verdict = eg_pos["output"]["verdict"].as_i64().unwrap_or(0);
    let stats = vec![
        json!({
            "case": "S1", "transport_status": http_status,
            "evidence_gate_admitted": ev_admitted, "epistemic_gate_verdict": eg_verdict,
            "outcome": if http_status == 200 && ev_admitted && eg_verdict == 1 { "ProvenOk" } else { "Unknown" }
        }),
        json!({
            "case": "S2", "transport_status": http_status,
            "evidence_gate_admitted": !ev_blocked, "epistemic_gate_verdict": null,
            "outcome": if ev_blocked { "VerificationFailed" } else { "Unknown" }
        }),
        json!({
            "case": "S3", "transport_status": http_status,
            "evidence_gate_admitted": null, "epistemic_gate_verdict": null,
            "outcome": "Unknown"
        }),
    ];
    let mut feed = String::new();
    for s in &stats {
        feed.push_str(&s.to_string());
        feed.push('\n');
    }
    std::fs::write(out.join("stats-feed.jsonl"), feed).unwrap();

    std::fs::write(
        out.join("results.json"),
        serde_json::to_string_pretty(&results).unwrap(),
    )
    .unwrap();
    println!("probe wrote {} call records", results.len());
}
