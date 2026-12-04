//! Lane 9 (clean re-derivation) — credential cluster bus fixtures.
//!
//! Written fresh for the canonical tree from the Lane E report's case
//! descriptions, against the canonical crate APIs. Covers the three
//! organelles Lane E wired in its (flagged, untouched) working copy:
//! ref-keystore (`ks`), ref-credential-broker (`cb`),
//! ref-model-call-live (`ml`).
//!
//! Every call goes through a real `Host` with host-issued grants —
//! the governed bus path, not the pure APIs.

use organelle_equivalence::build_host;
use organelle_host::{CallVerdict, Host};
use organelle_manifest::Transport;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

fn scratch(tag: &str) -> (String, String) {
    let base = std::env::temp_dir().join(format!("lane9-cred-{tag}-{}", std::process::id()));
    let outbox = base.join("outbox");
    let cas = base.join("cas");
    std::fs::create_dir_all(&outbox).unwrap();
    std::fs::create_dir_all(&cas).unwrap();
    (
        outbox.to_string_lossy().into_owned(),
        cas.to_string_lossy().into_owned(),
    )
}

fn bus_call(
    host: &Host,
    caller: &str,
    caps: &[&str],
    codon: &str,
    op: &str,
    input: Value,
) -> Result<Value, (CallVerdict, String)> {
    let grant = host.issue_grant(
        caller,
        caps.iter().map(|s| s.to_string()).collect(),
        300,
    );
    host.call_with_grant(&grant, Some(caller), Transport::Native, codon, op, input)
        .map(|ok| ok.output)
        .map_err(|e| (e.verdict, e.reason))
}

#[test]
fn keystore_roles_through_bus() {
    let (outbox, cas) = scratch("ks");
    let host = build_host(&outbox, &cas);
    let out = bus_call(&host, "lane9", &[], "ks", "roles", json!({}))
        .expect("ks/roles must succeed through the bus");
    let roles: Vec<&str> = out["roles"]
        .as_array()
        .expect("roles array")
        .iter()
        .filter_map(|r| r["role"].as_str())
        .collect();
    assert_eq!(roles, vec!["master", "personal", "void"]);
    let receipt = host.last_receipt().expect("receipt emitted");
    assert_eq!(receipt.codon, "ks");
    assert_eq!(receipt.op, "roles");
    assert_eq!(receipt.verdict, CallVerdict::Ok);
}

#[test]
fn broker_fail_closed_shell_receipts_through_bus() {
    let (outbox, cas) = scratch("cb-shell");
    let host = build_host(&outbox, &cas);
    // The host enforces the manifest's authority-level `cred.broker`
    // cap for the receipts op: without it the call is Denied.
    let denied = bus_call(&host, "lane9", &[], "cb", "receipts", json!({}));
    assert!(
        matches!(denied, Err((CallVerdict::Denied, _))),
        "cb/receipts without cred.broker must be Denied, got {denied:?}"
    );
    let out = bus_call(&host, "lane9", &["cred.broker"], "cb", "receipts", json!({}))
        .expect("cb/receipts with cap must succeed");
    assert_eq!(out["total"], json!(0));
    assert_eq!(out["receipts"], json!([]));
}

#[test]
fn broker_provisioned_grant_cycle_through_bus() {
    use ref_credential_broker::{Broker, CredentialRef, MemoryBackend, Placement};

    const SECRET: &str = "lane9-fixture-secret-7f3a";
    let reference = CredentialRef::new("lane9-fixture-cred", "default").unwrap();
    let backend = MemoryBackend::new();
    backend.insert(reference.clone(), SECRET, Placement::BearerHeader);
    let broker = Arc::new(Broker::with_host_transport(backend));

    let host = Host::new();
    host.set_egress_policy(
        organelle_host::EgressPolicy::allowlist(&["127.0.0.1", "localhost"])
            .expect("egress allowlist parses"),
    );
    host.register(ref_credential_broker::organelle_with_broker(broker))
        .unwrap();
    let caps = &["cred.verify", "cred.grant", "cred.broker"];
    let ref_json = json!({"name": "lane9-fixture-cred", "scope": "default"});
    let mut seen = String::new();

    let ok = bus_call(
        &host,
        "lane9",
        caps,
        "cb",
        "verify",
        json!({"ref": ref_json, "presented": SECRET}),
    )
    .expect("verify(correct) must succeed");
    seen.push_str(&ok.to_string());
    assert_eq!(ok["match"], json!(true));

    let bad = bus_call(
        &host,
        "lane9",
        caps,
        "cb",
        "verify",
        json!({"ref": ref_json, "presented": "not-the-secret"}),
    )
    .expect("verify(wrong) must succeed with match:false");
    seen.push_str(&bad.to_string());
    assert_eq!(bad["match"], json!(false));

    let granted = bus_call(
        &host,
        "lane9",
        caps,
        "cb",
        "grant",
        json!({"ref": ref_json, "scope_hosts": ["127.0.0.1"], "ttl_secs": 60, "max_uses": 1}),
    )
    .expect("grant must succeed");
    seen.push_str(&granted.to_string());
    let handle = granted["handle"]["id"]
        .as_str()
        .expect("handle.id is a string")
        .to_string();
    assert!(handle.starts_with("grant_"), "handle shape: {handle}");

    let receipts = bus_call(&host, "lane9", caps, "cb", "receipts", json!({}))
        .expect("receipts must succeed");
    seen.push_str(&receipts.to_string());
    assert!(
        receipts["total"].as_u64().unwrap_or(0) >= 3,
        "broker must have recorded the cycle, got {receipts}"
    );

    let revoked = bus_call(
        &host,
        "lane9",
        caps,
        "cb",
        "revoke",
        json!({"handle": handle}),
    )
    .expect("revoke must succeed");
    seen.push_str(&revoked.to_string());
    assert_eq!(revoked["revoked"], json!(true));

    let after = bus_call(
        &host,
        "lane9",
        caps,
        "cb",
        "redeem",
        json!({"handle": handle, "url": "http://127.0.0.1/", "method": "GET"}),
    );
    seen.push_str(&format!("{after:?}"));
    match after {
        Err((CallVerdict::Failed, reason)) => {
            assert!(
                reason.contains("unknown grant handle"),
                "redeem-after-revoke must name the dead handle, got: {reason}"
            );
        }
        other => panic!("redeem-after-revoke must fail, got {other:?}"),
    }

    assert!(
        !seen.contains(SECRET),
        "the fixture secret must never appear in any bus output"
    );
}

/// A one-shot OpenAI-compatible fixture provider on localhost.
/// Records every request body it receives; answers with a fixed
/// chat completion.
fn spawn_fixture_provider() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let log2 = log.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let mut s = match conn {
                Ok(s) => s,
                Err(_) => continue,
            };
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            // Read headers, then the content-length body.
            let mut content_length = 0usize;
            loop {
                let n = s.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                    for line in head.lines() {
                        if let Some(v) = line.strip_prefix("content-length:") {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }
                    if buf.len() >= pos + 4 + content_length {
                        break;
                    }
                }
            }
            let text = String::from_utf8_lossy(&buf).into_owned();
            log2.lock().unwrap().push(text);
            let body = json!({
                "id": "chatcmpl-lane9",
                "object": "chat.completion",
                "model": "fixture-model-1",
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": "fixture-hello"},
                    "finish_reason": "stop"
                }],
                "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    std::thread::sleep(std::time::Duration::from_millis(50));
    (port, log)
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[test]
fn model_call_live_fail_closed_then_fixture_lane() {
    // Fail-closed shell: no lanes configured, nothing is sent.
    let (outbox, cas) = scratch("ml-shell");
    let host = build_host(&outbox, &cas);
    let refused = bus_call(
        &host,
        "lane9",
        &["model.call"],
        "ml",
        "chat",
        json!({"messages": [{"role": "user", "content": "say hello"}]}),
    );
    match refused {
        Err((CallVerdict::Failed, reason)) => assert!(
            reason.contains("no lanes configured"),
            "fail-closed reason must name the missing config, got: {reason}"
        ),
        other => panic!("unconfigured ml/chat must fail closed, got {other:?}"),
    }

    // Provisioned caller: one keyless fixture lane, pinned model.
    use ref_model_call_live::{
        FailoverPolicy, Lane, ModelCaller, ModelStrategy, NoCredentials, NoGuard, NoopSink,
        RouterConfig,
    };
    let (port, requests) = spawn_fixture_provider();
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
    let caller = ModelCaller::host(config, NoCredentials, NoGuard, NoopSink)
        .expect("fixture caller must construct");
    let host2 = Host::new();
    host2
        .set_egress_policy(
            organelle_host::EgressPolicy::allowlist(&["127.0.0.1", "localhost"])
                .expect("egress allowlist parses"),
        );
    host2
        .register(ref_model_call_live::organelle_with_caller(Arc::new(caller)))
        .unwrap();
    let out = bus_call(
        &host2,
        "lane9",
        &["model.call"],
        "ml",
        "chat",
        json!({
            "messages": [{"role": "user", "content": "say hello"}],
            "model": "fixture/fixture-model-1"
        }),
    )
    .expect("provisioned ml/chat must succeed");
    assert_eq!(out["reply"], json!("fixture-hello"));
    assert_eq!(out["model_served"], json!("fixture-model-1"));
    assert_eq!(out["substituted"], json!(false));
    assert_eq!(out["http_status"], json!(200));
    assert_eq!(out["attempts"].as_array().map(|a| a.len()), Some(1));

    let recorded = requests.lock().unwrap();
    assert_eq!(recorded.len(), 1, "provider must see exactly one request");
    assert!(
        recorded[0].contains("fixture-model-1"),
        "provider request must name the pinned model: {}",
        recorded[0]
    );
    assert!(
        recorded[0].starts_with("POST /v1/chat/completions"),
        "provider request must be the chat completions POST: {}",
        recorded[0].lines().next().unwrap_or("")
    );
}
