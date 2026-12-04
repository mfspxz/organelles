//! Lane 6 — bus fixtures for the 17 previously unwired organelles.
//!
//! Every call goes through the governed bus: a grant issued by the
//! host's GrantAuthority (`issue_grant`) presented to `call_with_grant`
//! over the Native transport — the Lane E pattern. Each test records
//! exact inputs, outputs / errors and receipt ids into
//! `$LANE6_EVIDENCE_DIR/evidence-<tag>.json`, alongside the host's
//! ORL1-framed receipt log path. The level claims in the Lane 6 report
//! rest on the independent oracle (`verify_oracle.py`, separate
//! process) reading those artifacts back — not on these assertions
//! alone.

use organelle_equivalence::build_host;
use organelle_host::Host;
use organelle_manifest::Transport;
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn evidence_dir() -> PathBuf {
    let d = std::env::var("LANE6_EVIDENCE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir().join("lane6-evidence"));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn base_dir(tag: &str) -> PathBuf {
    let d = evidence_dir().join(format!("run-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// One governed bus call: host-issued grant, native transport.
/// Returns (output, receipt_id) or (verdict, reason, receipt_id).
fn bus_call(
    host: &Host,
    caps: &[&str],
    codon: &str,
    op: &str,
    input: Value,
) -> Result<(Value, String), (String, String, String)> {
    let caps: Vec<String> = caps.iter().map(|s| s.to_string()).collect();
    let token = host.issue_grant("lane-6", caps, 300);
    host.call_with_grant(&token, Some("lane-6"), Transport::Native, codon, op, input)
        .map(|ok| (ok.output, ok.receipt_id))
        .map_err(|e| (format!("{:?}", e.verdict), e.reason, e.receipt_id))
}

fn record(
    calls: &mut Vec<Value>,
    codon: &str,
    op: &str,
    input: &Value,
    r: &Result<(Value, String), (String, String, String)>,
) {
    match r {
        Ok((out, rid)) => calls.push(json!({
            "codon": codon, "op": op, "input": input,
            "status": "ok", "output": out, "receipt_id": rid,
        })),
        Err((verdict, reason, rid)) => calls.push(json!({
            "codon": codon, "op": op, "input": input,
            "status": "error", "verdict": verdict, "reason": reason,
            "receipt_id": rid,
        })),
    }
}

fn finish(tag: &str, receipt_logs: Vec<PathBuf>, extra: Value, calls: Vec<Value>) {
    let mut ev = json!({
        "tag": tag,
        "receipt_logs": receipt_logs.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>(),
        "calls": calls,
    });
    if let Some(o) = ev.as_object_mut() {
        if let Some(x) = extra.as_object() {
            for (k, v) in x {
                o.insert(k.clone(), v.clone());
            }
        }
    }
    let p = evidence_dir().join(format!("evidence-{tag}.json"));
    std::fs::write(&p, serde_json::to_string_pretty(&ev).unwrap()).unwrap();
}

/// A build_host host with a persistent receipt log.
fn fixture_host(tag: &str) -> (Arc<Host>, PathBuf, PathBuf) {
    let base = base_dir(tag);
    let outbox = base.join("outbox");
    let cas = base.join("cas");
    std::fs::create_dir_all(&outbox).unwrap();
    std::fs::create_dir_all(&cas).unwrap();
    let host = build_host(outbox.to_str().unwrap(), cas.to_str().unwrap());
    let log = base.join("receipts.orl");
    host.enable_receipt_log(log.to_str().unwrap()).unwrap();
    (host, base, log)
}

/// A bare provisioned host (own registrations) with receipt log +
/// localhost egress allowlist, mirroring build_host's policy calls.
fn provisioned_host(tag: &str) -> (Arc<Host>, PathBuf, PathBuf) {
    let base = base_dir(tag);
    let h = Host::new();
    h.set_write_roots(vec![base.clone()])
        .expect("provisioned write roots must canonicalize");
    h.set_egress_policy(
        organelle_host::EgressPolicy::allowlist(&["127.0.0.1", "localhost"])
            .expect("egress allowlist parses"),
    );
    let log = base.join("receipts.orl");
    h.enable_receipt_log(log.to_str().unwrap()).unwrap();
    (h, base, log)
}

struct Server {
    child: Child,
    port: u16,
    log: PathBuf,
}

fn start_server(tag: &str, base: &Path) -> Server {
    let port_file = base.join(format!("port-{tag}.txt"));
    let log = base.join(format!("requests-{tag}.log"));
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixture_server.py");
    let child = Command::new("python3")
        .arg(&script)
        .arg(&port_file)
        .arg(&log)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("fixture server spawns");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(s) = std::fs::read_to_string(&port_file) {
            if let Ok(port) = s.trim().parse::<u16>() {
                return Server { child, port, log };
            }
        }
        assert!(Instant::now() < deadline, "fixture server port file never appeared");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn contains(v: &Value, needle: &str) -> bool {
    v.to_string().contains(needle)
}

// ---------------------------------------------------------------------
// bq — ref-breaker-quota (cap: breaker.quota)
// ---------------------------------------------------------------------
#[test]
fn bq_breaker_quota() {
    let (host, _base, log) = fixture_host("bq");
    let mut calls = Vec::new();
    let cap = ["breaker.quota"];

    let input = json!({"name": "svc", "now_ms": 0, "config": {
        "failure_threshold": 2, "window_ms": 60000,
        "cooldown": {"fixed": {"cooldown_ms": 5000}},
        "half_open_max_probes": 1, "half_open_successes_to_close": 1}});
    let r = bus_call(&host, &cap, "bq", "configure_breaker", input.clone());
    record(&mut calls, "bq", "configure_breaker", &input, &r);
    assert!(r.is_ok(), "configure_breaker: {r:?}");

    let input = json!({"name": "svc", "now_ms": 0});
    let r = bus_call(&host, &cap, "bq", "admit", input.clone());
    record(&mut calls, "bq", "admit", &input, &r);
    let (out, _) = r.expect("admit on closed breaker");
    assert!(contains(&out, "allowed"), "closed breaker admits: {out}");

    for now in [1, 2] {
        let input = json!({"name": "svc", "now_ms": now});
        let r = bus_call(&host, &cap, "bq", "record_failure", input.clone());
        record(&mut calls, "bq", "record_failure", &input, &r);
        assert!(r.is_ok(), "record_failure: {r:?}");
    }
    let input = json!({"name": "svc", "now_ms": 3});
    let r = bus_call(&host, &cap, "bq", "admit", input.clone());
    record(&mut calls, "bq", "admit", &input, &r);
    let (out, _) = r.expect("admit returns a verdict on open breaker");
    assert!(contains(&out, "denied"), "tripped breaker denies: {out}");

    // Quota: limit 2, consume 2 then 1 more must be refused by the meter.
    let input = json!({"name": "q", "now_ms": 0, "config": {
        "limit": 2, "window": {"sliding": {"window_ms": 60000}}}});
    let r = bus_call(&host, &cap, "bq", "configure_quota", input.clone());
    record(&mut calls, "bq", "configure_quota", &input, &r);
    assert!(r.is_ok(), "configure_quota: {r:?}");
    let input = json!({"name": "q", "now_ms": 0, "units": 2});
    let r = bus_call(&host, &cap, "bq", "try_consume", input.clone());
    record(&mut calls, "bq", "try_consume", &input, &r);
    let (out, _) = r.expect("try_consume within limit");
    assert_eq!(out["granted"], json!(true), "within limit granted: {out}");
    let input = json!({"name": "q", "now_ms": 1, "units": 1});
    let r = bus_call(&host, &cap, "bq", "try_consume", input.clone());
    record(&mut calls, "bq", "try_consume", &input, &r);
    let (out, _) = r.expect("try_consume over limit returns a verdict");
    assert_eq!(out["granted"], json!(false), "over limit refused: {out}");

    // Negative (host-level): write op without the capability is Denied.
    let input = json!({"name": "svc", "now_ms": 10});
    let r = bus_call(&host, &[], "bq", "admit", input.clone());
    record(&mut calls, "bq", "admit", &input, &r);
    let (verdict, _, _) = r.expect_err("admit without cap must be denied");
    assert_eq!(verdict, "Denied");

    // Negative (gate-level): admit on an unconfigured breaker errors.
    let input = json!({"name": "never-configured", "now_ms": 0});
    let r = bus_call(&host, &cap, "bq", "admit", input.clone());
    record(&mut calls, "bq", "admit", &input, &r);
    assert!(r.is_err(), "unknown breaker must error: {r:?}");

    finish("bq", vec![log], json!({}), calls);
}

// ---------------------------------------------------------------------
// cs — ref-cf-storage (caps: cf.kv.read / cf.kv.write)
// ---------------------------------------------------------------------
#[test]
fn cs_cf_storage() {
    let mut calls = Vec::new();
    let mut logs = Vec::new();

    // Default shell in build_host: unconfigured (no CF env) — honest
    // fail-closed error through the bus, receipted.
    let (host, _b, log) = fixture_host("cs-shell");
    logs.push(log);
    let input = json!({"binding": "ns1", "key": "greeting"});
    let r = bus_call(&host, &["cf.kv.read"], "cs", "kv_get", input.clone());
    record(&mut calls, "cs", "kv_get", &input, &r);
    let (_, reason, _) = r.expect_err("unconfigured shell must fail honestly");
    assert!(reason.contains("not configured"), "shell failure names its cause: {reason}");

    // Provisioned: organelle_with_client against the fixture CF API.
    let (host2, base2, log2) = provisioned_host("cs-prov");
    logs.push(log2);
    let mut srv = start_server("cs", &base2);
    let client = ref_cf_storage::CfRestClient::new("acct-fixture", "fixture-token")
        .api_base(format!("http://127.0.0.1:{}", srv.port));
    host2
        .register(ref_cf_storage::organelle_with_client(Arc::new(client)))
        .unwrap();

    let input = json!({"binding": "ns1", "key": "greeting", "value_text": "hello-lane6"});
    let r = bus_call(&host2, &["cf.kv.write"], "cs", "kv_put", input.clone());
    record(&mut calls, "cs", "kv_put", &input, &r);
    let (out, _) = r.expect("kv_put through the bus");
    assert_eq!(out["ok"], json!(true), "kv_put: {out}");

    let input = json!({"binding": "ns1", "key": "greeting"});
    let r = bus_call(&host2, &["cf.kv.read"], "cs", "kv_get", input.clone());
    record(&mut calls, "cs", "kv_get", &input, &r);
    let (out, _) = r.expect("kv_get through the bus");
    assert_eq!(out["found"], json!(true), "kv_get found: {out}");
    assert_eq!(out["value_text"], json!("hello-lane6"), "kv_get value: {out}");

    let input = json!({"binding": "ns1", "key": "absent"});
    let r = bus_call(&host2, &["cf.kv.read"], "cs", "kv_get", input.clone());
    record(&mut calls, "cs", "kv_get", &input, &r);
    let (out, _) = r.expect("kv_get miss returns data");
    assert_eq!(out["found"], json!(false), "kv_get miss is found:false: {out}");

    // Negative (host-level): write without cf.kv.write is Denied.
    let input = json!({"binding": "ns1", "key": "greeting", "value_text": "x"});
    let r = bus_call(&host2, &[], "cs", "kv_put", input.clone());
    record(&mut calls, "cs", "kv_put", &input, &r);
    let (verdict, _, _) = r.expect_err("kv_put without cap must be denied");
    assert_eq!(verdict, "Denied");

    let _ = srv.child.kill();
    finish("cs", logs, json!({"server_log": srv.log.to_string_lossy()}), calls);
}

// ---------------------------------------------------------------------
// cg — ref-code-graph-parse (no caps)
// ---------------------------------------------------------------------
#[test]
fn cg_code_graph_parse() {
    let (host, _base, log) = fixture_host("cg");
    let mut calls = Vec::new();

    let input = json!({"source": "fn a() {\n  work();\n}\nfn b() {}\n", "ranges": [[2, 2]]});
    let r = bus_call(&host, &[], "cg", "enclosing_functions", input.clone());
    record(&mut calls, "cg", "enclosing_functions", &input, &r);
    let (out, _) = r.expect("enclosing_functions through the bus");
    assert!(contains(&out, "\"a\""), "range inside fn a resolves to a: {out}");

    // Negative: parse with an empty layer set is rejected by the
    // crate's own config contract (no defaults, empty is invalid).
    let input = json!({"config": {"layers": [], "max_file_bytes": 1000,
                        "cross_file_resolution": false}, "files": []});
    let r = bus_call(&host, &[], "cg", "parse", input.clone());
    record(&mut calls, "cg", "parse", &input, &r);
    assert!(r.is_err(), "empty-layer parse config must be refused: {r:?}");

    finish("cg", vec![log], json!({}), calls);
}

// ---------------------------------------------------------------------
// dd — ref-device-discovery (cap only on advertise: device.advertise)
// ---------------------------------------------------------------------
#[test]
fn dd_device_discovery() {
    let (host, _base, log) = fixture_host("dd");
    let mut calls = Vec::new();

    let input = json!({});
    let r = bus_call(&host, &[], "dd", "discover", input.clone());
    record(&mut calls, "dd", "discover", &input, &r);
    let (out, _) = r.expect("discover through the bus");
    assert!(out.is_object(), "discovery report is an object: {out}");

    let input = json!({"kind": "cpu"});
    let r = bus_call(&host, &[], "dd", "request_device", input.clone());
    record(&mut calls, "dd", "request_device", &input, &r);
    assert!(r.is_ok(), "a cpu device exists on any host: {r:?}");

    // Negative: unknown device kind is refused as invalid input.
    let input = json!({"kind": "tpu"});
    let r = bus_call(&host, &[], "dd", "request_device", input.clone());
    record(&mut calls, "dd", "request_device", &input, &r);
    assert!(r.is_err(), "kind tpu must be refused: {r:?}");

    // Negative: advertise on the default shell has no signer — denied
    // by the crate itself (organelle_with_signer is the provisioned form).
    let input = json!({"path": "/nonexistent/advertisement.json"});
    let r = bus_call(&host, &["device.advertise"], "dd", "advertise", input.clone());
    record(&mut calls, "dd", "advertise", &input, &r);
    let (_, reason, _) = r.expect_err("advertise without signer must be denied");
    assert!(reason.contains("no signing keystore"), "denial names its cause: {reason}");

    finish("dd", vec![log], json!({}), calls);
}

// ---------------------------------------------------------------------
// ew — ref-edge-worker-shell (cap only on secret_eq: edge.shell)
// ---------------------------------------------------------------------
#[test]
fn ew_edge_worker_shell() {
    let (host, _base, log) = fixture_host("ew");
    let mut calls = Vec::new();
    let routes = json!([{"method": "GET", "pattern": "/items/:id"}]);

    let input = json!({"routes": routes, "method": "GET", "path": "/items/42"});
    let r = bus_call(&host, &[], "ew", "match_route", input.clone());
    record(&mut calls, "ew", "match_route", &input, &r);
    let (out, _) = r.expect("match_route through the bus");
    assert_eq!(out["matched"], json!(true), "route matches: {out}");
    assert_eq!(out["params"]["id"], json!("42"), "param extracted: {out}");

    // Negative: path known under another method reports it instead of
    // pretending not-found — matched stays false.
    let input = json!({"routes": routes, "method": "DELETE", "path": "/items/42"});
    let r = bus_call(&host, &[], "ew", "match_route", input.clone());
    record(&mut calls, "ew", "match_route", &input, &r);
    let (out, _) = r.expect("match_route method mismatch returns data");
    assert_eq!(out["matched"], json!(false), "DELETE does not match GET route: {out}");
    assert!(contains(&out, "GET"), "allowed methods are reported: {out}");

    let input = json!({"a": "s3cret", "b": "s3cret"});
    let r = bus_call(&host, &["edge.shell"], "ew", "secret_eq", input.clone());
    record(&mut calls, "ew", "secret_eq", &input, &r);
    let (out, _) = r.expect("secret_eq through the bus");
    assert_eq!(out["equal"], json!(true), "equal secrets: {out}");

    let input = json!({"a": "s3cret", "b": "other"});
    let r = bus_call(&host, &["edge.shell"], "ew", "secret_eq", input.clone());
    record(&mut calls, "ew", "secret_eq", &input, &r);
    let (out, _) = r.expect("secret_eq mismatch returns data");
    assert_eq!(out["equal"], json!(false), "different secrets: {out}");

    finish("ew", vec![log], json!({}), calls);
}

// ---------------------------------------------------------------------
// es — ref-entropy-source (no caps)
// ---------------------------------------------------------------------
#[test]
fn es_entropy_source() {
    let (host, _base, log) = fixture_host("es");
    let mut calls = Vec::new();

    let input = json!({"len": 16});
    let r = bus_call(&host, &[], "es", "fill", input.clone());
    record(&mut calls, "es", "fill", &input, &r);
    let (out, _) = r.expect("fill through the bus");
    assert_eq!(out["len"], json!(16), "fill len: {out}");
    assert_eq!(
        out["bytes_hex"].as_str().unwrap().len(),
        32,
        "16 bytes as hex: {out}"
    );

    // Negative: over the crate's MAX_FILL_BYTES (65536) is rejected.
    let input = json!({"len": 70000});
    let r = bus_call(&host, &[], "es", "fill", input.clone());
    record(&mut calls, "es", "fill", &input, &r);
    let (verdict, reason, _) = r.expect_err("oversized fill must be refused");
    assert!(reason.contains("maximum"), "refusal names the bound: {verdict} {reason}");

    finish("es", vec![log], json!({}), calls);
}

// ---------------------------------------------------------------------
// gs — ref-graph-store (cap: graph.store on writes)
// ---------------------------------------------------------------------
#[test]
fn gs_graph_store() {
    let (host, _base, log) = fixture_host("gs");
    let mut calls = Vec::new();
    let cap = ["graph.store"];

    let input = json!({"id": "n1", "class": "thing", "traits": []});
    let r = bus_call(&host, &cap, "gs", "declare_node", input.clone());
    record(&mut calls, "gs", "declare_node", &input, &r);
    assert!(r.is_ok(), "declare_node n1: {r:?}");
    let input = json!({"id": "n2", "class": "thing", "traits": []});
    let r = bus_call(&host, &cap, "gs", "declare_node", input.clone());
    record(&mut calls, "gs", "declare_node", &input, &r);
    assert!(r.is_ok(), "declare_node n2: {r:?}");

    let input = json!({"subject": "n1", "predicate": "is_a", "object": "n2",
                       "state": "proven", "provenance": "lane6"});
    let r = bus_call(&host, &cap, "gs", "assert", input.clone());
    record(&mut calls, "gs", "assert", &input, &r);
    assert!(r.is_ok(), "assert through the bus: {r:?}");

    let input = json!({"subject": "n1"});
    let r = bus_call(&host, &[], "gs", "lookup", input.clone());
    record(&mut calls, "gs", "lookup", &input, &r);
    let (out, _) = r.expect("lookup through the bus");
    assert!(contains(&out, "is_a"), "lookup finds the assertion: {out}");

    // Negative: an unknown state value is rejected by the crate.
    let input = json!({"subject": "n1", "predicate": "is_a", "object": "n2",
                       "state": "Bogus", "provenance": "lane6"});
    let r = bus_call(&host, &cap, "gs", "assert", input.clone());
    record(&mut calls, "gs", "assert", &input, &r);
    assert!(r.is_err(), "bogus state must be rejected: {r:?}");

    // Negative (host-level): write without graph.store is Denied.
    let input = json!({"id": "n3", "class": "thing", "traits": []});
    let r = bus_call(&host, &[], "gs", "declare_node", input.clone());
    record(&mut calls, "gs", "declare_node", &input, &r);
    let (verdict, _, _) = r.expect_err("declare_node without cap must be denied");
    assert_eq!(verdict, "Denied");

    finish("gs", vec![log], json!({}), calls);
}

// ---------------------------------------------------------------------
// gd — ref-gtfs-rt-decode (no caps)
// ---------------------------------------------------------------------
#[test]
fn gd_gtfs_rt_decode() {
    let (host, _base, log) = fixture_host("gd");
    let mut calls = Vec::new();

    let fx = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../ref-gtfs-rt-decode/tests/fixtures");
    let pb = std::fs::read(fx.join("mbta-vehicles.pb")).expect("crate fixture .pb");
    let expected: Value =
        serde_json::from_slice(&std::fs::read(fx.join("mbta-vehicles.vehicles.json")).unwrap())
            .unwrap();
    let want = expected["vehicles"].as_array().unwrap().len();

    let input = json!({"bytes_hex": hex::encode(&pb)});
    let r = bus_call(&host, &[], "gd", "decode_vehicles", input.clone());
    record(&mut calls, "gd", "decode_vehicles", &input, &r);
    let (out, _) = r.expect("decode_vehicles through the bus");
    assert_eq!(
        out["vehicles"].as_array().unwrap().len(),
        want,
        "vehicle count matches the crate's expected-output fixture"
    );

    // Negative: non-hex payload is rejected.
    let input = json!({"bytes_hex": "zz"});
    let r = bus_call(&host, &[], "gd", "decode_alerts", input.clone());
    record(&mut calls, "gd", "decode_alerts", &input, &r);
    let (verdict, reason, _) = r.expect_err("bad hex must be rejected");
    assert!(reason.contains("bytes_hex"), "rejection names the field: {verdict} {reason}");

    finish("gd", vec![log], json!({}), calls);
}

// ---------------------------------------------------------------------
// ht — ref-https-transport (cap: net.fetch)
// ---------------------------------------------------------------------
#[test]
fn ht_https_transport() {
    let (host, base, log) = fixture_host("ht");
    let mut calls = Vec::new();
    let mut srv = start_server("ht", &base);

    let input = json!({"url": format!("http://127.0.0.1:{}/echo", srv.port),
                       "allow_http": true});
    let r = bus_call(&host, &["net.fetch"], "ht", "request", input.clone());
    record(&mut calls, "ht", "request", &input, &r);
    let (out, _) = r.expect("request through the bus");
    assert_eq!(out["status"], json!(200), "fixture status: {out}");
    assert!(contains(&out, "lane6-ht-fixture"), "fixture body: {out}");

    // Negative (host-level): a URL outside the egress allowlist is
    // denied by the host before any socket is opened.
    let input = json!({"url": "https://example.com/"});
    let r = bus_call(&host, &["net.fetch"], "ht", "request", input.clone());
    record(&mut calls, "ht", "request", &input, &r);
    assert!(r.is_err(), "off-allowlist egress must be refused: {r:?}");

    let _ = srv.child.kill();
    finish("ht", vec![log], json!({"server_log": srv.log.to_string_lossy()}), calls);
}

// ---------------------------------------------------------------------
// lq — ref-lease-queue (cap: lease.queue)
// ---------------------------------------------------------------------
#[test]
fn lq_lease_queue() {
    let (host, _base, log) = fixture_host("lq");
    let mut calls = Vec::new();
    let cap = ["lease.queue"];

    // Negative first: enqueue before configure is refused by the crate.
    let input = json!({"id": "job-0", "payload": {"task": "early"}, "now_ms": 0});
    let r = bus_call(&host, &cap, "lq", "enqueue", input.clone());
    record(&mut calls, "lq", "enqueue", &input, &r);
    let (_, reason, _) = r.expect_err("enqueue before configure must be refused");
    assert!(reason.contains("not configured"), "refusal names its cause: {reason}");

    let input = json!({"config": {
        "lease_duration_ms": 60000, "max_attempts": 3,
        "backoff": {"kind": "fixed", "delay_ms": 100},
        "on_exhausted": "dead_letter"}});
    let r = bus_call(&host, &cap, "lq", "configure", input.clone());
    record(&mut calls, "lq", "configure", &input, &r);
    let (out, _) = r.expect("configure through the bus");
    assert_eq!(out["ok"], json!(true), "configure: {out}");

    let input = json!({"id": "job-1", "payload": {"task": "fixture"}, "now_ms": 0});
    let r = bus_call(&host, &cap, "lq", "enqueue", input.clone());
    record(&mut calls, "lq", "enqueue", &input, &r);
    let (out, _) = r.expect("enqueue through the bus");
    assert!(contains(&out, "enqueued"), "enqueue outcome: {out}");

    let input = json!({"claimant": "worker-1", "now_ms": 0});
    let r = bus_call(&host, &cap, "lq", "claim", input.clone());
    record(&mut calls, "lq", "claim", &input, &r);
    let (out, _) = r.expect("claim through the bus");
    assert!(!out.is_null(), "claim returns the enqueued item: {out}");
    assert!(contains(&out, "job-1"), "claim is for job-1: {out}");

    let input = json!({"now_ms": 0});
    let r = bus_call(&host, &cap, "lq", "stats", input.clone());
    record(&mut calls, "lq", "stats", &input, &r);
    assert!(r.is_ok(), "stats through the bus: {r:?}");

    // Negative (host-level): enqueue without lease.queue is Denied.
    let input = json!({"id": "job-2", "payload": {"task": "x"}, "now_ms": 0});
    let r = bus_call(&host, &[], "lq", "enqueue", input.clone());
    record(&mut calls, "lq", "enqueue", &input, &r);
    let (verdict, _, _) = r.expect_err("enqueue without cap must be denied");
    assert_eq!(verdict, "Denied");

    finish("lq", vec![log], json!({}), calls);
}

// ---------------------------------------------------------------------
// m0 — ref-mem0-client (cap: mem0.write on add/delete; reads cap-free)
// ---------------------------------------------------------------------
#[test]
fn m0_mem0_client() {
    let mut calls = Vec::new();
    let mut logs = Vec::new();

    // Default shell in build_host: unconfigured — honest fail-closed.
    let (host, _b, log) = fixture_host("m0-shell");
    logs.push(log);
    let input = json!({"user_id": "lane6"});
    let r = bus_call(&host, &[], "m0", "list", input.clone());
    record(&mut calls, "m0", "list", &input, &r);
    let (_, reason, _) = r.expect_err("unconfigured shell must fail honestly");
    assert!(reason.contains("not configured"), "shell failure names its cause: {reason}");

    // Provisioned: organelle_with_client against the fixture Mem0 API.
    let (host2, base2, log2) = provisioned_host("m0-prov");
    logs.push(log2);
    let mut srv = start_server("m0", &base2);
    let config = ref_mem0_client::Mem0Config::new(
        format!("http://127.0.0.1:{}", srv.port),
        ref_mem0_client::ApiVersion::V1,
        10_000,
        1_048_576,
    );
    let client = ref_mem0_client::Mem0Client::new(
        config,
        ref_mem0_client::Mem0ApiKey::new("lane6-fixture-key"),
        FixtureHttpTransport,
        ref_mem0_client::MemorySink::new(),
    );
    host2
        .register(ref_mem0_client::organelle_with_client(Arc::new(client)))
        .unwrap();

    let input = json!({"user_id": "lane6"});
    let r = bus_call(&host2, &[], "m0", "list", input.clone());
    record(&mut calls, "m0", "list", &input, &r);
    let (out, _) = r.expect("list through the bus");
    assert!(
        contains(&out, "lane6 fixture memory record"),
        "list returns the fixture record: {out}"
    );

    let input = json!({"messages": [{"role": "user", "content": "lane6 fixture add"}],
                       "user_id": "lane6"});
    let r = bus_call(&host2, &["mem0.write"], "m0", "add", input.clone());
    record(&mut calls, "m0", "add", &input, &r);
    let (out, _) = r.expect("add through the bus");
    assert!(contains(&out, "PENDING"), "add outcome is honestly PENDING: {out}");

    // Negative (host-level): add without mem0.write is Denied.
    let r = bus_call(&host2, &[], "m0", "add", input.clone());
    record(&mut calls, "m0", "add", &input, &r);
    let (verdict, _, _) = r.expect_err("add without cap must be denied");
    assert_eq!(verdict, "Denied");

    let _ = srv.child.kill();
    finish("m0", logs, json!({"server_log": srv.log.to_string_lossy()}), calls);
}

// ---------------------------------------------------------------------
// ot — ref-ontology-terms (no caps)
// ---------------------------------------------------------------------
#[test]
fn ot_ontology_terms() {
    let (host, _base, log) = fixture_host("ot");
    let mut calls = Vec::new();

    let input = json!({});
    let r = bus_call(&host, &[], "ot", "count", input.clone());
    record(&mut calls, "ot", "count", &input, &r);
    let (out, _) = r.expect("count through the bus");
    assert_eq!(out["terms"], json!(50), "bootstrap core loads 50 terms: {out}");

    let input = json!({"term": "TRIPARTOKEN"});
    let r = bus_call(&host, &[], "ot", "resolve", input.clone());
    record(&mut calls, "ot", "resolve", &input, &r);
    let (out, _) = r.expect("resolve through the bus");
    assert!(
        contains(&out, "three-lane tokenization system"),
        "TRIPARTOKEN resolves with its definition: {out}"
    );

    let input = json!({"child": "RECEIPT", "parent": "OBJECT"});
    let r = bus_call(&host, &[], "ot", "is_a", input.clone());
    record(&mut calls, "ot", "is_a", &input, &r);
    let (out, _) = r.expect("is_a through the bus");
    assert_eq!(out["is_a"], json!(true), "RECEIPT is_a OBJECT: {out}");

    // Negative: an unknown term resolves to null (absence as data),
    // and a false parentage reports false — neither is an error.
    let input = json!({"term": "NOPE-NOT-A-TERM"});
    let r = bus_call(&host, &[], "ot", "resolve", input.clone());
    record(&mut calls, "ot", "resolve", &input, &r);
    let (out, _) = r.expect("resolve of unknown term returns null");
    assert!(out.is_null(), "unknown term resolves to null: {out}");

    let input = json!({"child": "RECEIPT", "parent": "EVENT"});
    let r = bus_call(&host, &[], "ot", "is_a", input.clone());
    record(&mut calls, "ot", "is_a", &input, &r);
    let (out, _) = r.expect("is_a false case returns data");
    assert_eq!(out["is_a"], json!(false), "RECEIPT is not an EVENT: {out}");

    finish("ot", vec![log], json!({}), calls);
}

// ---------------------------------------------------------------------
// ps — ref-payout-split (no caps)
// ---------------------------------------------------------------------
#[test]
fn ps_payout_split() {
    let (host, _base, log) = fixture_host("ps");
    let mut calls = Vec::new();

    let input = json!({"gross_cents": 1000,
        "table": [{"party": "alice", "weight": 1}, {"party": "bob", "weight": 3}],
        "rule": {"kind": "largest_remainder", "tie_break": "earliest_in_table"}});
    let r = bus_call(&host, &[], "ps", "split", input.clone());
    record(&mut calls, "ps", "split", &input, &r);
    let (out, _) = r.expect("split through the bus");
    assert_eq!(out["parts_sum"], json!(1000), "parts sum to the gross: {out}");
    let entry = out["entry"].clone();

    let input = json!({"entry": entry});
    let r = bus_call(&host, &[], "ps", "verify_entry", input.clone());
    record(&mut calls, "ps", "verify_entry", &input, &r);
    let (vout, _) = r.expect("verify_entry through the bus");
    assert!(
        vout["valid"] == json!(true) || contains(&vout, "true"),
        "the split's own entry verifies: {vout}"
    );

    // Negative: an unknown remainder-rule kind is rejected.
    let input = json!({"gross_cents": 100,
        "table": [{"party": "alice", "weight": 1}],
        "rule": {"kind": "bogus_rule", "tie_break": null}});
    let r = bus_call(&host, &[], "ps", "split", input.clone());
    record(&mut calls, "ps", "split", &input, &r);
    assert!(r.is_err(), "bogus rule kind must be rejected: {r:?}");

    finish("ps", vec![log], json!({}), calls);
}

// ---------------------------------------------------------------------
// pg — ref-policy-gate (no caps)
// ---------------------------------------------------------------------
#[test]
fn pg_policy_gate() {
    let (host, _base, log) = fixture_host("pg");
    let mut calls = Vec::new();
    let policy = json!({"on_empty": "deny", "on_missing_input": "fail",
        "gates": [{"name": "QUOTA", "predicates": [
            {"input": "quota_used", "op": "le", "threshold": 40}]}]});

    let input = json!({"policy": policy, "inputs": {"quota_used": 30}});
    let r = bus_call(&host, &[], "pg", "evaluate", input.clone());
    record(&mut calls, "pg", "evaluate", &input, &r);
    let (out, _) = r.expect("evaluate through the bus");
    assert_eq!(out["verdict"], json!("allow"), "within quota allows: {out}");

    // Negative: over quota is denied by the gate, with the failed gate
    // named and a complete trace — the refusal is the receipted output.
    let input = json!({"policy": policy, "inputs": {"quota_used": 41}});
    let r = bus_call(&host, &[], "pg", "evaluate", input.clone());
    record(&mut calls, "pg", "evaluate", &input, &r);
    let (out, _) = r.expect("evaluate over quota returns a verdict");
    assert_eq!(out["verdict"], json!("deny"), "over quota denies: {out}");
    assert_eq!(out["failed_gate"], json!("QUOTA"), "failed gate named: {out}");

    // Negative: a policy missing its behaviour fields is rejected.
    let input = json!({"policy": {"gates": []}, "inputs": {}});
    let r = bus_call(&host, &[], "pg", "evaluate", input.clone());
    record(&mut calls, "pg", "evaluate", &input, &r);
    let (verdict, _, _) = r.expect_err("incomplete policy must be rejected");
    assert_eq!(verdict, "Rejected");

    finish("pg", vec![log], json!({}), calls);
}

// ---------------------------------------------------------------------
// rr — ref-replay-registry (cap: replay.registry on present)
// ---------------------------------------------------------------------
#[test]
fn rr_replay_registry() {
    let (host, _base, log) = fixture_host("rr");
    let mut calls = Vec::new();
    let cap = ["replay.registry"];

    let input = json!({"seal": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", "now_ms": 1000});
    let r = bus_call(&host, &cap, "rr", "present", input.clone());
    record(&mut calls, "rr", "present", &input, &r);
    let (out, _) = r.expect("first present through the bus");
    assert_eq!(out["verdict"], json!("first"), "first presentation is first: {out}");

    let input = json!({"seal": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", "now_ms": 2000});
    let r = bus_call(&host, &cap, "rr", "present", input.clone());
    record(&mut calls, "rr", "present", &input, &r);
    let (out, _) = r.expect("replay present through the bus");
    assert_eq!(out["verdict"], json!("replay"), "second presentation is replay: {out}");

    let input = json!({"seal": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"});
    let r = bus_call(&host, &[], "rr", "check", input.clone());
    record(&mut calls, "rr", "check", &input, &r);
    let (out, _) = r.expect("check through the bus");
    assert!(!out.is_null(), "check finds the registration: {out}");

    // Negative (host-level): present without replay.registry is Denied.
    let input = json!({"seal": "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2", "now_ms": 3000});
    let r = bus_call(&host, &[], "rr", "present", input.clone());
    record(&mut calls, "rr", "present", &input, &r);
    let (verdict, _, _) = r.expect_err("present without cap must be denied");
    assert_eq!(verdict, "Denied");

    finish("rr", vec![log], json!({}), calls);
}

// ---------------------------------------------------------------------
// tj — ref-template-engine (no caps)
// ---------------------------------------------------------------------
#[test]
fn tj_template_engine() {
    let (host, base, log) = fixture_host("tj");
    let mut calls = Vec::new();
    let dir = base.join("templates");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("t.j2"), "Hello {{ name }}!").unwrap();

    let input = json!({"templates_dir": dir.to_string_lossy(),
                       "template": "t.j2", "context": {"name": "Lane6"}});
    let r = bus_call(&host, &[], "tj", "render", input.clone());
    record(&mut calls, "tj", "render", &input, &r);
    let (out, _) = r.expect("render through the bus");
    assert_eq!(out["rendered"], json!("Hello Lane6!"), "rendered: {out}");

    // Negative: a missing template fails honestly.
    let input = json!({"templates_dir": dir.to_string_lossy(),
                       "template": "absent.j2", "context": {}});
    let r = bus_call(&host, &[], "tj", "render", input.clone());
    record(&mut calls, "tj", "render", &input, &r);
    assert!(r.is_err(), "missing template must fail: {r:?}");

    finish("tj", vec![log], json!({}), calls);
}

// ---------------------------------------------------------------------
// vc — ref-verified-context (no caps)
// ---------------------------------------------------------------------
#[test]
fn vc_verified_context() {
    let (host, _base, log) = fixture_host("vc");
    let mut calls = Vec::new();

    // Build a real signed verdict with the estate's own pure APIs:
    // the evidence gate produces the verdict, the keystore signs it.
    let ks = ref_keystore::Keystore::create_with_params(
        "lane6-fixture-passphrase",
        ref_keystore::KdfParams { m_cost_kib: 4096, t_cost: 1, p_cost: 1 },
    )
    .unwrap();
    let verdict = ref_evidence_gate::gate(
        "golden path regression gate passes on the proof kernel",
        "VERIFIED",
        true,
    );
    assert!(verdict.admitted);
    let signed = ref_verified_context::sign_verdict(&ks, ref_keystore::KeyRole::Master, &verdict)
        .unwrap();

    let input = json!({"signed_verdict": serde_json::to_value(&signed).unwrap()});
    let r = bus_call(&host, &[], "vc", "verify_signed_verdict", input.clone());
    record(&mut calls, "vc", "verify_signed_verdict", &input, &r);
    let (out, _) = r.expect("verify_signed_verdict through the bus");
    assert_eq!(out["valid"], json!(true), "real signature verifies: {out}");

    // Negative: a verdict altered after signing (admitted flipped on a
    // blocked claim) must not verify — valid:false is the output.
    let blocked = ref_evidence_gate::gate(
        "the whole system is 100% production ready",
        "PASS",
        true,
    );
    assert!(!blocked.admitted);
    let mut forged =
        ref_verified_context::sign_verdict(&ks, ref_keystore::KeyRole::Master, &blocked).unwrap();
    forged.verdict_json = forged
        .verdict_json
        .replace("\"admitted\":false", "\"admitted\":true");
    let input = json!({"signed_verdict": serde_json::to_value(&forged).unwrap()});
    let r = bus_call(&host, &[], "vc", "verify_signed_verdict", input.clone());
    record(&mut calls, "vc", "verify_signed_verdict", &input, &r);
    let (out, _) = r.expect("tampered packet returns a verdict");
    assert_eq!(out["valid"], json!(false), "tampered verdict refused: {out}");

    finish("vc", vec![log], json!({}), calls);
}

/// Fixture-only transport for the Mem0 provisioned host: the crate's
/// caller-supplied transport seam, permitting plain HTTP to the local
/// fixture server (the production default refuses it, by design).
struct FixtureHttpTransport;

impl ref_https_transport::HttpsTransport for FixtureHttpTransport {
    fn send(
        &self,
        req: &ref_https_transport::HttpsRequest,
    ) -> Result<ref_https_transport::HttpsResponse, ref_https_transport::TransportError> {
        let mut r = req.clone();
        r.allow_http = true;
        ref_https_transport::HostTransport.send(&r)
    }
}

// Keep Write imported for future evidence appends without warnings.
#[allow(dead_code)]
fn _unused(_: &dyn Write) {}
