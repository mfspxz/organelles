//! Micro-benchmarks over the kernel's hot paths. std::time only; run:
//!   cargo run -p ref-guards --release --offline --example bench
use ref_guards::{packet, predicate, records, replay};
use serde_json::{json, Map, Value};
use std::time::Instant;

fn per(name: &str, n: u32, f: impl Fn()) {
    f(); // warm up
    let t = Instant::now();
    for _ in 0..n { f(); }
    let el = t.elapsed();
    println!("{name:<28} {:>10.0} ops/s  ({:?} total for {n})", n as f64 / el.as_secs_f64(), el);
}
fn main() {
    let rule = json!({"and": [{">": [{"var": "a"}, 3]}, {"==": [{"var": "status"}, "shipped"]}, {"in": [{"var": "region"}, ["ca", "us"]]}]});
    let data = json!({"a": 5, "status": "shipped", "region": "ca"});
    per("predicate eval", 50_000, || { predicate::eval(&rule, &data).unwrap(); });

    let base = json!({"constraints": {"budget": 300, "flags": {"a": true}}});
    let patch = json!([{"op": "replace", "path": "/constraints/budget", "value": 250}]);
    per("json-patch apply", 50_000, || { let mut d = base.clone(); replay::apply_patch(&mut d, &patch).unwrap(); });

    let mut log = replay::ConstraintLog::new(base.clone());
    for i in 0..50 { log.append(json!([{"op": "replace", "path": "/constraints/budget", "value": i}])).unwrap(); }
    per("constraint replay (50 ops)", 2_000, || { log.replay().unwrap(); });

    let mut entries: Vec<Map<String, Value>> = vec![];
    for i in 0..100 {
        let head = entries.last().and_then(|r| r.get("hash")).and_then(|v| v.as_str()).map(|s| s.to_string());
        let mut m = Map::new();
        m.insert("kind".into(), json!("decision"));
        m.insert("n".into(), json!(i));
        entries.push(records::seal(m, head.as_deref()));
    }
    per("chain verify (100 records)", 2_000, || { records::verify_chain(&entries).unwrap(); });

    let key = packet::PacketKey::from_secret(&[7u8; 32]);
    let p = packet::ControlPacket::mint(&key, &key.issue_grant("m", packet::AuthorityClass::ModelDraft, 3600, 0).unwrap(), "lane", "act", packet::Effect::Read, packet::AuthorityClass::ModelDraft, "d", None, Some(600), 100).unwrap();
    per("packet verify", 50_000, || { p.verify(&key, 100).unwrap(); });

    let big = json!({"n": 9007199254740993u64});
    per("sha256 (small record)", 50_000, || { replay::sha256_hex(big.to_string().as_bytes()); });
}
