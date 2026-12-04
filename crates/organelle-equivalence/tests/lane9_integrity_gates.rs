//! Lane 9 (clean re-derivation) — integrity-gate bus fixtures.
//!
//! Written fresh for the canonical tree from the Lane F report's
//! case table, against the canonical crate APIs. Covers
//! ref-evidence-gate (`ev`), ref-epistemic-gate (`eg`) and
//! ref-contracts-vm (`cv`) through a real governed `Host`.

use organelle_equivalence::build_host;
use organelle_host::{CallVerdict, Host};
use organelle_manifest::Transport;
use serde_json::{json, Value};

fn scratch(tag: &str) -> (String, String) {
    let base = std::env::temp_dir().join(format!("lane9-gates-{tag}-{}", std::process::id()));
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
    caps: &[&str],
    codon: &str,
    op: &str,
    input: Value,
) -> Result<Value, (CallVerdict, String)> {
    let grant = host.issue_grant(
        "lane9",
        caps.iter().map(|s| s.to_string()).collect(),
        300,
    );
    host.call_with_grant(&grant, Some("lane9"), Transport::Native, codon, op, input)
        .map(|ok| ok.output)
        .map_err(|e| (e.verdict, e.reason))
}

#[test]
fn evidence_gate_admits_scoped_and_blocks_overclaim() {
    let (outbox, cas) = scratch("ev");
    let host = build_host(&outbox, &cas);

    let admitted = bus_call(
        &host,
        &[],
        "ev",
        "gate",
        json!({
            "claim": "golden path regression gate passes on the proof kernel",
            "status": "VERIFIED"
        }),
    )
    .expect("ev/gate scoped claim must succeed");
    assert_eq!(admitted["admitted"], json!(true));

    let blocked = bus_call(
        &host,
        &[],
        "ev",
        "gate",
        json!({
            "claim": "the whole system is 100% production ready",
            "status": "PASS"
        }),
    )
    .expect("ev/gate overclaim is a gate-level refusal inside an Ok output");
    assert_eq!(blocked["admitted"], json!(false));
    let blockers = blocked["blockers"].as_array().expect("blockers array");
    assert!(
        blockers.iter().any(|b| b == "broad_unscoped_overclaim"),
        "overclaim must name the broad_unscoped_overclaim blocker, got {blockers:?}"
    );
}

#[test]
fn epistemic_gate_verify_and_promote() {
    let (outbox, cas) = scratch("eg");
    let host = build_host(&outbox, &cas);
    let hash = "ab".repeat(32);

    let proven = bus_call(
        &host,
        &[],
        "eg",
        "verify",
        json!({
            "artifact_hash_hex": hash,
            "agent": "lane9",
            "claim": "the canonical wiring reproduces at level 5"
        }),
    )
    .expect("eg/verify non-empty claim must succeed");
    assert_eq!(proven["verdict"], json!(1), "non-empty claim -> Proven (+1)");

    let tainted = bus_call(
        &host,
        &[],
        "eg",
        "verify",
        json!({
            "artifact_hash_hex": hash,
            "agent": "lane9",
            "claim": ""
        }),
    )
    .expect("eg/verify empty claim must succeed with a Tainted verdict");
    assert_eq!(tainted["verdict"], json!(-1), "empty claim -> Tainted (-1)");

    let denied = bus_call(
        &host,
        &[],
        "eg",
        "promote",
        json!({
            "artifact_hash_hex": hash,
            "receipts": [],
            "quorum": 1
        }),
    )
    .expect("eg/promote with no receipts must succeed with Candidate valence");
    assert_eq!(
        denied["valence"],
        json!(0),
        "0 receipts against quorum 1 -> promotion denied (Candidate, 0)"
    );
}

#[test]
fn contracts_vm_gas_costs_only_surface() {
    let (outbox, cas) = scratch("cv");
    let host = build_host(&outbox, &cas);

    let table = bus_call(&host, &[], "cv", "gas_costs", json!({}))
        .expect("cv/gas_costs must succeed");
    assert!(
        table["default_limit"].as_u64().unwrap_or(0) > 0,
        "gas table must carry a positive default_limit, got {table}"
    );

    // Script execution is NOT on the organelle surface: the host
    // itself refuses the unknown op with a Denied receipt.
    let refused = bus_call(&host, &[], "cv", "execute", json!({}));
    match refused {
        Err((CallVerdict::Denied, reason)) => assert!(
            reason.contains("unknown op"),
            "cv/execute denial must name the unknown op, got: {reason}"
        ),
        other => panic!("cv/execute must be Denied by the host, got {other:?}"),
    }
}
