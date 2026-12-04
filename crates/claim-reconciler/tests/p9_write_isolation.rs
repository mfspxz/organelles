//! P9 integration suite — Claim Reconciler write isolation
//! (Sun Eater priority 9; DR-3 resolved for Option A: per-operator
//! write roots).
//!
//! Exercised through the real host path (`Host::register` + `Host::call`
//! / surface grants), the production entry point for the organelle:
//!
//! 1. Membrane layer: per-caller write roots confine each caller to its
//!    own root — including for a FRESH book no ownership binding exists
//!    for yet — and shared-root fallback never leaks into another
//!    caller's root.
//! 2. Ownership durability: the book's owner binding lives in the book
//!    (a `store-opened` genesis), so it survives the process-lifetime
//!    grant registry being wiped by `suspend()`.
//! 3. Concurrency: parallel ingest from many threads of the owning
//!    caller produces unique permanent claim IDs and an uncorrupted
//!    chain (the store lock is held across read-check-append).
//! 4. Verify as ownership oracle (CR-4): a hand-sealed, hash-valid
//!    book containing a foreign actor's claim entry FAILS verify —
//!    the poisoning signature is convicted even when the keyless
//!    chain is sealed perfectly by a filesystem writer.
//! 5. Legacy books (pre-P9, no genesis) derive ownership from the
//!    first entry's actor: the legacy actor may reopen; others may not.

use claim_reconciler::organelle;
use organelle_host::{CallContext, Host};
use organelle_manifest::{canonical_json, sha256_hex};
use serde_json::{json, Value};
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;

fn base_dir() -> PathBuf {
    let p = std::env::temp_dir().join(format!("cr-p9-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&p);
    p.canonicalize().unwrap()
}

fn caller(name: &str) -> CallContext {
    CallContext::new(
        name,
        vec!["claims.write".to_string(), "claims.class_close".to_string()],
    )
}

fn claim_input(token: &str) -> Value {
    json!({
        "grant_token": token,
        "fix_evidence": ["evidence/ref-1"],
        "proof_script_path": "proofs/p1.py",
        "commit": "abc123",
    })
}

fn open(h: &Arc<Host>, ctx: &CallContext, store: &str) -> Value {
    h.call(ctx, "cr", "open-store", json!({"store_path": store}))
        .unwrap()
        .output
}

// --- 1. membrane: per-caller write roots -----------------------------------

#[test]
fn p9_membrane_confines_callers_to_their_own_roots() {
    let base = base_dir();
    let root_op = base.join("op-root");
    let root_m = base.join("m-root");
    std::fs::create_dir_all(&root_op).unwrap();
    std::fs::create_dir_all(&root_m).unwrap();

    let h = Host::new();
    h.register(organelle()).unwrap();
    // NO shared roots at all: each operator has exactly their own root.
    h.set_write_roots_for_caller("operator", vec![root_op.clone()])
        .unwrap();
    h.set_write_roots_for_caller("mallory", vec![root_m.clone()])
        .unwrap();
    let op = caller("operator");
    let m = caller("mallory");

    // Each caller opens a book inside their own root.
    let op_book = root_op.join("op.jsonl").to_string_lossy().into_owned();
    let out = open(&h, &op, &op_book);
    assert_eq!(out["owner"], json!("operator"));
    let m_book = root_m.join("m.jsonl").to_string_lossy().into_owned();
    let out_m = open(&h, &m, &m_book);
    assert_eq!(out_m["owner"], json!("mallory"));

    // A FRESH path inside the operator's root, denied to Mallory by the
    // membrane itself — no ownership binding exists for this book yet,
    // so the denial cannot have come from the book layer.
    let fresh = root_op.join("fresh.jsonl").to_string_lossy().into_owned();
    let err = h
        .call(&m, "cr", "open-store", json!({"store_path": fresh}))
        .unwrap_err();
    assert!(
        err.reason.contains("another operator's write root")
            || err.reason.contains("caller's own approved write roots"),
        "reason: {}",
        err.reason
    );
    // And symmetrically for the operator reaching into Mallory's root.
    let fresh_m = root_m.join("fresh.jsonl").to_string_lossy().into_owned();
    assert!(h
        .call(&op, "cr", "open-store", json!({"store_path": fresh_m}))
        .is_err());
}

#[test]
fn p9_shared_fallback_never_leaks_into_foreign_root() {
    let base = base_dir();
    let root_m = base.join("m2-root");
    std::fs::create_dir_all(&root_m).unwrap();
    let h = Host::new();
    h.register(organelle()).unwrap();
    // Shared roots cover the whole base; Mallory additionally owns a
    // sub-root. The operator (no roots of its own) may use the shared
    // area but is fenced out of Mallory's root.
    h.set_write_roots(vec![base.clone()]).unwrap();
    h.set_write_roots_for_caller("mallory", vec![root_m.clone()])
        .unwrap();
    let op = caller("operator");

    let shared_book = base.join("shared.jsonl").to_string_lossy().into_owned();
    let _ = std::fs::remove_file(&shared_book);
    assert!(open(&h, &op, &shared_book)["ok"] == json!(true));

    let foreign = root_m.join("theirs.jsonl").to_string_lossy().into_owned();
    let err = h
        .call(&op, "cr", "open-store", json!({"store_path": foreign}))
        .unwrap_err();
    assert!(
        err.reason.contains("another operator's write root"),
        "reason: {}",
        err.reason
    );
}

// --- 2. ownership durability across suspend ---------------------------------

#[test]
fn p9_ownership_survives_grant_registry_wipe() {
    let base = base_dir();
    let store = base
        .join(format!("p9-durable-{}.jsonl", std::process::id()))
        .to_string_lossy()
        .into_owned();
    let _ = std::fs::remove_file(&store);
    let org = organelle();
    let h = Host::new();
    h.register(org.clone()).unwrap();
    h.set_write_roots(vec![base.clone()]).unwrap();
    let op = caller("operator");
    let m = caller("mallory");

    let tok = open(&h, &op, &store)["grant_token"]
        .as_str()
        .unwrap()
        .to_string();
    h.call(&op, "cr", "ingest-claim", claim_input(&tok))
        .unwrap();

    // Suspend wipes every grant (process-lifetime registry). Ownership
    // must NOT be wiped with it: it lives in the book.
    org.suspend();

    // Mallory still cannot open a write grant on the operator's book.
    assert!(h
        .call(&m, "cr", "open-store", json!({"store_path": store}))
        .is_err());
    // The operator reopens and continues the same book (FC-2 next).
    let tok2 = open(&h, &op, &store)["grant_token"]
        .as_str()
        .unwrap()
        .to_string();
    let r = h
        .call(&op, "cr", "ingest-claim", claim_input(&tok2))
        .unwrap();
    assert_eq!(r.output["claim_id"], json!("FC-2"));
    let v = h
        .call(&op, "cr", "verify", json!({"store_path": store}))
        .unwrap();
    assert_eq!(v.output["ok"], json!(true));
    let _ = std::fs::remove_file(&store);
}

// --- 3. concurrent ingest: unique IDs, uncorrupted chain ---------------------

#[test]
fn p9_concurrent_ingest_unique_ids_and_clean_chain() {
    let base = base_dir();
    let store = base
        .join(format!("p9-conc-{}.jsonl", std::process::id()))
        .to_string_lossy()
        .into_owned();
    let _ = std::fs::remove_file(&store);
    let h = Host::new();
    h.register(organelle()).unwrap();
    h.set_write_roots(vec![base.clone()]).unwrap();
    let op = caller("operator");
    // Bind ownership up front so the threads race only on ingest.
    let _ = open(&h, &op, &store);

    let mut handles = Vec::new();
    for _ in 0..8 {
        let hh = h.clone();
        let cc = op.clone();
        let ss = store.clone();
        handles.push(std::thread::spawn(move || {
            let tok = hh
                .call(&cc, "cr", "open-store", json!({"store_path": ss}))
                .unwrap()
                .output["grant_token"]
                .as_str()
                .unwrap()
                .to_string();
            hh.call(&cc, "cr", "ingest-claim", claim_input(&tok))
                .unwrap()
                .output["claim_id"]
                .as_str()
                .unwrap()
                .to_string()
        }));
    }
    let mut ids: Vec<String> = handles.into_iter().map(|j| j.join().unwrap()).collect();
    ids.sort();
    let expected: Vec<String> = (1..=8).map(|n| format!("FC-{n}")).collect();
    assert_eq!(ids, expected, "claim IDs must be unique under concurrency");
    let v = h
        .call(&op, "cr", "verify", json!({"store_path": store}))
        .unwrap();
    assert_eq!(v.output["ok"], json!(true));
    assert_eq!(v.output["entries"], json!(9)); // genesis + 8 claims
    let _ = std::fs::remove_file(&store);
}

// --- 4. verify convicts a hand-sealed foreign claim (CR-4 oracle) ------------

/// Seal one line exactly as the store does (sha256 over
/// prev_hash + seq + canonical(entry)) and append it directly to the
/// file — a filesystem writer bypassing the organelle entirely.
fn seal_append(store: &str, entry: Value) {
    let text = std::fs::read_to_string(store).unwrap();
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let seq = lines.len() as u64;
    let last: Value = serde_json::from_str(lines.last().unwrap()).unwrap();
    let prev = last["entry_hash"].as_str().unwrap().to_string();
    let hash = sha256_hex(format!("{prev}{seq}{}", canonical_json(&entry)).as_bytes());
    let line = canonical_json(&json!({
        "seq": seq, "prev_hash": prev, "entry": entry, "entry_hash": hash,
    }));
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(store)
        .unwrap();
    writeln!(f, "{line}").unwrap();
}

#[test]
fn p9_verify_convicts_hand_sealed_foreign_claim() {
    let base = base_dir();
    let store = base
        .join(format!("p9-forge-{}.jsonl", std::process::id()))
        .to_string_lossy()
        .into_owned();
    let _ = std::fs::remove_file(&store);
    let h = Host::new();
    h.register(organelle()).unwrap();
    h.set_write_roots(vec![base.clone()]).unwrap();
    let op = caller("operator");
    let tok = open(&h, &op, &store)["grant_token"]
        .as_str()
        .unwrap()
        .to_string();
    h.call(&op, "cr", "ingest-claim", claim_input(&tok))
        .unwrap();

    // Control: the honest book verifies.
    let v0 = h
        .call(&op, "cr", "verify", json!({"store_path": store}))
        .unwrap();
    assert_eq!(v0.output["ok"], json!(true));

    // A filesystem writer seals Mallory's forged claim into the
    // operator's book with a perfectly valid chain link.
    seal_append(
        &store,
        json!({
            "kind": "claim-ingested",
            "claim_id": "FC-2",
            "scope": "INSTANCE_ONLY",
            "fix_evidence": ["forged/evidence"],
            "proof_script_path": "/tmp/evil.sh",
            "commit": "00000000",
            "description": "hand-sealed forgery",
            "recorded_by": "g-forged00000",
            "ts": "2026-12-01T00:00:00Z",
            "actor": "mallory",
        }),
    );
    let v = h
        .call(&op, "cr", "verify", json!({"store_path": store}))
        .unwrap();
    assert_eq!(v.output["ok"], json!(false));
    assert!(
        v.output["reason"]
            .as_str()
            .unwrap()
            .contains("write isolation violated"),
        "reason: {}",
        v.output["reason"]
    );
    let _ = std::fs::remove_file(&store);
}

// --- 5. legacy book ownership derivation --------------------------------------

#[test]
fn p9_legacy_book_binds_to_first_actor() {
    let base = base_dir();
    let store = base
        .join(format!("p9-legacy-{}.jsonl", std::process::id()))
        .to_string_lossy()
        .into_owned();
    let _ = std::fs::remove_file(&store);
    // Hand-seal a pre-P9 book: one claim by `operator`, no genesis.
    let genesis_prev = "0".repeat(64);
    let entry = json!({
        "kind": "claim-ingested",
        "claim_id": "FC-1",
        "scope": "INSTANCE_ONLY",
        "fix_evidence": ["e/1"],
        "proof_script_path": "p.py",
        "commit": "c1",
        "recorded_by": "g-legacy00000",
        "ts": "2026-10-11T00:00:00Z",
        "actor": "operator",
    });
    let hash = sha256_hex(format!("{genesis_prev}0{}", canonical_json(&entry)).as_bytes());
    let line = canonical_json(&json!({
        "seq": 0, "prev_hash": genesis_prev, "entry": entry, "entry_hash": hash,
    }));
    std::fs::write(&store, format!("{line}\n")).unwrap();

    let h = Host::new();
    h.register(organelle()).unwrap();
    h.set_write_roots(vec![base.clone()]).unwrap();
    let op = caller("operator");
    let m = caller("mallory");
    // The legacy actor reopens and continues the book.
    let tok = open(&h, &op, &store)["grant_token"]
        .as_str()
        .unwrap()
        .to_string();
    let r = h
        .call(&op, "cr", "ingest-claim", claim_input(&tok))
        .unwrap();
    assert_eq!(r.output["claim_id"], json!("FC-2"));
    // A foreign caller is denied, exactly as with a P9-native book.
    assert!(h
        .call(&m, "cr", "open-store", json!({"store_path": store}))
        .is_err());
    let _ = std::fs::remove_file(&store);
}
