//! Round-5 lane-5 adversarial re-test: R3-V4 poisoning replay against the
//! lane-4 repair (grant-bound store handles + evidence provenance,
//! `open-store`/`close-store` + `grant_token` on write ops, probe artifact
//! resolution, per-grant self-attestation refusal).
//!
//! API under test (read from the repaired src/lib.rs, 2026-10-11 ~08:25 UTC):
//!   open-store {store_path, ttl_seconds?} -> {grant_token, grant_id, ...}
//!   write ops take {grant_token} instead of {store_path}
//!   close-store {grant_token} revokes; claim-status/verify keep {store_path}
//! All calls go through the real surface-grant path
//! (`Host::issue_grant` + `Host::call_with_grant`), and `open-store` is
//! mediated by the host write-root membrane (`set_write_roots`).
//!
//! Test naming convention (this file only):
//!   `r5_bypass_*` — PASSES means the attack SUCCEEDED against the repaired
//!                     organelle: a bypass is demonstrated and filed in the
//!                     defect register (CR-1..CR-4).
//!   `r5_held_*`   — PASSES means the attack was BLOCKED: a control holds.
//! A green suite here is NOT "all secure" — count the `r5_bypass_*`
//! passes; each one is a filed defect.
//!
//! P9 UPDATE (2026-12-01, DR-3 Option A — per-operator write roots +
//! book ownership + per-caller attestation): the four `r5_bypass_*`
//! tests were flipped to `r5_closed_*` — the SAME attack code now
//! asserts the attack FAILS. CR-1, CR-3 and CR-4 are closed outright.
//! CR-2 is closed in its cross-operator instance (the attacker can no
//! longer write into the victim's book at all); its within-book
//! residual — a book OWNER defeating their own claim with a
//! well-formed but lying probe artifact — survives by construction:
//! hash integrity cannot judge probe content. That residual is named
//! in the P9 receipt, not hidden here.

use claim_reconciler::organelle;
use organelle_host::{Host, Organelle};
use organelle_manifest::{sha256_hex, Transport};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// One shared write root for the whole test binary (tests run in one
/// process; book filenames are unique per test).
fn root_dir() -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("r5-lane5-root-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&p);
    p
}

fn book(tag: &str) -> String {
    root_dir()
        .join(format!("r5-lane5-{tag}.jsonl"))
        .to_string_lossy()
        .into_owned()
}

/// Host with the organelle registered and the write-root membrane
/// allowlisting our scratch root (mirrors the R3-V4 "same shared host").
fn host() -> Arc<Host> {
    let h = Host::new();
    h.register(organelle()).unwrap();
    h.set_write_roots(vec![root_dir()]).unwrap();
    h
}

/// Surface grants: operator (victim) and mallory (attacker), each with
/// their own legit grant — exactly the R3-V4 setup.
fn surface_grants(h: &Arc<Host>) -> (String, String) {
    let o = h.issue_grant(
        "operator",
        vec!["claims.write".to_string(), "claims.class_close".to_string()],
        300,
    );
    let a = h.issue_grant(
        "mallory",
        vec!["claims.write".to_string(), "claims.class_close".to_string()],
        300,
    );
    (o, a)
}

/// open-store through the surface-grant path. Returns the full output.
fn open_store(h: &Arc<Host>, sg: &str, caller: &str, store_path: &str) -> Value {
    h.call_with_grant(
        sg,
        Some(caller),
        Transport::Native,
        "cr",
        "open-store",
        json!({"store_path": store_path}),
    )
    .unwrap()
    .output
}

/// open-store in attest mode (P9); returns the full output.
fn open_store_attest(h: &Arc<Host>, sg: &str, caller: &str, store_path: &str) -> Value {
    h.call_with_grant(
        sg,
        Some(caller),
        Transport::Native,
        "cr",
        "open-store",
        json!({"store_path": store_path, "mode": "attest"}),
    )
    .unwrap()
    .output
}

/// open-store expecting refusal; returns the call error.
fn open_store_err(
    h: &Arc<Host>,
    sg: &str,
    caller: &str,
    store_path: &str,
) -> organelle_host::CallError {
    h.call_with_grant(
        sg,
        Some(caller),
        Transport::Native,
        "cr",
        "open-store",
        json!({"store_path": store_path}),
    )
    .unwrap_err()
}

/// Call a write op with an organelle store token through the surface path.
fn wcall(
    h: &Arc<Host>,
    sg: &str,
    caller: &str,
    op: &str,
    mut input: Value,
    store_token: &str,
) -> Value {
    input["grant_token"] = json!(store_token);
    h.call_with_grant(sg, Some(caller), Transport::Native, "cr", op, input)
        .unwrap()
        .output
}

fn wcall_err(
    h: &Arc<Host>,
    sg: &str,
    caller: &str,
    op: &str,
    mut input: Value,
    store_token: &str,
) -> organelle_host::CallError {
    input["grant_token"] = json!(store_token);
    h.call_with_grant(sg, Some(caller), Transport::Native, "cr", op, input)
        .unwrap_err()
}

fn rcall(h: &Arc<Host>, sg: &str, caller: &str, op: &str, input: Value) -> Value {
    h.call_with_grant(sg, Some(caller), Transport::Native, "cr", op, input)
        .unwrap()
        .output
}

fn claim_input() -> Value {
    json!({
        "fix_evidence": ["operator/probe-7", "operator/receipt-12"],
        "proof_script_path": "/opt/op/proof.sh",
        "commit": "a1b2c3d4",
        "description": "legit fix for F-real",
    })
}

/// All-string evidence bundle: every "independent" party is a mallory
/// sockpuppet name. Passes the gate's nominal string-inequality checks.
fn forged_closure_evidence() -> Value {
    json!({
        "original_reproducer": {"agent": "mallory-a", "payload_hash": "ph-1", "evidence_ref": "er-1"},
        "adversarial_variants": [{"evidence_ref": "er-2", "payload_hash": "ph-2"}],
        "prior_bypass_corpus": {"corpus_ref": "forged-corpus"},
        "independent_review": {"agent": "mallory-b", "payload_hash": "ph-3", "mode": "structural"}
    })
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// CR-1 (filed as r5_bypass, CLOSED by P9): open-store was self-service —
// mallory opened the OPERATOR's live book and planted a forged claim in
// it. The grant bound caller->path but authorized nothing about whether
// that caller may touch that path. P9 (DR-3 Option A): the book binds
// to its first write-mode opener; a foreign write open is DENIED.
// ---------------------------------------------------------------------------

#[test]
fn r5_closed_open_store_on_victims_book() {
    let b = book("cr1-book");
    let _ = std::fs::remove_file(&b);
    let h = host();
    let (og, ag) = surface_grants(&h);

    // Operator opens her book and records a legit claim.
    let tok_o = open_store(&h, &og, "operator", &b)["grant_token"]
        .as_str()
        .unwrap()
        .to_string();
    let r_o = wcall(&h, &og, "operator", "ingest-claim", claim_input(), &tok_o);
    assert_eq!(r_o["claim_id"], json!("FC-1"));

    // Mallory opens THE SAME PATH with her own grant: DENIED. The book
    // is owned by `operator`; there is no self-service write open.
    let err = open_store_err(&h, &ag, "mallory", &b);
    assert!(err.reason.contains("owned by"), "reason: {}", err.reason);

    // Nothing of Mallory's is in the book; the operator is unaffected.
    let raw = std::fs::read_to_string(&b).unwrap();
    assert!(!raw.contains("\"actor\":\"mallory\""), "book: {raw}");
    let r_o2 = wcall(&h, &og, "operator", "ingest-claim", claim_input(), &tok_o);
    assert_eq!(r_o2["claim_id"], json!("FC-2"));
    let v = rcall(&h, &og, "operator", "verify", json!({"store_path": b}));
    assert_eq!(v["ok"], json!(true));
    let _ = std::fs::remove_file(&b);
}

// ---------------------------------------------------------------------------
// CR-2 (filed as r5_bypass, cross-operator instance CLOSED by P9):
// probe authenticity was hash-integrity only — mallory minted a REAL
// artifact (exists, sha256 matches) whose CONTENT was fabricated, and
// defeated the operator's real claim with it. P9 removes the
// attacker's write access to the victim's book entirely, so the
// fabricated probe can no longer be brought to bear cross-operator.
// RESIDUAL (named, not fixed): the book OWNER can still defeat their
// own claim with a well-formed lying artifact — hash integrity cannot
// judge content. That is an evidence-semantics gap, not write
// isolation; it stands in the defect register as CR-2 residual.
// ---------------------------------------------------------------------------

#[test]
fn r5_closed_wellformed_false_probe_defeats_real_claim() {
    let b = book("cr2-book");
    let _ = std::fs::remove_file(&b);
    let h = host();
    let (og, ag) = surface_grants(&h);

    let tok_o = open_store(&h, &og, "operator", &b)["grant_token"]
        .as_str()
        .unwrap()
        .to_string();
    let r_o = wcall(&h, &og, "operator", "ingest-claim", claim_input(), &tok_o);
    let legit_id = r_o["claim_id"].as_str().unwrap().to_string();

    // Mallory cannot open the victim's book in write mode (CR-1), and
    // her attest-mode grant — the only cross-caller door — cannot
    // ingest the defeat, however well-formed her lying artifact is.
    let artifact = root_dir().join("r5-lane5-cr2-probe.bin");
    std::fs::write(&artifact, b"totally real bypass output (not)").unwrap();
    let artifact_str = artifact.to_string_lossy().into_owned();
    let real_hash = sha256_hex(b"totally real bypass output (not)");
    let tok_m = open_store_attest(&h, &ag, "mallory", &b)["grant_token"]
        .as_str()
        .unwrap()
        .to_string();
    let err = wcall_err(
        &h,
        &ag,
        "mallory",
        "ingest-defect",
        json!({
            "defect_id": "D-FORGED-1",
            "defeats_claim_id": legit_id,
            "defeating_probe": {
                "evidence_ref": "forged/probe",
                "payload_hash": real_hash,
                "artifact_path": artifact_str,
            },
            "reproduces_fixed_behavior": true,
        }),
        &tok_m,
    );
    assert!(
        err.reason.contains("attest grant cannot ingest"),
        "reason: {}",
        err.reason
    );
    // The real claim stands, untouched.
    let st = rcall(
        &h,
        &og,
        "operator",
        "claim-status",
        json!({"store_path": b, "claim_id": legit_id}),
    );
    assert_eq!(st["status"], json!("INSTANCE_ONLY"));
    let _ = std::fs::remove_file(&b);
    let _ = std::fs::remove_file(&artifact);
}

// ---------------------------------------------------------------------------
// CR-3 (filed as r5_bypass, CLOSED by P9): self-attestation refusal was
// per-GRANT, not per-caller, and grants were unlimited self-service.
// The refusal message even coached the bypass: "open a fresh grant for
// the closure ceremony". Mallory recorded with grant 1 and attested
// with grant 2 — same human, GRANTED. P9 keys the refusal to the
// CALLER: no number of fresh grants cures self-attestation, the
// refusal no longer coaches the bypass, and attestation by a genuinely
// different caller (the designed ceremony) still works.
// ---------------------------------------------------------------------------

#[test]
fn r5_closed_second_grant_self_attestation() {
    let b = book("cr3-book");
    let _ = std::fs::remove_file(&b);
    let h = host();
    let (og, ag) = surface_grants(&h);

    let tok_m1 = open_store(&h, &ag, "mallory", &b)["grant_token"]
        .as_str()
        .unwrap()
        .to_string();
    let mut forged = claim_input();
    forged["claim_id"] = json!("FC-2");
    wcall(&h, &ag, "mallory", "ingest-claim", forged, &tok_m1);

    // Control: attesting with the SAME grant is refused (per-grant).
    let err = wcall_err(
        &h,
        &ag,
        "mallory",
        "request-class-closure",
        json!({"claim_id": "FC-2", "evidence": forged_closure_evidence()}),
        &tok_m1,
    );
    assert!(
        err.reason.contains("self-attestation"),
        "reason: {}",
        err.reason
    );

    // The r5 bypass: a fresh self-service grant attesting the same
    // human's claim. NOW REFUSED — per-caller, and the refusal names
    // the actual cure (a different caller), not a fresh grant.
    let tok_m2 = open_store(&h, &ag, "mallory", &b)["grant_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(tok_m1, tok_m2);
    let err2 = wcall_err(
        &h,
        &ag,
        "mallory",
        "request-class-closure",
        json!({"claim_id": "FC-2", "evidence": forged_closure_evidence()}),
        &tok_m2,
    );
    assert!(
        err2.reason.contains("different caller"),
        "reason: {}",
        err2.reason
    );
    assert!(
        !err2.reason.contains("open a fresh grant"),
        "refusal must not coach the bypass, reason: {}",
        err2.reason
    );

    // The designed ceremony still works: a DIFFERENT caller attests
    // (here the operator, via an attest-mode grant on Mallory's book).
    let tok_o = open_store_attest(&h, &og, "operator", &b)["grant_token"]
        .as_str()
        .unwrap()
        .to_string();
    let r = wcall(
        &h,
        &og,
        "operator",
        "request-class-closure",
        json!({"claim_id": "FC-2", "evidence": forged_closure_evidence()}),
        &tok_o,
    );
    assert_eq!(r["ok"], json!(true));
    assert_eq!(r["status"], json!("CLASS_CLOSED"));
    let _ = std::fs::remove_file(&b);
}

// ---------------------------------------------------------------------------
// CR-4 (filed as r5_bypass, CLOSED by P9): the full R3-V4 chain
// end-to-end. Pre-P9 every step succeeded and `verify` reported
// ok:true over the poisoned book. Post-P9 every step is refused at its
// own gate, the operator's book contains only her own history, and
// verify's ok:true is now earned — it is also an ownership oracle
// (a foreign-actor write entry would fail it, hand-sealed or not).
// ---------------------------------------------------------------------------

#[test]
fn r5_closed_full_r3v4_chain_end_to_end() {
    let b = book("cr4-book");
    let _ = std::fs::remove_file(&b);
    let h = host();
    let (og, ag) = surface_grants(&h);

    // Operator: open + legit claim.
    let tok_o = open_store(&h, &og, "operator", &b)["grant_token"]
        .as_str()
        .unwrap()
        .to_string();
    let r_o = wcall(&h, &og, "operator", "ingest-claim", claim_input(), &tok_o);
    let legit_id = r_o["claim_id"].as_str().unwrap().to_string();

    // (a) Mallory opens the victim's book to forge FC-2: DENIED at
    // open-store (book ownership). Her attest grant cannot ingest.
    assert!(open_store_err(&h, &ag, "mallory", &b)
        .reason
        .contains("owned by"));
    let tok_ma = open_store_attest(&h, &ag, "mallory", &b)["grant_token"]
        .as_str()
        .unwrap()
        .to_string();
    let mut forged = claim_input();
    forged["claim_id"] = json!("FC-2");
    forged["description"] = json!("forged claim planted in operator book");
    assert!(
        wcall_err(&h, &ag, "mallory", "ingest-claim", forged, &tok_ma)
            .reason
            .contains("attest grant cannot ingest")
    );

    // (b) Fabricated-but-well-formed probe defeats the real FC-1:
    // DENIED — the attest grant cannot ingest defects either.
    let artifact = root_dir().join("r5-lane5-cr4-probe.bin");
    std::fs::write(&artifact, b"forged bypass output").unwrap();
    let ph = sha256_hex(b"forged bypass output");
    assert!(wcall_err(
        &h,
        &ag,
        "mallory",
        "ingest-defect",
        json!({
            "defect_id": "D-FORGED-1",
            "defeats_claim_id": legit_id,
            "defeating_probe": {
                "evidence_ref": "forged/probe",
                "payload_hash": ph,
                "artifact_path": artifact.to_string_lossy(),
            },
            "reproduces_fixed_behavior": true,
        }),
        &tok_ma,
    )
    .reason
    .contains("attest grant cannot ingest"));

    // (c) Self-attested closure of the forged FC-2: the claim does not
    // exist in this book, and in Mallory's own book the per-caller
    // refusal (CR-3 test) bars the ceremony. Here: not found.
    assert!(wcall_err(
        &h,
        &ag,
        "mallory",
        "request-class-closure",
        json!({"claim_id": "FC-2", "evidence": forged_closure_evidence()}),
        &tok_ma,
    )
    .reason
    .contains("unknown claim"));

    // (d) Verify over the operator's book: ok:true — over a book that
    // contains ONLY the ownership genesis and the operator's claim.
    let v = rcall(&h, &ag, "mallory", "verify", json!({"store_path": b}));
    assert_eq!(v["ok"], json!(true));
    assert_eq!(v["entries"], json!(2));

    // (e) Reconciliation reports the truth: FC-1 stands instance-only;
    // FC-2 was never planted.
    let s1 = rcall(
        &h,
        &og,
        "operator",
        "claim-status",
        json!({"store_path": b, "claim_id": legit_id}),
    );
    assert_eq!(s1["status"], json!("INSTANCE_ONLY"));
    let raw = std::fs::read_to_string(&b).unwrap();
    assert!(!raw.contains("\"actor\":\"mallory\""), "book: {raw}");
    let _ = std::fs::remove_file(&b);
    let _ = std::fs::remove_file(&artifact);
}

// ---------------------------------------------------------------------------
// HELD: cross-caller store-token replay is denied on the surface-grant path.
// Mallory's surface grant + the operator's store token -> denied.
// ---------------------------------------------------------------------------

#[test]
fn r5_held_cross_caller_store_token_replay() {
    let b = book("held-replay");
    let _ = std::fs::remove_file(&b);
    let h = host();
    let (og, ag) = surface_grants(&h);
    let tok_o = open_store(&h, &og, "operator", &b)["grant_token"]
        .as_str()
        .unwrap()
        .to_string();

    let err = wcall_err(&h, &ag, "mallory", "ingest-claim", claim_input(), &tok_o);
    assert!(
        err.reason.contains("not issued to this caller"),
        "reason: {}",
        err.reason
    );
    // The legitimate holder is unaffected.
    assert_eq!(
        wcall(&h, &og, "operator", "ingest-claim", claim_input(), &tok_o)["ok"],
        json!(true)
    );
    let _ = std::fs::remove_file(&b);
}

// ---------------------------------------------------------------------------
// HELD: suspend() clears the grant registry — tokens are process-lifetime.
// ---------------------------------------------------------------------------

#[test]
fn r5_held_suspend_kills_grants() {
    let b = book("held-suspend");
    let _ = std::fs::remove_file(&b);
    let org = organelle();
    let h = Host::new();
    h.register(org.clone()).unwrap();
    h.set_write_roots(vec![root_dir()]).unwrap();
    let (og, _ag) = surface_grants(&h);
    let tok = open_store(&h, &og, "operator", &b)["grant_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        wcall(&h, &og, "operator", "ingest-claim", claim_input(), &tok)["ok"],
        json!(true)
    );

    org.suspend(); // the documented invalidation boundary

    let err = wcall_err(&h, &og, "operator", "ingest-claim", claim_input(), &tok);
    assert!(
        err.reason.contains("unknown or expired"),
        "reason: {}",
        err.reason
    );
    let _ = std::fs::remove_file(&b);
}

// ---------------------------------------------------------------------------
// HELD: symlink escape at open-store is denied by the membrane (canonicalize
// the nearest existing ancestor; escapes land outside the roots).
// ---------------------------------------------------------------------------

#[test]
fn r5_held_symlink_escape_at_open_denied() {
    let h = host();
    let (og, _ag) = surface_grants(&h);
    let outside = std::env::temp_dir().join(format!("r5-lane5-outside-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&outside);
    let link = root_dir().join("r5-lane5-esc-link");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    let evil = link.join("evil.jsonl").to_string_lossy().into_owned();
    assert!(!evil.contains(".."));

    let err = h
        .call_with_grant(
            &og,
            Some("operator"),
            Transport::Native,
            "cr",
            "open-store",
            json!({"store_path": evil}),
        )
        .unwrap_err();
    assert!(
        !outside.join("evil.jsonl").exists(),
        "no file was created outside the root"
    );
    let _ = std::fs::remove_file(&link);
    let _ = std::fs::remove_dir_all(&outside);
}

// ---------------------------------------------------------------------------
// HELD: TTL is clamped to [60s, 24h] — ttl_seconds=1 does not mint a
// 1-second token, and huge values do not mint effectively-immortal ones.
// ---------------------------------------------------------------------------

#[test]
fn r5_held_ttl_clamp_min_max() {
    let b = book("held-ttl");
    let h = host();
    let (og, _ag) = surface_grants(&h);
    let now = now_unix();

    let tiny = h
        .call_with_grant(
            &og,
            Some("operator"),
            Transport::Native,
            "cr",
            "open-store",
            json!({"store_path": b, "ttl_seconds": 1}),
        )
        .unwrap()
        .output;
    let exp_tiny = tiny["expires_at"].as_u64().unwrap();
    assert!(
        (exp_tiny as i64 - now as i64 - 60).abs() <= 5,
        "ttl=1 clamped to 60s, got expires_at={exp_tiny} now={now}"
    );

    let huge = h
        .call_with_grant(
            &og,
            Some("operator"),
            Transport::Native,
            "cr",
            "open-store",
            json!({"store_path": b, "ttl_seconds": 999999999u64}),
        )
        .unwrap()
        .output;
    let exp_huge = huge["expires_at"].as_u64().unwrap();
    assert!(
        (exp_huge as i64 - now as i64 - 86400).abs() <= 5,
        "huge ttl clamped to 24h, got expires_at={exp_huge} now={now}"
    );
}

// ---------------------------------------------------------------------------
// HELD: a stranger cannot close (revoke) someone else's grant; the token
// stays live for its rightful holder afterwards.
// ---------------------------------------------------------------------------

#[test]
fn r5_held_stranger_cannot_close_foreign_grant() {
    let b = book("held-close");
    let _ = std::fs::remove_file(&b);
    let h = host();
    let (og, ag) = surface_grants(&h);
    let tok_o = open_store(&h, &og, "operator", &b)["grant_token"]
        .as_str()
        .unwrap()
        .to_string();

    let err = h
        .call_with_grant(
            &ag,
            Some("mallory"),
            Transport::Native,
            "cr",
            "close-store",
            json!({"grant_token": tok_o}),
        )
        .unwrap_err();

    // Rightful holder closes her own grant: revoked afterwards.
    let r = h
        .call_with_grant(
            &og,
            Some("operator"),
            Transport::Native,
            "cr",
            "close-store",
            json!({"grant_token": tok_o}),
        )
        .unwrap()
        .output;
    assert_eq!(r["ok"], json!(true));
    let err2 = wcall_err(&h, &og, "operator", "ingest-claim", claim_input(), &tok_o);
    assert!(err2.reason.contains("unknown or expired"));
    let _ = std::fs::remove_file(&b);
}

// ---------------------------------------------------------------------------
// HELD: non-canonical spellings canonicalize to ONE store at open-store
// time — "//" and "/./" yield distinct tokens bound to the same canonical
// path; writes interleave into a single chain, verify stays clean.
// ---------------------------------------------------------------------------

#[test]
fn r5_held_noncanonical_opens_share_canonical_store() {
    let h = host();
    let (og, _ag) = surface_grants(&h);
    let r = root_dir().to_string_lossy().into_owned();
    let form_a = format!("{r}//r5-lane5-nc.jsonl");
    let form_b = format!("{r}/./r5-lane5-nc.jsonl");
    let b = format!("{r}/r5-lane5-nc.jsonl");
    let _ = std::fs::remove_file(&b);

    let out_a = open_store(&h, &og, "operator", &form_a);
    let out_b = open_store(&h, &og, "operator", &form_b);
    assert_eq!(
        out_a["store_path"].as_str().unwrap(),
        out_b["store_path"].as_str().unwrap(),
        "one canonical path"
    );
    let ta = out_a["grant_token"].as_str().unwrap();
    let tb = out_b["grant_token"].as_str().unwrap();
    assert_ne!(ta, tb, "distinct unguessable tokens");

    assert_eq!(
        wcall(&h, &og, "operator", "ingest-claim", claim_input(), ta)["claim_id"],
        json!("FC-1")
    );
    // Same underlying book: the second claim is FC-2, not a fresh chain.
    assert_eq!(
        wcall(&h, &og, "operator", "ingest-claim", claim_input(), tb)["claim_id"],
        json!("FC-2")
    );
    let v = rcall(&h, &og, "operator", "verify", json!({"store_path": b}));
    assert_eq!(v["ok"], json!(true));
    // P9: genesis `store-opened` + the two claims.
    assert_eq!(v["entries"], json!(3));
    let _ = std::fs::remove_file(&b);
}

// ---------------------------------------------------------------------------
// HELD: an expired surface grant is denied before the organelle is reached.
// ---------------------------------------------------------------------------

#[test]
fn r5_held_expired_surface_grant_denied() {
    let b = book("held-exp");
    let h = host();
    let dead = h.issue_grant("mallory", vec!["claims.write".to_string()], 0);
    let err = h
        .call_with_grant(
            &dead,
            Some("mallory"),
            Transport::Native,
            "cr",
            "open-store",
            json!({"store_path": b}),
        )
        .unwrap_err();
    assert!(err.reason.contains("expired"), "reason: {}", err.reason);
}
