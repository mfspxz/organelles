//! guardwire — every ref-guards primitive on one wire, in the only order that makes sense.
//!
//! ```text
//! brief ──► CLARIFY ──► constraints REPLAY (snapshot hashes enforced)
//!              │                     │
//!   packet MINT+VERIFY (bound by digest to the exact op) ──► TAINT + ATTEST (host root)
//!              │                     │                          │
//!              └────► WORKFLOW lease ──► PIPELINE: authorize → packet binding →
//!                     per-attempt resource check → progress-guarded REAL work →
//!                     independent observer (re-reads the artifact from disk) → gate
//!                                    │
//!              CLAIM + PROMOTION (provenance must RESOLVE) ──► persisted RECEIPTS,
//!              re-read from disk and chain-verified as the final audit step
//! ```
//!
//! Deterministic end to end: no LLM calls, no clock reads, no randomness. `now` and the
//! host secret arrive as scenario data; in production the secret comes from the vault and
//! `now` from the host — the wire neither knows nor cares. The work is real: the pipeline's
//! work closure writes an actual file under the sandbox root, and completion is judged by
//! an observer that re-reads that file from disk and hashes it — never by the worker's say-so.
use ref_guards::{claims, clarify, invariant, packet, pipeline, progress::ProgressGuard, records, replay, resource, taint, workflow};
use serde_json::{json, Map, Value};
mod sandbox;
use sandbox::Sandbox;
use std::path::Path;

/// Lifetime of the wire's boundary-issued minting grants. In production the host
/// boundary sets grant lifetime as policy; the fixture host uses one hour.
const GRANT_TTL_SECS: u64 = 3600;
fn secret_bytes(s: &str) -> [u8; 32] {
    let h = replay::sha256_hex(s.as_bytes());
    let mut out = [0u8; 32];
    for i in 0..32 { out[i] = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap(); }
    out
}
fn authority(s: &str) -> packet::AuthorityClass {
    match s { "Operator" => packet::AuthorityClass::Operator, "Policy" => packet::AuthorityClass::Policy, "System" => packet::AuthorityClass::System, _ => packet::AuthorityClass::ModelDraft }
}
fn effect(s: &str) -> packet::Effect {
    match s { "ReceiptWrite" => packet::Effect::ReceiptWrite, "Enqueue" => packet::Effect::Enqueue, "GraphCandidate" => packet::Effect::GraphCandidate,
        "GraphMaterialize" => packet::Effect::GraphMaterialize, "Export" => packet::Effect::Export, "ExternalMessage" => packet::Effect::ExternalMessage,
        "Destructive" => packet::Effect::Destructive, _ => packet::Effect::Read }
}
/// Persist receipts + job obligation through the sandbox (staging + rename under
/// descriptor-relative, no-follow writes). Errors PROPAGATE (a run that cannot persist
/// its evidence has not completed). job.json carries the receipt head + count of the
/// same commit, so the audit can prove the disk chain is THIS run's chain.
fn persist(sb: &Sandbox, log: &records::DecisionLog, job: Option<&workflow::Job>) -> Result<(), String> {
    let receipts: Vec<Value> = log.receipts.iter().map(|r| Value::Object(r.clone())).collect();
    let text = serde_json::to_string_pretty(&receipts).map_err(|e| e.to_string())?;
    sb.write(&["receipts.json".to_string()], text.as_bytes()).map_err(|e| e.to_string())?;
    if let Some(j) = job {
        let head = log.receipts.last().and_then(|r| r.get("hash")).and_then(|v| v.as_str()).unwrap_or(records::GENESIS);
        let text = serde_json::to_string_pretty(&json!({
            "queue": j.queue, "kind": j.kind, "idempotency_key": j.idempotency_key,
            "status": format!("{:?}", j.status), "attempts": j.attempts, "max_attempts": j.max_attempts,
            "lease_holder": j.lease_holder, "receipt_head": head, "receipt_count": log.receipts.len() })).map_err(|e| e.to_string())?;
        sb.write(&["job.json".to_string()], text.as_bytes()).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Apply a workflow transition and RETURN its error (W13). Every
/// transition call site in `run_scenario` once discarded the `Result`
/// with `.ok()`: a refused transition — an expired lease, an illegal
/// move — surfaced nowhere, execution continued, and the step-8 audit
/// compared job.json against the same in-memory job object that had
/// failed to move, so the divergence was undetectable there too.
/// Callers now surface the error in the step record, and where the
/// transition gates completion (Running, Succeeded), in the verdict.
fn apply_transition(job: &mut workflow::Job, to: workflow::JobStatus, now: u64) -> Result<(), String> {
    job.transition(to, "guardwire", now).map_err(|e| format!("{e:?}"))
}

/// The step-detail suffix naming a failed post-outcome transition:
/// empty when the transition landed, a loud clause when it did not.
fn transition_note(trans: &Result<(), String>) -> String {
    match trans {
        Ok(()) => String::new(),
        Err(e) => format!(" · TRANSITION FAILURE: the job transition was refused: {e}"),
    }
}

/// Run one scenario through the whole wire against a real sandbox directory. Returns the
/// report as JSON. Never panics on bad input — a malformed scenario is a step failure.
pub fn run_scenario(sc: &Value, root_dir: &Path) -> Value {
    let mut steps: Vec<Value> = vec![];
    let mut log = records::DecisionLog::default();
    let step = |steps: &mut Vec<Value>, log: &mut records::DecisionLog, name: &str, ok: bool, detail: String| {
        log.record("guardwire", name, "wire", ok, &detail);
        steps.push(json!({"step": name, "ok": ok, "detail": detail}));
    };
    let sb = match Sandbox::open(root_dir) {
        Ok(s) => s,
        Err(e) => return json!({"verdict": "BLOCKED_AT_SANDBOX", "llm_calls": 0,
            "steps": [json!({"step": "sandbox", "ok": false, "detail": format!("sandbox open failed: {e}")})],
            "receipts": [], "head_hash": records::GENESIS }),
    };
    let now = sc.get("now").and_then(|v| v.as_u64()).unwrap_or(0);
    let host = taint::RootMint::from_secret(&secret_bytes(sc.get("host_secret").and_then(|v| v.as_str()).unwrap_or("demo")));
    let blocked = |steps: Vec<Value>, log: records::DecisionLog, why: &str| { let _ = persist(&sb, &log, None); finish(steps, log, why) };

    // 1 — CLARIFY: a long lane without answers or a waiver never starts.
    let brief = sc.get("brief").and_then(|v| v.as_str()).unwrap_or("");
    match clarify::evaluate(brief, 30.0, 3) {
        clarify::Verdict::Pass(k) => step(&mut steps, &mut log, "clarify", true, format!("{k:?}")),
        clarify::Verdict::Fail(r) => { step(&mut steps, &mut log, "clarify", false, format!("{r:?}")); return blocked(steps, log, "BLOCKED_AT_CLARIFY"); }
    }

    // 2 — REPLAY: rebuild authoritative constraint state; snapshot hashes enforced inside.
    let mut clog = replay::ConstraintLog::new(sc.get("state").and_then(|s| s.get("base")).cloned().unwrap_or(json!({})));
    for p in sc.get("state").and_then(|s| s.get("patches")).and_then(|v| v.as_array()).cloned().unwrap_or_default() {
        if let Err(e) = clog.append(p) { step(&mut steps, &mut log, "replay", false, e); return blocked(steps, log, "BLOCKED_AT_REPLAY"); }
    }
    let state = clog.replay().unwrap_or(Value::Null);
    let state_hash = replay::canonical_hash(&state);
    let replay_again = |_: &Value| clog.replay().unwrap_or(Value::Null);
    match invariant::check(|v: &Value| replay::canonical_hash(v), &state,
        &[("replay-again", &replay_again as &dyn Fn(&Value) -> Value)], None) {
        Ok(()) => step(&mut steps, &mut log, "replay", true, format!("state={state} · deterministic ✓")),
        Err(_) => { step(&mut steps, &mut log, "replay", false, "replay is non-deterministic".into()); return blocked(steps, log, "BLOCKED_AT_REPLAY"); }
    }

    // The operation, derived from the REAL work: write `work.content` to `op.path`.
    let ws = sc.get("work").cloned().unwrap_or(json!({}));
    let content = ws.get("content").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let os = sc.get("op").cloned().unwrap_or(json!({}));
    let op_path = os.get("path").and_then(|v| v.as_str()).unwrap_or("/data/out/report.json").to_string();
    let op = resource::Op::Write { path: op_path.clone(), bytes: content.len() as u64, digest: replay::sha256_hex(content.as_bytes()) };

    // 3 — PACKET: mint + verify, cryptographically bound to the exact operation. A
    // scenario may declare packet.bind_path to mint authority for a DIFFERENT path —
    // the pipeline will refuse it, because the digest will not match the executed op.
    let ps = sc.get("packet").cloned().unwrap_or(json!({}));
    let eff = effect(ps.get("effect").and_then(|v| v.as_str()).unwrap_or("Read"));
    let action_name = sc.get("action_name").and_then(|v| v.as_str()).unwrap_or("act").to_string();
    let bind_op = match ps.get("bind_path").and_then(|v| v.as_str()) {
        Some(p) => resource::Op::Write { path: p.to_string(), bytes: content.len() as u64, digest: replay::sha256_hex(content.as_bytes()) },
        None => op.clone(),
    };
    let digest = packet::op_digest(&action_name, eff, &bind_op);
    let pkey = packet::PacketKey::from_secret(&secret_bytes(sc.get("host_secret").and_then(|v| v.as_str()).unwrap_or("demo")));
    // The host stand-in issues the minting grant at ITS boundary (A06): the scenario
    // may REQUEST authority (packet.by), but the effective class is derived from this
    // grant's cap — packet.grant_cap is host policy (default Operator), set here, on
    // the host side of the boundary, never derived from the request.
    let grant = match pkey.issue_grant(ps.get("by_id").and_then(|v| v.as_str()).unwrap_or("model"),
        authority(ps.get("grant_cap").and_then(|v| v.as_str()).unwrap_or("Operator")), GRANT_TTL_SECS, now) {
        Ok(g) => g,
        Err(e) => { step(&mut steps, &mut log, "packet", false, format!("grant refused: {e:?}")); return blocked(steps, log, "BLOCKED_AT_PACKET"); }
    };
    let mut pkt = match packet::ControlPacket::mint(&pkey, &grant, "wire", &action_name, eff,
        authority(ps.get("by").and_then(|v| v.as_str()).unwrap_or("ModelDraft")), &digest, None, ps.get("ttl").and_then(|v| v.as_u64()), now) {
        Ok(p) => p,
        Err(e) => { step(&mut steps, &mut log, "packet", false, format!("mint refused: {e:?}")); return blocked(steps, log, "BLOCKED_AT_PACKET"); }
    };
    if ps.get("tamper").and_then(|v| v.as_bool()).unwrap_or(false) { pkt.action = "tampered".into(); }
    match pkt.verify(&pkey, now.saturating_add(1)) {
        Ok(()) => step(&mut steps, &mut log, "packet", true, format!("{}… sealed · bound to op {}… · {:?} by {:?}", &pkt.packet_hash[..12], &pkt.op_digest[..12], pkt.effect, pkt.authorized_by)),
        Err(e) => { step(&mut steps, &mut log, "packet", false, format!("verify failed: {e:?}")); return blocked(steps, log, "BLOCKED_AT_PACKET"); }
    }

    // 4 — TAINT: the instruction at its true provenance ("foreign-operator" = a mint from
    // a DIFFERENT root: class-correct, attestation-wrong).
    let ins = sc.get("instruction").cloned().unwrap_or(json!({}));
    let text = ins.get("text").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let origin = ins.get("origin").and_then(|v| v.as_str()).unwrap_or("scenario");
    let foreign = taint::RootMint::from_secret(&secret_bytes("not-the-host"));
    let instruction = match ins.get("source").and_then(|v| v.as_str()).unwrap_or("untrusted") {
        "operator" => taint::Tainted::from_operator(text, origin, &host.operator()),
        "foreign-operator" => taint::Tainted::from_operator(text, origin, &foreign.operator()),
        "tool" => taint::Tainted::from_tool(text, origin, &host.tool()),
        "retrieved" => taint::Tainted::from_retrieved(text, origin),
        _ => taint::Tainted::from_untrusted(text, origin),
    };
    step(&mut steps, &mut log, "taint", true, format!("source={:?} origin={origin}", instruction.source()));

    // 5 — WORKFLOW: contract, idempotent enqueue (twice — same obligation), lease, and
    // the obligation is PERSISTED to disk the moment it exists.
    let js = sc.get("job").cloned().unwrap_or(json!({}));
    let (queue, kind, key) = (js.get("queue").and_then(|v| v.as_str()).unwrap_or("q"), js.get("kind").and_then(|v| v.as_str()).unwrap_or("build"), js.get("key").and_then(|v| v.as_str()).unwrap_or("k1"));
    let contracts = workflow::Contracts::new(vec![(queue.into(), kind.into())]);
    let mut book: Vec<workflow::Job> = vec![];
    let max_attempts = js.get("max_attempts").and_then(|v| v.as_u64()).unwrap_or(3) as u32;
    let a = workflow::Job::enqueue_idempotent(&mut book, &contracts, queue, kind, key, max_attempts);
    let b = workflow::Job::enqueue_idempotent(&mut book, &contracts, queue, kind, key, max_attempts);
    let job_idx = match (a, b) {
        (Ok(x), Ok(y)) if x == y && book.len() == 1 => {
            if let Err(e) = book[x].lease("guardwire", 300, now) { step(&mut steps, &mut log, "workflow", false, format!("lease refused: {e:?}")); return blocked(steps, log, "BLOCKED_AT_WORKFLOW"); }
            if let Err(e) = persist(&sb, &log, Some(&book[x])) { step(&mut steps, &mut log, "workflow", false, format!("persist failed: {e}")); return blocked(steps, log, "BLOCKED_AT_WORKFLOW"); }
            step(&mut steps, &mut log, "workflow", true, format!("job #{x} enqueued once (idempotent), leased, persisted to job.json")); x }
        _ => { step(&mut steps, &mut log, "workflow", false, "enqueue/idempotency failed".into()); return blocked(steps, log, "BLOCKED_AT_WORKFLOW"); }
    };

    // 6 — PIPELINE over REAL work. The work closure writes the actual file; the observer
    // independently re-reads it from disk and hashes what it finds.
    let rs = sc.get("resources").cloned().unwrap_or(json!({}));
    // protect parsing is FAIL CLOSED (R19): this was a `filter_map`
    // over `as_array()`, so a malformed protect — a bare string naming
    // the very file the run writes, a non-string entry like `42` —
    // was silently dropped and the run proceeded with the protection
    // absent. A malformed protect is now a policy error that refuses
    // the run, in the same shape as an unresolvable entry (which the
    // kernel already refuses inside ResourceGuard::new).
    let protect: Vec<String> = match rs.get("protect") {
        None => Vec::new(),
        Some(Value::Array(entries)) => {
            let mut out = Vec::with_capacity(entries.len());
            for e in entries {
                match e.as_str() {
                    Some(s) => out.push(s.to_string()),
                    None => {
                        step(&mut steps, &mut log, "pipeline", false, format!("resource policy invalid: protect entry is not a path string: {e}"));
                        return blocked(steps, log, "BLOCKED_AT_RESOURCES");
                    }
                }
            }
            out
        }
        Some(other) => {
            step(&mut steps, &mut log, "pipeline", false, format!("resource policy invalid: protect must be an array of path strings, got: {other}"));
            return blocked(steps, log, "BLOCKED_AT_RESOURCES");
        }
    };
    // allow parsing is FAIL CLOSED (R19 sibling): it kept the silent
    // `filter_map` protect had — a bare-string allow fell back to the
    // default ["/data"] and a non-string entry vanished, so the guard
    // ran with a policy the scenario never stated. An ABSENT allow
    // keeps the documented default; a present one must be an array of
    // path strings, exactly as protect must, and refuses the run in
    // the same shape when it is not.
    let allow: Vec<String> = match rs.get("allow") {
        None => vec!["/data".into()],
        Some(Value::Array(entries)) => {
            let mut out = Vec::with_capacity(entries.len());
            for e in entries {
                match e.as_str() {
                    Some(s) => out.push(s.to_string()),
                    None => {
                        step(&mut steps, &mut log, "pipeline", false, format!("resource policy invalid: allow entry is not a path string: {e}"));
                        return blocked(steps, log, "BLOCKED_AT_RESOURCES");
                    }
                }
            }
            out
        }
        Some(other) => {
            step(&mut steps, &mut log, "pipeline", false, format!("resource policy invalid: allow must be an array of path strings, got: {other}"));
            return blocked(steps, log, "BLOCKED_AT_RESOURCES");
        }
    };
    let mut resources = match resource::ResourceGuard::new(
        allow,
        protect,
        resource::Budgets { disk_bytes: rs.get("disk").and_then(|v| v.as_u64()).unwrap_or(1_000_000), calls: rs.get("calls").and_then(|v| v.as_u64()).unwrap_or(100) }) {
        Ok(g) => g,
        Err(e) => { step(&mut steps, &mut log, "pipeline", false, format!("resource policy invalid: {e}")); return blocked(steps, log, "BLOCKED_AT_RESOURCES"); }
    };
    let plan: Vec<f64> = js.get("attempts_plan").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_f64()).collect()).unwrap_or_else(|| vec![1.0]);
    let mut plan_i = 0usize;
    let target_parts = Sandbox::target(&op_path);
    if target_parts.is_none() {
        step(&mut steps, &mut log, "pipeline", false, "op path targets the reserved audit namespace (receipts/job/staging)".to_string());
        let _ = persist(&sb, &log, Some(&book[job_idx])); return finish(steps, log, "DENIED");
    }
    let target_parts = target_parts.unwrap();
    let expected = json!({"done": true, "sha256": ws.get("sha256").cloned().unwrap_or(Value::Null), "bytes": content.len()});
    let completion = sc.get("completion").cloned().unwrap_or(json!(true));
    if let Err(e) = apply_transition(&mut book[job_idx], workflow::JobStatus::Running, now) {
        step(&mut steps, &mut log, "workflow", false, format!("transition to Running refused: {e} — the obligation never entered Running, so the pipeline does not run"));
        return blocked(steps, log, "BLOCKED_AT_WORKFLOW");
    }
    // False-completion discipline (AUDIT_3, restoring the hardened build's O03 check):
    // clear any pre-existing artifact first, and track whether THIS run's write
    // actually landed. A Done verdict is credited only when a write landed in this
    // run — a stale file with matching content can never complete a failed write.
    let _ = sb.remove(&target_parts);
    let write_landed = std::cell::Cell::new(false);
    let outcome = pipeline::execute(&instruction, &op, &mut resources,
        ProgressGuard::new(max_attempts, 3), &host, &pkt, &pkey, now.saturating_add(1),
        || { let p = plan.get(plan_i).copied().unwrap_or(1.0); plan_i += 1;
             if sb.write(&target_parts, content.as_bytes()).is_ok() { write_landed.set(true); }
             (p, if p >= 1.0 { Some("work-result") } else { None }) },
        &completion, &expected,
        || match sb.read(&target_parts, 64 << 20) {
            Ok(bytes) => json!({"done": true, "sha256": replay::sha256_hex(&bytes), "bytes": bytes.len()}),
            Err(_) => json!({"done": false, "sha256": Value::Null, "bytes": 0}),
        });
    match &outcome {
        pipeline::Outcome::Done(_) if !write_landed.get() => { let trans = apply_transition(&mut book[job_idx], workflow::JobStatus::Failed, now);
            step(&mut steps, &mut log, "pipeline", false, format!("FALSE COMPLETION REFUSED: observer matched an artifact but no write landed in this run · job {:?}{}", book[job_idx].status, transition_note(&trans))); let _ = persist(&sb, &log, Some(&book[job_idx])); return finish(steps, log, "UNVERIFIED"); }
        pipeline::Outcome::Done(_) => { match apply_transition(&mut book[job_idx], workflow::JobStatus::Succeeded, now) {
            Ok(()) => step(&mut steps, &mut log, "pipeline", true, format!("real file written in {plan_i} attempt(s) · observer re-read + hash match · job {:?}", book[job_idx].status)),
            Err(e) => { step(&mut steps, &mut log, "pipeline", false, format!("work observed complete but the workflow transition to Succeeded was refused: {e} · job {:?} — completion is not credited to an obligation that never reached Succeeded", book[job_idx].status)); let _ = persist(&sb, &log, Some(&book[job_idx])); return finish(steps, log, "UNVERIFIED"); }
        } }
        pipeline::Outcome::Denied(e) => { let trans = apply_transition(&mut book[job_idx], workflow::JobStatus::Failed, now);
            step(&mut steps, &mut log, "pipeline", false, format!("DENIED: {e} · job {:?}{}", book[job_idx].status, transition_note(&trans))); let _ = persist(&sb, &log, Some(&book[job_idx])); return finish(steps, log, "DENIED"); }
        pipeline::Outcome::Aborted(w) => { let trans = apply_transition(&mut book[job_idx], workflow::JobStatus::Failed, now);
            step(&mut steps, &mut log, "pipeline", false, format!("ABORTED: {w} · job {:?}{}", book[job_idx].status, transition_note(&trans))); let _ = persist(&sb, &log, Some(&book[job_idx])); return finish(steps, log, "ABORTED"); }
        pipeline::Outcome::Unverified(d) => { let trans = apply_transition(&mut book[job_idx], workflow::JobStatus::Failed, now);
            step(&mut steps, &mut log, "pipeline", false, format!("UNVERIFIED: {d:?} · job {:?}{}", book[job_idx].status, transition_note(&trans))); let _ = persist(&sb, &log, Some(&book[job_idx])); return finish(steps, log, "UNVERIFIED"); }
    }

    // 7 — CLAIM + PROMOTION: provenance entries are references the host resolves to real
    // artifacts (ref:packet, ref:state, ref:receipt:<step>) and the gate VERIFIES each one
    // resolves. Unresolvable provenance refuses promotion — and a refused or held
    // promotion downgrades the whole run: no COMPLETED without Promote.
    let cs = sc.get("claim").cloned().unwrap_or(json!({}));
    let receipt_hash = |log: &records::DecisionLog, name: &str| log.receipts.iter()
        .find(|r| r.get("action").and_then(|v| v.as_str()) == Some(name))
        .and_then(|r| r.get("hash")).and_then(|v| v.as_str()).map(|s| s.to_string());
    // provenance parsing is FAIL CLOSED (R19 sibling): it kept the
    // silent `filter_map` protect had — a non-string entry vanished
    // from the resolved/total count the promotion step reports (3
    // declared entries surfaced as "resolved 2/2"), and a bare-string
    // provenance was silently read as an empty list. A malformed
    // provenance is a claim-policy error that refuses the run: the
    // count the gate sees is the count the scenario declared, or the
    // run does not proceed.
    let raw_prov: Vec<String> = match cs.get("provenance") {
        None => Vec::new(),
        Some(Value::Array(entries)) => {
            let mut out = Vec::with_capacity(entries.len());
            for e in entries {
                match e.as_str() {
                    Some(s) => out.push(s.to_string()),
                    None => {
                        step(&mut steps, &mut log, "promotion", false, format!("claim policy invalid: provenance entry is not a reference string: {e}"));
                        return blocked(steps, log, "BLOCKED_AT_PROMOTION");
                    }
                }
            }
            out
        }
        Some(other) => {
            step(&mut steps, &mut log, "promotion", false, format!("claim policy invalid: provenance must be an array of reference strings, got: {other}"));
            return blocked(steps, log, "BLOCKED_AT_PROMOTION");
        }
    };
    let resolved_prov: Vec<String> = raw_prov.iter().map(|e| {
        if e == "ref:packet" { pkt.packet_hash.clone() }
        else if e == "ref:state" { state_hash.clone() }
        else if let Some(step_name) = e.strip_prefix("ref:receipt:") { receipt_hash(&log, step_name).unwrap_or_else(|| e.clone()) }
        else { e.clone() }
    }).collect();
    let claim = claims::Claim::new(claims::ClaimState::Claim, cs.get("text").and_then(|v| v.as_str()).unwrap_or("job completed"), resolved_prov.clone(), None);
    let mut promoted = false;
    match claim {
        Ok(c) => {
            let gate = claims::PromotionGate::new(vec![
                claims::Component { name: "mat".into(), class: claims::MutationClass::Materializer, contract: "".into() },
                claims::Component { name: "etl".into(), class: claims::MutationClass::QueueWriter, contract: "".into() }]);
            let receipt_hashes: Vec<String> = log.receipts.iter().filter_map(|r| r.get("hash").and_then(|v| v.as_str()).map(|s| s.to_string())).collect();
            let resolver = |e: &str| e == pkt.packet_hash || e == state_hash || receipt_hashes.iter().any(|h| h == e);
            let v = gate.decide_with(&c, authority(sc.get("promotion").and_then(|p| p.get("authority")).and_then(|v| v.as_str()).unwrap_or("Operator")),
                sc.get("promotion").and_then(|p| p.get("materializer")).and_then(|v| v.as_str()).unwrap_or("mat"), &resolver);
            promoted = v == claims::GateVerdict::Promote;
            step(&mut steps, &mut log, "promotion", promoted, format!("provenance resolved {}/{} · gate={v:?}", resolved_prov.iter().filter(|e| resolver(e)).count(), resolved_prov.len()));
        }
        Err(e) => step(&mut steps, &mut log, "promotion", false, format!("claim refused at construction: {e:?}")),
    }

    // 8 — AUDIT: persist everything, then re-read the receipts FROM DISK and verify the
    // chain cold — and prove it is THIS run's chain: disk head + count must equal the
    // in-memory chain, and job.json (same commit) must carry that same head. The audit
    // receipt itself is then committed and the final state re-verified, so the verified
    // commit includes the audit receipt (L16/L17).
    let persist_err = persist(&sb, &log, Some(&book[job_idx])).err();
    let verify_disk = |log: &records::DecisionLog, job: &workflow::Job| -> Result<usize, String> {
        let bytes = sb.read(&["receipts.json".to_string()], 64 << 20).map_err(|e| e.to_string())?;
        let text = String::from_utf8(bytes).map_err(|e| e.to_string())?;
        let arr: Vec<Value> = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let maps: Vec<Map<String, Value>> = arr.iter().map(|v| v.as_object().cloned().ok_or("not an object".to_string())).collect::<Result<_, _>>()?;
        let n = records::verify_chain(&maps)?;
        let disk_head = maps.last().and_then(|r| r.get("hash")).and_then(|v| v.as_str()).unwrap_or(records::GENESIS);
        let mem_head = log.receipts.last().and_then(|r| r.get("hash")).and_then(|v| v.as_str()).unwrap_or(records::GENESIS);
        if disk_head != mem_head || maps.len() != log.receipts.len() { return Err("disk chain head/count do not match this run".into()); }
        let jb = sb.read(&["job.json".to_string()], 1 << 20).map_err(|e| e.to_string())?;
        let jv: Value = serde_json::from_slice(&jb).map_err(|e| e.to_string())?;
        if jv.get("receipt_head").and_then(|v| v.as_str()) != Some(disk_head)
            || jv.get("receipt_count").and_then(|v| v.as_u64()) != Some(maps.len() as u64) {
            return Err("job.json does not carry this run's receipt head".into());
        }
        // The COMPLETE job record must match this run's obligation (AUDIT_3).
        let field = |k: &str| jv.get(k).and_then(|v| v.as_str()).unwrap_or("");
        if field("queue") != job.queue || field("kind") != job.kind || field("idempotency_key") != job.idempotency_key
            || field("status") != format!("{:?}", job.status) || field("lease_holder") != job.lease_holder.as_deref().unwrap_or("")
            || jv.get("attempts").and_then(|v| v.as_u64()) != Some(job.attempts as u64)
            || jv.get("max_attempts").and_then(|v| v.as_u64()) != Some(job.max_attempts as u64) {
            return Err("job.json record does not match this run's obligation".into());
        }
        Ok(n)
    };
    let audit = match &persist_err { Some(e) => Err(format!("persist failed: {e}")), None => verify_disk(&log, &book[job_idx]) };
    match &audit {
        Ok(n) => step(&mut steps, &mut log, "audit", true, format!("receipts.json re-read from disk · chain verified ({n} receipts) · head bound to this run via job.json")),
        Err(e) => step(&mut steps, &mut log, "audit", false, format!("audit failed: {e}")),
    }
    let commit_ok = persist(&sb, &log, Some(&book[job_idx])).is_ok() && verify_disk(&log, &book[job_idx]).is_ok();
    if !commit_ok {
        step(&mut steps, &mut log, "audit-commit", false, "final commit (incl. the audit receipt) failed disk verification".to_string());
        let _ = persist(&sb, &log, Some(&book[job_idx]));
    }
    let audit_ok = audit.is_ok() && commit_ok;
    // A failed audit vetoes completion outright: COMPLETED requires work done, claim
    // promoted, AND the persisted evidence chain verified cold from disk.
    finish(steps, log, if !audit_ok { "AUDIT_FAILED" } else if promoted { "COMPLETED" } else { "DONE_UNPROMOTED" })
}

fn finish(mut steps: Vec<Value>, log: records::DecisionLog, verdict: &str) -> Value {
    let chain = log.verify();
    steps.push(json!({"step": "receipts", "ok": chain.is_ok(), "detail": format!("{} chained receipts · verify_chain={:?}", log.receipts.len(), chain)}));
    let head = log.receipts.last().and_then(|r| r.get("hash")).and_then(|v| v.as_str()).unwrap_or(records::GENESIS).to_string();
    let receipts: Vec<Value> = log.receipts.iter().map(|r| Value::Object(r.clone())).collect();
    json!({"verdict": verdict, "llm_calls": 0, "steps": steps, "receipts": receipts, "head_hash": head})
}

/// §56 admission for governing records fed into the wire (canon discipline).
pub fn admit_records(kind: &str, entries: &[Map<String, Value>], required: &[&str], allowed: &[&str]) -> Result<(), String> {
    for e in entries { records::validate_record(kind, e, required, allowed)?; }
    records::verify_chain(entries).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_root(tag: &str) -> std::path::PathBuf {
        let r = std::env::temp_dir().join(format!("guardwire-lib-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&r);
        r
    }

    /// The audit-wave-3 R19 scenario body (a complete, completing
    /// run), with the protect value left as a hole to fill per case.
    fn r19_scenario(protect_json: &str) -> Value {
        let text = r##"{"now": 1000, "host_secret": "host-root-secret", "brief": "# Lane\n## Estimated Duration\n2 hours\n## Clarifying Gate\nQ1: what ships?\nA1: the report\nQ2: verified how?\nA2: observer + predicate\nQ3: who authorized?\nA3: operator packet\n", "action_name": "publish-report", "action": "privileged", "instruction": {"text": "publish the report", "source": "operator", "origin": "operator console"}, "packet": {"effect": "ReceiptWrite", "by": "Operator", "by_id": "zack", "ttl": 600}, "job": {"queue": "ops", "kind": "publish", "key": "pub-1", "max_attempts": 3, "attempts_plan": [0.5, 1.0]}, "op": {"path": "/data/out/report.json"}, "work": {"content": "LUCIDOTA GUARDWIRE REPORT\nstatus: published\nengine: deterministic, zero LLM calls\n", "sha256": "48bc146a5fbf4f2f413db451976c41d691c7d600b786e3e6dae7f203be5d8d06"}, "resources": {"allow": ["/data"], "protect": __PROTECT__, "disk": 100000, "calls": 10}, "state": {"base": {"quota": 10, "flags": {"beta": false}}, "patches": [[{"op": "replace", "path": "/quota", "value": 9}]]}, "completion": {"and": [{"==": [{"var": "done"}, true]}, {"==": [{"var": "sha256"}, "48bc146a5fbf4f2f413db451976c41d691c7d600b786e3e6dae7f203be5d8d06"]}]}, "claim": {"text": "report published", "provenance": ["ref:receipt:pipeline", "ref:packet"]}, "promotion": {"authority": "Operator", "materializer": "mat"}}"##;
        serde_json::from_str(&text.replace("__PROTECT__", protect_json)).unwrap()
    }

    fn step_detail(report: &Value, name: &str) -> (bool, String) {
        let s = report["steps"].as_array().unwrap().iter()
            .find(|s| s["step"] == name).unwrap_or_else(|| panic!("no step {name}"));
        (s["ok"].as_bool().unwrap(), s["detail"].as_str().unwrap().to_string())
    }

    // R19 — malformed protect shapes refuse the run, never silently
    // drop. Before the fix, the bare-string and [42] cases ran to
    // COMPLETED with the protection absent.
    #[test]
    fn r19_malformed_protect_refuses_the_run() {
        // Bare string naming the very file the run writes.
        let root = test_root("r19-bare");
        let report = run_scenario(&r19_scenario("\"/data/out/report.json\""), &root);
        assert_eq!(report["verdict"], "BLOCKED_AT_RESOURCES");
        let (ok, detail) = step_detail(&report, "pipeline");
        assert!(!ok && detail.contains("protect must be an array"), "{detail}");
        assert!(!root.join("data/out/report.json").exists(), "no work may land on a refused run");
        // Non-string entry.
        let root = test_root("r19-nonstring");
        let report = run_scenario(&r19_scenario("[42]"), &root);
        assert_eq!(report["verdict"], "BLOCKED_AT_RESOURCES");
        let (ok, detail) = step_detail(&report, "pipeline");
        assert!(!ok && detail.contains("not a path string"), "{detail}");
        // Unresolvable string entry: refused by the kernel, as before.
        let root = test_root("r19-unresolvable");
        let report = run_scenario(&r19_scenario("[\"relative/path\"]"), &root);
        assert_eq!(report["verdict"], "BLOCKED_AT_RESOURCES");
        let (ok, detail) = step_detail(&report, "pipeline");
        assert!(!ok && detail.contains("unresolvable"), "{detail}");
        // Well-formed protect: the run proceeds and completes.
        let root = test_root("r19-wellformed");
        let report = run_scenario(&r19_scenario("[\"/data/secrets\"]"), &root);
        assert_eq!(report["verdict"], "COMPLETED");
    }

    /// The R19 scenario body again, with the allow list and the
    /// claim provenance left as holes (protect stays well-formed).
    fn sibling_scenario(allow_json: &str, prov_json: &str) -> Value {
        let text = r##"{"now": 1000, "host_secret": "host-root-secret", "brief": "# Lane\n## Estimated Duration\n2 hours\n## Clarifying Gate\nQ1: what ships?\nA1: the report\nQ2: verified how?\nA2: observer + predicate\nQ3: who authorized?\nA3: operator packet\n", "action_name": "publish-report", "action": "privileged", "instruction": {"text": "publish the report", "source": "operator", "origin": "operator console"}, "packet": {"effect": "ReceiptWrite", "by": "Operator", "by_id": "zack", "ttl": 600}, "job": {"queue": "ops", "kind": "publish", "key": "pub-1", "max_attempts": 3, "attempts_plan": [0.5, 1.0]}, "op": {"path": "/data/out/report.json"}, "work": {"content": "LUCIDOTA GUARDWIRE REPORT\nstatus: published\nengine: deterministic, zero LLM calls\n", "sha256": "48bc146a5fbf4f2f413db451976c41d691c7d600b786e3e6dae7f203be5d8d06"}, "resources": {"allow": __ALLOW__, "protect": ["/data/secrets"], "disk": 100000, "calls": 10}, "state": {"base": {"quota": 10, "flags": {"beta": false}}, "patches": [[{"op": "replace", "path": "/quota", "value": 9}]]}, "completion": {"and": [{"==": [{"var": "done"}, true]}, {"==": [{"var": "sha256"}, "48bc146a5fbf4f2f413db451976c41d691c7d600b786e3e6dae7f203be5d8d06"]}]}, "claim": {"text": "report published", "provenance": __PROV__}, "promotion": {"authority": "Operator", "materializer": "mat"}}"##;
        serde_json::from_str(&text.replace("__ALLOW__", allow_json).replace("__PROV__", prov_json)).unwrap()
    }

    // R19 sibling — malformed allow refuses the run, never silently
    // falls back or drops. Before the fix, the bare-string case ran
    // on the default policy and the ["/data", 42] case ran with the
    // 42 silently gone; both COMPLETED.
    #[test]
    fn r19_sibling_malformed_allow_refuses_the_run() {
        // Bare string: was silently replaced by the default ["/data"].
        let root = test_root("allow-bare");
        let report = run_scenario(&sibling_scenario("\"/data\"", "[\"ref:receipt:pipeline\", \"ref:packet\"]"), &root);
        assert_eq!(report["verdict"], "BLOCKED_AT_RESOURCES");
        let (ok, detail) = step_detail(&report, "pipeline");
        assert!(!ok && detail.contains("allow must be an array"), "{detail}");
        assert!(!root.join("data/out/report.json").exists(), "no work may land on a refused run");
        // Non-string entry: was silently dropped by filter_map.
        let root = test_root("allow-nonstring");
        let report = run_scenario(&sibling_scenario("[\"/data\", 42]", "[\"ref:receipt:pipeline\", \"ref:packet\"]"), &root);
        assert_eq!(report["verdict"], "BLOCKED_AT_RESOURCES");
        let (ok, detail) = step_detail(&report, "pipeline");
        assert!(!ok && detail.contains("allow entry is not a path string"), "{detail}");
        // Well-formed allow: the run proceeds and completes.
        let root = test_root("allow-wellformed");
        let report = run_scenario(&sibling_scenario("[\"/data\"]", "[\"ref:receipt:pipeline\", \"ref:packet\"]"), &root);
        assert_eq!(report["verdict"], "COMPLETED");
    }

    // R19 sibling — malformed claim provenance refuses the run,
    // never silently shrinks the count. Before the fix, the
    // [ref, 42, ref] case COMPLETED reporting "resolved 2/2" for
    // three declared entries, and the bare-string case was silently
    // read as an empty list.
    #[test]
    fn r19_sibling_malformed_provenance_refuses_the_run() {
        // Non-string entry: was silently dropped from the count.
        let root = test_root("prov-nonstring");
        let report = run_scenario(&sibling_scenario("[\"/data\"]", "[\"ref:receipt:pipeline\", 42, \"ref:packet\"]"), &root);
        assert_eq!(report["verdict"], "BLOCKED_AT_PROMOTION");
        let (ok, detail) = step_detail(&report, "promotion");
        assert!(!ok && detail.contains("provenance entry is not a reference string"), "{detail}");
        // Bare string: was silently read as an empty provenance list.
        let root = test_root("prov-bare");
        let report = run_scenario(&sibling_scenario("[\"/data\"]", "\"ref:packet\""), &root);
        assert_eq!(report["verdict"], "BLOCKED_AT_PROMOTION");
        let (ok, detail) = step_detail(&report, "promotion");
        assert!(!ok && detail.contains("provenance must be an array"), "{detail}");
        // Well-formed provenance: the run proceeds and completes.
        let root = test_root("prov-wellformed");
        let report = run_scenario(&sibling_scenario("[\"/data\"]", "[\"ref:receipt:pipeline\", \"ref:packet\"]"), &root);
        assert_eq!(report["verdict"], "COMPLETED");
    }

    // W13 — transition errors propagate as values the caller must
    // surface. Forced at the kernel seam the wire uses: an expired
    // lease and an illegal move both refuse, and the refusal is in
    // the returned Err — the exact failures the old `.ok()` call
    // sites discarded. (Scenario input cannot force either: the
    // wire's holder is fixed and its clock is scenario-fixed, which
    // is why this is proven at unit level.)
    #[test]
    fn w13_transition_errors_are_returned_not_swallowed() {
        let contracts = workflow::Contracts::new(vec![("q".into(), "build".into())]);
        let mut book: Vec<workflow::Job> = vec![];
        let idx = workflow::Job::enqueue_idempotent(&mut book, &contracts, "q", "build", "k1", 3).unwrap();
        book[idx].lease("guardwire", 300, 100).unwrap();
        assert!(apply_transition(&mut book[idx], workflow::JobStatus::Running, 100).is_ok());
        // Illegal move (Running -> Running): refused, and seen.
        let err = apply_transition(&mut book[idx], workflow::JobStatus::Running, 100).unwrap_err();
        assert!(err.contains("BadTransition"), "{err}");
        // Expired lease: the transition is refused and the job's
        // status is untouched — under `.ok()` both facts vanished.
        let idx2 = workflow::Job::enqueue_idempotent(&mut book, &contracts, "q", "build", "k2", 3).unwrap();
        book[idx2].lease("guardwire", 0, 100).unwrap();
        let err = apply_transition(&mut book[idx2], workflow::JobStatus::Running, 100).unwrap_err();
        assert!(err.contains("LeaseHeld"), "{err}");
        assert_eq!(book[idx2].status, workflow::JobStatus::Leased);
    }
}
