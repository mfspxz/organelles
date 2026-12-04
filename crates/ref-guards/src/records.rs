//! Records: hash-chained record integrity + schema admission + supersession — the pattern
//! shared by canon/src/store.rs, proof-ledger and failclosed, with storage left to the
//! host (this crate is I/O-free). Chain: `prev_hash` + `hash` (SHA-256 of the canonical
//! record without `hash`); first prev_hash is "GENESIS". Admission (§56): kinds declare
//! required fields and an ALLOWLIST — unknown fields are rejected, since they can smuggle
//! semantics (a fake "verified" flag) into a governing record. Supersession always wins:
//! a superseded record's effective status is SUPERSEDED whatever its own field says.
use serde_json::{Map, Value};

pub const GENESIS: &str = "GENESIS";

pub fn record_hash(record: &Map<String, Value>) -> String {
    let mut m = record.clone();
    m.remove("hash");
    crate::replay::canonical_hash(&Value::Object(m))
}
/// Verify a chain in order; Err names the 0-based index of the first break.
pub fn verify_chain(entries: &[Map<String, Value>]) -> Result<usize, String> {
    let mut prev = GENESIS.to_string();
    for (i, e) in entries.iter().enumerate() {
        if e.get("prev_hash").and_then(|v| v.as_str()) != Some(prev.as_str()) { return Err(format!("record {i}: prev_hash mismatch")); }
        let h = e.get("hash").and_then(|v| v.as_str()).ok_or_else(|| format!("record {i}: missing hash"))?;
        if record_hash(e) != h { return Err(format!("record {i}: hash mismatch")); }
        prev = h.to_string();
    }
    Ok(entries.len())
}
/// Seal a record for appending: sets prev_hash from the current head and computes hash.
pub fn seal(mut record: Map<String, Value>, head: Option<&str>) -> Map<String, Value> {
    record.insert("prev_hash".into(), Value::String(head.unwrap_or(GENESIS).into()));
    let h = record_hash(&record);
    record.insert("hash".into(), Value::String(h));
    record
}

/// Admit a record: required fields present and non-empty, nothing outside the allowlist,
/// correct kind tag. Fail-closed, before anything is stored.
pub fn validate_record(kind: &str, e: &Map<String, Value>, required: &[&str], allowed: &[&str]) -> Result<(), String> {
    if e.get("kind").and_then(|v| v.as_str()) != Some(kind) { return Err(format!("kind tag must be {kind}")); }
    for k in e.keys() { if !allowed.contains(&k.as_str()) { return Err(format!("field {k} not allowed for {kind}")); } }
    for f in required {
        match e.get(*f) {
            None => return Err(format!("missing required field {f}")),
            Some(Value::String(s)) if s.trim().is_empty() => return Err(format!("empty required field {f}")),
            Some(Value::Array(a)) if a.is_empty() => return Err(format!("empty required field {f}")),
            Some(Value::Null) => return Err(format!("null required field {f}")),
            _ => {}
        }
    }
    Ok(())
}

/// Effective status given the supersession log: supersession always wins.
pub fn effective_status(id: &str, supersessions: &[Map<String, Value>], own_status: Option<&str>) -> &'static str {
    if supersessions.iter().any(|s| s.get("from").and_then(|v| v.as_str()) == Some(id)) { return "SUPERSEDED"; }
    match own_status { Some("active") => "ACTIVE", Some("proposed") => "PROPOSED", Some("rejected") => "REJECTED", Some("decided") => "DECIDED", _ => "UNKNOWN" }
}

/// A hash-chained log of decisions (failclosed's receipt discipline): every decision,
/// allow or deny, appends a sealed receipt — the decision history is itself tamper-evident.
#[derive(Default)]
pub struct DecisionLog { pub receipts: Vec<Map<String, Value>> }
impl DecisionLog {
    pub fn record(&mut self, principal: &str, action: &str, resource: &str, allowed: bool, reason: &str) -> String {
        let head = self.receipts.last().and_then(|r| r.get("hash")).and_then(|v| v.as_str()).map(|s| s.to_string());
        let m: Map<String, Value> = serde_json::json!({"seq": self.receipts.len() as u64, "principal": principal,
            "action": action, "resource": resource, "verdict": if allowed { "allow" } else { "deny" }, "reason": reason})
            .as_object().unwrap().clone();
        let sealed = seal(m, head.as_deref());
        let h = sealed.get("hash").unwrap().as_str().unwrap().to_string();
        self.receipts.push(sealed);
        h
    }
    pub fn verify(&self) -> Result<usize, String> { verify_chain(&self.receipts) }
}
