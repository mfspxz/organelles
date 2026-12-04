//! ResourceGuard — capability-broker resource and path enforcement. Paths are normalized
//! LEXICALLY (`.`/`..` resolved, component-wise): `/data/../ledger` is the ledger, `/data2`
//! is not `/data`, and deleting an ANCESTOR of a protected path is denied too. Symlinks are
//! beyond a zero-I/O crate: hosts hand in canonicalized paths (Landlock resolves symlinks
//! at the syscall layer with the same policy data). Budgets are accounted BEFORE the op.

#[derive(Clone, Debug, PartialEq)]
pub enum Op {
    Read { path: String },
    Write { path: String, bytes: u64, digest: String },
    Delete { path: String },
    Call { name: String },
    /// Delivery of a message into a graph actor's mailbox (WIRING-DESIGN
    /// §1.2): the composition's descriptor for a host injection, built from
    /// the destination actor and the canonical digest of the message bytes.
    /// It names no filesystem path; its resource cost is one unit of the
    /// calls budget, like a Call. This variant exists because the graph
    /// effects previously covered NO operation at all, so no packet could
    /// ever authorize an injection through the pipeline (wave 2 task 2.4,
    /// register W20 — the injection seam's prerequisite).
    Inject { actor: String, digest: String },
}

impl Op {
    /// The action class is DERIVED from the operation itself — never caller-supplied, so a
    /// write can never be classified as a read by the code asking for authorization.
    pub fn class(&self) -> crate::taint::ActionClass {
        use crate::taint::ActionClass::*;
        match self { Op::Read { .. } => Read, Op::Write { .. } | Op::Inject { .. } => Write, Op::Delete { .. } | Op::Call { .. } => Privileged }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Budgets { pub disk_bytes: u64, pub calls: u64 }
#[derive(Clone, Debug, Default)]
pub struct Usage { pub disk_bytes: u64, pub calls: u64 }

/// Lexical normalization: components, `.` dropped, `..` resolved. None if `..` escapes the
/// root or the path is relative — unresolvable means denied, never guessed.
pub fn normalize(path: &str) -> Option<Vec<String>> {
    if !path.starts_with('/') { return None; }
    let mut out: Vec<String> = vec![];
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => { out.pop()?; }
            p => out.push(p.to_string()),
        }
    }
    Some(out)
}
fn is_prefix(prefix: &[String], path: &[String]) -> bool {
    prefix.len() <= path.len() && prefix.iter().zip(path).all(|(a, b)| a == b)
}

pub struct ResourceGuard { allow: Vec<Vec<String>>, protect: Vec<Vec<String>>, budgets: Budgets, usage: Usage }
impl ResourceGuard {
    /// R04/R05: budgets and usage are read-only from outside; only check() mutates usage.
    pub fn budgets(&self) -> &Budgets { &self.budgets }
    pub fn usage(&self) -> &Usage { &self.usage }

    /// Fail-closed construction: a protect/allow entry that cannot be normalized is a
    /// configuration ERROR, never a silently dropped protection.
    pub fn new(allow: Vec<String>, protect: Vec<String>, budgets: Budgets) -> Result<Self, String> {
        let norm = |v: Vec<String>| v.iter().map(|p| normalize(p).ok_or_else(|| format!("unresolvable path in policy: {p}"))).collect::<Result<Vec<_>, _>>();
        Ok(Self { allow: norm(allow)?, protect: norm(protect)?, budgets, usage: Usage::default() })
    }
    /// Authorize and account one operation. Denial leaves usage unchanged.
    pub fn check(&mut self, op: &Op) -> Result<(), String> {
        let (path, destructive) = match op {
            Op::Read { path } => (Some(path), false),
            Op::Write { path, .. } | Op::Delete { path } => (Some(path), true),
            Op::Call { .. } | Op::Inject { .. } => (None, false),
        };
        if let Some(p) = path {
            let comps = normalize(p).ok_or_else(|| format!("unresolvable path: {p}"))?;
            // Protected: the path, anything under it — and, for destructive ops, any
            // ANCESTOR of it (deleting the parent deletes the protected child).
            for prot in &self.protect {
                if is_prefix(prot, &comps) { return Err(format!("protected path: {p}")); }
                if destructive && is_prefix(&comps, prot) { return Err(format!("ancestor of protected path: {p}")); }
            }
            if !self.allow.iter().any(|a| is_prefix(a, &comps)) { return Err(format!("outside allowlist: {p}")); }
        }
        if let Op::Write { bytes, .. } = op {
            let total = self.usage.disk_bytes.checked_add(*bytes).ok_or("disk budget exhausted")?;
            if total > self.budgets.disk_bytes { return Err("disk budget exhausted".into()); }
            self.usage.disk_bytes = total;
        }
        if matches!(op, Op::Call { .. } | Op::Inject { .. }) {
            let total = self.usage.calls.checked_add(1).ok_or("call budget exhausted")?;
            if total > self.budgets.calls { return Err("call budget exhausted".into()); }
            self.usage.calls = total;
        }
        Ok(())
    }
}
