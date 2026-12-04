//! Intent-clarification gate — absorbed from clarify-gate/src/lib.rs. Over a markdown
//! brief: a lane estimated over the threshold may not dispatch without a complete
//! clarifying Q/A round (N pairs, asked AND answered) or a named waiver with a reason.
//! Fail-closed: no estimate section or no parsable duration is a refusal, never a default
//! to "short". Template placeholders (`<like this>`) never count as answers. (The waiver
//! is self-declared text; hosts needing it AUTHORIZED wrap the brief in taint::Tainted.)

pub const DEFAULT_THRESHOLD_MINUTES: f64 = 30.0;
pub const DEFAULT_REQUIRED_PAIRS: usize = 3;

#[derive(Debug, PartialEq)]
pub enum PassKind { ShortLane, Gate { pairs: usize }, Waiver { by: String } }
#[derive(Debug, PartialEq)]
pub enum FailReason { NoEstimateSection, NoParsableDuration, LongLaneNoGate { pairs_found: usize, waiver_section_present: bool } }
#[derive(Debug, PartialEq)]
pub enum Verdict { Pass(PassKind), Fail(FailReason) }

fn usable(v: &str) -> bool { let v = v.trim(); !v.is_empty() && !(v.starts_with('<') && v.ends_with('>')) }
fn sections(text: &str) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = vec![];
    let mut in_fence = false;
    for line in text.lines() {
        if line.trim_start().starts_with("```") { in_fence = !in_fence; }
        let title = (!in_fence && line.starts_with('#'))
            .then(|| line.trim_start_matches('#').trim().to_lowercase().replace(['-', '_'], " "));
        match title { Some(t) => out.push((t.split_whitespace().collect::<Vec<_>>().join(" "), vec![])),
                      None => if let Some((_, body)) = out.last_mut() { body.push(line.to_string()) } }
    }
    out
}
fn find<'a>(secs: &'a [(String, Vec<String>)], key: &str) -> Option<&'a Vec<String>> {
    secs.iter().find(|(t, _)| t == key).or_else(|| secs.iter().find(|(t, _)| t.contains(key))).map(|(_, b)| b)
}
fn max_minutes(lines: &[String]) -> Option<f64> {
    let mut best: Option<f64> = None;
    for line in lines {
        let lower = line.to_lowercase();
        let bytes = lower.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i].is_ascii_digit() {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') { i += 1; }
                // A malformed or non-positive number is NOT a duration: skip the
                // candidate entirely (fail-closed) instead of defaulting it to zero,
                // which would have passed any long lane off as a short one.
                let n: f64 = match lower[start..i].parse::<f64>() { Ok(n) if n > 0.0 && n.is_finite() => n, _ => continue };
                let rest = lower[i..].trim_start();
                let mult = if rest.starts_with("hours") || rest.starts_with("hour") || rest.starts_with("hrs") || rest.starts_with("hr") { Some(60.0) }
                    else if rest.starts_with("minutes") || rest.starts_with("minute") || rest.starts_with("mins") || rest.starts_with("min") { Some(1.0) }
                    else if rest.starts_with('h') && rest[1..].chars().next().map(|c| !c.is_alphabetic()).unwrap_or(true) { Some(60.0) }
                    else if rest.starts_with('m') && !rest.starts_with("ms") && rest[1..].chars().next().map(|c| !c.is_alphabetic()).unwrap_or(true) { Some(1.0) }
                    else { None };
                if let Some(m) = mult { best = Some(best.map(|b: f64| b.max(n * m)).unwrap_or(n * m)); }
            } else { i += 1; }
        }
    }
    best
}
fn labeled<'a>(line: &'a str, labels: &[&str]) -> Option<&'a str> {
    let t = line.trim_start();
    let lower = t.to_lowercase();
    for l in labels {
        if let Some(after) = lower.strip_prefix(l) {
            let digits = after.len() - after.trim_start_matches(|c: char| c.is_ascii_digit()).len();
            if after[digits..].starts_with(':') { return t.get(l.len() + digits + 1..).map(|v| v.trim()); }
        }
    }
    None
}
fn gate_pairs(lines: &[String]) -> usize {
    let (mut pairs, mut q_open) = (0, false);
    for line in lines {
        if let Some(v) = labeled(line, &["q", "question"]) { q_open = usable(v); }
        else if let Some(v) = labeled(line, &["a", "answer"]) { if q_open && usable(v) { pairs += 1; } q_open = false; }
        else if line.to_lowercase().starts_with("asked by:") || line.to_lowercase().starts_with("answered by:") { q_open = false; }
    }
    pairs
}
fn waiver(lines: &[String]) -> Option<String> {
    // Last usable occurrence wins, as a sequential scan would leave it.
    let field = |label: &str| lines.iter().filter_map(|l| labeled(l, &[label])).filter(|v| usable(v)).last().map(|v| v.to_string());
    match (field("waived by"), field("reason")) { (Some(b), Some(_)) => Some(b), _ => None }
}

/// Evaluate a brief against caller-supplied thresholds (policy is data, as everywhere).
pub fn evaluate(text: &str, threshold_minutes: f64, required_pairs: usize) -> Verdict {
    let secs = sections(text);
    let est = match find(&secs, "estimated duration") { None => return Verdict::Fail(FailReason::NoEstimateSection), Some(b) => b };
    let minutes = match max_minutes(est) { None => return Verdict::Fail(FailReason::NoParsableDuration), Some(m) => m };
    if minutes <= threshold_minutes { return Verdict::Pass(PassKind::ShortLane); }
    let waiver_sec = find(&secs, "no questions waiver");
    // An explicit waiver wins over a gate section if both exist.
    if let Some(w) = waiver_sec {
        if let Some(by) = waiver(w) { return Verdict::Pass(PassKind::Waiver { by }); }
    }
    let pairs = find(&secs, "clarifying gate").map(|b| gate_pairs(b)).unwrap_or(0);
    if pairs >= required_pairs { return Verdict::Pass(PassKind::Gate { pairs }); }
    Verdict::Fail(FailReason::LongLaneNoGate { pairs_found: pairs, waiver_section_present: waiver_sec.is_some() })
}
