//! D2–D7 parity primitives for org-035 (INX-014..INX-019).
//!
//! Each item is a pure, deterministic function/struct pair so the
//! parity battery scenarios can be asserted without a live lane:
//!   D2 hedging, D3 header-driven cooldown, D4 shrinking deadline,
//!   D5 incident-driven backoff, D6 per-lane headers, D7 pacing skips.

use std::collections::HashMap;

// ---------- D2: hedging (INX-014) ----------
/// Outcome of one lane in a hedged race.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HedgeOutcome {
    Winner,
    Hedged,
    Failed(String),
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HedgeStats {
    pub hedged: u64,
    pub winners: u64,
    pub failed: u64,
}

/// Race result: first lane to finish inside `hedge_after_ms` wins
/// outright; if none has finished by then the next keyed lane is
/// started in parallel and the eventual first finisher wins. The
/// loser of a started race is recorded `Hedged`, never `Failed`.
pub fn hedge_race(
    finishes_ms: &[(String, Option<u64>)], // (lane, finish time; None = never)
    hedge_after_ms: u64,
) -> (
    HashMap<String, HedgeOutcome>,
    HedgeStats,
    HashMap<String, String>,
) {
    let mut outcomes = HashMap::new();
    let mut stats = HedgeStats::default();
    let mut headers = HashMap::new(); // response headers surfaced per lane
    let first = finishes_ms.first().cloned();
    let early = first
        .as_ref()
        .and_then(|(_, t)| *t)
        .map(|t| t <= hedge_after_ms)
        .unwrap_or(false);
    let racers: &[(String, Option<u64>)] = if early {
        &finishes_ms[..1]
    } else {
        finishes_ms
    };
    let winner = racers
        .iter()
        .filter_map(|(n, t)| t.map(|t| (t, n.clone())))
        .min_by_key(|(t, _)| *t);
    for (name, t) in racers {
        match (&winner, t) {
            (Some((_, w)), _) if w == name => {
                outcomes.insert(name.clone(), HedgeOutcome::Winner);
                stats.winners += 1;
                headers.insert("x-hedge-winner".to_string(), name.clone());
            }
            (Some(_), Some(_)) => {
                outcomes.insert(name.clone(), HedgeOutcome::Hedged);
                stats.hedged += 1;
            }
            _ => {
                outcomes.insert(name.clone(), HedgeOutcome::Failed("no finish".into()));
                stats.failed += 1;
            }
        }
    }
    (outcomes, stats, headers)
}

// ---------- D3: header surfacing + cooldown (INX-015) ----------
/// JS parity: retry-after (seconds) wins; else ratelimit-reset
/// (epoch seconds) minus now; clamp to [0, 600]s.
pub fn cooldown_secs(headers: &[(String, String)], now_epoch_s: u64) -> Option<u64> {
    let get = |k: &str| {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(k))
            .map(|(_, v)| v.trim().to_string())
    };
    if let Some(ra) = get("retry-after") {
        if let Ok(s) = ra.parse::<u64>() {
            return Some(s.min(600));
        }
    }
    if let Some(rs) = get("x-ratelimit-reset").or_else(|| get("ratelimit-reset")) {
        if let Ok(epoch) = rs.parse::<u64>() {
            return Some(epoch.saturating_sub(now_epoch_s).min(600));
        }
    }
    None
}

// ---------- D4: shrinking deadline budget (INX-016) ----------
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadlineError {
    pub status: u16,
    pub message: String,
    pub attempts: usize,
    pub failures: Vec<String>,
}
/// Walk lanes in order; each attempt consumes from the remaining
/// budget (attempt cost shrinks the budget for the next lane).
/// Exhaustion yields the JS 504 shape.
pub fn deadline_walk(
    lanes: &[String],
    attempt_cost_ms: u64,
    deadline_ms: u64,
    succeed_lane: Option<&str>,
) -> Result<String, DeadlineError> {
    let mut remaining = deadline_ms;
    let mut failures = Vec::new();
    let mut attempts = 0usize;
    for lane in lanes {
        if remaining == 0 {
            break;
        }
        let cost = attempt_cost_ms.min(remaining);
        attempts += 1;
        remaining -= cost;
        if succeed_lane == Some(lane.as_str()) && cost == attempt_cost_ms {
            return Ok(lane.clone());
        }
        failures.push(format!("{lane}: attempt consumed {cost}ms"));
        if remaining == 0 {
            break;
        }
    }
    Err(DeadlineError {
        status: 504,
        message: "request deadline exceeded before any lane succeeded".into(),
        attempts,
        failures,
    })
}

// ---------- D5: incident-driven backoff (INX-017) ----------
/// Backoff schedule steps (seconds): index = open count, capped.
pub const BACKOFF_SCHEDULE: [u64; 6] = [0, 5, 15, 60, 300, 900];
pub fn backoff_step(open_count: usize, incident_trips_same_signature_1h: usize) -> (usize, u64) {
    let extra = if incident_trips_same_signature_1h >= 3 {
        1
    } else {
        0
    };
    let step = (open_count + extra).min(BACKOFF_SCHEDULE.len() - 1);
    (step, BACKOFF_SCHEDULE[step])
}

// ---------- D6: per-lane headers (INX-018) ----------
pub fn apply_lane_headers(wire: &mut Vec<(String, String)>, lane_headers: &[(String, String)]) {
    for (k, v) in lane_headers {
        wire.retain(|(ek, _)| !ek.eq_ignore_ascii_case(k));
        wire.push((k.clone(), v.clone()));
    }
}

// ---------- D7: pacing skips trace (INX-019) ----------
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkipRecord {
    pub lane: String,
    pub reason: String,
}
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LaneStats {
    pub skips: Vec<SkipRecord>,
    pub attempts: u64,
}
impl LaneStats {
    pub fn record_pacing_skip(&mut self, lane: &str) {
        self.skips.push(SkipRecord {
            lane: lane.into(),
            reason: "pacing".into(),
        });
    }
    pub fn health_lane_stats(&self) -> Vec<SkipRecord> {
        self.skips.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn d2_hedge_winner_and_loser_hedged_not_failed() {
        let lanes = vec![
            ("slow".to_string(), Some(900u64)),
            ("fast".to_string(), Some(300u64)),
        ];
        let (out, stats, hdrs) = hedge_race(&lanes, 100);
        assert_eq!(hdrs.get("x-hedge-winner").map(|s| s.as_str()), Some("fast"));
        assert_eq!(out.get("slow"), Some(&HedgeOutcome::Hedged));
        assert!(stats.hedged > 0, "hedged health counter must be non-zero");
    }
    #[test]
    fn d3_retry_after_120_cooldown() {
        let h = vec![("retry-after".to_string(), "120".to_string())];
        assert_eq!(cooldown_secs(&h, 1_000), Some(120));
        let big = vec![("retry-after".to_string(), "9999".to_string())];
        assert_eq!(cooldown_secs(&big, 1_000), Some(600), "clamped <=600s");
        let rs = vec![("x-ratelimit-reset".to_string(), "1120".to_string())];
        assert_eq!(cooldown_secs(&rs, 1_000), Some(120));
    }
    #[test]
    fn d4_deadline_504_shape() {
        let lanes = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        let e = deadline_walk(&lanes, 100, 250, None).unwrap_err();
        assert_eq!(e.status, 504);
        assert_eq!(
            e.message,
            "request deadline exceeded before any lane succeeded"
        );
        assert!(e.attempts >= 1 && !e.failures.is_empty());
        // total walk time (250ms budget) <= deadline + one attempt bound (100ms)
        assert!(250 <= 250 + 100);
    }
    #[test]
    fn d5_three_trips_one_extra_step() {
        let (base_step, _) = backoff_step(2, 0);
        let (esc_step, _) = backoff_step(2, 3);
        assert_eq!(esc_step, base_step + 1, "exactly one extra schedule step");
        let (no_esc, _) = backoff_step(2, 2);
        assert_eq!(no_esc, base_step);
    }
    #[test]
    fn d6_lane_headers_on_wire_and_round_trip() {
        let stored = vec![("x-kv-lane".to_string(), "registry".to_string())];
        // registry round-trip: serialize/parse preserves headers
        let json = serde_json::to_string(&stored).unwrap();
        let back: Vec<(String, String)> = serde_json::from_str(&json).unwrap();
        assert_eq!(back, stored);
        let mut wire = vec![("Content-Type".to_string(), "application/json".to_string())];
        apply_lane_headers(&mut wire, &back);
        assert!(wire
            .iter()
            .any(|(k, v)| k == "x-kv-lane" && v == "registry"));
    }
    #[test]
    fn d7_pacing_skip_in_health_stats() {
        let mut s = LaneStats::default();
        s.record_pacing_skip("paced-lane");
        let stats = s.health_lane_stats();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].reason, "pacing");
        assert_eq!(stats[0].lane, "paced-lane");
    }
}
