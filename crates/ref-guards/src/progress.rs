//! ProgressGuard — bounded retries with a progress predicate (the retry crate's role, plus
//! the estate rule: repeating without measurable progress is termination, not persistence).
//! The budget is checked BEFORE work executes — an excess attempt never runs.

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Decision { Continue, Abort(&'static str) }

pub struct ProgressGuard { max_attempts: u32, stall_limit: u32, attempts: u32, stalls: u32, best: f64 }
impl ProgressGuard {
    pub fn new(max_attempts: u32, stall_limit: u32) -> Self { Self { max_attempts, stall_limit, attempts: 0, stalls: 0, best: f64::NEG_INFINITY } }
    /// Gate executed before each attempt: Continue means this attempt may run.
    pub fn begin(&mut self) -> Decision {
        if self.attempts >= self.max_attempts { return Decision::Abort("attempt budget exhausted"); }
        self.attempts += 1;
        Decision::Continue
    }
    /// Record a finished attempt's progress (higher = better): progress resets the stall
    /// counter; no progress consumes it.
    pub fn record(&mut self, progress: f64) -> Decision {
        // G03: NaN/infinite readings are not progress; they consume the stall budget.
        if progress.is_finite() && progress > self.best { self.best = progress; self.stalls = 0; } else { self.stalls += 1; }
        if self.stalls >= self.stall_limit { Decision::Abort("no measurable progress") } else { Decision::Continue }
    }
    pub fn attempts(&self) -> u32 { self.attempts }
}

/// Run `work` under a guard: (progress, Option<done>) per call; Some ends in success, the
/// guard ends in the abort reason. No path runs work past the budget or loops forever.
pub fn run<T>(mut guard: ProgressGuard, mut work: impl FnMut() -> (f64, Option<T>)) -> Result<T, &'static str> {
    loop {
        match guard.begin() { Decision::Continue => {}, Decision::Abort(why) => return Err(why) }
        let (progress, done) = work();
        if let Some(v) = done { return Ok(v); }
        match guard.record(progress) { Decision::Continue => {}, Decision::Abort(why) => return Err(why) }
    }
}
