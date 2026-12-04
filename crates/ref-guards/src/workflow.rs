//! Durable-obligation state machine — the enforceable core of diogenes-kernel workflow.rs
//! (RFC-060 ABSURD), minus storage (the host persists; the transition law is what must
//! never diverge). Unknown (queue, kind) pairs are rejected, never invented; transitions
//! pass one gate; lease holders own their job's transitions; attempts increment on start;
//! failure at max attempts dead-letters; failed work is preserved; there is no delete.

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum JobStatus { Queued, Leased, Running, Succeeded, Failed, RetryScheduled, Cancelled, DeadLettered }

#[derive(Clone, Debug, PartialEq)]
pub struct Job {
    pub queue: String, pub kind: String, pub idempotency_key: String,
    pub status: JobStatus, pub attempts: u32, pub max_attempts: u32,
    pub lease_holder: Option<String>, pub lease_expires: Option<u64>,
}
#[derive(Debug, PartialEq)]
pub enum WorkflowError { UnknownKind, BadTransition, LeaseHeld, NotFound, ZeroAttempts }

pub struct Contracts { pairs: Vec<(String, String)> }
impl Contracts {
    pub fn new(pairs: Vec<(String, String)>) -> Self { Self { pairs } }
    pub fn register(&mut self, queue: &str, kind: &str) { self.pairs.push((queue.into(), kind.into())); }
    pub fn admits(&self, queue: &str, kind: &str) -> bool { self.pairs.iter().any(|(q, k)| q == queue && k == kind) }
}

impl Job {
    pub fn enqueue(contracts: &Contracts, queue: &str, kind: &str, idempotency_key: &str, max_attempts: u32) -> Result<Self, WorkflowError> {
        // W17: a job that may never attempt is a construction error, not a job.
        if max_attempts == 0 { return Err(WorkflowError::ZeroAttempts); }
        if !contracts.admits(queue, kind) { return Err(WorkflowError::UnknownKind); }
        Ok(Self { queue: queue.into(), kind: kind.into(), idempotency_key: idempotency_key.into(),
            status: JobStatus::Queued, attempts: 0, max_attempts, lease_holder: None, lease_expires: None })
    }
    /// Idempotent enqueue: same key + same queue returns the existing job, never a duplicate.
    pub fn enqueue_idempotent(book: &mut Vec<Job>, contracts: &Contracts, queue: &str, kind: &str, key: &str, max_attempts: u32) -> Result<usize, WorkflowError> {
        if !contracts.admits(queue, kind) { return Err(WorkflowError::UnknownKind); }
        if let Some(i) = book.iter().position(|j| j.idempotency_key == key && j.queue == queue) {
            if book[i].kind != kind { return Err(WorkflowError::UnknownKind); }
            return Ok(i);
        }
        book.push(Self::enqueue(contracts, queue, kind, key, max_attempts)?);
        Ok(book.len() - 1)
    }
    pub fn lease(&mut self, holder: &str, ttl: u64, now: u64) -> Result<(), WorkflowError> {
        let claimable = matches!(self.status, JobStatus::Queued | JobStatus::RetryScheduled)
            || (self.status == JobStatus::Leased && self.lease_expires.map(|e| e <= now).unwrap_or(false));
        if !claimable { return Err(WorkflowError::BadTransition); }
        self.status = JobStatus::Leased;
        self.lease_holder = Some(holder.into());
        self.lease_expires = Some(now.saturating_add(ttl));
        Ok(())
    }
    fn held_by(&self, holder: &str) -> Result<(), WorkflowError> {
        if self.lease_holder.as_deref() == Some(holder) { Ok(()) } else { Err(WorkflowError::LeaseHeld) }
    }
    /// Operator cancellation — a SEPARATE operation, not a transition with a missing holder.
    /// (Deliberate divergence from the Diogenes kernel: an absent credential must never be
    /// a credential. Hosts expose cancel() only on their operator surface.)
    pub fn cancel(&mut self) -> Result<(), WorkflowError> {
        use JobStatus::*;
        if matches!(self.status, Succeeded | DeadLettered | Cancelled) { return Err(WorkflowError::BadTransition); }
        self.status = Cancelled;
        Ok(())
    }
    /// The single transition gate. Every transition names its lease holder — no absent-
    /// holder path exists. Failure at max attempts dead-letters.
    pub fn transition(&mut self, to: JobStatus, holder: &str, now: u64) -> Result<(), WorkflowError> {
        use JobStatus::*;
        if to == Cancelled { return Err(WorkflowError::BadTransition); } // use cancel()
        self.held_by(holder)?;
        // An expired lease holds nothing: transitions after expiry are refused, so a
        // worker that lost its lease cannot complete or fail work it no longer owns.
        if self.lease_expires.map(|e| e <= now).unwrap_or(false) { return Err(WorkflowError::LeaseHeld); }
        let legal = matches!((self.status, to),
            (Leased, Running) | (Running, Succeeded) | (Running, Failed) |
            (Failed, RetryScheduled) | (Failed, DeadLettered) | (RetryScheduled, DeadLettered));
        if !legal { return Err(WorkflowError::BadTransition); }
        if to == Running { self.attempts = self.attempts.checked_add(1).ok_or(WorkflowError::ZeroAttempts)?; } // W18: never wraps
        self.status = if to == Failed && self.attempts >= self.max_attempts { DeadLettered } else { to };
        Ok(())
    }
}
