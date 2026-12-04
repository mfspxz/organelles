//! Durable work leases, cooperative cancellation and verified
//! termination for governed work (Sun Eater Priority 10; assurance
//! E09's acceptance shape: cooperative cancel token + kill fallback).
//!
//! Before P10 the production path had **no cancellation at all**:
//! the word does not appear in this crate. A dispatcher run was a
//! single short-lived process; the only termination machinery was
//! P6's supervisor, which receipts *boundary signal deaths* of a
//! confined child — there was no way to ask running work to stop, no
//! lease on any work item, and no durable record that a terminated
//! work item was actually dead before its name was reused.
//!
//! This module does not invent a lease: it composes the estate's
//! one complete durable job store, `ref-lease-queue` (codon `lq`)
//! over its SQLite backend — atomic single-winner claim,
//! claim-resume, heartbeat, and completion that re-checks lease
//! expiry and holder identity before it is accepted. That
//! completion check IS the publication fence: a worker publishes
//! its effect by completing its lease, so a holder whose lease
//! expired, was retired, or was re-claimed by someone else is
//! refused with `NotLeaseHolder` / `LeaseExpired` and publishes
//! nothing.
//!
//! Cancellation is a durable token, not a signal: a cancel request
//! is written (tmp + rename + fsync) into the host's cancel
//! directory by the `cancel` mode, which also receipts it in the
//! Proof Ledger (see `receipts::KIND_CANCELLATION_REQUEST`). The
//! worker polls the token at its checkpoints and stops
//! cooperatively; the supervisor that owns the worker process
//! polls it too and, after the host-declared grace, kills the
//! worker (the E09 fallback, and the litebox host's shape). The
//! supervisor appends the `termination_verified` Proof Ledger
//! record only AFTER `wait()` has reaped the worker — process
//! death confirmed by the kernel, never assumed — and after the
//! lease has been fenced (completed by the holder, retired by the
//! supervisor, or reaped on expiry), so a termination record can
//! never name a worker that is still running or a lease that is
//! still publishable.
//!
//! Enforcement coverage (Sun Eater, operator review follow-up):
//! the P10 token was a bare file — any process able to write the
//! cancel directory could stop work (denial of service only;
//! publication stayed lease-fenced). Tokens are now AUTHENTICATED
//! operations. A token carries the cancelling principal and an
//! `HS256:` HMAC (the P4 checkpoint pattern: `pl::envelope::
//! sign_bytes` over a versioned domain identity string, keyed by
//! the host key in the `$PL_CKPT_KEY` slot — NOT the wsig key,
//! NOT the envelope authority key, no new key custody). The MAC
//! binds work id, lease id, principal and reason, so a token
//! minted for one work item or one lease cannot cancel another:
//! holders evaluate a token against their own work id, their own
//! lease id and their own principal before honouring it, and a
//! token that fails evaluation is not a cancel — the supervisor
//! receipts it as a Denied cancellation attempt. A token naming
//! lease `"none"` binds NOTHING and is honoured by no one
//! (dogfood wave 2, finding 5.5): the `cancel` mode never mints
//! one — a cancel against an item with no live lease records its
//! intent in the Proof Ledger only — and evaluation refuses such
//! a token as stale, so a token can take effect only against the
//! live lease it was minted for, in the attempt it was minted
//! in. (Before the 5.5 fix, a replayed cancel minted a `"none"`
//! token after the item had terminated, and that leftover token
//! terminated the item's NEXT attempt with no new cancel
//! command.) When no host key is configured, evaluation falls
//! back to the legacy unsigned shape — the dispatcher refuses
//! that fallback in production posture, so on a production host a
//! token without a valid MAC is never honoured.
//!
//! Claimant identity is a PRINCIPAL: the queue stores the
//! claimant string in the lease record itself
//! (`ref_lease_queue::Lease::claimant`), and the dispatcher now
//! claims under the host-configured principal's name — validated
//! against the host config's principal registry — instead of a
//! self-chosen per-item string. Lease ownership is therefore
//! principal-checked by the queue's holder check on every
//! heartbeat, completion and failure, not bearer-checked.
//!
//! Claim credentialing (Sun Eater, closing dogfood wave 2
//! finding W2-F1): a principal name is still only a string —
//! wave 2 showed a second process presenting the SAME principal
//! silently resuming the first holder's live lease (the queue's
//! claim-resume returns a claimant's own live lease), spawning a
//! duplicate worker that completed the item while the original
//! holder was fenced only reactively at heartbeat. A claim now
//! carries a CREDENTIAL: at claim time the claiming supervisor
//! mints a token under the host key (the P4 pattern again —
//! `pl::envelope::sign_bytes` over a versioned domain identity
//! string) binding the principal, the work id, the lease id and
//! the attempt (the lease generation), over a fresh random nonce
//! generated at claim time and never persisted. The nonce is
//! what makes the token unforgeable by anyone who did not make
//! the claim — including another process holding the host key:
//! the key alone cannot recompute a token whose nonce it never
//! saw. Only a one-way commitment (SHA-256 of the token) is
//! stored, in the claim's supervision record; the token itself
//! lives only in the claiming supervisor's memory and its
//! worker child's environment. The worker verifies the
//! commitment before its first heartbeat and again before it
//! publishes; a process that resumes a live lease it did not
//! claim has no token and is refused before it can spawn a
//! worker. The trust boundary is stated plainly: the host key
//! is the root of principal identity — whoever holds the key
//! AND witnesses a claim's nonce can mint that claim's
//! credential; the config string alone no longer suffices.
//!
//! Supervision records: the work supervisor writes a durable
//! record (worker pid, supervisor pid, lease, claimant) next to
//! the cancel tokens when it spawns its worker. If the supervisor
//! dies, the record is what lets a later `reconcile` resolve the
//! lease to a receipted terminal state instead of leaving the
//! item's termination UNKNOWN forever (see the dispatcher's
//! reconcile mode).

use ref_lease_queue::{
    BackoffPolicy, Claim, ExhaustedAction, Item, Lease, LeaseQueue, QueueConfig, QueueError,
    SqliteStore, SystemClock,
};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// The queue policy for dispatcher work items. Every knob is stated
/// by the host (the dispatcher's host config / CLI), never defaulted
/// here: the lease duration and cancel grace come from the host
/// config's `work_lease` object.
#[derive(Debug, Clone, Copy)]
pub struct WorkLeasePolicy {
    /// Lease TTL in milliseconds (the queue's fencing clock).
    pub lease_duration_ms: u64,
    /// How long the supervisor waits, after a cancel token appears,
    /// for the worker to stop cooperatively before it kills it.
    pub cancel_grace_ms: u64,
    /// Attempt cap for a work item (retired/crashed attempts count).
    pub max_attempts: u32,
}

/// A `ref-lease-queue` over its durable SQLite store, specialised
/// for dispatcher work items.
pub struct WorkLeases {
    queue: LeaseQueue<SqliteStore, SystemClock>,
    policy: WorkLeasePolicy,
}

impl WorkLeases {
    /// Open (creating if needed) the durable lease store at `path`.
    /// Retired attempts are re-queued with zero backoff: a work item
    /// whose holder died is claimable by the next claimant as soon
    /// as its lease is fenced — recovery must not wait on a retry
    /// timer. Exhaustion dead-letters, never discards.
    pub fn open(path: &Path, policy: WorkLeasePolicy) -> Result<Self, QueueError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| QueueError::Store(e.to_string()))?;
        }
        let store = SqliteStore::open(path)?;
        let config = QueueConfig {
            lease_duration_ms: policy.lease_duration_ms,
            max_attempts: policy.max_attempts,
            backoff: BackoffPolicy::Fixed { delay_ms: 0 },
            on_exhausted: ExhaustedAction::DeadLetter,
        };
        Ok(WorkLeases {
            queue: LeaseQueue::new(config, store, SystemClock)?,
            policy,
        })
    }

    pub fn policy(&self) -> WorkLeasePolicy {
        self.policy
    }

    /// Run a store operation with bounded retry on SQLite lock
    /// contention. The lease store is shared by design between the
    /// supervisor, its worker, and the `cancel` mode — separate
    /// processes on one file (the queue's claim path contemplates
    /// exactly this) — and rusqlite's default busy timeout is zero,
    /// so a heartbeat landing inside another process's write would
    /// otherwise surface as a spurious store error. Only lock
    /// contention is retried; every other error is the caller's.
    fn retry<T>(&self, op: impl Fn() -> Result<T, QueueError>) -> Result<T, QueueError> {
        let mut last = None;
        for _ in 0..8 {
            match op() {
                Ok(v) => return Ok(v),
                Err(e @ QueueError::Store(_)) => {
                    if e.to_string().contains("locked") {
                        last = Some(e);
                        std::thread::sleep(std::time::Duration::from_millis(25));
                        continue;
                    }
                    return Err(e);
                }
                Err(e) => return Err(e),
            }
        }
        Err(last.expect("retry loop ran"))
    }

    /// Register a work item. The item id IS the idempotency key: a
    /// replayed registration creates nothing and names the existing
    /// item (the queue's `Duplicate` outcome is success here).
    pub fn register(&self, work_id: &str, payload: Value) -> Result<(), QueueError> {
        self.retry(|| self.queue.enqueue(work_id, payload.clone(), Some(work_id)))?;
        Ok(())
    }

    /// Claim the next claimable item for `claimant` (single-winner,
    /// claim-resume — see the queue's contract).
    pub fn claim(&self, claimant: &str) -> Result<Option<Claim>, QueueError> {
        self.retry(|| self.queue.claim(claimant))
    }

    /// Extend the lease. Only the holder, only while it lives.
    pub fn heartbeat(&self, lease_id: &str, claimant: &str) -> Result<Lease, QueueError> {
        self.retry(|| self.queue.heartbeat(lease_id, claimant))
    }

    /// Publish: complete the item under its lease. This is the
    /// fencing point — the queue re-checks holder identity and
    /// lease expiry first, so a fenced holder's publication is
    /// refused and nothing is recorded as its result.
    pub fn publish(
        &self,
        lease_id: &str,
        claimant: &str,
        result: Value,
    ) -> Result<Item, QueueError> {
        self.retry(|| self.queue.complete(lease_id, claimant, result.clone()))
    }

    /// Retire the live attempt under `lease_id` (supervisor-side
    /// fencing after a verified death: the attempt is failed, the
    /// item is re-queued or dead-lettered per policy, and the old
    /// lease id can never publish again).
    pub fn retire(
        &self,
        lease_id: &str,
        claimant: &str,
        reason: &str,
    ) -> Result<ref_lease_queue::FailOutcome, QueueError> {
        self.retry(|| self.queue.fail(lease_id, claimant, reason))
    }

    /// Sweep every expired lease (zombie recovery after a crash).
    pub fn reap(&self) -> Result<Vec<ref_lease_queue::ReapedItem>, QueueError> {
        self.queue.reap()
    }

    pub fn get(&self, work_id: &str) -> Result<Option<Item>, QueueError> {
        self.retry(|| self.queue.get(work_id))
    }

    /// Every item in `state` (the reconcile sweep's input).
    pub fn list(&self, state: ref_lease_queue::ItemState) -> Result<Vec<Item>, QueueError> {
        self.retry(|| self.queue.list(Some(state)))
    }

    /// The live lease holder of an item, if it is leased: the
    /// lease id and the claimant — a principal identity, recorded
    /// in the lease record itself by the queue at claim time.
    pub fn holder(&self, work_id: &str) -> Result<Option<(String, String)>, QueueError> {
        Ok(self.get(work_id)?.and_then(|i| {
            i.lease.map(|l| (l.lease_id, l.claimant))
        }))
    }
}

// ---------------------------------------------------------------------
// Durable host-directory records: cancel tokens and supervision
// records share one write discipline — tmp file, fsync, rename,
// fsync of the directory — so a crash after success cannot lose a
// record and a reader never sees a partial one.
// ---------------------------------------------------------------------

fn write_durable(dir: &Path, tmp_name: &str, dst: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("creating dir {}: {e}", dir.display()))?;
    let tmp = dir.join(tmp_name);
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)
            .map_err(|e| format!("writing {}: {e}", tmp.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("writing {}: {e}", tmp.display()))?;
        f.sync_all().map_err(|e| format!("fsync {}: {e}", tmp.display()))?;
    }
    std::fs::rename(&tmp, dst).map_err(|e| format!("publishing {}: {e}", dst.display()))?;
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Cancellation tokens: durable, authenticated files in a host-owned
// directory.
// ---------------------------------------------------------------------

/// Domain tag for the cancel-token identity string (versioned,
/// the P4 checkpoint pattern: a purpose-named domain, a newline-
/// joined identity, `pl::envelope::sign_bytes` as the MAC).
pub const CANCEL_TOKEN_DOMAIN: &str = "guardwire-cancel/1";

/// The canonical identity string a cancel token's MAC covers:
/// the work item, the lease it targets, the cancelling principal
/// and the stated reason. Binding all four is what makes a token
/// for work A (or lease A1) worthless against work B (or A2).
pub fn cancel_message(work_id: &str, lease_id: &str, principal: &str, reason: &str) -> String {
    format!("{CANCEL_TOKEN_DOMAIN}\n{work_id}\n{lease_id}\n{principal}\n{reason}")
}

/// A parsed cancel token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancelToken {
    pub work_id: String,
    pub lease_id: String,
    pub principal: String,
    pub reason: String,
    /// `HS256:<hex>` over [`cancel_message`], when the minting
    /// host had a host key configured. Absent on legacy tokens.
    pub auth: Option<String>,
}

impl CancelToken {
    fn message(&self) -> String {
        cancel_message(&self.work_id, &self.lease_id, &self.principal, &self.reason)
    }
}

/// The cancel token's path for a work item. The directory is host
/// configuration (derived from the host's ledger path by the
/// dispatcher), never run data.
pub fn cancel_token_path(cancel_dir: &Path, work_id: &str) -> PathBuf {
    cancel_dir.join(format!("{work_id}.cancel.json"))
}

/// Write a cancel token durably. When `key` is given (the host
/// key from the `$PL_CKPT_KEY` slot — the P4 pattern), the token
/// carries its HMAC; without a key the token is the legacy
/// unsigned shape, which production posture never honours.
#[allow(clippy::too_many_arguments)]
pub fn write_cancel_token(
    cancel_dir: &Path,
    work_id: &str,
    lease_id: &str,
    principal: &str,
    reason: &str,
    key: Option<&[u8; 32]>,
) -> Result<PathBuf, String> {
    let auth = key.map(|k| {
        pl::envelope::sign_bytes(k, &cancel_message(work_id, lease_id, principal, reason))
    });
    let mut body = serde_json::json!({
        "work_id": work_id,
        "lease_id": lease_id,
        "principal": principal,
        "reason": reason,
    });
    if let Some(a) = auth {
        body["auth"] = Value::String(a);
    }
    let dst = cancel_token_path(cancel_dir, work_id);
    write_durable(
        cancel_dir,
        &format!(".{work_id}.cancel.tmp"),
        &dst,
        format!("{body}\n").as_bytes(),
    )?;
    Ok(dst)
}

/// How a holder's evaluation of the cancel token for its work
/// item came out. Only `Authorized` is a cancellation; a
/// `Rejected` token is evidence of an attempt, receipted by the
/// supervisor as a Denied cancellation, and the work continues.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelVerdict {
    /// No token file exists.
    NotRequested,
    /// The token binds this work item, this live lease, and this
    /// principal, and — when a host key is configured — its MAC
    /// verifies. A token naming lease `"none"` is never
    /// Authorized: it binds no live lease.
    Authorized,
    /// A token file exists but must not be honoured; the string
    /// names the failed check.
    Rejected(String),
}

/// Evaluate the cancel token for `work_id` from the position of
/// the holder of `lease_id` acting as `principal`. `key` is the
/// host key when one is configured: then an unsigned or badly
/// MAC'd token is Rejected. With no key, evaluation is the legacy
/// shape (binding checks still apply) — the dispatcher refuses
/// to run this way in production posture.
pub fn evaluate_cancel(
    cancel_dir: &Path,
    work_id: &str,
    lease_id: &str,
    principal: &str,
    key: Option<&[u8; 32]>,
) -> (CancelVerdict, Option<CancelToken>) {
    let path = cancel_token_path(cancel_dir, work_id);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => return (CancelVerdict::NotRequested, None),
    };
    let parsed: Result<CancelToken, String> = (|| {
        let v: Value =
            serde_json::from_str(&text).map_err(|e| format!("token is not valid JSON: {e}"))?;
        let f = |k: &str| {
            v.get(k)
                .and_then(|x| x.as_str())
                .map(|x| x.to_string())
                .ok_or_else(|| format!("token is missing string field {k}"))
        };
        Ok(CancelToken {
            work_id: f("work_id")?,
            lease_id: f("lease_id")?,
            principal: f("principal").unwrap_or_default(),
            reason: f("reason").unwrap_or_default(),
            auth: v.get("auth").and_then(|x| x.as_str()).map(|x| x.to_string()),
        })
    })();
    let token = match parsed {
        Ok(t) => t,
        Err(e) => return (CancelVerdict::Rejected(e), None),
    };
    let reject = |why: String| (CancelVerdict::Rejected(why), Some(token.clone()));
    if token.work_id != work_id {
        return reject(format!(
            "token names work item {} — it cannot cancel {work_id} (cross-work binding)",
            token.work_id
        ));
    }
    if token.lease_id == "none" {
        return reject(
            "token binds no live lease — it names lease \"none\" (a pre-claim token); \
             a cancel token is honoured only against the live lease it was minted for \
             (cross-lease binding)"
                .to_string(),
        );
    }
    if token.lease_id != lease_id {
        return reject(format!(
            "token targets lease {} — it does not bind the live lease {lease_id} (cross-lease binding)",
            token.lease_id
        ));
    }
    if !token.principal.is_empty() && token.principal != principal {
        return reject(format!(
            "token was minted by principal {} — the holder is {principal} (principal binding)",
            token.principal
        ));
    }
    if let Some(k) = key {
        match &token.auth {
            None => {
                return reject(
                    "token is unsigned but a host key is configured — authentication required"
                        .to_string(),
                )
            }
            Some(sig) => {
                if let Err(e) = pl::envelope::verify_sig_str(k, sig, &token.message()) {
                    return reject(format!("token MAC does not verify: {e}"));
                }
            }
        }
    }
    (CancelVerdict::Authorized, Some(token))
}

/// Whether any cancel token file exists for this work item
/// (existence only — honouring a token goes through
/// [`evaluate_cancel`]).
pub fn cancel_requested(cancel_dir: &Path, work_id: &str) -> bool {
    cancel_token_path(cancel_dir, work_id).exists()
}

// ---------------------------------------------------------------------
// Claim credentials: a host-key token, minted at claim time over
// a fresh nonce, binding one principal to one lease claim. The
// commitment (SHA-256 of the token) is what the claim's
// supervision record stores; the token itself is never written
// to durable state.
// ---------------------------------------------------------------------

/// Domain tag for the claim-credential identity string
/// (versioned, the P4 checkpoint pattern: a purpose-named
/// domain, a newline-joined identity, `pl::envelope::sign_bytes`
/// as the MAC — purpose-separated from checkpoints and cancel
/// tokens by the domain tag, so no signature from one surface
/// can be replayed on another).
pub const CLAIM_CREDENTIAL_DOMAIN: &str = "guardwire-claim/1";

/// The canonical identity string a claim credential's MAC
/// covers: the principal, the work item, the lease, the attempt
/// (the lease generation — a credential for attempt N is
/// worthless for attempt N+1, whose lease id differs anyway),
/// and the claim nonce. Binding all five is what makes a
/// credential issued for one claim unreplayable for another.
pub fn claim_message(
    principal: &str,
    work_id: &str,
    lease_id: &str,
    attempt: u32,
    nonce_hex: &str,
) -> String {
    format!("{CLAIM_CREDENTIAL_DOMAIN}\n{principal}\n{work_id}\n{lease_id}\n{attempt}\n{nonce_hex}")
}

/// A minted claim credential: the bearer token (held only in
/// the claiming supervisor's memory and its worker's
/// environment) and the commitment stored in the claim's
/// supervision record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimCredential {
    /// `HS256:<hex>` over [`claim_message`].
    pub token: String,
    /// SHA-256 (hex) of `token` — the one-way commitment a
    /// verifier checks a presented token against, without the
    /// nonce and without the token ever touching durable state.
    pub commitment: String,
}

/// The commitment for a claim-credential token: SHA-256 of the
/// token string. Verification is a hash comparison — a
/// presented token either is the minted token or it is not;
/// the nonce inside the MAC'd identity is what keeps the
/// minted token itself unguessable.
pub fn claim_commitment(token: &str) -> String {
    ref_guards::replay::sha256_hex(token.as_bytes())
}

/// Verify a presented claim-credential token against the
/// commitment recorded for its claim.
pub fn verify_claim_commitment(commitment: &str, presented_token: &str) -> bool {
    !presented_token.is_empty() && claim_commitment(presented_token) == commitment
}

/// Mint a claim credential for a fresh claim. The nonce is 32
/// bytes of OS randomness, generated here and never returned,
/// logged or persisted — the returned token is the only
/// artefact of it, and the commitment is the only durable
/// trace of the token. Keyed by the host key in the
/// `$PL_CKPT_KEY` slot, like the cancel tokens (no new key
/// custody).
pub fn mint_claim_credential(
    key: &[u8; 32],
    principal: &str,
    work_id: &str,
    lease_id: &str,
    attempt: u32,
) -> Result<ClaimCredential, String> {
    let mut nonce = [0u8; 32];
    {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom")
            .map_err(|e| format!("claim credential: opening /dev/urandom: {e}"))?;
        f.read_exact(&mut nonce)
            .map_err(|e| format!("claim credential: reading /dev/urandom: {e}"))?;
    }
    let token = pl::envelope::sign_bytes(
        key,
        &claim_message(principal, work_id, lease_id, attempt, &hex::encode(nonce)),
    );
    let commitment = claim_commitment(&token);
    Ok(ClaimCredential { token, commitment })
}

// ---------------------------------------------------------------------
// Supervision records: who supervises a work item, and which
// worker process it spawned. Written by the work supervisor at
// spawn; consumed by `reconcile` after a supervisor death.
//
// One file per work item names the LATEST attempt
// (`{work_id}.supervisor.json`); when a later claim supersedes
// it, the superseded attempt's record is first preserved under
// its own (work, lease) name (`{work_id}.{lease_id}.supervisor
// .json`). The preservation is load-bearing (F1 residual R1):
// reconcile resolves a dead attempt FROM its supervision
// record, and the lease store keeps only the item's current
// lease — once the sole record was overwritten, a dead attempt
// whose termination no living process had recorded became
// invisible, and its `termination_verified` was never written.
// `list_supervision_records` returns every attempt's record.
// ---------------------------------------------------------------------

/// A durable record of one supervised work item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisionRecord {
    pub work_id: String,
    pub lease_id: String,
    /// The principal the lease was claimed under.
    pub claimant: String,
    pub supervisor_pid: u32,
    pub worker_pid: u32,
    pub started_at_ms: u64,
    /// The claim credential's commitment (SHA-256 of the
    /// token), when the claim was credentialed — a host key was
    /// configured at claim time. Absent on records written
    /// before claim credentialing, and on uncredentialed
    /// (development, keyless) claims. The token itself is
    /// never stored.
    pub claim_commitment: Option<String>,
}

/// The supervision record's path for a work item (the cancel
/// directory is the host's per-ledger work directory family):
/// the record of the work item's LATEST claim.
pub fn supervision_path(dir: &Path, work_id: &str) -> PathBuf {
    dir.join(format!("{work_id}.supervisor.json"))
}

/// The archive path of one claim's supervision record, named by
/// (work, lease): where a superseded attempt's record is
/// preserved when a later claim takes the latest-record path
/// over. Lease ids are `lease_<hex>`, so the name is
/// filename-safe; readers parse record content, never names.
pub fn supervision_archive_path(dir: &Path, work_id: &str, lease_id: &str) -> PathBuf {
    dir.join(format!("{work_id}.{lease_id}.supervisor.json"))
}

/// Write a supervision record durably (same discipline as the
/// cancel tokens).
pub fn write_supervision_record(
    dir: &Path,
    rec: &SupervisionRecord,
) -> Result<PathBuf, String> {
    let mut body = serde_json::json!({
        "work_id": rec.work_id,
        "lease_id": rec.lease_id,
        "claimant": rec.claimant,
        "supervisor_pid": rec.supervisor_pid,
        "worker_pid": rec.worker_pid,
        "started_at_ms": rec.started_at_ms,
    });
    if let Some(c) = &rec.claim_commitment {
        body["claim_commitment"] = Value::String(c.clone());
    }
    let dst = supervision_path(dir, &rec.work_id);
    // Preserve the superseded attempt's record BEFORE the
    // overwrite (F1 residual R1): if the standing latest record
    // names a DIFFERENT lease, archive its exact bytes under
    // that claim's (work, lease) name, durably, first. The
    // standing record is the only durable witness of the dead
    // attempt's (lease, supervisor, worker) binding — the lease
    // store keeps only the current lease — and reconcile
    // resolves dead attempts from these records; losing it
    // loses the attempt's termination record with it. An
    // archive write failure fails the claim's record write
    // (fail-closed): proceeding would silently recreate R1.
    // An unparseable standing record is not archived — it
    // cannot ground a termination claim (see
    // `list_supervision_records`) — and the overwrite proceeds
    // as it always has.
    if let Ok(existing) = std::fs::read_to_string(&dst) {
        let old_lease = serde_json::from_str::<Value>(&existing).ok().and_then(|v| {
            v.get("lease_id")
                .and_then(|x| x.as_str())
                .map(|x| x.to_string())
        });
        if let Some(old_lease) = old_lease {
            if old_lease != rec.lease_id {
                let archive = supervision_archive_path(dir, &rec.work_id, &old_lease);
                if !archive.exists() {
                    write_durable(
                        dir,
                        &format!(".{}.{old_lease}.supervisor.tmp", rec.work_id),
                        &archive,
                        existing.as_bytes(),
                    )?;
                }
            }
        }
    }
    write_durable(
        dir,
        &format!(".{}.supervisor.tmp", rec.work_id),
        &dst,
        format!("{body}\n").as_bytes(),
    )?;
    Ok(dst)
}

/// Every readable supervision record in `dir` — the latest
/// record per work item AND every archived (superseded)
/// attempt's record, one entry per (work, lease), ordered by
/// (work, started_at_ms, lease) so consumers process attempts
/// oldest-first. (Unparseable files are skipped — reconcile
/// names what it cannot read separately is the dispatcher's
/// concern; a record that cannot be parsed cannot ground a
/// termination claim.) A claim can appear twice on disk — its
/// archive is written before the overwrite that supersedes it,
/// so a crash between the two writes leaves the archive and
/// the still-standing latest file naming the same claim; the
/// duplicate is collapsed, the latest file's copy winning.
pub fn list_supervision_records(dir: &Path) -> Vec<SupervisionRecord> {
    let mut parsed: Vec<(String, SupervisionRecord)> = Vec::new();
    let rd = match std::fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };
    let mut paths: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if !name.ends_with(".supervisor.json") {
            continue;
        }
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(_) => continue,
        };
        let v: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let f = |k: &str| v.get(k).and_then(|x| x.as_str()).map(|x| x.to_string());
        let n = |k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
        if let (Some(work_id), Some(lease_id), Some(claimant)) =
            (f("work_id"), f("lease_id"), f("claimant"))
        {
            parsed.push((
                name,
                SupervisionRecord {
                    work_id,
                    lease_id,
                    claimant,
                    supervisor_pid: n("supervisor_pid") as u32,
                    worker_pid: n("worker_pid") as u32,
                    started_at_ms: n("started_at_ms"),
                    claim_commitment: f("claim_commitment"),
                },
            ));
        }
    }
    let mut out: Vec<SupervisionRecord> = Vec::new();
    for (name, rec) in parsed {
        let is_latest_file = name == format!("{}.supervisor.json", rec.work_id);
        if let Some(slot) = out
            .iter_mut()
            .find(|r| r.work_id == rec.work_id && r.lease_id == rec.lease_id)
        {
            if is_latest_file {
                *slot = rec;
            }
            continue;
        }
        out.push(rec);
    }
    out.sort_by(|a, b| {
        a.work_id
            .cmp(&b.work_id)
            .then(a.started_at_ms.cmp(&b.started_at_ms))
            .then(a.lease_id.cmp(&b.lease_id))
    });
    out
}

/// Whether a process with `pid` currently exists (signal 0:
/// existence/permission probe, no signal delivered). EPERM means
/// the process exists but is not ours to signal — still alive.
/// Pid reuse is a known limit of any pid-based witness and is
/// named as such wherever this is used as evidence.
pub fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}
