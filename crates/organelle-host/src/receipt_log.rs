//! P2 — durable receipt log with crash recovery and external anchors.
//!
//! Pre-P2 the receipt chain was a `Vec<Receipt>` behind an `RwLock`:
//! process-integrity only, gone on restart (see AUDIT-APPLICATION.md R-2).
//! This module appends every emitted receipt to a length-prefixed,
//! fsync'd log file under an operator-approved write root, and rebuilds
//! the in-memory chain from that log on startup.
//!
//! Record format (all multi-byte integers little-endian):
//!   magic[4] = "ORL1" | body_len: u64 | body[body_len] (JSON `Receipt`)
//!
//! Crash semantics:
//! - `fsync` happens BEFORE the receipt id is returned to the caller, so
//!   a returned id is always durable against process crash (machine-crash
//!   safety is modulo the OS/storage stack honoring fsync — see
//!   docs/VERIFIER.md).
//! - A torn trailing record (crash mid-append) is detected on recovery
//!   and truncated: the log keeps its longest valid prefix. This is a
//!   crash artifact, repaired openly, never silently.
//! - A fully-written record that fails to parse or fails integrity
//!   (id mismatch, broken prev link, non-monotonic seq) is CORRUPTION,
//!   not a crash artifact: recovery fails closed and the host refuses to
//!   attach the log.
//!
//! No hand-rolled crypto: record integrity rides on the receipt's own
//! content-addressed id (sha256, computed in `Receipt::compute_id`).
//!
//! Group commit (opt-in, `ReceiptLog::append_batch` / `PendingBatch`):
//! records stream unsynced and ONE sync commits the group; a record is
//! acknowledged only when its covering sync completes, so the
//! durability of an acked record is identical to per-record `append`.
//! Submission is never acknowledgement: unacked submissions remain the
//! caller's to retain/retry until a `BatchAck` covers them.

use crate::Receipt;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Magic prefix of every log record. Versioned so a future format change
/// fails loudly instead of misparsing.
pub const LOG_MAGIC: &[u8; 4] = b"ORL1";
const LOG_FORMAT_VERSION: u8 = 1;

/// Sanity cap on one record: anything larger is corruption, not a receipt.
const MAX_RECORD_BYTES: u64 = 64 * 1024 * 1024;

/// What recovery found in the log file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryOutcome {
    /// Log file was empty (or newly created). In-memory receipts, if any,
    /// are adopted into the fresh log.
    Fresh,
    /// `count` receipts loaded; the chain verified clean.
    Loaded { count: usize },
    /// A torn trailing record (crash artifact) was truncated; `count`
    /// valid receipts loaded. `dropped_tail_bytes` is how much trailing
    /// garbage was cut.
    Repaired {
        count: usize,
        dropped_tail_bytes: u64,
    },
}

/// The receipts recovered from the log plus what recovery did.
#[derive(Debug)]
pub struct Recovery {
    pub receipts: Vec<Receipt>,
    pub outcome: RecoveryOutcome,
}

/// An out-of-band checkpoint over the receipt chain: the (seq, head id)
/// pair at export time. Publish/store it somewhere the host operator does
/// NOT control (append-only store, separate machine, printed page — the
/// anchor is only as trustworthy as its store's independence from the
/// host). `verify_against_anchor` checks the live chain still contains
/// this exact pair, which detects rewinds/rewrites of everything at or
/// before the anchor. It does NOT detect tail truncation after the
/// anchor, forks sharing the prefix, or anything about later receipts —
/// see docs/VERIFIER.md for the brutally honest bound.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReceiptAnchor {
    /// Format version of the anchor itself.
    pub format: u8,
    /// Head sequence number at export time.
    pub seq: u64,
    /// Content-addressed id of the head receipt at export time.
    pub head_id: String,
    /// Number of receipts in the chain at export time.
    pub count: usize,
    /// Export timestamp (UTC ISO-8601, operator clock — trusted, not proven).
    pub ts: String,
}

impl ReceiptAnchor {
    /// Read an anchor back from a JSON file written by `write_anchor`.
    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes =
            std::fs::read(path).map_err(|e| format!("anchor read {}: {e}", path.display()))?;
        serde_json::from_slice(&bytes).map_err(|e| format!("anchor parse {}: {e}", path.display()))
    }
}

/// The open, append-only receipt log. Appends are length-prefixed single
/// `write_all` calls followed by `sync_all`; recovery truncates torn tails.
pub struct ReceiptLog {
    file: File,
    /// Canonical absolute path of the log file (resolved under an approved
    /// write root by the caller).
    pub path: PathBuf,
}

impl ReceiptLog {
    /// Open (creating) the log at `path`, run recovery, and leave the file
    /// positioned at the end for appends.
    pub fn open(path: &Path) -> Result<(Self, Recovery), String> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(path)
            .map_err(|e| format!("receipt log open {}: {e}", path.display()))?;
        let recovery = scan_and_repair(&file, path)?;
        let mut log = ReceiptLog {
            file,
            path: path.to_path_buf(),
        };
        log.file
            .seek(SeekFrom::End(0))
            .map_err(|e| format!("receipt log seek {}: {e}", path.display()))?;
        let _ = LOG_FORMAT_VERSION; // referenced so the version constant stays load-bearing
        Ok((log, recovery))
    }

    /// Test hook: swap the log's file handle for a write-only handle to
    /// /dev/full, so the next append fails with ENOSPC. Lets tests prove
    /// the host fails closed (poisons itself) instead of serving receipts
    /// that are not durable. Not for production use.
    #[doc(hidden)]
    pub fn __test_break(&mut self) {
        if let Ok(broken) = OpenOptions::new().write(true).open("/dev/full") {
            self.file = broken;
        }
    }

    /// Append one receipt and fsync before returning. Callers must treat
    /// the receipt id as durable only after this returns `Ok`.
    pub fn append(&mut self, r: &Receipt) -> Result<(), String> {
        let body = self.serialize_capped(r, "append")?;
        self.write_frame(&body)?;
        self.file
            .sync_all()
            .map_err(|e| format!("receipt log fsync {}: {e}", self.path.display()))?;
        Ok(())
    }

    /// Group commit (opt-in): submit every record in `records` unsynced,
    /// then make the whole group durable with ONE `sync_all`. The
    /// returned [`BatchAck`] is issued only after that sync completes,
    /// so "acked ⇒ durable" is identical to [`ReceiptLog::append`]:
    /// every record the ack covers survives exactly the crashes the
    /// per-record path survives. Records are validated (serialization +
    /// the per-record MAX_RECORD_BYTES cap) and framed one at a time,
    /// streaming — the group is never buffered whole in memory.
    ///
    /// On `Err` the batch is NOT acked: frames before the failing
    /// record may already be written (unacked submissions — the caller
    /// still owns them and must reconcile against recovery, exactly
    /// like the unacked tail of a crashed batch; see [`PendingBatch`]).
    /// The failing record itself is never written: its validation and
    /// cap check run before its frame.
    // Group-commit API: load-bearing design, no in-crate caller yet
    // (host adoption assessed in ROUND-ORL1-GROUP-COMMIT.md). Kept
    // deliberately; silence dead_code like the effect-state API below.
    #[allow(dead_code)]
    pub fn append_batch(&mut self, records: &[Receipt]) -> Result<BatchAck, String> {
        let mut batch = self.begin_batch();
        for r in records {
            batch.submit(r)?;
        }
        batch.commit()
    }

    /// Begin a streaming group-commit batch over this log. See
    /// [`PendingBatch`] for the submission/acknowledgement contract.
    #[allow(dead_code)]
    pub fn begin_batch(&mut self) -> PendingBatch<'_> {
        PendingBatch {
            log: self,
            count: 0,
            head_id: None,
            failed: None,
        }
    }

    /// Serialize a receipt and enforce at append the same cap recovery
    /// enforces at open (`len > MAX_RECORD_BYTES` is corruption there):
    /// reject BEFORE writing anything, so an oversized receipt can
    /// never make the log unloadable at next open.
    fn serialize_capped(&self, r: &Receipt, ctx: &str) -> Result<Vec<u8>, String> {
        let body = serde_json::to_vec(r).map_err(|e| format!("receipt log serialize: {e}"))?;
        if body.len() as u64 > MAX_RECORD_BYTES {
            return Err(format!(
                "receipt log {ctx} {}: record body {} bytes exceeds MAX_RECORD_BYTES {}",
                self.path.display(),
                body.len(),
                MAX_RECORD_BYTES
            ));
        }
        Ok(body)
    }

    /// Write one framed record WITHOUT syncing. Durability is the
    /// caller's next step (`append` syncs immediately; a batch syncs
    /// once at commit).
    fn write_frame(&mut self, body: &[u8]) -> Result<(), String> {
        let mut buf = Vec::with_capacity(12 + body.len());
        buf.extend_from_slice(LOG_MAGIC);
        buf.extend_from_slice(&(body.len() as u64).to_le_bytes());
        buf.extend_from_slice(body);
        self.file
            .write_all(&buf)
            .map_err(|e| format!("receipt log write {}: {e}", self.path.display()))
    }
}

/// Acknowledgement that a batch of receipts is durable: issued by
/// [`PendingBatch::commit`] ONLY after the `sync_all` covering the
/// whole batch has completed. An acked record carries exactly the
/// durability guarantee of a receipt appended via
/// [`ReceiptLog::append`] — no more, no less. If you do not hold a
/// `BatchAck` covering a record, that record is NOT acknowledged,
/// however it was submitted.
// Group-commit API (see `append_batch`): no in-crate caller yet.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchAck {
    /// How many records the covering sync made durable.
    pub count: usize,
    /// Id of the last record in the batch — the chain head this ack
    /// covers. Every record in the batch, up to and including this
    /// one, is durable.
    pub head_id: String,
}

/// Marker that one record's frame was written into a pending batch's
/// UNSYNCED stream. This is **not** an acknowledgement: the record is
/// not durable, and if the process dies before the batch commits it
/// may or may not survive — the caller still owns it and must retain
/// it for retry/reconciliation until a [`BatchAck`] covers it.
// Group-commit API (see `append_batch`): no in-crate caller yet.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Submitted {
    /// 1-based position of the record within its batch.
    pub position: usize,
}

/// A pending group-commit batch (see [`ReceiptLog::begin_batch`]).
///
/// Submissions stream to the log file unsynced; ONE `sync_all` at
/// [`commit`](PendingBatch::commit) makes the whole group durable and
/// produces the [`BatchAck`]. Dropping a `PendingBatch` without
/// committing is the crash case: submitted frames may be present in
/// the file (recovery loads any complete frames it finds) but they
/// were never acked, so the caller must reconcile them against
/// recovery rather than assume either presence or absence.
///
/// Fail-closed: the first failed submission poisons the batch — later
/// submissions and the commit itself refuse. The failing record
/// itself is never framed: its validation and cap check run before
/// its frame is written.
// Group-commit API (see `append_batch`): no in-crate caller yet.
#[allow(dead_code)]
pub struct PendingBatch<'a> {
    log: &'a mut ReceiptLog,
    count: usize,
    head_id: Option<String>,
    failed: Option<String>,
}

#[allow(dead_code)]
impl PendingBatch<'_> {
    /// Write one record's frame into the batch, unsynced. The returned
    /// [`Submitted`] proves nothing but a successful write — see its
    /// docs. The record is acknowledged only when the batch's
    /// [`commit`](PendingBatch::commit) returns a [`BatchAck`]
    /// covering it.
    pub fn submit(&mut self, r: &Receipt) -> Result<Submitted, String> {
        if let Some(e) = &self.failed {
            return Err(format!("receipt log batch: already failed: {e}"));
        }
        let body = match self.log.serialize_capped(r, "batch submit") {
            Ok(b) => b,
            Err(e) => {
                self.failed = Some(e.clone());
                return Err(e);
            }
        };
        if let Err(e) = self.log.write_frame(&body) {
            self.failed = Some(e.clone());
            return Err(e);
        }
        self.count += 1;
        self.head_id = Some(r.id.clone());
        Ok(Submitted {
            position: self.count,
        })
    }

    /// How many records have been submitted (and not yet acked).
    pub fn submitted_count(&self) -> usize {
        self.count
    }

    /// Sync once, making every submitted record durable, and return
    /// the [`BatchAck`] covering them. This is the ONLY point at which
    /// batch records become acknowledged. An empty batch refuses (an
    /// ack covering nothing would be a vacuous truth), as does a
    /// poisoned batch; a failed sync returns `Err` and NO ack — the
    /// records remain the caller's to reconcile.
    pub fn commit(self) -> Result<BatchAck, String> {
        if let Some(e) = &self.failed {
            return Err(format!("receipt log batch: already failed: {e}"));
        }
        if self.count == 0 {
            return Err(
                "receipt log batch commit: empty batch — nothing to acknowledge".to_string(),
            );
        }
        self.log
            .file
            .sync_all()
            .map_err(|e| format!("receipt log fsync {}: {e}", self.log.path.display()))?;
        Ok(BatchAck {
            count: self.count,
            head_id: self.head_id.unwrap(),
        })
    }
}

/// Host-side view of the dispatch effect-state file (see
/// `fabric-dispatch::idem::DurableEffectLog` for the writer and the full
/// protocol docs).
///
/// WHY THIS EXISTS, AND WHY IT IS NOT A SECOND SOURCE OF TRUTH: the
/// receipt chain (ORL1, above) is the sole receipt truth, but a receipt
/// only exists AFTER an effect completes. The gap between "effect
/// attempted" and "receipt durable" is exactly where duplicate external
/// sends are born. This file is the sole EFFECT-STATE truth for a
/// deployment: one file, written by the dispatcher and readable here,
/// correlated to receipts by idempotency key. Both sides replay the
/// SAME file with the SAME record schema (`op`/`key`/`reserved_ms`/
/// `receipt.result_digest`/`provider_id`); extra fields (effect kind,
/// task id, attempt) are ignored on read. There are not two effect
/// stores — there is one file with two crate-side views of it.
///
/// States mirror the dispatch side: UNKNOWN (reserved, outcome unknown —
/// reconcile, never blindly re-execute) and PROVEN (confirmed with a
/// digest; a conflicting digest is refused).
// Effect-state log API: load-bearing design (dispatch-side mirror over the
// same file), no in-crate caller yet. Kept deliberately; silence dead_code.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostEffectState {
    Unknown {
        reserved_ms: u64,
    },
    Proven {
        result_digest: String,
        provider_id: Option<String>,
    },
}

/// One effect-state record as written to the file. Only the fields this
/// side needs are modeled; everything else is ignored on read.
// Part of the effect-state log API (see HostEffectState above).
#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct EffectFileRecord {
    op: String,
    key: String,
    #[serde(default)]
    reserved_ms: u64,
    #[serde(default)]
    receipt: Option<EffectFileReceipt>,
    #[serde(default)]
    provider_id: Option<String>,
}

// Part of the effect-state log API (see HostEffectState above).
#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct EffectFileReceipt {
    result_digest: String,
}

/// File-backed effect-state log: append-only JSONL, fsync'd before a
/// transition is reported done. Torn-final-line repair mirrors
/// [`ReceiptLog`]: a crash mid-append truncates, a complete-but-bad
/// record fails closed.
// Part of the effect-state log API (see HostEffectState above).
#[allow(dead_code)]
pub struct EffectStateLog {
    file: File,
    pub path: PathBuf,
    states: std::collections::HashMap<String, HostEffectState>,
}

// Part of the effect-state log API (see HostEffectState above).
#[allow(dead_code)]
impl EffectStateLog {
    pub fn open(path: &Path) -> Result<Self, String> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(path)
            .map_err(|e| format!("effect log open {}: {e}", path.display()))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|e| format!("effect log read {}: {e}", path.display()))?;
        let mut states = std::collections::HashMap::new();
        let mut offset = 0usize;
        let mut good_end = 0usize;
        for line in bytes.split_inclusive(|b| *b == b'\n') {
            let line_start = offset;
            offset += line.len();
            let text = match std::str::from_utf8(line) {
                Ok(t) => t.trim_end_matches(['\n', '\r']),
                Err(_) => {
                    // Same torn-tail rule as the JSON path below: only a
                    // partial FINAL line (no trailing newline) is a crash
                    // artifact. Invalid UTF-8 anywhere else — including a
                    // complete final line — is corruption: fail closed
                    // WITHOUT truncating, so valid records after the bad
                    // line are never silently discarded.
                    let torn_tail = offset >= bytes.len() && !line.ends_with(b"\n");
                    if torn_tail {
                        break;
                    }
                    return Err(format!(
                        "effect log {}: invalid UTF-8 at byte {line_start}: \
                         corruption — refusing to load",
                        path.display()
                    ));
                }
            };
            if text.is_empty() {
                good_end = offset;
                continue;
            }
            let rec: EffectFileRecord = match serde_json::from_str(text) {
                Ok(r) => r,
                Err(_) => {
                    let torn_tail = offset >= bytes.len() && !line.ends_with(b"\n");
                    if torn_tail {
                        break;
                    }
                    return Err(format!(
                        "effect log {}: unparseable record at byte {line_start}: \
                         corruption — refusing to load",
                        path.display()
                    ));
                }
            };
            match rec.op.as_str() {
                "reserve" => match states.get(&rec.key) {
                    Some(HostEffectState::Proven { .. }) => {
                        return Err(format!(
                            "effect log {}: reserve replay for already-proven key {}",
                            path.display(),
                            rec.key
                        ));
                    }
                    _ => {
                        states.entry(rec.key).or_insert(HostEffectState::Unknown {
                            reserved_ms: rec.reserved_ms,
                        });
                    }
                },
                "confirm" => {
                    let receipt = rec.receipt.ok_or_else(|| {
                        format!(
                            "effect log {}: confirm record without receipt for key {}",
                            path.display(),
                            rec.key
                        )
                    })?;
                    match states.get(&rec.key) {
                        None => {
                            return Err(format!(
                                "effect log {}: confirm replay for never-reserved key {}",
                                path.display(),
                                rec.key
                            ));
                        }
                        Some(HostEffectState::Proven { result_digest, .. })
                            if *result_digest != receipt.result_digest =>
                        {
                            return Err(format!(
                                "effect log {}: conflicting confirm for key {}",
                                path.display(),
                                rec.key
                            ));
                        }
                        Some(HostEffectState::Proven { .. }) => {}
                        Some(HostEffectState::Unknown { .. }) => {
                            states.insert(
                                rec.key.clone(),
                                HostEffectState::Proven {
                                    result_digest: receipt.result_digest,
                                    provider_id: rec.provider_id,
                                },
                            );
                        }
                    }
                }
                other => {
                    return Err(format!(
                        "effect log {}: unknown record op {other:?} at byte {line_start}",
                        path.display()
                    ));
                }
            }
            good_end = offset;
        }
        if good_end < bytes.len() {
            file.set_len(good_end as u64)
                .map_err(|e| format!("effect log truncate {}: {e}", path.display()))?;
            file.sync_all()
                .map_err(|e| format!("effect log fsync after truncate {}: {e}", path.display()))?;
        }
        file.seek(SeekFrom::End(0))
            .map_err(|e| format!("effect log seek {}: {e}", path.display()))?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
            states,
        })
    }

    fn append_record(&mut self, line: &str) -> Result<(), String> {
        self.file
            .write_all(line.as_bytes())
            .map_err(|e| format!("effect log write {}: {e}", self.path.display()))?;
        self.file
            .sync_all()
            .map_err(|e| format!("effect log fsync {}: {e}", self.path.display()))?;
        Ok(())
    }

    /// Reserve intent durably before an outbound effect. Re-reserving an
    /// UNKNOWN key is a no-op returning its existing state; reserving a
    /// PROVEN key returns the proven state (do not re-execute). If the
    /// fsync'd append fails, NO reservation is recorded in memory: the
    /// caller must not send, because a crash would leave no UNKNOWN
    /// marker to reconcile against.
    pub fn reserve(&mut self, key: &str, reserved_ms: u64) -> Result<HostEffectState, String> {
        match self.states.get(key) {
            Some(s) => Ok(s.clone()),
            None => {
                let line = serde_json::json!({
                    "op": "reserve", "key": key, "reserved_ms": reserved_ms,
                })
                .to_string()
                    + "\n";
                self.append_record(&line)?;
                let s = HostEffectState::Unknown { reserved_ms };
                self.states.insert(key.to_string(), s.clone());
                Ok(s)
            }
        }
    }

    /// Confirm (reconcile) an UNKNOWN effect with the provider's digest.
    /// Refuses unreserved keys and conflicting digests. Same digest over
    /// a PROVEN key is an idempotent no-op.
    pub fn confirm(
        &mut self,
        key: &str,
        result_digest: &str,
        provider_id: Option<&str>,
    ) -> Result<HostEffectState, String> {
        match self.states.get(key) {
            None => Err(format!(
                "cannot confirm effect {key} that was never reserved"
            )),
            Some(HostEffectState::Proven {
                result_digest: prev,
                ..
            }) if prev != result_digest => Err(format!(
                "conflicting confirm for key {key}: first digest wins"
            )),
            Some(HostEffectState::Proven { .. }) => Ok(self.states.get(key).unwrap().clone()),
            Some(HostEffectState::Unknown { .. }) => {
                let line = serde_json::json!({
                    "op": "confirm", "key": key,
                    "receipt": { "result_digest": result_digest },
                    "provider_id": provider_id,
                })
                .to_string()
                    + "\n";
                self.append_record(&line)?;
                let s = HostEffectState::Proven {
                    result_digest: result_digest.to_string(),
                    provider_id: provider_id.map(|p| p.to_string()),
                };
                self.states.insert(key.to_string(), s.clone());
                Ok(s)
            }
        }
    }

    pub fn state(&self, key: &str) -> Option<&HostEffectState> {
        self.states.get(key)
    }
}

/// Scan the log, validate every record, truncate a torn tail. Returns the
/// recovered receipts in file order. Any fully-written record that fails
/// to parse or fails integrity checks is an `Err` (fail-closed): it is
/// corruption, not a crash artifact.
fn scan_and_repair(file: &File, path: &Path) -> Result<Recovery, String> {
    let mut f = file;
    let mut receipts: Vec<Receipt> = Vec::new();
    let mut pos: u64 = 0;
    let mut expected_prev = "GENESIS".to_string();
    let mut expected_seq_min: u64 = 0; // seq must be strictly increasing

    loop {
        let record_start = pos;
        // -- magic --
        let mut magic = [0u8; 4];
        match read_exact_tracked(&mut f, &mut magic, &mut pos) {
            Ok(()) => {}
            Err(Tracked::Eof { partial }) => {
                if partial > 0 {
                    // Torn magic: crash mid-append. Truncate to the last
                    // good record boundary.
                    let before = file_len(file, path)?;
                    truncate_to(file, path, record_start)?;
                    let dropped = before - record_start;
                    return Ok(Recovery {
                        outcome: RecoveryOutcome::Repaired {
                            count: receipts.len(),
                            dropped_tail_bytes: dropped,
                        },
                        receipts,
                    });
                }
                break; // clean EOF on a record boundary
            }
            Err(Tracked::Io(e)) => return Err(format!("receipt log read {}: {e}", path.display())),
        }
        if &magic != LOG_MAGIC {
            return Err(format!(
                "receipt log {}: bad record magic at offset {record_start} \
                 (expected ORL1): corruption — refusing to load",
                path.display()
            ));
        }
        // -- length --
        let mut lenb = [0u8; 8];
        match read_exact_tracked(&mut f, &mut lenb, &mut pos) {
            Ok(()) => {}
            Err(Tracked::Eof { .. }) => {
                let before = file_len(file, path)?;
                truncate_to(file, path, record_start)?;
                let dropped = before - record_start;
                return Ok(Recovery {
                    outcome: RecoveryOutcome::Repaired {
                        count: receipts.len(),
                        dropped_tail_bytes: dropped,
                    },
                    receipts,
                });
            }
            Err(Tracked::Io(e)) => return Err(format!("receipt log read {}: {e}", path.display())),
        }
        let len = u64::from_le_bytes(lenb);
        if len == 0 || len > MAX_RECORD_BYTES {
            return Err(format!(
                "receipt log {}: impossible record length {len} at offset {record_start}: \
                 corruption — refusing to load",
                path.display()
            ));
        }
        // -- body --
        let mut body = vec![0u8; len as usize];
        match read_exact_tracked(&mut f, &mut body, &mut pos) {
            Ok(()) => {}
            Err(Tracked::Eof { .. }) => {
                // Torn body: the classic crash-mid-append. Truncate.
                let before = file_len(file, path)?;
                truncate_to(file, path, record_start)?;
                let dropped = before - record_start;
                return Ok(Recovery {
                    outcome: RecoveryOutcome::Repaired {
                        count: receipts.len(),
                        dropped_tail_bytes: dropped,
                    },
                    receipts,
                });
            }
            Err(Tracked::Io(e)) => return Err(format!("receipt log read {}: {e}", path.display())),
        }
        // A complete record that does not parse is corruption, not a crash
        // artifact: fail closed.
        let r: Receipt = serde_json::from_slice(&body).map_err(|e| {
            format!(
                "receipt log {}: complete record at offset {record_start} does not parse \
                 ({e}): corruption — refusing to load",
                path.display()
            )
        })?;
        if r.compute_id() != r.id {
            return Err(format!(
                "receipt log {}: record at offset {record_start} (seq {}) fails id \
                 recomputation: corruption — refusing to load",
                path.display(),
                r.seq
            ));
        }
        if r.prev != expected_prev {
            return Err(format!(
                "receipt log {}: chain break at offset {record_start} (seq {}): \
                 corruption — refusing to load",
                path.display(),
                r.seq
            ));
        }
        if r.seq <= expected_seq_min {
            return Err(format!(
                "receipt log {}: non-monotonic seq {} at offset {record_start}: \
                 corruption — refusing to load",
                path.display(),
                r.seq
            ));
        }
        expected_prev = r.id.clone();
        expected_seq_min = r.seq;
        receipts.push(r);
    }

    let outcome = if receipts.is_empty() {
        RecoveryOutcome::Fresh
    } else {
        RecoveryOutcome::Loaded {
            count: receipts.len(),
        }
    };
    Ok(Recovery { receipts, outcome })
}

enum Tracked {
    /// Hit EOF; `partial` bytes were read before it.
    Eof {
        partial: usize,
    },
    Io(std::io::Error),
}

/// `read_exact`, but distinguishes "clean EOF before any byte" (Ok with
/// partial=0 is impossible — read_exact either fills or errors) from I/O
/// errors, and tracks the file position.
fn read_exact_tracked(f: &mut &File, buf: &mut [u8], pos: &mut u64) -> Result<(), Tracked> {
    let mut read = 0;
    while read < buf.len() {
        match f.read(&mut buf[read..]) {
            Ok(0) => return Err(Tracked::Eof { partial: read }),
            Ok(n) => {
                read += n;
                *pos += n as u64;
            }
            Err(e) => return Err(Tracked::Io(e)),
        }
    }
    Ok(())
}

fn truncate_to(file: &File, path: &Path, len: u64) -> Result<(), String> {
    file.set_len(len)
        .map_err(|e| format!("receipt log truncate {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("receipt log fsync after truncate {}: {e}", path.display()))?;
    Ok(())
}

fn file_len(file: &File, path: &Path) -> Result<u64, String> {
    file.metadata()
        .map(|m| m.len())
        .map_err(|e| format!("receipt log stat {}: {e}", path.display()))
}

#[cfg(test)]
mod effect_state_tests {
    use super::*;

    fn tmp_path(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("lucidota-host-effects-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        dir.join(format!("{tag}.jsonl"))
    }

    #[test]
    fn crash_recovery_reconciles_instead_of_repeating() {
        let path = tmp_path("crash");
        let _ = std::fs::remove_file(&path);
        {
            let mut log = EffectStateLog::open(&path).unwrap();
            // Reserve durably before the (simulated) send; then crash:
            // drop without confirm.
            assert_eq!(
                log.reserve("ext:send-123", 1000).unwrap(),
                HostEffectState::Unknown { reserved_ms: 1000 }
            );
        }
        let mut log = EffectStateLog::open(&path).unwrap();
        // After restart: UNKNOWN, not absent (absent would invite a
        // blind re-send) and not proven.
        assert_eq!(
            log.state("ext:send-123"),
            Some(&HostEffectState::Unknown { reserved_ms: 1000 })
        );
        // Reconcile with the provider's digest instead of re-sending.
        let proven = log
            .confirm(
                "ext:send-123",
                "sha256:provider-receipt",
                Some("provider:msg-123"),
            )
            .unwrap();
        assert_eq!(
            proven,
            HostEffectState::Proven {
                result_digest: "sha256:provider-receipt".to_string(),
                provider_id: Some("provider:msg-123".to_string()),
            }
        );
        // Blind retry with a different digest is refused.
        assert!(log
            .confirm("ext:send-123", "sha256:second-send", None)
            .is_err());
        // Confirming a never-reserved key is refused.
        assert!(log.confirm("never-reserved", "sha256:x", None).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reads_dispatch_schema_records() {
        // The dispatch writer's records carry extra fields (effect kind,
        // task id, attempt, full receipt object); the host reader must
        // replay them from the SAME file without choking on extras.
        let path = tmp_path("dispatch-schema");
        let _ = std::fs::remove_file(&path);
        std::fs::write(
            &path,
            "{\"op\":\"reserve\",\"key\":\"ext:1\",\"effect\":\"EXTERNAL_POST\",\"task_id\":\"T001\",\"attempt\":1,\"reserved_ms\":42}\n\
             {\"op\":\"confirm\",\"key\":\"ext:1\",\"receipt\":{\"key\":\"ext:1\",\"effect\":\"EXTERNAL_POST\",\"task_id\":\"T001\",\"attempt\":1,\"performed_ms\":43,\"result_digest\":\"sha256:abc\"},\"provider_id\":\"provider:1\"}\n",
        )
        .unwrap();
        let log = EffectStateLog::open(&path).unwrap();
        assert_eq!(
            log.state("ext:1"),
            Some(&HostEffectState::Proven {
                result_digest: "sha256:abc".to_string(),
                provider_id: Some("provider:1".to_string()),
            })
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn torn_tail_truncated_on_reopen() {
        let path = tmp_path("torn");
        let _ = std::fs::remove_file(&path);
        {
            let mut log = EffectStateLog::open(&path).unwrap();
            log.reserve("torn:1", 7).unwrap();
        }
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            f.write_all(b"{\"op\":\"reserve\",\"key\":\"tor").unwrap();
            f.sync_all().unwrap();
        }
        let log = EffectStateLog::open(&path).unwrap();
        assert_eq!(
            log.state("torn:1"),
            Some(&HostEffectState::Unknown { reserved_ms: 7 })
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn mid_file_invalid_utf8_refuses_recovery_without_modifying_file() {
        // Regression (ORL1-2 fix c): a non-UTF-8 line MID-file used to
        // truncate the file at that point, silently discarding every
        // valid record after it. Now: open must fail closed and the
        // file must be byte-identical afterwards.
        let path = tmp_path("mid-utf8");
        let _ = std::fs::remove_file(&path);
        let mut content = Vec::new();
        content
            .extend_from_slice(b"{\"op\":\"reserve\",\"key\":\"mid:before\",\"reserved_ms\":1}\n");
        content.extend_from_slice(b"\xff\xfe not utf-8\n");
        content
            .extend_from_slice(b"{\"op\":\"reserve\",\"key\":\"mid:after\",\"reserved_ms\":2}\n");
        std::fs::write(&path, &content).unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(EffectStateLog::open(&path).is_err());
        let after = std::fs::read(&path).unwrap();
        assert_eq!(
            before, after,
            "failed open must not modify the file (no silent truncation)"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn torn_tail_invalid_utf8_still_recovers_valid_prefix() {
        // The legitimate crash artifact: a partial final line that is
        // not valid UTF-8 (and has no trailing newline) is a torn tail —
        // the valid prefix still recovers and the tail is truncated,
        // exactly like the torn-JSON path.
        let path = tmp_path("torn-utf8");
        let _ = std::fs::remove_file(&path);
        let valid = b"{\"op\":\"reserve\",\"key\":\"tornutf8:1\",\"reserved_ms\":9}\n".to_vec();
        {
            let mut content = valid.clone();
            content.extend_from_slice(b"\xff\xfe partial write, no newline");
            std::fs::write(&path, &content).unwrap();
        }
        let log = EffectStateLog::open(&path).unwrap();
        assert_eq!(
            log.state("tornutf8:1"),
            Some(&HostEffectState::Unknown { reserved_ms: 9 })
        );
        assert_eq!(std::fs::read(&path).unwrap(), valid);
        let _ = std::fs::remove_file(&path);
    }
}

#[cfg(test)]
mod receipt_log_tests {
    use super::*;

    fn tmp_path(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("lucidota-host-receipts-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        dir.join(format!("{tag}.orl1"))
    }

    /// A chain-valid receipt whose serialized body is exactly `target`
    /// bytes (the `note` field absorbs the size; 'x' needs no JSON
    /// escaping, so body length is linear in note length).
    fn receipt_with_body_len(seq: u64, prev: &str, target: usize) -> Receipt {
        let mut r = Receipt {
            id: "0".repeat(64),
            ts: "2026-11-29T00:00:00Z".to_string(),
            seq,
            kind: crate::ReceiptKind::Invocation,
            codon: "test".to_string(),
            op: "append".to_string(),
            manifest_version: "1.0.0".to_string(),
            caller: "test".to_string(),
            granted_capabilities: Vec::new(),
            transport: None,
            input_hash: "sha256:input".to_string(),
            output_hash: "sha256:output".to_string(),
            verdict: crate::CallVerdict::Ok,
            valence: organelle_manifest::Valence::Proven,
            typed_outcome: None,
            prev: prev.to_string(),
            note: Some(String::new()),
        };
        let base = serde_json::to_vec(&r).unwrap().len();
        assert!(target >= base, "target {target} below base body {base}");
        r.note = Some("x".repeat(target - base));
        r.id = r.compute_id();
        assert_eq!(serde_json::to_vec(&r).unwrap().len(), target);
        r
    }

    /// `n` chain-valid receipts of exactly `body_len` bytes each,
    /// starting at (`seq0`, `prev0`).
    fn chain(seq0: u64, prev0: &str, n: usize, body_len: usize) -> Vec<Receipt> {
        let mut out = Vec::with_capacity(n);
        let mut prev = prev0.to_string();
        for i in 0..n {
            let r = receipt_with_body_len(seq0 + i as u64, &prev, body_len);
            prev = r.id.clone();
            out.push(r);
        }
        out
    }

    #[test]
    fn oversized_append_rejected_before_writing() {
        // Regression (ORL1-2 fix b): append used to write records that
        // recovery would refuse (`len > MAX_RECORD_BYTES`), making the
        // log unloadable at next open. Now the oversized append must
        // error BEFORE writing — file length and hash unchanged.
        let path = tmp_path("oversized");
        let _ = std::fs::remove_file(&path);
        let (mut log, _) = ReceiptLog::open(&path).unwrap();
        let first = receipt_with_body_len(1, "GENESIS", 512);
        let first_id = first.id.clone();
        log.append(&first).unwrap();
        let before = std::fs::read(&path).unwrap();
        let before_hash = organelle_manifest::sha256_hex(&before);

        let big = receipt_with_body_len(2, &first_id, MAX_RECORD_BYTES as usize + 1);
        let err = log.append(&big).unwrap_err();
        assert!(
            err.contains("MAX_RECORD_BYTES"),
            "error must name the cap, got: {err}"
        );

        let after = std::fs::read(&path).unwrap();
        assert_eq!(after.len(), before.len(), "file length must not change");
        assert_eq!(
            organelle_manifest::sha256_hex(&after),
            before_hash,
            "file hash must not change"
        );
        assert_eq!(before, after);
        drop(log);
        // And the log still loads cleanly with just the first receipt.
        let (_, recovery) = ReceiptLog::open(&path).unwrap();
        assert_eq!(recovery.outcome, RecoveryOutcome::Loaded { count: 1 });
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn append_at_exact_cap_boundary_accepted_and_reloads() {
        // Boundary parity with recovery: scan_and_repair rejects only
        // `len > MAX_RECORD_BYTES`, so a body of exactly MAX_RECORD_BYTES
        // must append successfully AND reload cleanly.
        let path = tmp_path("cap-boundary");
        let _ = std::fs::remove_file(&path);
        let (mut log, _) = ReceiptLog::open(&path).unwrap();
        let r = receipt_with_body_len(1, "GENESIS", MAX_RECORD_BYTES as usize);
        log.append(&r).unwrap();
        drop(log);
        let (_, recovery) = ReceiptLog::open(&path).unwrap();
        assert_eq!(recovery.outcome, RecoveryOutcome::Loaded { count: 1 });
        assert_eq!(recovery.receipts[0].id, r.id);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn batch_group_sizes_commit_and_reload() {
        // Group commit at the Round-3 group sizes: one ack covers the
        // whole group, and recovery reloads exactly the submitted
        // chain, in order.
        for g in [1usize, 16, 64, 256] {
            let path = tmp_path(&format!("batch-g{g}"));
            let _ = std::fs::remove_file(&path);
            let (mut log, _) = ReceiptLog::open(&path).unwrap();
            let recs = chain(1, "GENESIS", g, 512);
            let ack = log.append_batch(&recs).unwrap();
            assert_eq!(ack.count, g);
            assert_eq!(ack.head_id, recs[g - 1].id);
            drop(log);
            let (_, recovery) = ReceiptLog::open(&path).unwrap();
            assert_eq!(recovery.outcome, RecoveryOutcome::Loaded { count: g });
            let ids: Vec<&str> = recovery.receipts.iter().map(|r| r.id.as_str()).collect();
            let want: Vec<&str> = recs.iter().map(|r| r.id.as_str()).collect();
            assert_eq!(ids, want);
            let _ = std::fs::remove_file(&path);
        }
    }

    #[test]
    fn batch_streaming_submit_is_not_ack_until_commit() {
        // Deferred-ack honesty: submit returns a Submitted marker (a
        // position in an unsynced stream), never an ack; the BatchAck
        // exists only after commit's covering sync.
        let path = tmp_path("batch-stream");
        let _ = std::fs::remove_file(&path);
        let (mut log, _) = ReceiptLog::open(&path).unwrap();
        let recs = chain(1, "GENESIS", 16, 512);
        let ack = {
            let mut batch = log.begin_batch();
            for (i, r) in recs.iter().enumerate() {
                let s = batch.submit(r).unwrap();
                assert_eq!(s.position, i + 1);
                assert_eq!(batch.submitted_count(), i + 1);
            }
            batch.commit().unwrap()
        };
        assert_eq!(ack.count, 16);
        assert_eq!(ack.head_id, recs[15].id);
        drop(log);
        let (_, recovery) = ReceiptLog::open(&path).unwrap();
        assert_eq!(recovery.outcome, RecoveryOutcome::Loaded { count: 16 });
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn batch_crash_window_acked_prefix_intact_unacked_never_acked() {
        // API-level crash discipline, the post-write/pre-ack window:
        // commit batch 1 (acked), then submit batch 2 and drop the
        // batch AND the log without committing. After reopen: every
        // acked record must be present, in order (acked ⊆ durable —
        // no acked record is lost), and batch 2's records were never
        // acked (no BatchAck covers them); if recovery finds their
        // complete frames, they may only appear strictly after the
        // acked prefix, in submission order — present-but-unacked is
        // the caller's to reconcile, never a silent ack.
        let path = tmp_path("batch-crash-window");
        let _ = std::fs::remove_file(&path);
        let mut acked_ids: Vec<String> = Vec::new();
        let unacked_ids: Vec<String>;
        {
            let (mut log, _) = ReceiptLog::open(&path).unwrap();
            let b1 = chain(1, "GENESIS", 16, 512);
            let ack1 = log.append_batch(&b1).unwrap();
            assert_eq!(ack1.count, 16);
            assert_eq!(ack1.head_id, b1[15].id);
            acked_ids.extend(b1.iter().map(|r| r.id.clone()));
            let b2 = chain(17, &b1[15].id, 16, 512);
            unacked_ids = b2.iter().map(|r| r.id.clone()).collect();
            let mut batch = log.begin_batch();
            for r in &b2 {
                batch.submit(r).unwrap();
            }
            // CRASH: batch dropped uncommitted, log dropped with it.
            drop(batch);
            drop(log);
        }
        let (_, recovery) = ReceiptLog::open(&path).unwrap();
        let found: Vec<String> = recovery.receipts.iter().map(|r| r.id.clone()).collect();
        assert!(
            found.len() >= acked_ids.len(),
            "acked records lost: {} recovered < {} acked",
            found.len(),
            acked_ids.len()
        );
        assert_eq!(
            &found[..acked_ids.len()],
            &acked_ids[..],
            "the acked prefix must survive intact and in order"
        );
        let tail = &found[acked_ids.len()..];
        assert!(
            tail.len() <= unacked_ids.len() && tail == &unacked_ids[..tail.len()],
            "anything past the acked prefix may only be batch 2's unacked submissions, in order"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn batch_oversized_member_rejected_and_never_written() {
        // The per-record cap applies inside batches: the oversized
        // member errors (naming the cap) and is itself never framed,
        // so it cannot make the log unloadable; the batch issues no
        // ack. The good record submitted before it is present on
        // recovery but was never acked; the one after it was never
        // submitted.
        let path = tmp_path("batch-oversized");
        let _ = std::fs::remove_file(&path);
        let (mut log, _) = ReceiptLog::open(&path).unwrap();
        let good = chain(1, "GENESIS", 2, 512);
        let big = receipt_with_body_len(3, &good[1].id, MAX_RECORD_BYTES as usize + 1);
        let big_id = big.id.clone();
        let err = log
            .append_batch(&[good[0].clone(), big, good[1].clone()])
            .unwrap_err();
        assert!(
            err.contains("MAX_RECORD_BYTES"),
            "error must name the cap, got: {err}"
        );
        drop(log);
        let (_, recovery) = ReceiptLog::open(&path).unwrap();
        assert_eq!(recovery.receipts.len(), 1);
        assert_eq!(recovery.receipts[0].id, good[0].id);
        assert!(recovery.receipts.iter().all(|r| r.id != big_id));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn batch_failed_submit_poisons_batch() {
        // Fail-closed: after a failed submission, later submissions
        // and the commit itself refuse — no ack can be squeezed out
        // of a poisoned batch.
        let path = tmp_path("batch-poison");
        let _ = std::fs::remove_file(&path);
        let (mut log, _) = ReceiptLog::open(&path).unwrap();
        let good = chain(1, "GENESIS", 2, 512);
        let big = receipt_with_body_len(3, &good[1].id, MAX_RECORD_BYTES as usize + 1);
        let mut batch = log.begin_batch();
        batch.submit(&good[0]).unwrap();
        let err = batch.submit(&big).unwrap_err();
        assert!(err.contains("MAX_RECORD_BYTES"), "got: {err}");
        assert!(batch.submit(&good[1]).is_err());
        assert!(batch.commit().is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn batch_at_cap_member_accepted_and_reloads() {
        // Boundary parity inside a batch: a member of exactly
        // MAX_RECORD_BYTES is admissible (recovery rejects only
        // `len > MAX_RECORD_BYTES`) and the group reloads clean.
        let path = tmp_path("batch-at-cap");
        let _ = std::fs::remove_file(&path);
        let (mut log, _) = ReceiptLog::open(&path).unwrap();
        let first = receipt_with_body_len(1, "GENESIS", 512);
        let big = receipt_with_body_len(2, &first.id, MAX_RECORD_BYTES as usize);
        let third = receipt_with_body_len(3, &big.id, 512);
        let want = [first.id.clone(), big.id.clone(), third.id.clone()];
        let ack = log.append_batch(&[first, big, third]).unwrap();
        assert_eq!(ack.count, 3);
        assert_eq!(ack.head_id, want[2]);
        drop(log);
        let (_, recovery) = ReceiptLog::open(&path).unwrap();
        assert_eq!(recovery.outcome, RecoveryOutcome::Loaded { count: 3 });
        let ids: Vec<&str> = recovery.receipts.iter().map(|r| r.id.as_str()).collect();
        let want_refs: Vec<&str> = want.iter().map(|s| s.as_str()).collect();
        assert_eq!(ids, want_refs);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn batch_empty_commit_refused() {
        // An ack covering nothing would be a vacuous truth: empty
        // batches refuse, and the log is unharmed afterwards.
        let path = tmp_path("batch-empty");
        let _ = std::fs::remove_file(&path);
        let (mut log, _) = ReceiptLog::open(&path).unwrap();
        assert!(log.append_batch(&[]).is_err());
        let batch = log.begin_batch();
        assert!(batch.commit().is_err());
        let r = receipt_with_body_len(1, "GENESIS", 512);
        log.append(&r).unwrap();
        drop(log);
        let (_, recovery) = ReceiptLog::open(&path).unwrap();
        assert_eq!(recovery.outcome, RecoveryOutcome::Loaded { count: 1 });
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn batch_write_failure_produces_no_ack() {
        // With the log's handle broken (ENOSPC), submissions fail and
        // no BatchAck can be produced on any path; nothing reaches the
        // real file.
        let path = tmp_path("batch-broken");
        let _ = std::fs::remove_file(&path);
        let (mut log, _) = ReceiptLog::open(&path).unwrap();
        log.__test_break();
        let recs = chain(1, "GENESIS", 4, 512);
        assert!(log.append_batch(&recs).is_err());
        let mut batch = log.begin_batch();
        assert!(batch.submit(&recs[0]).is_err());
        assert!(batch.commit().is_err());
        drop(log);
        let (_, recovery) = ReceiptLog::open(&path).unwrap();
        assert_eq!(recovery.outcome, RecoveryOutcome::Fresh);
        let _ = std::fs::remove_file(&path);
    }
}
