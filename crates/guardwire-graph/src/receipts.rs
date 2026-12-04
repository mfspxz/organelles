//! Receipt flow — one canonical chain (WIRING-DESIGN §3, wave 2 task 2.6;
//! register L05/L06).
//!
//! Three chains exist in the composed organism and exactly one of them is
//! the ledger: **Proof Ledger**. The kernel `DecisionLog` is in-run step
//! ordering law; the graphapp journal is determinism evidence. This module
//! is the composition's receipt sink into the ledger:
//!
//! * Every guarded run appends its receipts — run admission, packet mint,
//!   pipeline outcome, audit verdict — to **one** PL chain at a
//!   host-configured path. Per-run genesis is dead: run *N*'s first
//!   receipt links run *N−1*'s head through PL's own prev-hash continuity
//!   (L05), and no run ever overwrites another run's history (L06).
//! * At run end the graphapp journal's terminal [`JournalAnchor`] is
//!   committed as a PL receipt. The journal's unkeyed chain cannot detect
//!   a recomputed rewrite or a tail truncation; the PL-committed anchor
//!   can, because the ledger — not the journal's holder — holds it.
//! * `receipts.json` is demoted to a regenerable export view, rendered
//!   from the PL chain by [`ReceiptSink::export_receipts`]. Nothing in
//!   the audit path reads it; corrupting or deleting it loses nothing.
//!
//! PL access discipline: PL's ledger API is keyed by the `PL_LEDGER`
//! environment variable (the pattern PL's own organelle surface uses).
//! Every PL call here runs under a process-wide mutex with `PL_LEDGER`
//! pointed at this sink's path, restored afterwards. All appends go
//! through `pl::ledger::append` — PL's flock + fsync-before-success path.
//! There is no second writer.

use graphapp::journal::{verify_against_anchor, AnchorError, JournalAnchor, JournalRecord};
use pl::ledger::LedgerError;
use ref_guards::{packet::ControlPacket, records};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Record kind for the run-admission persist point.
pub const KIND_RUN_ADMISSION: &str = "run_admission";
/// Record kind for the packet-mint persist point.
pub const KIND_PACKET_MINT: &str = "packet_mint";
/// Record kind for the pipeline-outcome persist point.
pub const KIND_PIPELINE_OUTCOME: &str = "pipeline_outcome";
/// Record kind for the audit-verdict persist point.
pub const KIND_AUDIT_VERDICT: &str = "audit_verdict";
/// Record kind for the run-end journal anchor commitment.
pub const KIND_JOURNAL_ANCHOR: &str = "journal_anchor";
/// Record kind for the publication intent (Sun Eater Priority 3):
/// the durable declaration, written BEFORE a governed effect, that
/// this run is about to publish the effect bound to a named packet.
pub const KIND_PUBLICATION_INTENT: &str = "publication_intent";
/// Record kind for a cancellation request (Sun Eater Priority 10):
/// the governed, receipted ask that running work stop. The durable
/// cancel token in the host's cancel directory is what the worker
/// and its supervisor poll; this record is what makes the request
/// part of the chain's history rather than a bare file.
pub const KIND_CANCELLATION_REQUEST: &str = "cancellation_request";
/// Record kind for a verified termination (Sun Eater Priority 10):
/// appended by the work supervisor only AFTER the worker process
/// has been reaped (death confirmed by the kernel) and its lease
/// fenced, naming the cause, the death, and whether the work's
/// effect was ever published. A termination that was not verified
/// is never recorded — absence of this record means UNKNOWN.
pub const KIND_TERMINATION_VERIFIED: &str = "termination_verified";

/// The `actor` PL stamps on composition receipts (PL defaults it when
/// absent; the composition states it explicitly instead).
pub const RECEIPT_ACTOR: &str = "guardwire-graph";

/// §56 admission table for composition receipts: kind → (required, allowed)
/// over the composition-authored fields. PL inserts its own fields
/// (`schema`, `prev_hash`, `hash`, `observed_at`, `recorded_at`) at append
/// time; admission here governs what the *composition* may author, before
/// anything is stored — a smuggled field (a self-asserted `verified`, a
/// second `hash`) is refused, never carried into the canonical chain.
fn admission_table(kind: &str) -> Option<(&'static [&'static str], &'static [&'static str])> {
    Some(match kind {
        KIND_RUN_ADMISSION => (
            &["kind", "run_id", "principal", "actor", "record"],
            &["kind", "run_id", "principal", "actor", "record"],
        ),
        KIND_PACKET_MINT => (
            &[
                "kind",
                "run_id",
                "principal",
                "actor",
                "packet_hash",
                "op_digest",
                "effect",
                "authorized_by",
                "authorized_by_id",
                // H-06: the five receipt fields, required on every mint
                // written since the harvest landed — they are authored
                // by `record_packet_mint` from the packet itself and
                // the host clock, and PL's canonical hash binds them
                // like every other field of the record.
                "arguments_hash",
                "approver_did",
                "policy_version",
                "issued_at",
                "completed_at",
            ],
            &[
                "kind",
                "run_id",
                "principal",
                "actor",
                "packet_hash",
                "op_digest",
                "effect",
                "authorized_by",
                "authorized_by_id",
                "lane",
                "action",
                // Task 3.6: the clause set the packet was minted under.
                // Allowed, not required — pre-3.6 mint records stay
                // admissible; every mint since carries it.
                "clause_set",
                "arguments_hash",
                "approver_did",
                "policy_version",
                "issued_at",
                "completed_at",
            ],
        ),
        KIND_PIPELINE_OUTCOME => (
            &["kind", "run_id", "principal", "actor", "outcome"],
            &["kind", "run_id", "principal", "actor", "outcome", "detail"],
        ),
        KIND_AUDIT_VERDICT => (
            &[
                "kind",
                "run_id",
                "principal",
                "actor",
                "verdict",
                "verified_records",
                "ledger_count",
            ],
            &[
                "kind",
                "run_id",
                "principal",
                "actor",
                "verdict",
                "verified_records",
                "ledger_head",
                "ledger_count",
            ],
        ),
        KIND_JOURNAL_ANCHOR => (
            &[
                "kind",
                "run_id",
                "principal",
                "actor",
                "anchor_records",
                "anchor_head_digest",
                "anchor_head_state_digest",
            ],
            &[
                "kind",
                "run_id",
                "principal",
                "actor",
                "anchor_records",
                "anchor_head_digest",
                "anchor_head_state_digest",
            ],
        ),
        KIND_PUBLICATION_INTENT => (
            &[
                "kind",
                "run_id",
                "principal",
                "actor",
                "seam",
                "packet_hash",
                "op_digest",
            ],
            &[
                "kind",
                "run_id",
                "principal",
                "actor",
                "seam",
                "packet_hash",
                "op_digest",
                // The effect-log idempotency key, where the seam has
                // one (injection always; merge when its run is leased
                // and engages the destination effect log — publication
                // cluster P0 #1/#2).
                "effect_key",
                // Publication cluster P0 #1: the caller-issued
                // operation identity. `operation_id` is the raw
                // caller-issued id (absent = the operation defaults to
                // content-addressed identity); `op_identity` is the
                // derived identity digest binding principal +
                // operation_id + seam + intent digest. Allowed, not
                // required — pre-cluster intents stay admissible.
                "op_identity",
                "operation_id",
                // The Governor decision the materialization rests on
                // (merge seam, when a decision exists at intent time).
                "decision_digest",
                // "minted" (this run minted the packet) or
                // "presented" (carried in from an earlier process).
                "packet_source",
            ],
        ),
        KIND_CANCELLATION_REQUEST => (
            &["kind", "run_id", "principal", "actor", "work_id", "lease_id"],
            &[
                "kind",
                "run_id",
                "principal",
                "actor",
                "work_id",
                "lease_id",
                "reason",
            ],
        ),
        KIND_TERMINATION_VERIFIED => (
            &[
                "kind",
                "run_id",
                "principal",
                "actor",
                "work_id",
                "lease_id",
                "cause",
                "death",
                "effect_published",
                "lease_state",
            ],
            &[
                "kind",
                "run_id",
                "principal",
                "actor",
                "work_id",
                "lease_id",
                "cause",
                "death",
                "effect_published",
                "lease_state",
                "detail",
            ],
        ),
        _ => return None,
    })
}

/// Fields PL's append inserts around the composition-authored record
/// (proof-ledger/rs `ledger::append`: `schema`, `prev_hash`,
/// `observed_at`, `recorded_at`, `hash`). §56 admission governs the
/// authored record, so re-admission at verify strips exactly these
/// before validating — the same record the write path admitted.
const PL_INSERTED_FIELDS: [&str; 5] = ["schema", "prev_hash", "observed_at", "recorded_at", "hash"];

/// The five H-06 mint fields. Every writer of `packet_mint` records
/// produces them as a set: the current sink authors all five, and the
/// pre-H-06 archives (dogfood `archive-pre-h06`, `archive-pre-3.6`)
/// carry none. A PARTIAL set — some present, some stripped — is a
/// shape no legitimate writer produces, so verify refuses it while
/// accepting both legitimate shapes whole.
const MINT_H06_FIELDS: [&str; 5] = [
    "arguments_hash",
    "approver_did",
    "policy_version",
    "issued_at",
    "completed_at",
];

/// §56 re-admission of a stored chain (L19). Write-side admission
/// alone left a hole: the authenticated checkpoint binds only the
/// chain prefix up to its own position, and tail records are
/// protected by unkeyed hashes — anyone who can write the ledger
/// file could append a record carrying a smuggled field (a fake
/// `verified` flag is §56's own example), recompute its hash, and
/// production verify authenticated it. Verify now re-admits every
/// record it validates:
///
/// * a record whose kind the admission table governs must carry the
///   composition's actor and, PL's inserted fields stripped, satisfy
///   the table — unknown field, missing required field, or a partial
///   H-06 set on a mint receipt is a verify failure naming the line;
/// * a record stamped with the composition's actor under a kind the
///   table does NOT govern could never have been written through
///   `append_admitted` — refused;
/// * PL's own records (checkpoints, repairs, PL-native kinds) are
///   not composition-authored: the hash chain and, for checkpoints,
///   the P4 host-key MAC govern them, so admission skips them.
///
/// Required fields are the write table's, with one evidence-based
/// exception: for `packet_mint`, the H-06 five are required only as
/// a complete set (see MINT_H06_FIELDS) — pre-H-06 receipts in the
/// archived chains legitimately lack all five, and refusing them
/// would falsify real history.
fn verify_admission(entries: &[Map<String, Value>]) -> Result<(), ReceiptError> {
    for (i, e) in entries.iter().enumerate() {
        let line = i + 1;
        let kind = e.get("kind").and_then(|v| v.as_str());
        let Some((required, allowed)) = kind.and_then(admission_table) else {
            if e.get("actor").and_then(|v| v.as_str()) == Some(RECEIPT_ACTOR) {
                return Err(ReceiptError::VerifyAdmission(format!(
                    "line {line}: composition actor {RECEIPT_ACTOR} on ungoverned kind \
                     {kind:?} — no write path admits it"
                )));
            }
            continue;
        };
        let kind = kind.unwrap();
        if e.get("actor").and_then(|v| v.as_str()) != Some(RECEIPT_ACTOR) {
            return Err(ReceiptError::VerifyAdmission(format!(
                "line {line} ({kind}): actor is not {RECEIPT_ACTOR} — \
                 not a composition-authored record"
            )));
        }
        let mut stripped = e.clone();
        for f in PL_INSERTED_FIELDS {
            stripped.remove(f);
        }
        if kind == KIND_PACKET_MINT {
            let present = MINT_H06_FIELDS
                .iter()
                .filter(|f| stripped.contains_key(**f))
                .count();
            if present != 0 && present != MINT_H06_FIELDS.len() {
                return Err(ReceiptError::VerifyAdmission(format!(
                    "line {line} ({kind}): partial H-06 field set ({present} of {}) — \
                     no legitimate writer authors a partial set",
                    MINT_H06_FIELDS.len()
                )));
            }
            let base_required: Vec<&str> = required
                .iter()
                .copied()
                .filter(|f| !MINT_H06_FIELDS.contains(f))
                .collect();
            records::validate_record(kind, &stripped, &base_required, allowed).map_err(|err| {
                ReceiptError::VerifyAdmission(format!("line {line}: {err}"))
            })?;
        } else {
            records::validate_record(kind, &stripped, required, allowed).map_err(|err| {
                ReceiptError::VerifyAdmission(format!("line {line}: {err}"))
            })?;
        }
    }
    Ok(())
}

#[derive(Debug)]
pub enum ReceiptError {
    /// Proof Ledger refused: corruption, chain break, or I/O.
    Ledger(LedgerError),
    /// The receipt failed §56 admission and was never stored.
    Admission(String),
    /// A STORED record failed §56 re-admission at verify time (L19):
    /// the chain's hashes recompute, but the record's shape is one
    /// the write path would never have admitted — an unknown field
    /// smuggled into a governing record, a composition actor on an
    /// ungoverned kind, a partial H-06 field set.
    VerifyAdmission(String),
    /// The export view could not be read or written.
    Projection(String),
    /// The journal does not match the anchor the ledger committed.
    Anchor(AnchorError),
    /// No usable journal-anchor receipt for the run exists in the ledger.
    AnchorRecord(String),
    /// A digest field in a ledger record is malformed.
    BadDigest(String),
    /// A stored mint receipt names a policy version different from the
    /// one a run is pinned to — the receipt layer of the packet's own
    /// `ClauseSetMismatch` discipline (H-06).
    PolicyMismatch {
        packet_hash: String,
        minted_under: String,
        pinned_to: String,
    },
    /// P2 (Sun Eater Priority 2): no mint receipt for this packet
    /// exists in the canonical chain. A governed path must fail closed
    /// on this — a packet with no mint receipt is unprovenanced, even
    /// if its own seal verifies.
    MintReceiptMissing { packet_hash: String },
    /// P2: a mint receipt for this packet exists but is malformed —
    /// a required binding field is absent/wrong-typed, or the chain
    /// carrying it fails verification.
    MintReceiptMalformed { packet_hash: String, reason: String },
    /// P2: a mint receipt exists for this packet hash but one of its
    /// fields does not bind to THIS packet (e.g. a receipt minted for
    /// a different operation/effect/principal re-labelled with this
    /// packet's hash — cross-packet substitution).
    MintReceiptUnbound {
        packet_hash: String,
        field: String,
        expected: String,
        found: String,
    },
}

impl std::fmt::Display for ReceiptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReceiptError::Ledger(e) => write!(f, "proof ledger: {e}"),
            ReceiptError::Admission(e) => write!(f, "receipt refused at admission: {e}"),
            ReceiptError::VerifyAdmission(e) => {
                write!(f, "stored record failed §56 re-admission at verify: {e}")
            }
            ReceiptError::Projection(e) => write!(f, "export view: {e}"),
            ReceiptError::Anchor(e) => write!(f, "journal anchor check failed: {e:?}"),
            ReceiptError::AnchorRecord(e) => write!(f, "journal anchor record: {e}"),
            ReceiptError::BadDigest(e) => write!(f, "bad digest in ledger record: {e}"),
            ReceiptError::PolicyMismatch {
                packet_hash,
                minted_under,
                pinned_to,
            } => write!(
                f,
                "mint receipt policy mismatch (ClauseSetMismatch): packet {packet_hash} \
                 was minted under policy version {minted_under}, run is pinned to {pinned_to}"
            ),
            ReceiptError::MintReceiptMissing { packet_hash } => write!(
                f,
                "mint receipt missing: no packet_mint receipt for packet {packet_hash} \
                 in the canonical chain — fail closed (P2)"
            ),
            ReceiptError::MintReceiptMalformed { packet_hash, reason } => write!(
                f,
                "mint receipt malformed for packet {packet_hash}: {reason} — fail closed (P2)"
            ),
            ReceiptError::MintReceiptUnbound {
                packet_hash,
                field,
                expected,
                found,
            } => write!(
                f,
                "mint receipt unbound for packet {packet_hash}: field {field} is {found}, \
                 packet binds {expected} — fail closed (P2)"
            ),
        }
    }
}

impl std::error::Error for ReceiptError {}

impl From<LedgerError> for ReceiptError {
    fn from(e: LedgerError) -> Self {
        ReceiptError::Ledger(e)
    }
}

/// One publication intent found in the chain, with its reconciliation
/// state (Sun Eater Priority 3). An intent is CONSUMED by the first
/// `pipeline_outcome` recorded for its run after it; an intent with no
/// consuming outcome is ORPHANED — the run died (or is still running)
/// between declaring the intent and recording what happened, and the
/// effect's truth must be established from the effect evidence (the
/// effect log for injections, the journal anchor for merges), never
/// assumed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentReport {
    pub run_id: String,
    pub principal: String,
    pub seam: String,
    pub packet_hash: String,
    pub op_digest: String,
    pub effect_key: Option<String>,
    /// Publication cluster P0 #1: the derived operation identity
    /// digest recorded on the intent, where the seam issued one.
    pub op_identity: Option<String>,
    /// The raw caller-issued operation id, where one was issued.
    pub operation_id: Option<String>,
    /// The consuming outcome word ("Done", "Denied", …), or None when
    /// the intent is orphaned.
    pub consumed_by: Option<String>,
    /// A journal anchor was committed for this intent's run after the
    /// intent — for a merge, the delivery evidence; an orphaned but
    /// anchored intent's publication DID happen.
    pub anchored: bool,
    /// A later intent for the same op_digest was consumed by a "Done"
    /// outcome: the publication this intent declared was subsequently
    /// performed and receipted under a newer intent.
    pub superseded: bool,
}

/// The chain-level reconciliation of publication intents against
/// outcomes (Sun Eater Priority 3): every intent classified, and every
/// performed publication ("Done" outcome) that no intent declared —
/// an orphaned EFFECT, the mirror image of an orphaned intent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublicationReconciliation {
    pub intents: Vec<IntentReport>,
    /// `(run_id, outcome)` for each "Done" pipeline outcome with no
    /// publication intent for its run anywhere before it in the chain.
    /// Chains written before P3 carry no intents at all, so their
    /// historical publications all appear here — expected, and named
    /// as pre-fencing history by callers, not as fresh defects.
    pub publications_without_intent: Vec<(String, String)>,
}

/// What the chain already knows about a packet's publication (the
/// merge seam's fence, Sun Eater Priority 3): a packet whose
/// publication already happened must not be materialized a second
/// time, whatever process presents it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicationState {
    /// No intent for this packet exists in the chain.
    NoPriorIntent,
    /// Prior intent(s) exist; every one was consumed by a non-"Done"
    /// outcome (a governed denial performs no effect).
    PriorDenied,
    /// A prior intent was never consumed and its run committed no
    /// journal anchor: the publication never completed durably, so a
    /// retry is safe — the orphaned intent stays on the record.
    PriorOrphanedUnanchored,
    /// The publication already happened: a prior intent for this
    /// packet was consumed by a "Done" outcome, or an orphaned
    /// intent's run committed a journal anchor (the delivery evidence
    /// precedes the outcome record, so the anchor alone proves it).
    Published { run_id: String },
}

/// Where a just-appended receipt landed: the PL head hash and the chain
/// length immediately after the append, read back under the same lock
/// hold. Exact under the composition's in-process discipline; across
/// processes another writer may already have extended the chain past it,
/// so treat it as a lower bound there — the chain itself is the truth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptRef {
    pub hash: String,
    pub count: usize,
}

/// Serializes every PL call in this process: `PL_LEDGER` is process-wide
/// state, so pointing it at a sink's path is only sound under a lock.
static PL_ACCESS: Mutex<()> = Mutex::new(());

/// Run `f` with PL's ledger pointed at `path`, restoring the previous
/// `PL_LEDGER` afterwards. PL's flock still serializes writers across
/// processes; this lock only guards the env switch.
fn with_pl_path<T>(
    path: &Path,
    f: impl FnOnce() -> Result<T, LedgerError>,
) -> Result<T, ReceiptError> {
    let _guard = PL_ACCESS.lock().unwrap_or_else(|p| p.into_inner());
    let prev = std::env::var_os("PL_LEDGER");
    std::env::set_var("PL_LEDGER", path);
    let out = f();
    match prev {
        Some(v) => std::env::set_var("PL_LEDGER", v),
        None => std::env::remove_var("PL_LEDGER"),
    }
    out.map_err(ReceiptError::from)
}

/// The composition's receipt sink: appends to the one canonical Proof
/// Ledger chain at a host-configured path. Constructed by the host layer
/// only — the path is host configuration, never run data.
#[derive(Debug, Clone)]
pub struct ReceiptSink {
    path: PathBuf,
}

impl ReceiptSink {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        ReceiptSink { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// §56-admit a composition-authored record, then append it through
    /// PL's locked, fsync-before-success append. The returned ref names
    /// the chain head the append produced.
    fn append_admitted(&self, record: Map<String, Value>) -> Result<ReceiptRef, ReceiptError> {
        let kind = record
            .get("kind")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ReceiptError::Admission("receipt has no kind tag".into()))?
            .to_string();
        let (required, allowed) = admission_table(&kind)
            .ok_or_else(|| ReceiptError::Admission(format!("unknown receipt kind {kind}")))?;
        records::validate_record(&kind, &record, required, allowed)
            .map_err(ReceiptError::Admission)?;
        with_pl_path(&self.path, || {
            pl::ledger::append(record)?;
            // Read the tip back under the same lock hold: the head this
            // append produced (see ReceiptRef's cross-process caveat).
            let entries = pl::ledger::read_strict()?;
            let hash = entries
                .last()
                .and_then(|e| e.get("hash"))
                .and_then(|v| v.as_str())
                .unwrap_or(pl::ledger::GENESIS)
                .to_string();
            Ok(ReceiptRef {
                hash,
                count: entries.len(),
            })
        })
    }

    fn base(run_id: &str, principal: &str, kind: &str) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("kind".into(), Value::String(kind.into()));
        m.insert("run_id".into(), Value::String(run_id.into()));
        m.insert("principal".into(), Value::String(principal.into()));
        m.insert("actor".into(), Value::String(RECEIPT_ACTOR.into()));
        m
    }

    /// Persist point 1 — run admission. `record` is the composition's
    /// sealed kernel admission record (see `admit_run_request`); it is
    /// nested intact, its own chain fields preserved inside, while PL's
    /// chain governs the receipt itself.
    pub fn record_admission(
        &self,
        run_id: &str,
        principal: &str,
        record: &Map<String, Value>,
    ) -> Result<ReceiptRef, ReceiptError> {
        let mut m = Self::base(run_id, principal, KIND_RUN_ADMISSION);
        m.insert("record".into(), Value::Object(record.clone()));
        self.append_admitted(m)
    }

    /// Persist point 2 — packet mint. The receipt binds the packet hash
    /// and op digest the boundary minted (design §3: the PL receipt
    /// carries the packet hash + op digest by reference).
    ///
    /// H-06 — the receipt also carries the five harvest fields, every
    /// one of them inside PL's canonical hash (a stored record's hash
    /// covers all its fields; mutating any one breaks chain
    /// verification):
    ///
    /// * `arguments_hash` — the operation's argument binding: the
    ///   packet's own `op_digest`, the digest the seam already binds
    ///   the operation with. Not a second digest of different bytes.
    /// * `approver_did` — the authorizing identity in PrincipalRegistry
    ///   vocabulary: the packet's `authorized_by_id`, the principal the
    ///   mint grant was issued to. No new identity scheme.
    /// * `policy_version` — the executable policy version on this
    ///   estate: the clause-set digest the packet was minted under
    ///   (the same value the 3.6 `clause_set` field carries).
    /// * `issued_at` — the packet's own issuance time (host clock at
    ///   assembly, sealed inside the packet hash).
    /// * `completed_at` — the host clock at the moment the mint
    ///   completed, sampled by the caller (the composition owns
    ///   clocks; the kernel and this sink stay clock-free).
    pub fn record_packet_mint(
        &self,
        run_id: &str,
        principal: &str,
        packet: &ControlPacket,
        completed_at: u64,
    ) -> Result<ReceiptRef, ReceiptError> {
        let mut m = Self::base(run_id, principal, KIND_PACKET_MINT);
        m.insert("lane".into(), Value::String(packet.lane.clone()));
        m.insert("action".into(), Value::String(packet.action.clone()));
        m.insert(
            "effect".into(),
            Value::String(format!("{:?}", packet.effect)),
        );
        m.insert("op_digest".into(), Value::String(packet.op_digest.clone()));
        m.insert(
            "packet_hash".into(),
            Value::String(packet.packet_hash.clone()),
        );
        m.insert(
            "authorized_by".into(),
            Value::String(format!("{:?}", packet.authorized_by)),
        );
        m.insert(
            "authorized_by_id".into(),
            Value::String(packet.authorized_by_id.clone()),
        );
        // The clause set the packet was minted under (task 3.6): the
        // ledger records which executable policy version authorized the
        // mint, so a later rotation is auditable against this chain.
        m.insert(
            "clause_set".into(),
            Value::String(packet.clause_set.clone()),
        );
        // H-06 fields (see the doc comment above for each binding).
        m.insert(
            "arguments_hash".into(),
            Value::String(packet.op_digest.clone()),
        );
        m.insert(
            "approver_did".into(),
            Value::String(packet.authorized_by_id.clone()),
        );
        m.insert(
            "policy_version".into(),
            Value::String(packet.clause_set.clone()),
        );
        m.insert("issued_at".into(), Value::Number(packet.issued_at.into()));
        m.insert("completed_at".into(), Value::Number(completed_at.into()));
        self.append_admitted(m)
    }

    /// H-06 policy pinning at the receipt layer: the mint receipt the
    /// canonical chain holds for `packet_hash` names the policy version
    /// the packet was minted under (`policy_version`; a pre-H-06
    /// receipt's `clause_set` field is the same binding). A run pinned
    /// to a different version is refused with
    /// [`ReceiptError::PolicyMismatch`] — the receipt layer of the
    /// `ClauseSetMismatch` discipline the seams apply to the packet
    /// itself. No receipt for the packet, or a receipt carrying no
    /// policy binding at all, is not a mismatch: the packet's own
    /// pinned verification still governs it, and this check invents no
    /// refusal the chain does not support.
    pub fn verify_mint_receipt_policy(
        &self,
        packet_hash: &str,
        expected_policy_version: &str,
    ) -> Result<(), ReceiptError> {
        let entries = self.entries()?;
        let rec = entries.iter().rev().find(|e| {
            e.get("kind").and_then(|v| v.as_str()) == Some(KIND_PACKET_MINT)
                && e.get("packet_hash").and_then(|v| v.as_str()) == Some(packet_hash)
        });
        let Some(rec) = rec else { return Ok(()) };
        let minted_under = rec
            .get("policy_version")
            .and_then(|v| v.as_str())
            .or_else(|| rec.get("clause_set").and_then(|v| v.as_str()));
        match minted_under {
            Some(v) if v != expected_policy_version => Err(ReceiptError::PolicyMismatch {
                packet_hash: packet_hash.to_string(),
                minted_under: v.to_string(),
                pinned_to: expected_policy_version.to_string(),
            }),
            _ => Ok(()),
        }
    }

    /// P2 — STRICT mint-receipt verification for governed paths (Sun
    /// Eater Priority 2, Total Assurance Closure). Unlike
    /// [`Self::verify_mint_receipt_policy`] — a policy-only check that
    /// deliberately invents no refusal the chain does not support —
    /// this check is the fail-closed gate a governed effect must pass:
    ///
    /// * **Missing** — no `packet_mint` receipt naming this packet's
    ///   hash exists in the chain ⇒ [`ReceiptError::MintReceiptMissing`].
    /// * **Malformed** — the receipt lacks (or mistypes) any required
    ///   binding field, or the chain carrying it fails PL verification
    ///   ⇒ [`ReceiptError::MintReceiptMalformed`].
    /// * **Unbound** — a receipt field (op_digest, arguments_hash,
    ///   effect, lane, action, authorized_by, authorized_by_id /
    ///   approver_did, issued_at, clause_set) does not equal this
    ///   packet's own field ⇒ [`ReceiptError::MintReceiptUnbound`];
    ///   a policy version different from the run's pin ⇒
    ///   [`ReceiptError::PolicyMismatch`], as before.
    ///
    /// Binding is checked before the chain hash so each failure class
    /// is named distinctly; a receipt whose binding passes but whose
    /// stored hash was tampered with is still caught, by the chain
    /// verification that follows.
    pub fn verify_mint_receipt(
        &self,
        packet: &ControlPacket,
        expected_policy_version: &str,
    ) -> Result<(), ReceiptError> {
        let entries = self.entries()?;
        let rec = entries.iter().rev().find(|e| {
            e.get("kind").and_then(|v| v.as_str()) == Some(KIND_PACKET_MINT)
                && e.get("packet_hash").and_then(|v| v.as_str())
                    == Some(packet.packet_hash.as_str())
        });
        let Some(rec) = rec else {
            return Err(ReceiptError::MintReceiptMissing {
                packet_hash: packet.packet_hash.clone(),
            });
        };
        let malformed = |reason: &str| ReceiptError::MintReceiptMalformed {
            packet_hash: packet.packet_hash.clone(),
            reason: reason.to_string(),
        };
        let req_str = |k: &str| -> Result<String, ReceiptError> {
            rec.get(k)
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| malformed(&format!("required field {k} missing or not a string")))
        };
        // Required binding fields (H-06 set + packet identity fields).
        let op_digest = req_str("op_digest")?;
        let arguments_hash = req_str("arguments_hash")?;
        let effect = req_str("effect")?;
        let lane = req_str("lane")?;
        let action = req_str("action")?;
        let authorized_by = req_str("authorized_by")?;
        let authorized_by_id = req_str("authorized_by_id")?;
        let approver_did = req_str("approver_did")?;
        let issued_at = rec
            .get("issued_at")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| malformed("required field issued_at missing or not an integer"))?;
        if rec.get("completed_at").and_then(|v| v.as_u64()).is_none() {
            return Err(malformed("required field completed_at missing or not an integer"));
        }
        // P2 battery case (b): `policy_version` is one of the five
        // H-06 fields and is required here in its own right. The
        // lenient `clause_set` fallback belongs to
        // `verify_mint_receipt_policy` only — on a governed path, a
        // receipt whose `policy_version` was stripped is malformed
        // even if its `clause_set` field survives.
        let minted_under = req_str("policy_version")?;
        if let Some(cs) = rec.get("clause_set").and_then(|v| v.as_str()) {
            if cs != packet.clause_set {
                return Err(ReceiptError::MintReceiptUnbound {
                    packet_hash: packet.packet_hash.clone(),
                    field: "clause_set".into(),
                    expected: packet.clause_set.clone(),
                    found: cs.to_string(),
                });
            }
        }
        // Binding: every receipt field must name THIS packet.
        let binds = [
            ("op_digest", packet.op_digest.clone(), op_digest),
            ("arguments_hash", packet.op_digest.clone(), arguments_hash),
            ("effect", format!("{:?}", packet.effect), effect),
            ("lane", packet.lane.clone(), lane),
            ("action", packet.action.clone(), action),
            ("authorized_by", format!("{:?}", packet.authorized_by), authorized_by),
            ("authorized_by_id", packet.authorized_by_id.clone(), authorized_by_id),
            ("approver_did", packet.authorized_by_id.clone(), approver_did),
            ("policy_version", packet.clause_set.clone(), minted_under.clone()),
        ];
        for (field, expected, found) in binds {
            if found != expected {
                return Err(ReceiptError::MintReceiptUnbound {
                    packet_hash: packet.packet_hash.clone(),
                    field: field.into(),
                    expected,
                    found,
                });
            }
        }
        if issued_at != packet.issued_at {
            return Err(ReceiptError::MintReceiptUnbound {
                packet_hash: packet.packet_hash.clone(),
                field: "issued_at".into(),
                expected: packet.issued_at.to_string(),
                found: issued_at.to_string(),
            });
        }
        if minted_under != expected_policy_version {
            return Err(ReceiptError::PolicyMismatch {
                packet_hash: packet.packet_hash.clone(),
                minted_under,
                pinned_to: expected_policy_version.to_string(),
            });
        }
        // The chain carrying the receipt must itself verify: a receipt
        // whose fields were tampered with after append fails here.
        self.verify().map_err(|e| ReceiptError::MintReceiptMalformed {
            packet_hash: packet.packet_hash.clone(),
            reason: format!("chain verification failed: {e}"),
        })?;
        Ok(())
    }

    /// Persist point 3 — pipeline outcome. `outcome` is the outcome word
    /// (`Done` / `Denied` / `Aborted` / `Unverified`); `detail` is the
    /// human-readable step detail the wire's audit step would carry.
    pub fn record_pipeline_outcome(
        &self,
        run_id: &str,
        principal: &str,
        outcome: &str,
        detail: &str,
    ) -> Result<ReceiptRef, ReceiptError> {
        let mut m = Self::base(run_id, principal, KIND_PIPELINE_OUTCOME);
        m.insert("outcome".into(), Value::String(outcome.into()));
        m.insert("detail".into(), Value::String(detail.into()));
        self.append_admitted(m)
    }

    /// Persist point 4 — audit verdict. The receipt names the PL head and
    /// count the audit verified (the run report's anchor, design §3), so
    /// the verdict is bound to exactly the chain state it checked.
    pub fn record_audit_verdict(
        &self,
        run_id: &str,
        principal: &str,
        verdict: &str,
        verified_records: usize,
    ) -> Result<ReceiptRef, ReceiptError> {
        let (head, count) = self.head()?;
        let mut m = Self::base(run_id, principal, KIND_AUDIT_VERDICT);
        m.insert("verdict".into(), Value::String(verdict.into()));
        m.insert(
            "verified_records".into(),
            Value::Number((verified_records as u64).into()),
        );
        if let Some(h) = head {
            m.insert("ledger_head".into(), Value::String(h));
        }
        m.insert(
            "ledger_count".into(),
            Value::Number((count as u64).into()),
        );
        self.append_admitted(m)
    }

    /// Run end — commit the graphapp journal's terminal anchor into the
    /// ledger. From this moment the journal is auditable against a head
    /// its holder does not control: truncation shrinks the count, a
    /// recomputed rewrite moves the head digest, and both fail
    /// [`ReceiptSink::audit_journal`].
    pub fn record_journal_anchor(
        &self,
        run_id: &str,
        principal: &str,
        anchor: &JournalAnchor,
    ) -> Result<ReceiptRef, ReceiptError> {
        let mut m = Self::base(run_id, principal, KIND_JOURNAL_ANCHOR);
        m.insert(
            "anchor_records".into(),
            Value::Number(anchor.records.into()),
        );
        m.insert(
            "anchor_head_digest".into(),
            Value::String(hex::encode(anchor.head_digest)),
        );
        m.insert(
            "anchor_head_state_digest".into(),
            Value::String(hex::encode(anchor.head_state_digest)),
        );
        self.append_admitted(m)
    }

    /// Persist point — publication intent (Sun Eater Priority 3,
    /// intent-before-effect publication fencing). The intent is the
    /// durable declaration that this run is about to publish the
    /// effect bound to `packet`: it is appended through PL's locked,
    /// fsync-before-success append BEFORE the seam's effect, bound to
    /// the packet hash and op digest (and, where the seam has them,
    /// the effect-log idempotency key and the Governor decision
    /// digest). The run's `pipeline_outcome` consumes it; an intent
    /// no outcome consumes is orphaned and reconcilable after restart
    /// ([`Self::publication_reconciliation`]). A governed effect with
    /// no prior intent in the chain is an orphaned effect — the fence
    /// the merge seam checks via [`Self::publication_state`].
    #[allow(clippy::too_many_arguments)]
    pub fn record_publication_intent(
        &self,
        run_id: &str,
        principal: &str,
        seam: &str,
        packet: &ControlPacket,
        effect_key: Option<&str>,
        decision_digest: Option<&str>,
        packet_source: &str,
        op_identity: Option<&str>,
        operation_id: Option<&str>,
    ) -> Result<ReceiptRef, ReceiptError> {
        let mut m = Self::base(run_id, principal, KIND_PUBLICATION_INTENT);
        m.insert("seam".into(), Value::String(seam.into()));
        m.insert(
            "packet_hash".into(),
            Value::String(packet.packet_hash.clone()),
        );
        m.insert(
            "op_digest".into(),
            Value::String(packet.op_digest.clone()),
        );
        if let Some(k) = effect_key {
            m.insert("effect_key".into(), Value::String(k.into()));
        }
        if let Some(i) = op_identity {
            m.insert("op_identity".into(), Value::String(i.into()));
        }
        if let Some(o) = operation_id {
            m.insert("operation_id".into(), Value::String(o.into()));
        }
        if let Some(d) = decision_digest {
            m.insert("decision_digest".into(), Value::String(d.into()));
        }
        m.insert(
            "packet_source".into(),
            Value::String(packet_source.into()),
        );
        self.append_admitted(m)
    }

    /// Persist point — cancellation request (Sun Eater Priority
    /// 10). Appended by the `cancel` mode alongside the durable
    /// cancel token: the token is the mechanism, this record is
    /// the governance. `run_id` is the work id; `lease_id` is the
    /// lease the request targets. `"none"` when the item is not
    /// currently leased — in that case the record is INTENT ONLY:
    /// no token is minted for a leaseless item, so the record can
    /// never cancel a future attempt (dogfood wave 2, finding
    /// 5.5: a `"none"`-bound token left behind by a replayed
    /// cancel used to terminate the item's next attempt). The
    /// record is the durable evidence that a principal asked;
    /// cancelling a later attempt is a separate request against
    /// that attempt's live lease.
    pub fn record_cancellation_request(
        &self,
        work_id: &str,
        principal: &str,
        lease_id: &str,
        reason: &str,
    ) -> Result<ReceiptRef, ReceiptError> {
        let mut m = Self::base(work_id, principal, KIND_CANCELLATION_REQUEST);
        m.insert("work_id".into(), Value::String(work_id.into()));
        m.insert("lease_id".into(), Value::String(lease_id.into()));
        m.insert("reason".into(), Value::String(reason.into()));
        self.append_admitted(m)
    }

    /// Persist point — verified termination (Sun Eater Priority
    /// 10). Appended by the work supervisor ONLY after `wait()` has
    /// reaped the worker process and the work's lease has been
    /// fenced (completed by the holder, retired, or reaped), so the
    /// record's claim — this work is dead and can no longer
    /// publish — is true at the moment it is written. `cause` is
    /// the termination classification (`completed`,
    /// `cancelled-cooperative`, `cancelled-killed`, `crashed`,
    /// `child-exit`); `death` is the kernel-reported death
    /// (`exit code N` / `signal N`); `effect_published` is whether
    /// the work's effect exists; `lease_state` is the item's state
    /// in the lease store after fencing.
    ///
    /// EXACTLY-ONCE AT THE WRITER (review #21, finding F1 Shape
    /// B): a termination stands at most once per (work item,
    /// lease). Before this fix the method appended unconditionally
    /// and the only dedupe was reconcile's pre-check — a
    /// check-then-append separated from the append by a process
    /// boundary, so two finalize paths that both passed their
    /// checks (two reconciles racing, or a supervisor finalizing
    /// after a reconcile supplied the record) each appended, and
    /// the chain carried duplicate `termination_verified` records
    /// for one lease. Now the standing-record scan and the append
    /// run inside one critical section — the termination-once
    /// lock — so the check cannot go stale before the append
    /// lands. When a record already stands, the call appends
    /// nothing and returns THAT record's ref: first writer wins,
    /// and every caller's postcondition ("a termination record
    /// for this lease stands in the chain") is true.
    #[allow(clippy::too_many_arguments)]
    pub fn record_termination_verified(
        &self,
        work_id: &str,
        principal: &str,
        lease_id: &str,
        cause: &str,
        death: &str,
        effect_published: bool,
        lease_state: &str,
        detail: &str,
    ) -> Result<ReceiptRef, ReceiptError> {
        let _guard = self.termination_once_lock()?;
        if let Some(existing) = self.termination_ref(work_id, lease_id)? {
            return Ok(existing);
        }
        let mut m = Self::base(work_id, principal, KIND_TERMINATION_VERIFIED);
        m.insert("work_id".into(), Value::String(work_id.into()));
        m.insert("lease_id".into(), Value::String(lease_id.into()));
        m.insert("cause".into(), Value::String(cause.into()));
        m.insert("death".into(), Value::String(death.into()));
        m.insert(
            "effect_published".into(),
            Value::Bool(effect_published),
        );
        m.insert("lease_state".into(), Value::String(lease_state.into()));
        m.insert("detail".into(), Value::String(detail.into()));
        self.append_admitted(m)
    }

    /// The standing `termination_verified` record for this work
    /// item AND lease, as the ref of where it landed in the chain,
    /// if one exists. The scan behind `termination_recorded`,
    /// returning the record's position so the exactly-once writer
    /// above can hand the first writer's ref to later callers.
    fn termination_ref(
        &self,
        work_id: &str,
        lease_id: &str,
    ) -> Result<Option<ReceiptRef>, ReceiptError> {
        let entries = self.entries()?;
        for (i, e) in entries.iter().enumerate() {
            if e.get("kind").and_then(|v| v.as_str()) == Some(KIND_TERMINATION_VERIFIED)
                && e.get("run_id").and_then(|v| v.as_str()) == Some(work_id)
                && e.get("lease_id").and_then(|v| v.as_str()) == Some(lease_id)
            {
                let hash = e
                    .get("hash")
                    .and_then(|v| v.as_str())
                    .unwrap_or(pl::ledger::GENESIS)
                    .to_string();
                return Ok(Some(ReceiptRef {
                    hash,
                    count: i + 1,
                }));
            }
        }
        Ok(None)
    }

    /// The cross-process lock that makes the termination
    /// check-and-append atomic among `ReceiptSink` writers: an
    /// exclusive flock on a sidecar file next to the ledger, held
    /// across the standing-record scan and PL's own locked append.
    /// PL's flock serializes the appends themselves, but the scan
    /// that must precede this append runs outside it — and
    /// flocking the ledger file from here would deadlock against
    /// PL's lock on its separate descriptor, so the sidecar is a
    /// distinct file. Every writer of `termination_verified`
    /// funnels through `record_termination_verified`, so this one
    /// lock covers the kind. Dropping the returned file releases
    /// the lock — the kernel also releases it on process death,
    /// so it can never go stale. On non-unix targets there is no
    /// flock; the in-process `PL_ACCESS` mutex still serializes
    /// same-process writers (the composition's termination
    /// writers run on unix).
    #[cfg(unix)]
    fn termination_once_lock(&self) -> Result<Option<std::fs::File>, ReceiptError> {
        use std::os::unix::io::AsRawFd;
        let mut lock_path = self.path.as_os_str().to_owned();
        lock_path.push(".termination-once.lock");
        let f = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(PathBuf::from(lock_path))
            .map_err(|e| {
                ReceiptError::Ledger(LedgerError::Io(format!(
                    "termination-once lock open: {e}"
                )))
            })?;
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(ReceiptError::Ledger(LedgerError::Io(format!(
                "termination-once flock: {}",
                std::io::Error::last_os_error()
            ))));
        }
        Ok(Some(f))
    }

    /// Non-unix: no flock available; see the unix implementation.
    #[cfg(not(unix))]
    fn termination_once_lock(&self) -> Result<Option<std::fs::File>, ReceiptError> {
        Ok(None)
    }

    /// Whether a `termination_verified` record already exists for
    /// this work item AND lease (Sun Eater enforcement coverage:
    /// reconcile-after-supervisor-death must not double-record a
    /// termination the supervisor already witnessed, and must be
    /// able to prove the negative — no record — before supplying
    /// one itself).
    pub fn termination_recorded(
        &self,
        work_id: &str,
        lease_id: &str,
    ) -> Result<bool, ReceiptError> {
        let entries = self.entries()?;
        Ok(entries.iter().any(|e| {
            e.get("kind").and_then(|v| v.as_str()) == Some(KIND_TERMINATION_VERIFIED)
                && e.get("run_id").and_then(|v| v.as_str()) == Some(work_id)
                && e.get("lease_id").and_then(|v| v.as_str()) == Some(lease_id)
        }))
    }

    /// Whether a `cancellation_request` already exists for this
    /// work item AND lease binding (Sun Eater dogfood wave 2,
    /// finding 5.5: cancel is idempotent per attempt — a replayed
    /// cancel against the same live lease must not receipt a
    /// second request; a cancel against a LATER attempt's lease
    /// is a new request and is not blocked by this check).
    pub fn cancellation_requested(
        &self,
        work_id: &str,
        lease_id: &str,
    ) -> Result<bool, ReceiptError> {
        let entries = self.entries()?;
        Ok(entries.iter().any(|e| {
            e.get("kind").and_then(|v| v.as_str()) == Some(KIND_CANCELLATION_REQUEST)
                && e.get("run_id").and_then(|v| v.as_str()) == Some(work_id)
                && e.get("lease_id").and_then(|v| v.as_str()) == Some(lease_id)
        }))
    }

    /// Whether a leaseless cancellation intent is still
    /// outstanding for this work item: a `cancellation_request`
    /// with lease binding `"none"` recorded after the most recent
    /// `termination_verified` for the work (or with no termination
    /// at all). An intent is resolved by the work's next
    /// termination — any cause — after which a fresh leaseless
    /// cancel is a new request against a new epoch. Read-only;
    /// the chain is the truth, this only classifies it.
    pub fn cancel_intent_outstanding(&self, work_id: &str) -> Result<bool, ReceiptError> {
        let entries = self.entries()?;
        let mut outstanding = false;
        for e in &entries {
            if e.get("run_id").and_then(|v| v.as_str()) != Some(work_id) {
                continue;
            }
            match e.get("kind").and_then(|v| v.as_str()) {
                Some(KIND_TERMINATION_VERIFIED) => outstanding = false,
                Some(KIND_CANCELLATION_REQUEST)
                    if e.get("lease_id").and_then(|v| v.as_str()) == Some("none") =>
                {
                    outstanding = true
                }
                _ => {}
            }
        }
        Ok(outstanding)
    }

    /// The principal the chain most recently names as this work
    /// item's actor: the principal of its latest
    /// `termination_verified` or `cancellation_request` record.
    /// `None` when the chain says nothing about the work. The
    /// `cancel` mode uses this (after the supervision record) to
    /// principal-bind a cancel against an item that currently
    /// holds no live lease — the state a terminated item retires
    /// into between attempts, where the lease record itself can
    /// no longer name the owner.
    pub fn recorded_work_principal(&self, work_id: &str) -> Result<Option<String>, ReceiptError> {
        let entries = self.entries()?;
        let mut found = None;
        for e in &entries {
            if e.get("run_id").and_then(|v| v.as_str()) != Some(work_id) {
                continue;
            }
            if matches!(
                e.get("kind").and_then(|v| v.as_str()),
                Some(KIND_TERMINATION_VERIFIED) | Some(KIND_CANCELLATION_REQUEST)
            ) {
                if let Some(p) = e.get("principal").and_then(|v| v.as_str()) {
                    found = Some(p.to_string());
                }
            }
        }
        Ok(found)
    }

    /// Reconcile every publication intent in the chain against the
    /// outcomes and journal anchors that follow it (Sun Eater
    /// Priority 3, restart reconciliation). Read-only: the chain is
    /// the truth, this only classifies it. See [`IntentReport`] and
    /// [`PublicationReconciliation`].
    pub fn publication_reconciliation(
        &self,
    ) -> Result<PublicationReconciliation, ReceiptError> {
        let entries = self.entries()?;
        let kind_of = |e: &Map<String, Value>| -> String {
            e.get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        let run_of = |e: &Map<String, Value>| -> String {
            e.get("run_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        // First pipeline outcome per run at or after a chain position.
        let outcome_after = |pos: usize, run_id: &str| -> Option<String> {
            entries[pos..]
                .iter()
                .find(|e| {
                    kind_of(e) == KIND_PIPELINE_OUTCOME && run_of(e) == run_id
                })
                .and_then(|e| {
                    e.get("outcome")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                })
        };
        let anchored_after = |pos: usize, run_id: &str| -> bool {
            entries[pos..].iter().any(|e| {
                kind_of(e) == KIND_JOURNAL_ANCHOR && run_of(e) == run_id
            })
        };
        let mut intents = Vec::new();
        for (pos, e) in entries.iter().enumerate() {
            if kind_of(e) != KIND_PUBLICATION_INTENT {
                continue;
            }
            let run_id = run_of(e).to_string();
            let op_digest = e
                .get("op_digest")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            // Superseded: a LATER intent for the same op_digest was
            // consumed by "Done" — the declared publication happened
            // under that newer intent.
            let superseded = entries[pos + 1..].iter().enumerate().any(|(j, le)| {
                kind_of(le) == KIND_PUBLICATION_INTENT
                    && le.get("op_digest").and_then(|v| v.as_str())
                        == Some(op_digest.as_str())
                    && outcome_after(pos + 1 + j, &run_of(le)).as_deref() == Some("Done")
            });
            intents.push(IntentReport {
                run_id: run_id.clone(),
                principal: e
                    .get("principal")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                seam: e
                    .get("seam")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                packet_hash: e
                    .get("packet_hash")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                op_digest,
                effect_key: e
                    .get("effect_key")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                op_identity: e
                    .get("op_identity")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                operation_id: e
                    .get("operation_id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                consumed_by: outcome_after(pos, &run_id),
                anchored: anchored_after(pos, &run_id),
                superseded,
            });
        }
        // Orphaned effects: a "Done" outcome (a performed publication)
        // whose run declared no intent before it.
        let mut publications_without_intent = Vec::new();
        for (pos, e) in entries.iter().enumerate() {
            if kind_of(e) != KIND_PIPELINE_OUTCOME {
                continue;
            }
            if e.get("outcome").and_then(|v| v.as_str()) != Some("Done") {
                continue;
            }
            let run_id = run_of(e);
            let has_intent = entries[..pos].iter().any(|le| {
                kind_of(le) == KIND_PUBLICATION_INTENT && run_of(le) == run_id
            });
            if !has_intent {
                publications_without_intent
                    .push((run_id.to_string(), "Done".to_string()));
            }
        }
        Ok(PublicationReconciliation {
            intents,
            publications_without_intent,
        })
    }

    /// The merge seam's publication fence (Sun Eater Priority 3):
    /// what prior intents in this chain say about `packet_hash`,
    /// ignoring intents declared by `excluding_run_id` (the current
    /// run's own intent is not prior art against itself). See
    /// [`PublicationState`]. Fencing is per-chain, like every other
    /// PL discipline in this composition: a publication recorded only
    /// in some other chain is not visible here (UNKNOWN across
    /// chains, never assumed).
    pub fn publication_state(
        &self,
        packet_hash: &str,
        excluding_run_id: &str,
    ) -> Result<PublicationState, ReceiptError> {
        let recon = self.publication_reconciliation()?;
        let mut denied = false;
        let mut orphaned_unanchored = false;
        for i in recon
            .intents
            .iter()
            .filter(|i| i.packet_hash == packet_hash && i.run_id != excluding_run_id)
        {
            match &i.consumed_by {
                Some(o) if o == "Done" => {
                    return Ok(PublicationState::Published {
                        run_id: i.run_id.clone(),
                    });
                }
                Some(_) => denied = true,
                None if i.anchored => {
                    return Ok(PublicationState::Published {
                        run_id: i.run_id.clone(),
                    });
                }
                None => orphaned_unanchored = true,
            }
        }
        if orphaned_unanchored {
            return Ok(PublicationState::PriorOrphanedUnanchored);
        }
        if denied {
            return Ok(PublicationState::PriorDenied);
        }
        Ok(PublicationState::NoPriorIntent)
    }

    /// The publication fence keyed on OPERATION IDENTITY (publication
    /// cluster P0 #1): the same classification as
    /// [`Self::publication_state`], but prior intents are matched by
    /// their recorded `op_identity` — the identity derived from
    /// principal + operation id + seam + intent digest — instead of
    /// the packet hash. The packet hash binds the mint second, so it
    /// cannot be the identity: the same operation re-presented a
    /// second later mints a different packet. Identity matching makes
    /// the replay verdict timing-independent: an operation the chain
    /// already published is `Published` whenever it is re-presented.
    pub fn publication_state_by_identity(
        &self,
        op_identity: &str,
        excluding_run_id: &str,
    ) -> Result<PublicationState, ReceiptError> {
        let recon = self.publication_reconciliation()?;
        let mut denied = false;
        let mut orphaned_unanchored = false;
        for i in recon.intents.iter().filter(|i| {
            i.op_identity.as_deref() == Some(op_identity) && i.run_id != excluding_run_id
        }) {
            match &i.consumed_by {
                Some(o) if o == "Done" => {
                    return Ok(PublicationState::Published {
                        run_id: i.run_id.clone(),
                    });
                }
                Some(_) => denied = true,
                None if i.anchored => {
                    return Ok(PublicationState::Published {
                        run_id: i.run_id.clone(),
                    });
                }
                None => orphaned_unanchored = true,
            }
        }
        if orphaned_unanchored {
            return Ok(PublicationState::PriorOrphanedUnanchored);
        }
        if denied {
            return Ok(PublicationState::PriorDenied);
        }
        Ok(PublicationState::NoPriorIntent)
    }

    /// Fence digest lookup: has the publication fence seen
    /// `digest` — an operation-identity digest, the same digest
    /// [`Self::publication_state_by_identity`] matches on — in this
    /// chain? Answered from the rebuildable SQLite digest index
    /// ([`crate::fence::FenceIndex`]) after reconciling it to the
    /// verified ledger head: a prepared point query against the
    /// index's unique digest key, never a chain scan. This is the
    /// lookup agents and tooling should use; the classification
    /// fence above remains the dispatcher's authorizing path and
    /// still reads the chain itself.
    pub fn seen(&self, digest: &str) -> Result<bool, ReceiptError> {
        crate::fence::FenceIndex::for_ledger(&self.path).seen(self, digest)
    }

    /// The subset of `digests` the fence has seen, answered by
    /// [`Self::seen`]'s index in ONE set-based pass per chunk (a
    /// VALUES-list join against the digest index) — never a
    /// per-digest query loop.
    pub fn seen_many(
        &self,
        digests: &[&str],
    ) -> Result<std::collections::BTreeSet<String>, ReceiptError> {
        crate::fence::FenceIndex::for_ledger(&self.path).seen_many(self, digests)
    }

    /// Operation-id binding check (publication cluster P0 #1): a
    /// caller-issued `operation_id` is bound, per principal, to the
    /// FIRST operation identity it was used with. Returns the
    /// previously bound identity when an intent in the chain carries
    /// the same (principal, operation_id) with a DIFFERENT identity —
    /// the same key presented for a different intent, which the
    /// protocol rejects. `None` when the binding is fresh or the
    /// presentation matches the bound identity (an idempotent
    /// replay). Only intents that recorded an issued operation_id
    /// participate; content-addressed (default) operations have no
    /// caller binding to violate.
    pub fn operation_binding_conflict(
        &self,
        principal: &str,
        operation_id: &str,
        op_identity: &str,
    ) -> Result<Option<String>, ReceiptError> {
        let recon = self.publication_reconciliation()?;
        for i in &recon.intents {
            if i.principal == principal
                && i.operation_id.as_deref() == Some(operation_id)
                && i.op_identity.as_deref() != Some(op_identity)
            {
                return Ok(i.op_identity.clone());
            }
        }
        Ok(None)
    }

    /// All entries in the canonical chain, read through PL's strict
    /// reader (schema-checked, truncation-refusing).
    pub fn entries(&self) -> Result<Vec<Map<String, Value>>, ReceiptError> {
        with_pl_path(&self.path, pl::ledger::read_strict)
    }

    /// The chain's current head: `(head hash, record count)`, or
    /// `(None, 0)` on an empty ledger.
    pub fn head(&self) -> Result<(Option<String>, usize), ReceiptError> {
        let entries = self.entries()?;
        let head = entries
            .last()
            .and_then(|e| e.get("hash"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        Ok((head, entries.len()))
    }

    /// Verify the canonical chain end to end with PL's own verifier:
    /// prev-hash continuity + hash recomputation over the strict read,
    /// then §56 re-admission of every stored record (L19 — the hash
    /// chain alone authenticates shapes the write path would have
    /// refused). This — never the export view — is the audit path.
    pub fn verify(&self) -> Result<usize, ReceiptError> {
        let entries = self.entries()?;
        let n = with_pl_path(&self.path, || pl::ledger::verify_chain(&entries))?;
        verify_admission(&entries)?;
        Ok(n)
    }

    /// Authenticate every checkpoint in the chain (Sun Eater P4):
    /// the unkeyed hash chain cannot detect a rewrite (PL RT-SWEEP-001),
    /// so governed verification additionally requires each checkpoint
    /// to carry a valid host-key MAC binding (root, records, previous
    /// checkpoint sig) and to name the head at its own position.
    /// Fail-closed: unsigned, forged, stale, or re-anchored
    /// checkpoints are refused, naming the checkpoint's line.
    /// Returns the number of checkpoints authenticated.
    pub fn verify_checkpoints(&self, key: &[u8; 32]) -> Result<usize, ReceiptError> {
        let entries = self.entries()?;
        let n = with_pl_path(&self.path, || {
            // Checkpoint authentication presumes record-hash integrity:
            // chain first, then authenticate.
            pl::ledger::verify_chain(&entries)?;
            pl::checkpoint::verify_checkpoints(&entries, key)
        })?;
        // §56 re-admission (L19): a checkpoint's MAC binds the prefix
        // up to its own position, but the tail past it must still be
        // shape-admissible — re-admit every record here too.
        verify_admission(&entries)?;
        Ok(n)
    }

    /// Repair a crash-torn tail through PL's own repair discipline: the
    /// torn final line is amputated and a `repair` record describing the
    /// removal is appended through the normal locked append. Receipts
    /// whose appends were acknowledged (fsync-before-success) are never
    /// in the torn tail and are never lost.
    pub fn repair_torn_tail(&self) -> Result<pl::ledger::RepairReport, ReceiptError> {
        with_pl_path(&self.path, pl::ledger::repair)
    }

    /// The journal anchor this ledger committed for `run_id` (the latest
    /// one, if the run re-anchored), reconstructed from the receipt.
    pub fn committed_anchor(&self, run_id: &str) -> Result<JournalAnchor, ReceiptError> {
        let entries = self.entries()?;
        let rec = entries
            .iter()
            .rev()
            .find(|e| {
                e.get("kind").and_then(|v| v.as_str()) == Some(KIND_JOURNAL_ANCHOR)
                    && e.get("run_id").and_then(|v| v.as_str()) == Some(run_id)
            })
            .ok_or_else(|| {
                ReceiptError::AnchorRecord(format!("no journal anchor committed for {run_id}"))
            })?;
        let digest = |k: &str| -> Result<[u8; 32], ReceiptError> {
            let s = rec
                .get(k)
                .and_then(|v| v.as_str())
                .ok_or_else(|| ReceiptError::AnchorRecord(format!("anchor missing {k}")))?;
            let bytes = hex::decode(s)
                .map_err(|e| ReceiptError::BadDigest(format!("{k}: {e}")))?;
            bytes
                .try_into()
                .map_err(|_| ReceiptError::BadDigest(format!("{k}: not 32 bytes")))
        };
        Ok(JournalAnchor {
            records: rec
                .get("anchor_records")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| ReceiptError::AnchorRecord("anchor missing anchor_records".into()))?,
            head_digest: digest("anchor_head_digest")?,
            head_state_digest: digest("anchor_head_state_digest")?,
        })
    }

    /// Audit a graphapp journal against the anchor the ledger committed
    /// for its run. Detects exactly what the bare journal chain cannot:
    /// tail truncation and recomputed mid-chain rewrites.
    pub fn audit_journal(
        &self,
        run_id: &str,
        journal: &[JournalRecord],
    ) -> Result<u64, ReceiptError> {
        let anchor = self.committed_anchor(run_id)?;
        verify_against_anchor(journal, &anchor).map_err(ReceiptError::Anchor)
    }

    /// Render the export view (`receipts.json`) from the canonical
    /// chain. The chain is verified first — a view is only ever rendered
    /// from a chain that verifies — then written with PL projection's
    /// atomic write. With `run_id`, the view is filtered to that run's
    /// receipts; the records themselves are the ledger's, unmodified.
    /// The view is regenerable and is never read back as input.
    pub fn export_receipts(
        &self,
        out: &Path,
        run_id: Option<&str>,
    ) -> Result<usize, ReceiptError> {
        let entries = self.entries()?;
        pl::ledger::verify_chain(&entries).map_err(ReceiptError::from)?;
        let view: Vec<Value> = entries
            .iter()
            .filter(|e| {
                run_id.is_none()
                    || e.get("run_id").and_then(|v| v.as_str()) == run_id
            })
            .map(|e| Value::Object(e.clone()))
            .collect();
        let count = view.len();
        pl::projection::atomic_write_json(out, &Value::Array(view))
            .map_err(|e| ReceiptError::Projection(e.to_string()))?;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use graphapp::classes::{Counter, CounterState, Ping};
    use ref_guards::packet::{AuthorityClass, Effect, PacketKey};
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    /// A fresh ledger path under a per-test temp directory.
    fn temp_ledger(name: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "guardwire-graph-2.6-{}-{name}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("ledger.jsonl")
    }

    fn admission_record() -> Map<String, Value> {
        let raw = serde_json::json!({
            "brief_markdown": "write the report",
            "constraint_log": {"version": 1},
            "operation": {"kind": "ReceiptWrite", "path": "/data/out/report.json",
                          "content_sha256": "ab".repeat(32)},
            "claim_text": "the report is written"
        });
        crate::admit_run_request(&raw).unwrap().record
    }

    fn minted_packet() -> ControlPacket {
        let key = PacketKey::from_secret(&[3u8; 32]);
        let grant = key
            .issue_grant("worker", AuthorityClass::Operator, 300, 1_000)
            .unwrap();
        ControlPacket::mint(
            &key,
            &grant,
            "graph",
            "write",
            Effect::ReceiptWrite,
            AuthorityClass::Operator,
            &"cd".repeat(32),
            None,
            Some(300),
            1_000,
        )
        .unwrap()
    }

    /// One full run through the four persist points; returns the
    /// ReceiptRef of the audit verdict (the run's final append).
    fn run_once(sink: &ReceiptSink, run_id: &str) -> ReceiptRef {
        sink.record_admission(run_id, "worker", &admission_record())
            .unwrap();
        sink.record_packet_mint(run_id, "worker", &minted_packet(), 1_005)
            .unwrap();
        sink.record_pipeline_outcome(run_id, "worker", "Done", "observer hash match")
            .unwrap();
        let n = sink.verify().unwrap();
        sink.record_audit_verdict(run_id, "worker", "COMPLETED", n)
            .unwrap()
    }

    // -- (a) two runs, one chain -------------------------------------------

    #[test]
    fn two_runs_share_one_chain_and_the_second_links_the_firsts_head() {
        let sink = ReceiptSink::new(temp_ledger("two-runs"));
        let end1 = run_once(&sink, "run-1");
        let (head1, count1) = sink.head().unwrap();
        assert_eq!(head1.as_deref(), Some(end1.hash.as_str()));
        assert_eq!(count1, 4);

        let end2 = run_once(&sink, "run-2");
        // PL verify passes over both runs' receipts.
        assert_eq!(sink.verify().unwrap(), 8);
        assert_eq!(end2.count, 8);

        let entries = sink.entries().unwrap();
        // Exactly one GENESIS in the whole chain: the very first record.
        assert_eq!(
            entries[0].get("prev_hash").and_then(|v| v.as_str()),
            Some(pl::ledger::GENESIS)
        );
        assert!(entries[1..]
            .iter()
            .all(|e| e.get("prev_hash").and_then(|v| v.as_str()) != Some(pl::ledger::GENESIS)));
        // Prev-hash continuity across the run boundary: run-2's first
        // receipt links run-1's head — per-run genesis is dead (L05).
        let boundary = &entries[count1];
        assert_eq!(boundary.get("run_id").and_then(|v| v.as_str()), Some("run-2"));
        assert_eq!(
            boundary.get("prev_hash").and_then(|v| v.as_str()),
            head1.as_deref()
        );
        // And run-1's history is fully intact after run-2 (L06).
        assert!(entries[..count1]
            .iter()
            .all(|e| e.get("run_id").and_then(|v| v.as_str()) == Some("run-1")));
        // The audit verdict names the head + count it verified.
        let verdict = &entries[count1 - 1];
        assert_eq!(verdict.get("kind").and_then(|v| v.as_str()), Some(KIND_AUDIT_VERDICT));
        assert_eq!(
            verdict.get("verified_records").and_then(|v| v.as_u64()),
            Some(3)
        );
    }

    #[test]
    fn sinks_at_different_paths_are_independent_chains() {
        let a = ReceiptSink::new(temp_ledger("independent-a"));
        let b = ReceiptSink::new(temp_ledger("independent-b"));
        run_once(&a, "run-1");
        assert_eq!(a.verify().unwrap(), 4);
        // b's ledger does not exist yet: strict read of a missing file is
        // an empty chain, and nothing from a leaked into it.
        assert_eq!(b.entries().unwrap().len(), 0);
        assert_eq!(b.head().unwrap(), (None, 0));
    }

    // -- (b) journal tamper detection against the PL-committed anchor ------

    fn engine_with_journal() -> Vec<JournalRecord> {
        let mut engine: graphapp::Engine<Counter, graphapp::SequentialBackend, 16> =
            graphapp::Engine::new(
                Counter { n: 2 },
                graphapp::SequentialBackend,
                2,
                |_| CounterState::default(),
            );
        assert!(engine.inject(0, Ping(1)));
        engine.run(4);
        engine.journal().to_vec()
    }

    /// Recompute a journal from index `from` onward so the bare chain
    /// verifies again — the wholesale-rewrite adversary the unkeyed
    /// chain alone cannot see.
    fn recompute_from(journal: &mut [JournalRecord], from: usize) {
        for i in from..journal.len() {
            let (prev_digest, prev_state) = if i == 0 {
                ([0u8; 32], [0u8; 32])
            } else {
                (journal[i - 1].digest, journal[i - 1].state_digest)
            };
            journal[i].prev_digest = prev_digest;
            journal[i].state_digest =
                JournalRecord::compute_state_digest(&prev_state, journal[i].state_fold, journal[i].tick);
            journal[i].digest = journal[i].compute_digest();
        }
    }

    #[test]
    fn pl_committed_anchor_detects_truncation_and_recomputed_rewrite() {
        let sink = ReceiptSink::new(temp_ledger("anchor"));
        let journal = engine_with_journal();
        assert!(journal.len() > 3);
        let anchor = JournalAnchor::of(&journal).unwrap();
        sink.record_journal_anchor("run-1", "worker", &anchor).unwrap();

        // The honest journal audits clean against the committed anchor.
        assert!(sink.audit_journal("run-1", &journal).is_ok());

        // Tail truncation: the bare chain still verifies (it is a valid
        // prefix), but the anchor's count convicts it.
        let truncated = &journal[..journal.len() - 1];
        assert!(graphapp::journal::verify_chain(truncated).is_ok());
        assert!(matches!(
            sink.audit_journal("run-1", truncated),
            Err(ReceiptError::Anchor(AnchorError::LengthMismatch { .. }))
        ));

        // Recomputed mid-chain rewrite: change a middle record, recompute
        // every downstream digest — the bare chain verifies end to end,
        // and only the PL-committed head convicts it.
        let mut rewritten = journal.clone();
        rewritten[1].processed += 1;
        recompute_from(&mut rewritten, 1);
        assert!(graphapp::journal::verify_chain(&rewritten).is_ok());
        assert!(matches!(
            sink.audit_journal("run-1", &rewritten),
            Err(ReceiptError::Anchor(AnchorError::HeadMismatch))
        ));
    }

    // -- (c) torn tail ------------------------------------------------------

    #[test]
    fn torn_tail_is_detected_and_repaired_without_losing_acknowledged_receipts() {
        let path = temp_ledger("torn-tail");
        let sink = ReceiptSink::new(path.clone());
        sink.record_admission("run-1", "worker", &admission_record())
            .unwrap();
        sink.record_pipeline_outcome("run-1", "worker", "Done", "observer hash match")
            .unwrap();
        let acknowledged: Vec<String> = sink
            .entries()
            .unwrap()
            .iter()
            .map(|e| e["hash"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(acknowledged.len(), 2);

        // A crash mid-append: a partial final line, never fsynced, never
        // acknowledged. Written raw, exactly as a torn write lands.
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            f.write_all(b"{\"kind\":\"packet_mint\",\"run_id\":\"run-1\",\"prin")
                .unwrap();
        }
        // PL's strict reader detects the torn tail; so does the sink.
        assert!(sink.verify().is_err());
        assert!(sink.entries().is_err());

        // PL's repair amputates only the torn line and records the repair.
        let report = sink.repair_torn_tail().unwrap();
        assert_eq!(report.kept_records, 2);
        assert!(report.removed_bytes > 0);
        assert_eq!(report.head_hash, acknowledged[1]);

        // The chain verifies again: both acknowledged receipts intact,
        // plus PL's own repair record — nothing acknowledged was lost.
        let entries = sink.entries().unwrap();
        assert_eq!(sink.verify().unwrap(), 3);
        assert_eq!(entries[0]["hash"].as_str().unwrap(), acknowledged[0]);
        assert_eq!(entries[1]["hash"].as_str().unwrap(), acknowledged[1]);
        assert_eq!(entries[2].get("kind").and_then(|v| v.as_str()), Some("repair"));
    }

    // -- (d) export view ----------------------------------------------------

    #[test]
    fn export_view_is_regenerable_and_never_an_audit_input() {
        let dir = temp_ledger("export").parent().unwrap().to_path_buf();
        let sink = ReceiptSink::new(dir.join("ledger.jsonl"));
        run_once(&sink, "run-1");
        run_once(&sink, "run-2");
        let out = dir.join("receipts.json");

        let n = sink.export_receipts(&out, None).unwrap();
        assert_eq!(n, 8);
        let first: Value =
            serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        assert_eq!(first.as_array().unwrap().len(), 8);

        // Per-run view: only that run's receipts, still ledger records.
        let out1 = dir.join("receipts-run-1.json");
        assert_eq!(sink.export_receipts(&out1, Some("run-1")).unwrap(), 4);
        let view1: Value =
            serde_json::from_str(&std::fs::read_to_string(&out1).unwrap()).unwrap();
        assert!(view1
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e.get("run_id").and_then(|v| v.as_str()) == Some("run-1")));

        // Corrupt the export: the audit path never reads it, so PL
        // verification is unaffected.
        std::fs::write(&out, "garbage — not a chain").unwrap();
        assert_eq!(sink.verify().unwrap(), 8);

        // Delete it entirely and regenerate: the view of record returns,
        // identical, because the ledger — not the view — is the source.
        std::fs::remove_file(&out).unwrap();
        assert_eq!(sink.export_receipts(&out, None).unwrap(), 8);
        let regenerated: Value =
            serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        assert_eq!(regenerated, first);
    }

    // -- §56 admission is fail-closed ---------------------------------------

    #[test]
    fn receipt_admission_refuses_smuggled_and_unknown_records() {
        let sink = ReceiptSink::new(temp_ledger("admission"));
        // A self-asserted `verified` field is outside every allowlist:
        // refused before storage, exactly as §56 requires.
        let mut smuggled = ReceiptSink::base("run-1", "worker", KIND_PIPELINE_OUTCOME);
        smuggled.insert("outcome".into(), Value::String("Done".into()));
        smuggled.insert("verified".into(), Value::Bool(true));
        assert!(matches!(
            sink.append_admitted(smuggled),
            Err(ReceiptError::Admission(_))
        ));
        // Unknown kinds are refused, not improvised.
        let unknown = ReceiptSink::base("run-1", "worker", "self_promotion");
        assert!(matches!(
            sink.append_admitted(unknown),
            Err(ReceiptError::Admission(_))
        ));
        // Missing a required field is refused.
        let mut incomplete = ReceiptSink::base("run-1", "worker", KIND_AUDIT_VERDICT);
        incomplete.insert("verdict".into(), Value::String("COMPLETED".into()));
        assert!(matches!(
            sink.append_admitted(incomplete),
            Err(ReceiptError::Admission(_))
        ));
        // Nothing was stored by any of the refusals.
        assert_eq!(sink.entries().unwrap().len(), 0);
    }

    // -- L19: verify re-admits stored records ------------------------------

    #[test]
    fn verify_rejects_a_stored_record_with_a_smuggled_field() {
        let path = temp_ledger("l19-smuggled");
        let sink = ReceiptSink::new(path.clone());
        run_once(&sink, "run-1");
        assert_eq!(sink.verify().unwrap(), 4);
        // The L19 attack: add an unknown field to the LAST record and
        // recompute its hash. The chain still recomputes end to end —
        // only §56 re-admission sees the smuggled shape.
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = text.lines().map(|s| s.to_string()).collect();
        let last = lines.len() - 1;
        let mut rec: Map<String, Value> = serde_json::from_str(&lines[last]).unwrap();
        rec.insert("smuggled_verified".into(), Value::Bool(true));
        rec.remove("hash");
        let h = pl::canon::hash_record(&Value::Object(rec.clone())).unwrap();
        rec.insert("hash".into(), Value::String(h));
        lines[last] = pl::canon::canonical(&Value::Object(rec)).unwrap();
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        let err = sink.verify().unwrap_err();
        assert!(matches!(err, ReceiptError::VerifyAdmission(_)), "{err:?}");
        let text = err.to_string();
        assert!(text.contains("smuggled_verified"), "{text}");
        assert!(text.contains("line 4"), "{text}");
    }

    #[test]
    fn verify_accepts_pre_h06_mint_shape_and_refuses_partial_h06() {
        let packet = minted_packet();
        // Pre-H-06 shape: a mint receipt with NONE of the five H-06
        // fields — the archived chains' legitimate shape. Accepted.
        let path = temp_ledger("l19-preh06");
        let mut rec = mint_record_map(&packet, 1_005);
        for f in MINT_H06_FIELDS {
            rec.remove(f);
        }
        write_raw_chain(&path, &[rec]);
        let sink = ReceiptSink::new(path);
        assert_eq!(sink.verify().unwrap(), 1);
        // Partial H-06 (one field stripped): no legitimate writer
        // authors this shape — refused at verify, naming the line.
        let path = temp_ledger("l19-partial-h06");
        let mut rec = mint_record_map(&packet, 1_005);
        rec.remove("arguments_hash");
        write_raw_chain(&path, &[rec]);
        let sink = ReceiptSink::new(path);
        let err = sink.verify().unwrap_err();
        assert!(matches!(err, ReceiptError::VerifyAdmission(_)), "{err:?}");
        assert!(err.to_string().contains("partial H-06"), "{err}");
    }

    #[test]
    fn verify_rejects_composition_actor_on_an_ungoverned_kind() {
        let path = temp_ledger("l19-ungoverned");
        let rec = ReceiptSink::base("run-1", "worker", "self_promotion");
        write_raw_chain(&path, &[rec]);
        let sink = ReceiptSink::new(path);
        let err = sink.verify().unwrap_err();
        assert!(matches!(err, ReceiptError::VerifyAdmission(_)), "{err:?}");
    }

    // -- H-06: the five receipt fields, inside the canonical hash -----------

    #[test]
    fn mint_receipt_carries_the_five_h06_fields() {
        let sink = ReceiptSink::new(temp_ledger("h06-fields"));
        let packet = minted_packet();
        sink.record_admission("run-1", "worker", &admission_record())
            .unwrap();
        sink.record_packet_mint("run-1", "worker", &packet, 1_005)
            .unwrap();
        assert_eq!(sink.verify().unwrap(), 2);
        let entries = sink.entries().unwrap();
        let mint = &entries[1];
        // New records carry the current PL schema version.
        assert_eq!(
            mint.get("schema").and_then(|v| v.as_i64()),
            Some(pl::ledger::SCHEMA)
        );
        // Each field is bound to its packet/host source, not invented:
        // arguments_hash is the packet's own op binding, approver_did
        // the grant's principal, policy_version the clause-set digest,
        // issued_at the packet's issuance, completed_at the host clock
        // the caller sampled at mint completion.
        assert_eq!(
            mint["arguments_hash"].as_str(),
            Some(packet.op_digest.as_str())
        );
        assert_eq!(
            mint["approver_did"].as_str(),
            Some(packet.authorized_by_id.as_str())
        );
        assert_eq!(
            mint["policy_version"].as_str(),
            Some(packet.clause_set.as_str())
        );
        assert_eq!(mint["issued_at"].as_u64(), Some(packet.issued_at));
        assert_eq!(mint["completed_at"].as_u64(), Some(1_005));
    }

    #[test]
    fn tampering_with_any_of_the_five_h06_fields_fails_verification_naming_the_record() {
        let path = temp_ledger("h06-tamper");
        let sink = ReceiptSink::new(path.clone());
        run_once(&sink, "run-1");
        assert_eq!(sink.verify().unwrap(), 4);
        let pristine = std::fs::read_to_string(&path).unwrap();
        // The mint receipt is the second record (line 2): admission,
        // mint, outcome, verdict. Mutating any one of the five fields
        // on the stored record must break its canonical hash, and the
        // chain error must name that record.
        for field in [
            "arguments_hash",
            "approver_did",
            "policy_version",
            "issued_at",
            "completed_at",
        ] {
            let mut lines: Vec<String> =
                pristine.lines().map(|s| s.to_string()).collect();
            let mut rec: Value = serde_json::from_str(&lines[1]).unwrap();
            match field {
                "issued_at" | "completed_at" => {
                    let v = rec[field].as_u64().unwrap();
                    rec[field] = Value::Number((v + 1).into());
                }
                "approver_did" => {
                    rec[field] = Value::String("mallory".into());
                }
                _ => {
                    rec[field] = Value::String("0".repeat(64));
                }
            }
            lines[1] = serde_json::to_string(&rec).unwrap();
            std::fs::write(&path, lines.join("\n") + "\n").unwrap();
            let err = sink
                .verify()
                .expect_err("a tampered H-06 field must fail verification");
            let text = err.to_string();
            assert!(
                text.contains("line 2"),
                "tampered {field}: the error must name the record, got: {text}"
            );
            // Restore: the pristine chain verifies again.
            std::fs::write(&path, &pristine).unwrap();
            assert_eq!(sink.verify().unwrap(), 4);
        }
    }

    #[test]
    fn mint_receipt_policy_pinning_refuses_a_run_pinned_to_another_set() {
        let sink = ReceiptSink::new(temp_ledger("h06-policy"));
        // The test packet is minted under the GENESIS clause set.
        let packet = minted_packet();
        let genesis = ref_guards::packet::genesis_clause_set_digest();
        assert_eq!(packet.clause_set, genesis);
        sink.record_packet_mint("run-1", "worker", &packet, 1_005)
            .unwrap();
        // A run pinned to the set the receipt names: accepted.
        sink.verify_mint_receipt_policy(&packet.packet_hash, &genesis)
            .unwrap();
        // A run pinned to a rotated set: refused at the receipt layer,
        // naming the same ClauseSetMismatch discipline as the packet's.
        let rotated = "2c".repeat(32);
        let err = sink
            .verify_mint_receipt_policy(&packet.packet_hash, &rotated)
            .unwrap_err();
        assert!(matches!(err, ReceiptError::PolicyMismatch { .. }));
        assert!(
            err.to_string().contains("ClauseSetMismatch"),
            "refusal must name ClauseSetMismatch: {err}"
        );
        // A packet with no mint receipt in this chain is not refused
        // here — the packet's own pinned verification governs it.
        sink.verify_mint_receipt_policy(&"ff".repeat(32), &rotated)
            .unwrap();
    }

    #[test]
    fn v1_and_v2_records_verify_in_one_chain() {
        let path = temp_ledger("h06-mixed");
        // A v1 record stored exactly as a pre-H-06 writer stored it:
        // schema 1, hash computed over its own bytes.
        let mut legacy = Map::new();
        legacy.insert("kind".into(), Value::String(KIND_PIPELINE_OUTCOME.into()));
        legacy.insert("run_id".into(), Value::String("run-0".into()));
        legacy.insert("principal".into(), Value::String("worker".into()));
        legacy.insert("actor".into(), Value::String(RECEIPT_ACTOR.into()));
        legacy.insert("outcome".into(), Value::String("Done".into()));
        legacy.insert("schema".into(), Value::Number(1.into()));
        legacy.insert(
            "prev_hash".into(),
            Value::String(pl::ledger::GENESIS.into()),
        );
        legacy.insert(
            "recorded_at".into(),
            Value::String("2026-12-01T00:00:00Z".into()),
        );
        let h = pl::canon::hash_record(&Value::Object(legacy.clone())).unwrap();
        legacy.insert("hash".into(), Value::String(h));
        let line = pl::canon::canonical(&Value::Object(legacy)).unwrap();
        std::fs::write(&path, format!("{line}\n")).unwrap();

        // New appends stamp the current schema and extend the v1 chain;
        // the mixed chain verifies end to end.
        let sink = ReceiptSink::new(path);
        sink.record_pipeline_outcome("run-1", "worker", "Done", "observer hash match")
            .unwrap();
        let entries = sink.entries().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].get("schema").and_then(|v| v.as_i64()), Some(1));
        assert_eq!(
            entries[1].get("schema").and_then(|v| v.as_i64()),
            Some(pl::ledger::SCHEMA)
        );
        assert_eq!(sink.verify().unwrap(), 2);
    }

    // -- P2: the strict mint-receipt gate, adversarial battery ------------
    //
    // Sun Eater Priority 2 (Total Assurance Closure): every governed
    // production path routes through `verify_mint_receipt` — the
    // dispatcher calls it on the injection path, the merge-minted
    // path, and the merge-presented path, in each case BEFORE the
    // seam is entered. This battery attacks that shared gate with the
    // directive §5 classes: missing, stripped (malformed), forged,
    // unbound (different policy), foreign (different chain / different
    // packet), and argument-mismatched receipts. Every case must deny
    // with the failure class named; the genuine receipt is the control.

    /// The record map `record_packet_mint` authors for `packet`, minus
    /// PL's own fields — raw material for receipts the sink's §56
    /// admission would never store (stripped / re-labelled), which can
    /// therefore only reach a chain through a writer that bypasses
    /// admission. The gate must refuse them anyway.
    fn mint_record_map(packet: &ControlPacket, completed_at: u64) -> Map<String, Value> {
        let mut m = ReceiptSink::base("run-1", "worker", KIND_PACKET_MINT);
        m.insert("lane".into(), Value::String(packet.lane.clone()));
        m.insert("action".into(), Value::String(packet.action.clone()));
        m.insert(
            "effect".into(),
            Value::String(format!("{:?}", packet.effect)),
        );
        m.insert("op_digest".into(), Value::String(packet.op_digest.clone()));
        m.insert(
            "packet_hash".into(),
            Value::String(packet.packet_hash.clone()),
        );
        m.insert(
            "authorized_by".into(),
            Value::String(format!("{:?}", packet.authorized_by)),
        );
        m.insert(
            "authorized_by_id".into(),
            Value::String(packet.authorized_by_id.clone()),
        );
        m.insert(
            "clause_set".into(),
            Value::String(packet.clause_set.clone()),
        );
        m.insert(
            "arguments_hash".into(),
            Value::String(packet.op_digest.clone()),
        );
        m.insert(
            "approver_did".into(),
            Value::String(packet.authorized_by_id.clone()),
        );
        m.insert(
            "policy_version".into(),
            Value::String(packet.clause_set.clone()),
        );
        m.insert("issued_at".into(), Value::Number(packet.issued_at.into()));
        m.insert("completed_at".into(), Value::Number(completed_at.into()));
        m
    }

    /// Write records to `path` as a PL chain, stamping schema /
    /// prev_hash / hash / recorded_at exactly as PL's append does.
    fn write_raw_chain(path: &Path, records: &[Map<String, Value>]) {
        let mut prev = pl::ledger::GENESIS.to_string();
        let mut lines = Vec::new();
        for r in records {
            let mut rec = r.clone();
            rec.insert("schema".into(), Value::Number(pl::ledger::SCHEMA.into()));
            rec.insert("prev_hash".into(), Value::String(prev.clone()));
            rec.insert(
                "recorded_at".into(),
                Value::String("2026-12-01T00:00:00Z".into()),
            );
            let h = pl::canon::hash_record(&Value::Object(rec.clone())).unwrap();
            rec.insert("hash".into(), Value::String(h.clone()));
            prev = h;
            lines.push(pl::canon::canonical(&Value::Object(rec)).unwrap());
        }
        std::fs::write(path, lines.join("\n") + "\n").unwrap();
    }

    /// A second, distinct packet: same key and grant shape as
    /// `minted_packet`, different operation digest.
    fn other_packet() -> ControlPacket {
        let key = PacketKey::from_secret(&[3u8; 32]);
        let grant = key
            .issue_grant("worker", AuthorityClass::Operator, 300, 1_000)
            .unwrap();
        ControlPacket::mint(
            &key,
            &grant,
            "graph",
            "write",
            Effect::ReceiptWrite,
            AuthorityClass::Operator,
            &"ef".repeat(32),
            None,
            Some(300),
            1_000,
        )
        .unwrap()
    }

    #[test]
    fn p2_genuine_mint_receipt_passes_the_strict_gate() {
        let sink = ReceiptSink::new(temp_ledger("p2-control"));
        let packet = minted_packet();
        sink.record_packet_mint("run-1", "worker", &packet, 1_005)
            .unwrap();
        let genesis = ref_guards::packet::genesis_clause_set_digest();
        sink.verify_mint_receipt(&packet, &genesis).unwrap();
    }

    #[test]
    fn p2_missing_mint_receipt_fails_closed() {
        let genesis = ref_guards::packet::genesis_clause_set_digest();
        let packet = minted_packet();
        // (a) No receipt at all: an empty chain.
        let empty = ReceiptSink::new(temp_ledger("p2-missing-empty"));
        let err = empty.verify_mint_receipt(&packet, &genesis).unwrap_err();
        assert!(
            matches!(err, ReceiptError::MintReceiptMissing { .. }),
            "{err:?}"
        );
        assert!(err.to_string().contains("mint receipt missing"), "{err}");
        // A chain holding other receipts but no mint for this packet.
        let other = ReceiptSink::new(temp_ledger("p2-missing-other"));
        other
            .record_pipeline_outcome("run-1", "worker", "Done", "observer hash match")
            .unwrap();
        let err = other.verify_mint_receipt(&packet, &genesis).unwrap_err();
        assert!(
            matches!(err, ReceiptError::MintReceiptMissing { .. }),
            "{err:?}"
        );
    }

    #[test]
    fn p2_stripped_h06_field_fails_closed() {
        let genesis = ref_guards::packet::genesis_clause_set_digest();
        let packet = minted_packet();
        // (b) Each of the five H-06 fields, stripped in turn from an
        // otherwise genuine, correctly hashed receipt. §56 admission
        // would refuse to store these; a raw writer can — the gate
        // must refuse them at verification time. The policy_version
        // case is the regression test for the strict check's own
        // finding: the clause_set fallback must not rescue it here.
        for field in [
            "arguments_hash",
            "approver_did",
            "policy_version",
            "issued_at",
            "completed_at",
        ] {
            let path = temp_ledger("p2-stripped");
            let mut rec = mint_record_map(&packet, 1_005);
            rec.remove(field);
            write_raw_chain(&path, &[rec]);
            let sink = ReceiptSink::new(path);
            let err = sink.verify_mint_receipt(&packet, &genesis).unwrap_err();
            assert!(
                matches!(err, ReceiptError::MintReceiptMalformed { .. }),
                "stripped {field}: expected Malformed, got {err:?}"
            );
        }
    }

    #[test]
    fn p2_forged_field_value_fails_closed() {
        let genesis = ref_guards::packet::genesis_clause_set_digest();
        let packet = minted_packet();
        let path = temp_ledger("p2-forged");
        let sink = ReceiptSink::new(path.clone());
        sink.record_packet_mint("run-1", "worker", &packet, 1_005)
            .unwrap();
        let pristine = std::fs::read_to_string(&path).unwrap();
        // (c) Forge a bound field without re-sealing: the binding
        // check names it Unbound before the chain hash is consulted.
        let mut rec: Value = serde_json::from_str(pristine.trim()).unwrap();
        rec["op_digest"] = Value::String("0".repeat(64));
        std::fs::write(&path, serde_json::to_string(&rec).unwrap() + "\n").unwrap();
        let err = sink.verify_mint_receipt(&packet, &genesis).unwrap_err();
        assert!(
            matches!(err, ReceiptError::MintReceiptUnbound { ref field, .. } if field == "op_digest"),
            "{err:?}"
        );
        // Forge a field the binding cannot compare (completed_at is
        // host-clock evidence, bound to no packet value): the tampered
        // hash is caught by the chain verification the gate runs last.
        let mut rec: Value = serde_json::from_str(pristine.trim()).unwrap();
        rec["completed_at"] = Value::Number(9_999.into());
        std::fs::write(&path, serde_json::to_string(&rec).unwrap() + "\n").unwrap();
        let err = sink.verify_mint_receipt(&packet, &genesis).unwrap_err();
        assert!(
            matches!(err, ReceiptError::MintReceiptMalformed { .. }),
            "{err:?}"
        );
        assert!(
            err.to_string().contains("chain verification failed"),
            "{err}"
        );
        // Restore: the genuine chain passes the gate again.
        std::fs::write(&path, &pristine).unwrap();
        sink.verify_mint_receipt(&packet, &genesis).unwrap();
    }

    #[test]
    fn p2_receipt_under_another_policy_fails_closed() {
        let sink = ReceiptSink::new(temp_ledger("p2-unbound-policy"));
        let packet = minted_packet();
        sink.record_packet_mint("run-1", "worker", &packet, 1_005)
            .unwrap();
        // (d) The receipt is genuine, but the run is pinned to a
        // rotated clause set: the receipt's policy binding refuses,
        // naming the same ClauseSetMismatch discipline as the packet's.
        let rotated = "2c".repeat(32);
        let err = sink.verify_mint_receipt(&packet, &rotated).unwrap_err();
        assert!(
            matches!(err, ReceiptError::PolicyMismatch { .. }),
            "{err:?}"
        );
        assert!(err.to_string().contains("ClauseSetMismatch"), "{err}");
    }

    #[test]
    fn p2_foreign_chain_and_foreign_packet_fail_closed() {
        let genesis = ref_guards::packet::genesis_clause_set_digest();
        let packet = minted_packet();
        let foreign = other_packet();
        assert_ne!(packet.packet_hash, foreign.packet_hash);
        // (e) The chain holds a genuine mint receipt — for a DIFFERENT
        // packet (the stale/foreign case: provenance that belongs to
        // another mint). For this packet the chain names nothing.
        let sink = ReceiptSink::new(temp_ledger("p2-foreign"));
        sink.record_packet_mint("run-9", "worker", &foreign, 1_005)
            .unwrap();
        let err = sink.verify_mint_receipt(&packet, &genesis).unwrap_err();
        assert!(
            matches!(err, ReceiptError::MintReceiptMissing { .. }),
            "{err:?}"
        );
        // The mirror: the packet whose receipt IS in the chain
        // verifies — the refusal above is about provenance, not the
        // chain being unusable.
        sink.verify_mint_receipt(&foreign, &genesis).unwrap();
    }

    #[test]
    fn p2_arguments_hash_not_binding_this_operation_fails_closed() {
        let genesis = ref_guards::packet::genesis_clause_set_digest();
        let packet = minted_packet();
        // (f) A correctly hashed receipt whose arguments_hash names a
        // different operation than the one the packet binds.
        let path = temp_ledger("p2-arghash");
        let mut rec = mint_record_map(&packet, 1_005);
        rec.insert("arguments_hash".into(), Value::String("ef".repeat(32)));
        write_raw_chain(&path, &[rec]);
        let sink = ReceiptSink::new(path);
        let err = sink.verify_mint_receipt(&packet, &genesis).unwrap_err();
        assert!(
            matches!(err, ReceiptError::MintReceiptUnbound { ref field, .. } if field == "arguments_hash"),
            "{err:?}"
        );
    }

    #[test]
    fn p2_relabelled_receipt_for_another_packet_fails_closed() {
        let genesis = ref_guards::packet::genesis_clause_set_digest();
        let packet = minted_packet();
        let foreign = other_packet();
        // A receipt minted for `foreign`, re-labelled with this
        // packet's hash (cross-packet substitution): the search finds
        // it by hash, the binding refuses it field by field.
        let path = temp_ledger("p2-relabel");
        let mut rec = mint_record_map(&foreign, 1_005);
        rec.insert(
            "packet_hash".into(),
            Value::String(packet.packet_hash.clone()),
        );
        write_raw_chain(&path, &[rec]);
        let sink = ReceiptSink::new(path);
        let err = sink.verify_mint_receipt(&packet, &genesis).unwrap_err();
        assert!(
            matches!(err, ReceiptError::MintReceiptUnbound { .. }),
            "{err:?}"
        );
    }
}
