//! dispatcher — the production execution path of the composed organism
//! (wave 2 follow-through: the capability gap was that guardwire-graph
//! was proven only inside `cargo test`).
//!
//! This binary is what an operator runs. It is host-layer code: the
//! host key enters only through the environment
//! (`HOST_BOUNDARY_GRANT_KEY_HEX`, host-boundary's default grant-key
//! variable), principals and resource policies come from a host-side
//! config file, and the run side supplies exactly one thing — a
//! run-request file containing a `ScenarioWork` and nothing else.
//! Authority-shaped fields in the request are schema errors at
//! admission, exactly as the crate's tests prove.
//!
//! Two seams are driven for real:
//!
//! * **injection** — a `ScMsg::Correct` evidence rewrite into a live
//!   graphapp `SelfCorrect` engine, through the injection seam
//!   (reserve → kernel pipeline → journal-anchor verify → confirm in
//!   the durable effect log). The message's provenance is stated by
//!   the OPERATOR on the command line (`--provenance`): it classifies
//!   the ingress channel, which is a host-layer fact — it is never
//!   read from run data.
//! * **merge** — a Governor proposal citing evidence artifacts on
//!   disk, through the merge seam (proposal → kernel Claim → trinary
//!   resolution over the host evidence store → digest-bound packet →
//!   PromotionGate → `mark_applied`). The materialized message is then
//!   delivered to a settled SelfCorrect engine over the same graph —
//!   the Governor door's own effect, gated by the merge seam itself
//!   (graphapp's shipped spike delivers `Correct` the same way, as a
//!   host action; the injection seam governs host-originated
//!   injections, the merge seam governs materializations).
//!
//! Seam parameters (destination, message, proposal, evidence digests)
//! ride in the request's `constraint_log` — the ScenarioWork's own
//! work-description field. They describe work; they carry no
//! authority, and admission hashes the brief/claim around them.
//!
//! Every run appends its receipts to ONE Proof Ledger chain via the
//! crate's `ReceiptSink` (admission, packet mint, pipeline outcome,
//! journal anchor, audit verdict) and persists the engine journal
//! next to its run report, so a later `verify` invocation — a
//! separate process, no shared state — can re-verify the PL chain
//! with PL's own verifier and audit the journal against the anchor
//! the ledger committed.
//!
//! Governance posture (Sun Eater P7): the host config's `posture`
//! field selects `"production"` (the default when the field is
//! ABSENT) or `"development"` (only when named explicitly). In
//! production posture no governance mechanism may be off, absent or
//! defaulted: the config must name a `clause_set.compile_report`
//! whose compiled set is NONEMPTY and evaluable (a bare digest pins
//! identity without predicates — refused; an absent clause_set
//! selects the empty GENESIS set — refused), must declare an
//! `execution_boundary`, an injection run must state `--provenance`
//! explicitly (the CLI default is the most-trusted class and is not
//! inherited), the P3 fault-injection environment switch refuses the
//! run, `probe` mode refuses to execute, and `verify` (which takes
//! `--posture`, default production) requires `$PL_CKPT_KEY` and at
//! least one authenticated checkpoint in the chain. Development
//! posture preserves every legacy behaviour above, loudly, for the
//! test harnesses that name it.
//!
//! P7 audit addition: the merge path's graphapp Governor is also a
//! governance mechanism, and it was NOT covered above — the
//! dispatcher constructed it from `GovernorPolicy::default()`,
//! whose `enforce_permissions` is `false`, so the PERMISSION-01
//! authority gate never evaluated in the production composition.
//! The host config now carries a `governor_policy` section
//! (`enforce_permissions` + the grants the composition issues);
//! production posture refuses a config where the gate would be off,
//! and a merge whose proposer holds no configured grant for the
//! exercised class is refused by the gate and receipted as a
//! PERMISSION-01 denial.
//!
//! Policy-version pinning (wave 3 task 3.6): the host config names the
//! host's compiled clause set — `clause_set.compile_report` pointing at
//! an `mf compile` report on disk (its `clause_set_digest` is read from
//! the file), or `clause_set.digest` directly; absent means the GENESIS
//! set (the canonical empty compiled set) — a development-posture
//! behaviour since P7 (see above). Every packet the run mints
//! binds that digest, and the seams verify presented packets against
//! it: after a policy rotation, a packet minted under the old set is
//! refused with `ClauseSetMismatch`. The merge seam can export its
//! minted packet (`--packet-out`) and present a previously minted one
//! (`--packet-in`) — the cross-process shape in which rotation bites:
//! a packet minted by one dispatcher process, consumed by another
//! after the host's policy has moved on.
//!
//! Predicate evaluation (Sun Eater P1B): when the config names a
//! compile report, the compiled artifacts next to it are loaded and
//! bound to the pinned digest by recomputation, and their predicates
//! are EVALUATED in this path — against the raw run request before
//! admission, against presented and minted packets before
//! materialization, and against journal records before their anchor
//! is committed. A violation is a governed denial (exit 2) receipted
//! in the Proof Ledger, naming the violated constraint.
//!
//! Publication fencing (Sun Eater P3): before either seam's governed
//! effect, the run appends a durable `publication_intent` receipt to
//! the Proof Ledger — fsync'd by PL's append before the effect is
//! attempted — bound to the packet hash and op digest (plus the
//! effect-log key for injections, the Governor decision digest for
//! merges). The run's pipeline outcome consumes the intent; an intent
//! no outcome consumes is orphaned, and the `reconcile` mode names
//! orphaned intents and orphaned effects (publications no intent
//! declared; effect-log keys no intent names) distinctly after a
//! restart. The merge seam is additionally FENCED by the intent: a
//! packet whose publication already happened in this chain (intent
//! consumed by "Done", or an orphaned intent whose run committed a
//! journal anchor) is refused as ALREADY_PERFORMED before
//! materialization — merges previously had no replay protection at
//! all. The merge outcome is recorded only AFTER the delivery effect
//! and its journal-anchor commitment, so a "Done" outcome in the
//! chain implies the effect and its evidence both exist.
//!
//! Execution boundaries (Sun Eater P6, assurance E01/E02/E10):
//! when the host config declares `execution_boundary`
//! (`cpu_seconds`, `wall_seconds`), the `run` and `probe` modes
//! execute under a supervisor: this process re-executes itself as a
//! child that installs RLIMIT_CPU, Landlock path policy (only the
//! run's declared paths) and a deny-by-default seccomp-BPF filter
//! before reading the request, while the parent enforces the
//! wall-clock watchdog and receipts a `BoundaryViolation` pipeline
//! outcome when the child dies by a boundary signal (SIGSYS /
//! SIGXCPU / watchdog SIGKILL). Before P6 the work ran in-process
//! with no OS confinement at all. The `probe` mode drives hostile
//! work units (socket, escape-read, hang, compute) through the same
//! seam for acceptance proof. A config without `execution_boundary`
//! keeps the legacy unconfined path — named as a remaining
//! deficiency in the P6 receipt, not silently upgraded.
//!
//! Fault injection (assurance testing only, development posture
//! only since P7): if the environment variable
//! `GUARDWIRE_DISPATCHER_CRASH_AFTER_INTENT` is set, the
//! dispatcher aborts itself immediately after the publication intent
//! append succeeds — the crash-between-intent-and-effect case, on
//! demand. Every durable write before that point is write+fsync, so
//! SIGABRT here is durability-equivalent to SIGKILL. The variable is
//! environment-only (like the host key); no config or run data can
//! set it. Under production posture a run refuses to start while
//! the variable is set.
//!
//! CATE hooks + the typed tool-error contract (Sun Eater Arcade
//! harvest C5/C1): the host config may declare `hooks` — policy
//! data naming Access/Pre/Post hook points, in-process handlers,
//! and an explicit per-hook `failure_mode` (`fail_closed` /
//! `fail_open`). Production posture refuses a hook whose failure
//! mode is unstated (P7: failure behaviour is never a default).
//! Access hooks decide seam visibility and Pre hooks gate the raw
//! request — both after the compiled-policy evaluation, before
//! admission — and a hook denial is a governed denial (exit 2,
//! PL-receipted, naming the hook). Post hooks transform the
//! delivered report after the audit verdict has bound the run's
//! outcome (redaction governs delivery, never the ledger). A hook
//! failure follows its stated mode: fail-closed denies/fails,
//! fail-open proceeds with the incident on the report. Governed
//! denials on these paths also carry the C1 typed error projection
//! (`error`: kind / message / can_retry — developer-side detail
//! never enters it) from `guardwire_graph::toolerr`.
//!
//! Cancellation, leases and verified termination (Sun Eater P10,
//! assurance E09): the `workrun` mode executes one long-running
//! work item under a supervisor, leased from the estate's durable
//! lease queue (`ref-lease-queue` over SQLite — claim, heartbeat,
//! and a completion that re-checks holder identity and lease
//! expiry, which is the publication fence: the worker publishes
//! its effect BY completing its lease, so a fenced holder's late
//! publication is refused and records nothing). The `cancel` mode
//! is a governed operation: it writes a durable cancel token
//! (tmp + rename + fsync) into the host's cancel directory and
//! appends a `cancellation_request` receipt to the Proof Ledger.
//! The worker polls the token and stops cooperatively (exit 3);
//! the supervisor polls it too and, after the host config's
//! `work_lease.cancel_grace_ms`, kills the worker — the E09 kill
//! fallback. Only after `wait()` has reaped the worker (death
//! confirmed by the kernel) and the lease has been fenced does
//! the supervisor append the `termination_verified` receipt
//! naming the cause, the death, the post-fencing lease state and
//! whether the effect was ever published. Before P10 this binary
//! had no cancellation at all, and no lease existed on any work
//! item on this path.
//!
//! Universal enforcement coverage (Sun Eater, operator-review
//! follow-up to P10): the lease discipline now covers the `run`
//! seams too — with `--leases` and a host-stated `work_lease`
//! policy, injection and merge runs claim their work (effect key
//! / packet hash) under the run's principal before the P3
//! publication intent, prove the fence before the effect, and
//! publish BY completing the lease; a stale holder's late
//! publication is refused and receipted. Cancel tokens are
//! authenticated operations: HMAC-signed under the host key in
//! the `$PL_CKPT_KEY` slot (the P4 checkpoint pattern — not wsig,
//! not the envelope key), binding work id, lease id, principal
//! and reason; a forged, unsigned, cross-work or cross-principal
//! token is receipted Denied and the work continues. Claimant
//! identity is the host principal itself, validated against the
//! config's principal registry and recorded in the lease by the
//! queue — only the owning principal can heartbeat, complete or
//! cancel a lease. And termination no longer stays UNKNOWN when
//! a supervisor dies: the supervisor leaves a durable supervision
//! record (worker pid, lease, claimant), and `reconcile
//! --leases` resolves dead-supervisor items to a receipted
//! terminal state — `termination_verified` witnessed by the
//! reconcile check when the worker is gone, a bounded Unverified
//! while the worker still lives (it keeps its lease, and may
//! still publish through the fence until the lease expires or
//! is retired).
//!
//! Cancel replay closure (Sun Eater dogfood wave 2, finding
//! 5.5): cancel is idempotent per attempt — a replayed cancel
//! against a live lease returns the existing request without a
//! second receipt or token — and a cancel against an item with
//! no live lease (Queued between attempts is where a cancelled
//! item retires) records intent in the Proof Ledger ONLY: no
//! token is ever minted unbound to a live lease, tokens naming
//! lease `"none"` are refused at evaluation, and the principal
//! check (lease claimant, else the recorded owner) runs before
//! any `cancellation_request` is written, so a foreign principal
//! cannot receipt a cancel against work it does not own.
//!
//! Exit codes: 0 = COMPLETED or ALREADY_PERFORMED (idempotent
//! replay); 2 = DENIED (a governed refusal — the system working);
//! 3 = UNVERIFIED / ABORTED / RESERVED_UNKNOWN; 1 = dispatcher error
//! (config, admission, I/O) before any governed outcome existed.

use fabric_dispatch::idem::{
    DurableEffectLog, EffectKind, EffectReceipt, IdempotentOutcome, IdempotencyLog,
};
use fabric_types::TaskId;
use graphapp::journal::{JournalAnchor, JournalRecord};
use graphapp::merge::{
    EvidenceClass, EvidenceRef, Governor, GovernorPolicy, Grant, GrantScope, GraphSnapshot,
    MergeKind, MergeProposal, PermissionClass, ProposalPayload, PropositionContext,
    Verdict as GovVerdict,
};
use graphapp::selfcorrect::{oracle_values, run_until_quiet, ScGraph, SelfCorrect};
use graphapp::{Engine, ScMsg, SequentialBackend};
use guardwire_graph::injection::{
    execute_prepared, prepare_injection, InjectionOutcome, Provenance,
};
use guardwire_graph::merge::{materialize, materialization_packet, EvidenceStore, MaterializeError};
use guardwire_graph::confine::{apply_execution_boundary, BoundarySpec};
use guardwire_graph::hooks::{
    apply_post_output, AccessOutcome, HookChain, PostOutcome, PreOutcome, ResolvedHook,
};
use guardwire_graph::toolerr::ToolError;
use guardwire_graph::worklease::{
    cancel_token_path, evaluate_cancel, list_supervision_records, mint_claim_credential,
    pid_alive, verify_claim_commitment, write_cancel_token, write_supervision_record,
    CancelVerdict, SupervisionRecord, WorkLeasePolicy, WorkLeases,
};
use guardwire_graph::{
    admit_run_request, AssembledRun, AssemblyOptions, Host, PublicationState, ReceiptSink,
    ResourcePolicy,
};
use host_boundary::{CapabilityRef, PrincipalSpec, ResourcePolicyRef};
use ref_guards::packet::{
    clause_set_digest, genesis_clause_set_digest, valid_clause_set_digest, AuthorityClass,
    ControlPacket, Effect,
};
use ref_guards::predicate::{eval as predicate_eval, truthy as predicate_truthy};
use ref_guards::replay::sha256_hex;
use ref_guards::resource::Budgets;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

// ---------------------------------------------------------------------------
// The dogfood substrate: a small self-correcting graph (the same shape
// graphapp's merge fixtures use — evidence A=0, B=1; X=2 deps [0];
// Y=3 deps [1]; Z=4 deps [2]). Topology is substrate data, chosen by
// the host; a run request names nodes, never topology.
// ---------------------------------------------------------------------------

fn dogfood_graph() -> ScGraph {
    let mut g = ScGraph {
        n: 5,
        is_evidence: vec![true, true, false, false, false],
        evidence_value: vec![10, 20, 0, 0, 0],
        layer: vec![0, 0, 1, 1, 2],
        deps: vec![vec![], vec![], vec![0], vec![1], vec![2]],
        dependents: Vec::new(),
    };
    g.finalize();
    g
}

type DogfoodEngine = Engine<SelfCorrect, SequentialBackend, 16>;

fn settled_engine(graph: &ScGraph) -> DogfoodEngine {
    let closure_graph = graph.clone();
    let mut eng = Engine::<SelfCorrect, SequentialBackend, 16>::new(
        SelfCorrect::new(graph.clone()),
        SequentialBackend,
        graph.n,
        move |id| SelfCorrect::initial_state(&closure_graph, id),
    );
    run_until_quiet(&mut eng, 10_000);
    eng
}

// ---------------------------------------------------------------------------
// Host-side configuration (operator's file — never run data)
// ---------------------------------------------------------------------------

struct HostSettings {
    key_id: String,
    operator: String,
    principal: String,
    resource_policy_ref: String,
    promotion_capability: String,
    principals: Vec<PrincipalSpec>,
    policies: Vec<(String, ResourcePolicy)>,
    assembly: AssemblyOptions,
    /// The host's compiled clause-set digest (task 3.6): read from the
    /// `mf compile` report the config names, given directly, or the
    /// GENESIS set when the config names none.
    /// Execution boundary (Sun Eater P6): the host config's optional
    /// `execution_boundary` declaration. When present, `run` and
    /// `probe` execute under a supervisor: this process re-executes
    /// itself as a child that installs RLIMIT_CPU, Landlock path
    /// policy and a deny-by-default seccomp filter before any work,
    /// while the parent enforces the wall-clock watchdog and receipts
    /// boundary kills into the Proof Ledger.
    boundary: Option<BoundaryCfg>,
    /// Governance posture (Sun Eater P7): `true` unless the host
    /// config explicitly declares `"posture": "development"`. In
    /// production posture every governance mechanism this composition
    /// has must be ON: a compiled, nonempty, evaluable clause set, an
    /// execution boundary, explicit injection provenance, an
    /// enforcing PERMISSION-01 governor policy, and (for verify)
    /// authenticated checkpoints. Absence of a declaration is
    /// production — silence never selects the weaker posture.
    production: bool,
    /// Governor (PERMISSION-01) policy data from the host config's
    /// `governor_policy` section (Sun Eater P7 audit).
    governor: GovernorCfg,
    clause_set_digest: String,
    /// The compiled constraints of the pinned set (Sun Eater P1B):
    /// loaded from the `predicates.json` sitting next to the compile
    /// report the config names, and bound to `clause_set_digest` by
    /// recomputing the digest over the artifact bytes. Empty when the
    /// config pins a bare digest or nothing (the GENESIS set compiles
    /// to zero constraints; a bare digest names a set whose artifacts
    /// this host was not given, so there is nothing evaluable to load).
    predicates: Vec<CompiledConstraint>,
    /// CATE hooks (Sun Eater Arcade C5): the host config's `hooks`
    /// array, parsed and posture-resolved at config time by
    /// `guardwire_graph::hooks::parse_hook_configs`. Every hook's
    /// failure mode is stated policy data — in production posture an
    /// unstated failure mode is a config error (P7). Empty when the
    /// config declares no hooks: the seams then run exactly as before.
    hooks: Vec<ResolvedHook>,
    /// Work-lease policy (Sun Eater P10 policy, engaged on the
    /// `run` seams by the enforcement-coverage lane): the host
    /// config's optional `work_lease` object, parsed with the same
    /// stated-never-defaulted validation as the workrun/cancel
    /// modes. When a `run` invocation also passes `--leases`, the
    /// injection and merge seams execute under this lease policy:
    /// claim before the publication intent, publication = lease
    /// completion. Absent here, the seams run exactly as before.
    work_lease: Option<WorkLeasePolicy>,
}

/// The host config's `execution_boundary` values (Sun Eater P6).
#[derive(Debug, Clone, Copy)]
struct BoundaryCfg {
    cpu_seconds: u64,
    wall_seconds: u64,
}

/// Governor policy data for the merge path (Sun Eater P7 audit):
/// graphapp's PERMISSION-01 gate is policy data per EPISTEMIC-
/// AUTHORITY §5.1 — `GovernorPolicy::default()` carries
/// `enforce_permissions: false`, so a composition that constructs
/// the Governor from the default runs its merges with the authority
/// gate OFF. The host config's `governor_policy` section is where
/// this composition supplies the answers: whether the gate
/// enforces, and the grants the Governor issues into its journal
/// before selection. Production posture requires enforcement ON
/// (see `parse_governor_policy`); a proposal whose proposer holds
/// no configured grant for the class its kind exercises is refused
/// by the gate, sealed as a PERMISSION-01 rejection.
#[derive(Debug, Clone)]
struct GovernorCfg {
    enforce_permissions: bool,
    grants: Vec<GovernorGrantCfg>,
}

/// One configured Governor grant: the composition-side issuance
/// record. Converted to a graphapp `Grant` (whose id is the
/// content hash of these fields) and issued into the Governor's
/// journal at merge time; the proposal names it via `grant_ref`
/// when subject and class match.
#[derive(Debug, Clone)]
struct GovernorGrantCfg {
    subject: u32,
    class: PermissionClass,
    scope: GrantScope,
    context: PropositionContext,
    issuer: u32,
    issued_at: u64,
    expiry: Option<u64>,
}

/// Environment marker set by the supervisor on the confined child.
/// Environment-only (like the host key and the P3 crash hook): no
/// config or run data can make a process believe it is the child.
const CONFINED_CHILD_ENV: &str = "GUARDWIRE_DISPATCHER_CONFINED_CHILD";

/// One compiled constraint from `mf compile`'s `predicates.json`:
/// a JSON-Logic predicate over the fields of the surface it targets.
#[derive(Debug, Clone)]
struct CompiledConstraint {
    id: String,
    kind: String,
    target: String,
    predicate: Value,
}

fn s(v: &Value, key: &str) -> Result<String, String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(|x| x.to_string())
        .ok_or_else(|| format!("host config: missing string field {key}"))
}

/// Resolve the config's `clause_set` naming (task 3.6). The digest is
/// host material: it comes from the compiler's output on disk or from
/// the operator's config directly — never from run data. Relative
/// report paths resolve against the config file's directory.
///
/// P1B: when the config names a compile report, the compiled artifacts
/// next to it (`constraints.json`, `predicates.json` — the compiler's
/// own output layout) are loaded too, and the digest is RECOMPUTED
/// over their bytes: artifacts that do not hash to the report's
/// `clause_set_digest` are refused at config time, so the predicates
/// evaluated in the run path are provably the pinned set's, never a
/// substituted neighbour file. Missing or malformed artifacts fail
/// closed the same way — a host that names a compiled policy set but
/// cannot produce its artifacts does not run.
fn parse_clause_set(
    raw: &Value,
    config_dir: &Path,
    production: bool,
) -> Result<(String, Vec<CompiledConstraint>), String> {
    let cs = match raw.get("clause_set") {
        None => {
            // P7: the GENESIS set is the canonical EMPTY compiled
            // set. In production posture an absent clause_set is not
            // a policy at all — refuse, never silently run unpinned.
            if production {
                return Err(
                    "host config: production posture requires clause_set.compile_report \
                     naming a compiled policy set — an absent clause_set selects the \
                     GENESIS (empty) set, which is not a production policy (Sun Eater P7)"
                        .to_string(),
                );
            }
            return Ok((genesis_clause_set_digest(), Vec::new()));
        }
        Some(v) => v,
    };
    if let Some(d) = cs.get("digest").and_then(|v| v.as_str()) {
        if !valid_clause_set_digest(d) {
            return Err(format!("host config: clause_set.digest {d:?} is not a SHA-256 digest"));
        }
        // P7: a bare digest pins set IDENTITY only; it loads no
        // evaluable predicates (P1B deficiency 1). Production
        // posture requires evaluation, not just identity.
        if production {
            return Err(
                "host config: production posture requires clause_set.compile_report — \
                 a bare clause_set.digest pins set identity but loads no evaluable \
                 predicates, so policy evaluation would silently not exist (Sun Eater P7)"
                    .to_string(),
            );
        }
        return Ok((d.to_string(), Vec::new()));
    }
    if let Some(rel) = cs.get("compile_report").and_then(|v| v.as_str()) {
        let path = if Path::new(rel).is_absolute() {
            PathBuf::from(rel)
        } else {
            config_dir.join(rel)
        };
        let report = read_json(&path)?;
        let d = report
            .get("clause_set_digest")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                format!("host config: {} carries no clause_set_digest", path.display())
            })?;
        if !valid_clause_set_digest(d) {
            return Err(format!(
                "host config: clause_set_digest in {} is not a SHA-256 digest",
                path.display()
            ));
        }
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        let cons_path = dir.join("constraints.json");
        let pred_path = dir.join("predicates.json");
        let cons_bytes = std::fs::read(&cons_path).map_err(|e| {
            format!(
                "host config: reading compiled constraints {}: {e} (a pinned compile report \
                 without its artifacts cannot be evaluated — fail closed)",
                cons_path.display()
            )
        })?;
        let pred_bytes = std::fs::read(&pred_path).map_err(|e| {
            format!(
                "host config: reading compiled predicates {}: {e} (a pinned compile report \
                 without its artifacts cannot be evaluated — fail closed)",
                pred_path.display()
            )
        })?;
        let recomputed = clause_set_digest(&cons_bytes, &pred_bytes);
        if recomputed != d {
            return Err(format!(
                "host config: compiled artifacts next to {} hash to clause set {recomputed}, \
                 but the report pins {d} — refusing to evaluate an unbound policy set",
                path.display()
            ));
        }
        let preds: Value = serde_json::from_slice(&pred_bytes).map_err(|e| {
            format!("host config: parsing {}: {e}", pred_path.display())
        })?;
        let obj = preds.as_object().ok_or_else(|| {
            format!("host config: {} is not a constraint object", pred_path.display())
        })?;
        let mut out = Vec::with_capacity(obj.len());
        for (id, c) in obj {
            let field = |k: &str| -> Result<String, String> {
                c.get(k)
                    .and_then(|v| v.as_str())
                    .map(|x| x.to_string())
                    .ok_or_else(|| {
                        format!(
                            "host config: constraint {id} in {} carries no string field {k}",
                            pred_path.display()
                        )
                    })
            };
            out.push(CompiledConstraint {
                id: id.clone(),
                kind: field("kind")?,
                target: field("target")?,
                predicate: c.get("predicate").cloned().ok_or_else(|| {
                    format!(
                        "host config: constraint {id} in {} carries no predicate",
                        pred_path.display()
                    )
                })?,
            });
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        // P7: a compile report whose artifacts compile to ZERO
        // constraints is an empty policy wearing a policy's name
        // (the pre-P1 state of the organism manual). Production
        // posture requires a nonempty enforceable set.
        if production && out.is_empty() {
            return Err(format!(
                "host config: compiled clause set in {} is EMPTY (0 constraints) — \
                 production posture requires a nonempty enforceable policy (Sun Eater P7)",
                path.display()
            ));
        }
        return Ok((d.to_string(), out));
    }
    Err("host config: clause_set must name \"digest\" or \"compile_report\"".to_string())
}

// ---------------------------------------------------------------------------
// Compiled-policy predicate evaluation (Sun Eater P1B)
//
// The pinned clause set's predicates are evaluated in the production
// path, at the seams where the surfaces they govern enter or are
// minted — BEFORE the effect those surfaces authorize:
//
// * the raw run request, before schema admission (a planted authority
//   field is a governed, receipted denial naming the constraint, not
//   an unreceipted schema error);
// * a presented packet's raw JSON and a freshly minted packet, before
//   materialization;
// * each journal record, before its anchor is committed to the ledger.
//
// Routing is deterministic and carries no constraint IDs: a `require`
// constraint applies to a surface iff its target is a field of that
// surface's schema (packet `clause_set`; journal `state_digest` /
// `prev_digest` / `digest`); a `forbid` constraint applies to the two
// untrusted JSON objects that enter the host from outside (the run
// request, a presented packet) — a forbidden field must not ride in
// on either. Evaluation errors violate (the kernel evaluator already
// fails closed; a predicate that cannot be evaluated cannot be
// claimed to hold).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicySurface {
    Request,
    Packet,
    Journal,
}

impl PolicySurface {
    fn name(self) -> &'static str {
        match self {
            PolicySurface::Request => "run request",
            PolicySurface::Packet => "packet",
            PolicySurface::Journal => "journal record",
        }
    }
    /// The surface schema's own fields — the routing table for
    /// `require` constraints.
    fn fields(self) -> &'static [&'static str] {
        match self {
            PolicySurface::Request => {
                &["brief_markdown", "constraint_log", "operation", "claim_text"]
            }
            PolicySurface::Packet => &[
                "lane",
                "action",
                "effect",
                "op_digest",
                "authorized_by",
                "authorized_by_id",
                "packet_hash",
                "prev_hash",
                "issued_at",
                "expires_at",
                "clause_set",
            ],
            PolicySurface::Journal => &[
                "tick",
                "hlc_physical",
                "hlc_logical",
                "processed",
                "dropped",
                "state_fold",
                "state_digest",
                "prev_digest",
                "digest",
            ],
        }
    }
}

fn constraint_applies(c: &CompiledConstraint, surface: PolicySurface) -> bool {
    match c.kind.as_str() {
        "require" => surface.fields().contains(&c.target.as_str()),
        "forbid" => matches!(surface, PolicySurface::Request | PolicySurface::Packet),
        // An unknown kind applies everywhere and its check below fails
        // closed: an unrecognized compiled constraint is never silently
        // skipped.
        _ => true,
    }
}

/// Evaluate the pinned set against one surface object. Returns the
/// denial detail naming the first violated constraint, or None when
/// every applicable constraint holds. Semantics are the compiler's
/// (see mf's predicate_for / the P1 evidence tool): a `require` holds
/// when its predicate is truthy; a `forbid` is violated when its
/// predicate is truthy.
fn evaluate_policy(
    constraints: &[CompiledConstraint],
    surface: PolicySurface,
    data: &Value,
) -> Option<String> {
    for c in constraints {
        if !constraint_applies(c, surface) {
            continue;
        }
        let violated = match predicate_eval(&c.predicate, data) {
            Ok(v) => match c.kind.as_str() {
                "require" => !predicate_truthy(&v),
                "forbid" => predicate_truthy(&v),
                _ => true,
            },
            Err(_) => true,
        };
        if violated {
            return Some(format!(
                "compiled policy violation: constraint {} ({} {}) violated by the {} — \
                 denied before effect",
                c.id,
                c.kind,
                c.target,
                surface.name()
            ));
        }
    }
    None
}

/// Resolve the config's `governor_policy` section (Sun Eater P7
/// audit). The graphapp Governor's PERMISSION-01 gate is a
/// governance mechanism of this composition, and its off state is
/// graphapp's library default (`GovernorPolicy::default()`), not a
/// composition choice — so production posture treats an absent
/// section, or `enforce_permissions` absent/not-true, exactly like
/// an absent clause set: a config refusal, never a silent run with
/// the gate off. Development posture keeps the library default
/// available for the harnesses that name it. Grants are policy
/// data: subject, class, scope and validity window are the host's
/// issuance decisions; the Governor only records and evaluates.
fn parse_governor_policy(raw: &Value, production: bool) -> Result<GovernorCfg, String> {
    let sec = match raw.get("governor_policy") {
        None => {
            if production {
                return Err(
                    "host config: production posture requires governor_policy with \
                     enforce_permissions: true — an absent governor_policy selects \
                     graphapp's GovernorPolicy::default(), whose PERMISSION-01 \
                     authority gate is OFF (Sun Eater P7 audit)"
                        .to_string(),
                );
            }
            return Ok(GovernorCfg {
                enforce_permissions: false,
                grants: Vec::new(),
            });
        }
        Some(v) => v,
    };
    let enforce = sec
        .get("enforce_permissions")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if production && !enforce {
        return Err(
            "host config: production posture requires governor_policy.\
             enforce_permissions: true — the PERMISSION-01 authority gate may \
             not be off in a production composition (Sun Eater P7 audit)"
                .to_string(),
        );
    }
    let mut grants = Vec::new();
    if let Some(arr) = sec.get("grants") {
        let arr = arr
            .as_array()
            .ok_or("host config: governor_policy.grants must be an array")?;
        for g in arr {
            let subject = g
                .get("subject")
                .and_then(|v| v.as_u64())
                .ok_or("host config: governor_policy.grants[].subject must be a number")?
                as u32;
            let class = match g.get("class").and_then(|v| v.as_str()) {
                Some("QueryExpansion") => PermissionClass::QueryExpansion,
                Some("Export") => PermissionClass::Export,
                Some("LogicalInference") => PermissionClass::LogicalInference,
                Some("Execution") => PermissionClass::Execution,
                Some("CanonicalPromotion") => PermissionClass::CanonicalPromotion,
                other => {
                    return Err(format!(
                        "host config: governor_policy.grants[].class {other:?} not recognized"
                    ))
                }
            };
            let scope = match g.get("scope") {
                None => GrantScope::ContextWide,
                Some(Value::String(s)) if s == "context_wide" => GrantScope::ContextWide,
                Some(Value::String(other)) => {
                    return Err(format!(
                        "host config: governor_policy.grants[].scope {other:?} not recognized \
                         (want \"context_wide\" or {{\"target\": n}})"
                    ))
                }
                Some(v) => match v.get("target").and_then(|t| t.as_u64()) {
                    Some(t) => GrantScope::Target(t as u32),
                    None => {
                        return Err(
                            "host config: governor_policy.grants[].scope must be \
                             \"context_wide\" or {\"target\": n}"
                                .to_string(),
                        )
                    }
                },
            };
            let context = match g.get("context") {
                None => PropositionContext::default(),
                Some(c) => PropositionContext {
                    time_window: c.get("time_window").and_then(|v| v.as_u64()).unwrap_or(0),
                    scope: c.get("scope").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
                    abstraction: c.get("abstraction").and_then(|v| v.as_u64()).unwrap_or(0) as u8,
                },
            };
            grants.push(GovernorGrantCfg {
                subject,
                class,
                scope,
                context,
                issuer: g
                    .get("issuer")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(u32::MAX as u64) as u32,
                issued_at: g.get("issued_at").and_then(|v| v.as_u64()).unwrap_or(0),
                expiry: g.get("expiry").and_then(|v| v.as_u64()),
            });
        }
    }
    Ok(GovernorCfg {
        enforce_permissions: enforce,
        grants,
    })
}

fn parse_host_config(raw: &Value, config_dir: &Path) -> Result<HostSettings, String> {
    // Governance posture (Sun Eater P7): absent means PRODUCTION.
    // The weaker posture exists only when the host config names it
    // explicitly — `"posture": "development"` — and any other value
    // is a config error, never a silent selection.
    let production = match raw.get("posture").and_then(|v| v.as_str()) {
        None | Some("production") => true,
        Some("development") => false,
        Some(other) => {
            return Err(format!(
                "host config: posture {other:?} not recognized (want \"production\" | \"development\")"
            ))
        }
    };
    let mut principals = Vec::new();
    for p in raw
        .get("principals")
        .and_then(|v| v.as_array())
        .ok_or("host config: principals must be an array")?
    {
        let caps = p
            .get("max_capabilities")
            .and_then(|v| v.as_array())
            .ok_or("host config: principal.max_capabilities must be an array")?
            .iter()
            .filter_map(|c| c.as_str().map(|c| c.to_string()))
            .collect();
        principals.push(PrincipalSpec {
            name: s(p, "name")?,
            display_name: p
                .get("display_name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            max_capabilities: caps,
            audience: p
                .get("audience")
                .and_then(|v| v.as_str())
                .map(|a| a.to_string()),
        });
    }
    let mut policies = Vec::new();
    for (name, p) in raw
        .get("policies")
        .and_then(|v| v.as_object())
        .ok_or("host config: policies must be an object")?
    {
        let strs = |k: &str| -> Vec<String> {
            p.get(k)
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|x| x.to_string()))
                        .collect()
                })
                .unwrap_or_default()
        };
        let budgets = p.get("budgets").cloned().unwrap_or(Value::Null);
        policies.push((
            name.clone(),
            ResourcePolicy {
                allow: strs("allow"),
                protect: strs("protect"),
                budgets: Budgets {
                    disk_bytes: budgets
                        .get("disk_bytes")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0),
                    calls: budgets.get("calls").and_then(|v| v.as_u64()).unwrap_or(0),
                },
            },
        ));
    }
    // Work-lease policy for the `run` seams (enforcement
    // coverage): the same stated-never-defaulted parsing the
    // workrun/cancel modes apply (see `work_cfg`), shared so the
    // two paths can never disagree about what the host stated.
    let work_lease = parse_work_lease_policy(raw)?;
    let asm = raw.get("assembly").cloned().unwrap_or(Value::Null);
    let max_class = match asm.get("max_class").and_then(|v| v.as_str()) {
        Some("Operator") => AuthorityClass::Operator,
        Some("Policy") => AuthorityClass::Policy,
        Some("System") => AuthorityClass::System,
        Some("ModelDraft") => AuthorityClass::ModelDraft,
        other => return Err(format!("host config: assembly.max_class {other:?} not recognized")),
    };
    let u64f = |k: &str, d: u64| asm.get(k).and_then(|v| v.as_u64()).unwrap_or(d);
    let (clause_set_digest, predicates) = parse_clause_set(raw, config_dir, production)?;
    let governor = parse_governor_policy(raw, production)?;
    let hooks = guardwire_graph::hooks::parse_hook_configs(raw.get("hooks"), production)?;
    let boundary = match raw.get("execution_boundary") {
        None => {
            // P7: P6's boundary is a governance mechanism, not an
            // optimization. A production config that declares no
            // boundary would run its work unconfined — refuse.
            if production {
                return Err(
                    "host config: production posture requires execution_boundary \
                     {cpu_seconds, wall_seconds} — unconfined execution is available \
                     only under an explicit \"posture\": \"development\" (Sun Eater P7)"
                        .to_string(),
                );
            }
            None
        }
        Some(b) => {
            let cpu = b.get("cpu_seconds").and_then(|v| v.as_u64()).unwrap_or(0);
            let wall = b.get("wall_seconds").and_then(|v| v.as_u64()).unwrap_or(0);
            if cpu == 0 || wall == 0 {
                return Err(
                    "host config: execution_boundary requires positive cpu_seconds and wall_seconds"
                        .to_string(),
                );
            }
            Some(BoundaryCfg {
                cpu_seconds: cpu,
                wall_seconds: wall,
            })
        }
    };
    Ok(HostSettings {
        key_id: s(raw, "key_id")?,
        operator: s(raw, "operator")?,
        principal: raw
            .get("principal")
            .and_then(|v| v.as_str())
            .unwrap_or("worker")
            .to_string(),
        resource_policy_ref: s(raw, "resource_policy_ref")?,
        promotion_capability: s(raw, "promotion_capability")?,
        principals,
        policies,
        assembly: AssemblyOptions {
            max_class,
            grant_ttl_secs: u64f("grant_ttl_secs", 300),
            packet_ttl_secs: u64f("packet_ttl_secs", 300),
            max_attempts: u64f("max_attempts", 3) as u32,
            stall_limit: u64f("stall_limit", 3) as u32,
        },
        boundary,
        production,
        governor,
        clause_set_digest,
        predicates,
        hooks,
        work_lease,
    })
}

fn build_host(cfg: &HostSettings) -> Result<Host, String> {
    let mut host = Host::from_env_var(
        host_boundary::GRANT_KEY_ENV,
        &cfg.key_id,
        &cfg.operator,
        &cfg.principals,
        ResourcePolicyRef(cfg.resource_policy_ref.clone()),
        CapabilityRef(cfg.promotion_capability.clone()),
    )
    .map_err(|e| format!("host construction failed: {e}"))?;
    for (name, policy) in &cfg.policies {
        host.register_policy(name, policy.clone());
    }
    host.set_clause_set_digest(&cfg.clause_set_digest)
        .map_err(|e| format!("host clause-set pinning refused: {e}"))?;
    Ok(host)
}

// ---------------------------------------------------------------------------
// Journal persistence (run artifact; the verify mode's input)
// ---------------------------------------------------------------------------

fn journal_json(journal: &[JournalRecord]) -> Value {
    let hx = |b: &[u8; 32]| hex::encode(b);
    Value::Array(
        journal
            .iter()
            .map(|r| {
                json!({
                    "tick": r.tick,
                    "hlc_physical": r.hlc_physical,
                    "hlc_logical": r.hlc_logical,
                    "processed": r.processed,
                    "dropped": r.dropped,
                    "state_fold": r.state_fold,
                    "state_digest": hx(&r.state_digest),
                    "prev_digest": hx(&r.prev_digest),
                    "digest": hx(&r.digest),
                })
            })
            .collect(),
    )
}

fn journal_from_json(raw: &Value) -> Result<Vec<JournalRecord>, String> {
    let arr = raw.as_array().ok_or("journal file is not an array")?;
    let mut out = Vec::with_capacity(arr.len());
    for r in arr {
        let u = |k: &str| r.get(k).and_then(|v| v.as_u64()).unwrap_or(0);
        let d = |k: &str| -> Result<[u8; 32], String> {
            let h = r
                .get(k)
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("journal record missing {k}"))?;
            hex::decode(h)
                .map_err(|e| format!("journal {k}: {e}"))?
                .try_into()
                .map_err(|_| format!("journal {k}: not 32 bytes"))
        };
        out.push(JournalRecord {
            tick: u("tick"),
            hlc_physical: u("hlc_physical"),
            hlc_logical: u("hlc_logical"),
            processed: u("processed"),
            dropped: u("dropped"),
            state_fold: u("state_fold"),
            state_digest: d("state_digest")?,
            prev_digest: d("prev_digest")?,
            digest: d("digest")?,
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

struct Args {
    mode: String,
    config: Option<PathBuf>,
    request: Option<PathBuf>,
    ledger: Option<PathBuf>,
    effects: Option<PathBuf>,
    evidence_dir: Option<PathBuf>,
    out_dir: Option<PathBuf>,
    journal: Option<PathBuf>,
    run_id: Option<String>,
    provenance: String,
    /// P7: whether `--provenance` was stated explicitly. The default
    /// value in `provenance` is a development-posture convenience
    /// only; production posture refuses an injection whose ingress
    /// classification nobody stated (silence must not select the
    /// most-trusted class).
    provenance_explicit: bool,
    origin: String,
    principal: Option<String>,
    packet_out: Option<PathBuf>,
    packet_in: Option<PathBuf>,
    kind: Option<String>,
    /// P7: verify-mode posture override (`--posture production |
    /// development`); absent means production.
    posture: Option<String>,
    /// P10: the work item's id (`workrun` / `cancel` modes).
    work_id: Option<String>,
    /// P10: durable lease-store path (`workrun` / `cancel` modes).
    leases: Option<PathBuf>,
    /// P10: how long the work runs before it publishes (`workrun`).
    duration_ms: Option<u64>,
    /// P10: cancellation reason (`cancel` mode).
    reason: Option<String>,
    /// P10: the work ignores cancel tokens (`workrun`, proof of the
    /// kill fallback). Stated as `--stubborn true`.
    stubborn: bool,
}

fn parse_args() -> Result<Args, String> {
    let argv: Vec<String> = std::env::args().collect();
    let mut a = Args {
        mode: argv.get(1).cloned().unwrap_or_else(|| "run".to_string()),
        config: None,
        request: None,
        ledger: None,
        effects: None,
        evidence_dir: None,
        out_dir: None,
        journal: None,
        run_id: None,
        provenance: "operator".to_string(),
        provenance_explicit: false,
        origin: "dispatcher-cli".to_string(),
        principal: None,
        packet_out: None,
        packet_in: None,
        kind: None,
        posture: None,
        work_id: None,
        leases: None,
        duration_ms: None,
        reason: None,
        stubborn: false,
    };
    let mut i = 2;
    while i < argv.len() {
        let (flag, val) = (argv[i].as_str(), argv.get(i + 1).cloned());
        let need = |f: &str| val.clone().ok_or_else(|| format!("{f} needs a value"));
        match flag {
            "--config" => a.config = Some(PathBuf::from(need(flag)?)),
            "--request" => a.request = Some(PathBuf::from(need(flag)?)),
            "--ledger" => a.ledger = Some(PathBuf::from(need(flag)?)),
            "--effects" => a.effects = Some(PathBuf::from(need(flag)?)),
            "--evidence-dir" => a.evidence_dir = Some(PathBuf::from(need(flag)?)),
            "--out-dir" => a.out_dir = Some(PathBuf::from(need(flag)?)),
            "--journal" => a.journal = Some(PathBuf::from(need(flag)?)),
            "--run-id" => a.run_id = Some(need(flag)?),
            "--provenance" => {
                a.provenance = need(flag)?;
                a.provenance_explicit = true;
            }
            "--posture" => a.posture = Some(need(flag)?),
            "--origin" => a.origin = need(flag)?,
            "--principal" => a.principal = Some(need(flag)?),
            "--packet-out" => a.packet_out = Some(PathBuf::from(need(flag)?)),
            "--packet-in" => a.packet_in = Some(PathBuf::from(need(flag)?)),
            "--kind" => a.kind = Some(need(flag)?),
            "--work-id" => a.work_id = Some(need(flag)?),
            "--leases" => a.leases = Some(PathBuf::from(need(flag)?)),
            "--duration-ms" => {
                a.duration_ms = Some(
                    need(flag)?
                        .parse()
                        .map_err(|_| "--duration-ms must be a non-negative integer".to_string())?,
                )
            }
            "--reason" => a.reason = Some(need(flag)?),
            "--stubborn" => a.stubborn = need(flag)? == "true",
            other => return Err(format!("unknown argument {other}")),
        }
        i += 2;
    }
    Ok(a)
}

/// Read a 32-byte host key from a 64-hex file (the dogfood host-key
/// discipline: mode 600, delivered by path, value never printed).
fn read_ckpt_key(path: &str) -> Result<[u8; 32], String> {
    let t = std::fs::read_to_string(path)
        .map_err(|_| "checkpoint key unavailable".to_string())?;
    let t = t.trim();
    if t.len() != 64 || !t.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("checkpoint key malformed (want 64 hex chars)".into());
    }
    let mut k = [0u8; 32];
    for i in 0..32 {
        k[i] = u8::from_str_radix(&t[2 * i..2 * i + 2], 16)
            .map_err(|_| "checkpoint key malformed".to_string())?;
    }
    Ok(k)
}

fn read_json(path: &Path) -> Result<Value, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("parsing {}: {e}", path.display()))
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The canonical message bytes the injection packet binds: the payload
/// identity the dispatcher delivers, in one documented encoding.
fn canonical_msg_bytes(msg: &ScMsg) -> Vec<u8> {
    match msg {
        ScMsg::Correct { new_value } => format!("correct:{new_value}").into_bytes(),
        ScMsg::Update {
            value,
            version,
            slot,
        } => format!("update:{value}:{version}:{slot}").into_bytes(),
    }
}

fn parse_sc_msg(raw: &Value) -> Result<ScMsg, String> {
    if let Some(c) = raw.get("Correct") {
        let new_value = c
            .get("new_value")
            .and_then(|v| v.as_i64())
            .ok_or("injection.message.Correct.new_value must be an integer")?;
        return Ok(ScMsg::Correct { new_value });
    }
    Err("injection.message: only {\"Correct\": {\"new_value\": N}} is supported \
         (Update is actor-to-actor traffic, not a host injection)"
        .to_string())
}

// ---------------------------------------------------------------------------
// Packet export / presentation (task 3.6): a ControlPacket is data; its
// fields are public and its seal is self-verifying. Exporting the minted
// packet lets a LATER dispatcher process present it to the merge seam —
// which is exactly when a policy rotation must refuse it.
// ---------------------------------------------------------------------------

fn effect_from_name(name: &str) -> Result<Effect, String> {
    match name {
        "Read" => Ok(Effect::Read),
        "ReceiptWrite" => Ok(Effect::ReceiptWrite),
        "Enqueue" => Ok(Effect::Enqueue),
        "GraphCandidate" => Ok(Effect::GraphCandidate),
        "GraphMaterialize" => Ok(Effect::GraphMaterialize),
        "Export" => Ok(Effect::Export),
        "ExternalMessage" => Ok(Effect::ExternalMessage),
        "Destructive" => Ok(Effect::Destructive),
        other => Err(format!("packet file: unknown effect {other:?}")),
    }
}

fn authority_from_name(name: &str) -> Result<AuthorityClass, String> {
    match name {
        "ModelDraft" => Ok(AuthorityClass::ModelDraft),
        "System" => Ok(AuthorityClass::System),
        "Policy" => Ok(AuthorityClass::Policy),
        "Operator" => Ok(AuthorityClass::Operator),
        other => Err(format!("packet file: unknown authority class {other:?}")),
    }
}

fn packet_to_json(p: &ControlPacket) -> Value {
    json!({
        "lane": p.lane,
        "action": p.action,
        "effect": format!("{:?}", p.effect),
        "op_digest": p.op_digest,
        "authorized_by": format!("{:?}", p.authorized_by),
        "authorized_by_id": p.authorized_by_id,
        "packet_hash": p.packet_hash,
        "prev_hash": p.prev_hash,
        "issued_at": p.issued_at,
        "expires_at": p.expires_at,
        "clause_set": p.clause_set,
    })
}

fn packet_from_json(v: &Value) -> Result<ControlPacket, String> {
    let gs = |k: &str| -> Result<String, String> {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(|x| x.to_string())
            .ok_or_else(|| format!("packet file: missing string field {k}"))
    };
    let gu = |k: &str| -> Result<u64, String> {
        v.get(k)
            .and_then(|x| x.as_u64())
            .ok_or_else(|| format!("packet file: missing integer field {k}"))
    };
    Ok(ControlPacket {
        lane: gs("lane")?,
        action: gs("action")?,
        effect: effect_from_name(&gs("effect")?)?,
        op_digest: gs("op_digest")?,
        authorized_by: authority_from_name(&gs("authorized_by")?)?,
        authorized_by_id: gs("authorized_by_id")?,
        packet_hash: gs("packet_hash")?,
        prev_hash: v
            .get("prev_hash")
            .and_then(|x| x.as_str())
            .map(|x| x.to_string()),
        issued_at: gu("issued_at")?,
        expires_at: v.get("expires_at").and_then(|x| x.as_u64()),
        clause_set: gs("clause_set")?,
    })
}

fn outcome_word(o: &InjectionOutcome) -> &'static str {
    match o {
        InjectionOutcome::Confirmed { .. } => "Done",
        InjectionOutcome::AlreadyPerformed(_) => "AlreadyPerformed",
        InjectionOutcome::Denied(_) => "Denied",
        InjectionOutcome::Aborted(_) => "Aborted",
        InjectionOutcome::Unverified(_) => "Unverified",
        InjectionOutcome::ReservedUnknown { .. } => "ReservedUnknown",
    }
}

// ---------------------------------------------------------------------------
// Run report
// ---------------------------------------------------------------------------

struct Reporter {
    map: Map<String, Value>,
}

impl Reporter {
    fn new() -> Self {
        Reporter { map: Map::new() }
    }
    fn set(&mut self, k: &str, v: Value) {
        self.map.insert(k.to_string(), v);
    }
    fn line(&self, k: &str, v: &Value) {
        println!("{k}: {v}");
    }
    fn finish(&self, out_dir: &Path) -> Result<(), String> {
        let text = serde_json::to_string_pretty(&Value::Object(self.map.clone()))
            .map_err(|e| e.to_string())?;
        std::fs::write(out_dir.join("report.json"), format!("{text}\n"))
            .map_err(|e| format!("writing report: {e}"))?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Modes
// ---------------------------------------------------------------------------

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("dispatcher: {e}");
            return ExitCode::from(1);
        }
    };
    match args.mode.as_str() {
        // Sun Eater P6: when the host config declares an execution
        // boundary, `run` and `probe` execute under a supervisor —
        // this process re-executes itself as a confined child (see
        // supervise_mode). The marker is environment-only, so a child
        // never re-supervises itself.
        "run" | "probe" => {
            if std::env::var_os(CONFINED_CHILD_ENV).is_none() {
                if let Some(cfg) = boundary_declared(&args) {
                    return supervise_mode(&args, cfg);
                }
            }
            if args.mode == "probe" {
                probe_mode(&args)
            } else {
                run_mode(&args)
            }
        }
        "verify" => verify_mode(&args),
        "reconcile" => reconcile_mode(&args),
        // Sun Eater P10: leased long-running work under a supervisor
        // (this process claims the lease and re-executes itself as
        // the worker; the marker is environment-only), and the
        // governed cancel operation.
        "workrun" => {
            if std::env::var_os(WORK_CHILD_ENV).is_some() {
                work_child_mode(&args)
            } else {
                workrun_mode(&args)
            }
        }
        "cancel" => cancel_mode(&args),
        other => {
            eprintln!("dispatcher: unknown mode {other} (want: run | verify | reconcile | probe | workrun | cancel)");
            ExitCode::from(1)
        }
    }
}

/// The boundary a host config declares, read minimally by the
/// supervisor (the child re-parses the full config itself). None
/// when the config names no `execution_boundary` — the legacy
/// unconfined path, unchanged — or when the config cannot be read
/// (the child's full parse will surface that error properly).
fn boundary_declared(args: &Args) -> Option<BoundaryCfg> {
    let path = args.config.as_ref()?;
    let raw = read_json(path).ok()?;
    let b = raw.get("execution_boundary")?;
    let cpu = b.get("cpu_seconds").and_then(|v| v.as_u64())?;
    let wall = b.get("wall_seconds").and_then(|v| v.as_u64())?;
    if cpu == 0 || wall == 0 {
        return None;
    }
    Some(BoundaryCfg {
        cpu_seconds: cpu,
        wall_seconds: wall,
    })
}

/// Supervisor (Sun Eater P6): spawn this same binary as a confined
/// child with the original argv, enforce the wall-clock watchdog,
/// and — when the child dies by a boundary signal — append the
/// receipted BoundaryViolation outcome to the Proof Ledger. A child
/// killed by its own confinement (SIGSYS from the seccomp filter,
/// SIGXCPU from RLIMIT_CPU, SIGKILL from this watchdog) cannot
/// receipt itself; the receipt is the supervisor's job, exactly as
/// the litebox host receipts its guests' deaths. Normal child exits
/// (including governed denials, exit 2) propagate unchanged.
fn supervise_mode(args: &Args, cfg: BoundaryCfg) -> ExitCode {
    use std::os::unix::process::ExitStatusExt;
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("dispatcher supervisor: current_exe: {e}");
            return ExitCode::from(1);
        }
    };
    let argv: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let mut child = match std::process::Command::new(&exe)
        .args(&argv)
        .env(CONFINED_CHILD_ENV, "1")
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("dispatcher supervisor: spawning confined child: {e}");
            return ExitCode::from(1);
        }
    };
    let pid = child.id();
    let start = std::time::Instant::now();
    let wall = std::time::Duration::from_secs(cfg.wall_seconds);
    let mut watchdog = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if start.elapsed() > wall {
                    watchdog = true;
                    let _ = child.kill();
                    match child.wait() {
                        Ok(s) => break s,
                        Err(e) => {
                            eprintln!("dispatcher supervisor: waiting after kill: {e}");
                            return ExitCode::from(1);
                        }
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => {
                eprintln!("dispatcher supervisor: waiting on child: {e}");
                return ExitCode::from(1);
            }
        }
    };
    if let Some(code) = status.code() {
        return ExitCode::from(u8::try_from(code).unwrap_or(1));
    }
    let sig = status.signal().unwrap_or(0);
    let elapsed = start.elapsed();
    let cause = match (sig, watchdog) {
        (31, _) => "seccomp kill (SIGSYS): the work attempted a syscall outside the confined surface".to_string(),
        (24, _) => format!("RLIMIT_CPU exceeded (SIGXCPU): cpu limit {}s", cfg.cpu_seconds),
        (9, true) => format!("wall-clock watchdog (SIGKILL): wall limit {}s", cfg.wall_seconds),
        // RLIMIT_CPU with soft == hard sends SIGXCPU at the soft
        // limit and SIGKILL at the hard limit in the same second; a
        // non-watchdog SIGKILL landing at the cpu limit is the hard
        // limit firing, not an external kill.
        (9, false) if elapsed >= std::time::Duration::from_secs(cfg.cpu_seconds) => format!(
            "RLIMIT_CPU hard limit (SIGKILL at {}s cpu; elapsed {:.1}s)",
            cfg.cpu_seconds,
            elapsed.as_secs_f64()
        ),
        (9, false) => "SIGKILL (external)".to_string(),
        (6, _) => "SIGABRT".to_string(),
        (11, _) => "SIGSEGV".to_string(),
        (n, _) => format!("signal {n}"),
    };
    eprintln!("dispatcher supervisor: confined child {pid} terminated: {cause}");
    if let Some(ledger) = &args.ledger {
        let sink = ReceiptSink::new(ledger);
        let principal = args
            .principal
            .clone()
            .unwrap_or_else(|| "supervisor".to_string());
        let detail = format!(
            "execution boundary terminated the confined child (pid {pid}): {cause}; \
             boundary: rlimit_cpu={}s wall={}s landlock=declared-paths seccomp=deny-by-default",
            cfg.cpu_seconds, cfg.wall_seconds
        );
        let run_id = format!("boundary-child-{pid}");
        if let Err(e) = sink.record_pipeline_outcome(&run_id, &principal, "BoundaryViolation", &detail) {
            eprintln!("dispatcher supervisor: recording boundary violation: {e}");
            return ExitCode::from(1);
        }
        println!("execution boundary: child {pid} terminated: {cause}");
        println!("execution boundary: BoundaryViolation receipted in the proof ledger (run {run_id})");
    }
    ExitCode::from(2)
}

/// Environment marker set by the work supervisor on its worker
/// child (Sun Eater P10). Environment-only, like the confined-child
/// marker: no config or run data can make a process believe it is
/// the worker.
const WORK_CHILD_ENV: &str = "GUARDWIRE_DISPATCHER_WORK_CHILD";
/// The lease id the supervisor claimed for the worker (env-only).
const WORK_LEASE_ENV: &str = "GUARDWIRE_DISPATCHER_WORK_LEASE_ID";
/// The claimant identity the lease was claimed under (env-only).
const WORK_CLAIMANT_ENV: &str = "GUARDWIRE_DISPATCHER_WORK_CLAIMANT";
/// The claim credential token for the lease (env-only, like the
/// other worker markers): minted by the claiming supervisor at
/// claim time and handed only to its own worker child. A process
/// that was not handed this token is not the claim's worker,
/// whatever principal string it presents (dogfood wave 2,
/// finding W2-F1).
const WORK_CREDENTIAL_ENV: &str = "GUARDWIRE_DISPATCHER_WORK_CLAIM_CREDENTIAL";
/// Fault injection (assurance testing only): the worker aborts
/// itself this many ms into the run — the crash-of-lease-holder
/// case, on demand. Environment-only.
const WORK_CRASH_MS_ENV: &str = "GUARDWIRE_DISPATCHER_WORK_CRASH_MS";
/// Fault injection (assurance testing only): the worker stalls
/// (no heartbeats, no cancel checks) for this many ms mid-run —
/// the paused-holder-whose-lease-expires case. Environment-only.
const WORK_PAUSE_MS_ENV: &str = "GUARDWIRE_DISPATCHER_WORK_PAUSE_MS";
/// Fault injection (assurance testing only): a leased `run` seam
/// stalls this many ms immediately after claiming its lease —
/// the stale-holder-whose-successor-completes case for the run
/// seams. Environment-only; refused under production posture
/// with the other fault-injection switches.
const RUN_STALL_ENV: &str = "GUARDWIRE_DISPATCHER_RUN_STALL_AFTER_CLAIM_MS";
/// Fault injection (assurance testing only): a leased merge run
/// stalls this many ms after its delivery, before the destination
/// confirmation — the window in which a lease takeover must fence
/// the stalled holder's confirmation out AT THE DESTINATION
/// (publication cluster P0 #2, the reviewer's decisive test).
/// Environment-only; refused under production posture.
const RUN_STALL_BEFORE_COMMIT_ENV: &str = "GUARDWIRE_DISPATCHER_RUN_STALL_BEFORE_COMMIT_MS";
/// Fault injection (assurance testing only): die after a seam's
/// effect is performed but before its destination ack (the effect
/// log's confirmation) — the crash window between effect and ack
/// (publication cluster P0 #3). Environment-only; refused under
/// production posture. The injection seam reads it into its
/// prepared fault flags; the merge seam fires it directly.
const CRASH_AFTER_EFFECT_ENV: &str = "GUARDWIRE_DISPATCHER_CRASH_AFTER_EFFECT";
/// Fault injection (assurance testing only): a leased injection run
/// stalls this many ms after its effect is performed, before the
/// effect log's confirmation — the injection seam's instance of the
/// P0 #2 takeover window. Environment-only; refused under
/// production posture.
const RUN_STALL_BEFORE_CONFIRM_ENV: &str = "GUARDWIRE_DISPATCHER_RUN_STALL_BEFORE_CONFIRM_MS";

/// Parse the host config's `work_lease` object (Sun Eater P10):
/// every knob stated, none defaulted. Shared by the full host
/// config parse (for the `run` seams) and the minimal work-mode
/// parse below, so both read the host's statement identically.
/// `Ok(None)` when the config declares no `work_lease` object.
fn parse_work_lease_policy(raw: &Value) -> Result<Option<WorkLeasePolicy>, String> {
    let w = match raw.get("work_lease") {
        None => return Ok(None),
        Some(w) => w,
    };
    let u = |k: &str| {
        w.get(k)
            .and_then(|v| v.as_u64())
            .ok_or_else(|| format!("host config: work_lease.{k} must be a positive integer"))
    };
    let policy = WorkLeasePolicy {
        lease_duration_ms: u("lease_ms")?,
        cancel_grace_ms: u("cancel_grace_ms")?,
        max_attempts: u32::try_from(u("max_attempts")?).unwrap_or(u32::MAX),
    };
    if policy.lease_duration_ms == 0 || policy.max_attempts == 0 {
        return Err("host config: work_lease lease_ms and max_attempts must be > 0".into());
    }
    Ok(Some(policy))
}

/// The `work_lease` policy + acting principal + posture a host
/// config declares for `workrun` / `cancel` / lease-aware
/// `reconcile` (Sun Eater P10, extended by the enforcement-
/// coverage lane): a config without the object refuses these
/// modes, and the principal — the identity leases are claimed
/// under and cancel tokens are minted by — must be a principal
/// the host config's registry actually names, when the config
/// carries a registry. Before the enforcement-coverage lane the
/// claimant was a self-chosen per-item string
/// (`dispatcher-<work_id>`): the queue's holder checks compared
/// strings no principal stood behind.
struct WorkCfg {
    policy: WorkLeasePolicy,
    principal: String,
    production: bool,
}

fn work_cfg(args: &Args) -> Result<WorkCfg, String> {
    let path = args
        .config
        .as_ref()
        .ok_or("workrun/cancel: needs --config")?;
    let raw = read_json(path)?;
    let policy = parse_work_lease_policy(&raw)?.ok_or(
        "host config: no work_lease object — the lease policy for governed \
         work must be stated by the host, never defaulted (Sun Eater P10)",
    )?;
    // Posture, read with the full config parse's rule (absent =
    // production; only an explicit "development" selects the
    // weaker posture).
    let production = match raw.get("posture").and_then(|v| v.as_str()) {
        None | Some("production") => true,
        Some("development") => false,
        Some(other) => {
            return Err(format!(
                "host config: posture {other:?} not recognized (want \"production\" | \"development\")"
            ))
        }
    };
    let principal = args
        .principal
        .clone()
        .or_else(|| raw.get("principal").and_then(|v| v.as_str()).map(str::to_string))
        .unwrap_or_else(|| "supervisor".to_string());
    // Principal binding: when the config carries a principal
    // registry, the acting principal must be in it — a lease
    // claimed under a name the host never registered is a bearer
    // string, not an identity.
    if let Some(list) = raw.get("principals").and_then(|v| v.as_array()) {
        let known = list
            .iter()
            .any(|p| p.get("name").and_then(|v| v.as_str()) == Some(principal.as_str()));
        if !known {
            return Err(format!(
                "host config: principal {principal} is not in the config's principal \
                 registry — leases are claimed under registered principals only"
            ));
        }
    }
    Ok(WorkCfg {
        policy,
        principal,
        production,
    })
}

/// The host key for cancel-token authentication: the P4
/// checkpoint pattern's key slot, `$PL_CKPT_KEY` naming a file of
/// 64 hex chars (the same host key the checkpoints authenticate
/// with — NOT the wsig key, NOT the envelope authority key, no
/// new key custody). `Ok(None)` when the slot is unconfigured;
/// a configured-but-unreadable key is an error — fail closed,
/// never a silent fallback to unsigned tokens.
fn cancel_key() -> Result<Option<[u8; 32]>, String> {
    match std::env::var("PL_CKPT_KEY") {
        Ok(p) if !p.is_empty() => read_ckpt_key(&p).map(Some),
        _ => Ok(None),
    }
}

/// Resolve the cancel-token key for a work mode under the
/// config's posture: production requires the key (an
/// unauthenticated cancel surface on a production host is a
/// default-off governance bypass, P7); development without a
/// key keeps the legacy unsigned tokens, loudly.
fn work_cancel_key(cfg: &WorkCfg, mode: &str) -> Result<Option<[u8; 32]>, String> {
    let key = cancel_key()?;
    if key.is_none() {
        if cfg.production {
            return Err(format!(
                "dispatcher {mode}: production posture requires $PL_CKPT_KEY — \
                 cancel tokens must be authenticated on a production host \
                 (Sun Eater enforcement coverage)"
            ));
        }
        eprintln!(
            "dispatcher {mode}: WARNING: no $PL_CKPT_KEY configured — cancel \
             tokens are UNSIGNED (legacy development shape)"
        );
    }
    Ok(key)
}

/// The host's cancel directory: derived from the host-configured
/// ledger path (a sibling named `cancel`), never from run data.
fn cancel_dir(args: &Args) -> Result<PathBuf, String> {
    let ledger = args.ledger.as_ref().ok_or("needs --ledger")?;
    Ok(ledger
        .parent()
        .map(|p| p.join("cancel"))
        .unwrap_or_else(|| PathBuf::from("cancel")))
}

/// The work item's published effect artifact (in the host's
/// `--out-dir`): written by the worker only AFTER its lease
/// completion — the publication fence — has accepted.
fn work_effect_path(args: &Args, work_id: &str) -> Result<PathBuf, String> {
    let out = args.out_dir.as_ref().ok_or("needs --out-dir")?;
    Ok(out.join(format!("effect-{work_id}.json")))
}

/// Work supervisor (Sun Eater P10): register + claim a durable
/// lease for the work item, re-execute this binary as the worker,
/// enforce the cancel grace (cooperative stop first, SIGKILL
/// fallback), and — only after the worker has been reaped and its
/// lease fenced — append the `termination_verified` receipt.
fn workrun_mode(args: &Args) -> ExitCode {
    use std::os::unix::process::ExitStatusExt;
    let (work_id, duration_ms) = match (&args.work_id, &args.duration_ms) {
        (Some(w), Some(d)) => (w.clone(), *d),
        _ => {
            eprintln!("dispatcher workrun: needs --work-id and --duration-ms");
            return ExitCode::from(1);
        }
    };
    let leases_path = match &args.leases {
        Some(p) => p.clone(),
        None => {
            eprintln!("dispatcher workrun: needs --leases");
            return ExitCode::from(1);
        }
    };
    let cfg = match work_cfg(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("dispatcher workrun: {e}");
            return ExitCode::from(1);
        }
    };
    let key = match work_cancel_key(&cfg, "workrun") {
        Ok(k) => k,
        Err(e) => {
            eprintln!("dispatcher workrun: {e}");
            return ExitCode::from(1);
        }
    };
    let cdir = match cancel_dir(args) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("dispatcher workrun: {e}");
            return ExitCode::from(1);
        }
    };
    if let Ok(p) = work_effect_path(args, &work_id) {
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let store = match WorkLeases::open(&leases_path, cfg.policy) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("dispatcher workrun: opening lease store: {e}");
            return ExitCode::from(1);
        }
    };
    let payload = json!({ "duration_ms": duration_ms, "stubborn": args.stubborn });
    if let Err(e) = store.register(&work_id, payload) {
        eprintln!("dispatcher workrun: registering work item: {e}");
        return ExitCode::from(1);
    }
    // Principal-bound claimant (enforcement coverage): the lease
    // is claimed under the host principal's own name — validated
    // against the config's registry by `work_cfg` — and the queue
    // records it in the lease itself. P10 claimed as
    // `dispatcher-<work_id>`, a string any process could speak.
    let claimant = cfg.principal.clone();
    let claim = match store.claim(&claimant) {
        Ok(Some(c)) if c.item_id == work_id => c,
        Ok(Some(other)) => {
            eprintln!(
                "dispatcher workrun: claimed unexpected item {} (want {work_id})",
                other.item_id
            );
            return ExitCode::from(1);
        }
        Ok(None) => {
            eprintln!(
                "dispatcher workrun: nothing claimable for {work_id} — \
                 a live lease is held elsewhere or attempts are exhausted"
            );
            return ExitCode::from(1);
        }
        Err(e) => {
            eprintln!("dispatcher workrun: claiming lease: {e}");
            return ExitCode::from(1);
        }
    };
    // Claim credentialing (dogfood wave 2, finding W2-F1): a
    // claim that RESUMES a live lease is a re-attachment to a
    // claim another process made. The resuming process cannot
    // present that claim's credential — the token was minted
    // over a nonce only the claiming supervisor witnessed — so
    // it must not spawn a worker on the lease: before this
    // lane, a second process presenting the same principal
    // string silently took over in-flight work, ran a duplicate
    // worker and completed the item while the original holder
    // was fenced only reactively at heartbeat. The refusal is
    // receipted; the lease itself is left untouched (the queue
    // refreshed its expiry as part of the resume, which only
    // extends the original holder's fence window). Recovery
    // from a dead holder is unchanged: lease expiry + a fresh
    // claim, with reconcile supplying the dead attempt's
    // termination record — in either order (F1 residual R1):
    // the fresh claim's record write preserves the dead
    // attempt's supervision record under its (work, lease)
    // name, so reconcile can still resolve it after a takeover.
    if claim.resumed {
        let detail = format!(
            "workrun refused: the claim on work item {work_id} resumed live lease {} \
             (attempt {}) under principal {claimant} — a process that did not make \
             the claim cannot present its claim credential; cross-process \
             re-attachment to a live lease is refused (dogfood wave 2, W2-F1)",
            claim.lease_id, claim.attempt
        );
        if let Some(l) = &args.ledger {
            let sink = ReceiptSink::new(l);
            let _ = sink.record_pipeline_outcome(&work_id, &cfg.principal, "Denied", &detail);
        }
        eprintln!("dispatcher workrun: {detail}");
        return ExitCode::from(1);
    }
    // Mint the claim credential (fresh claims only): bound to
    // this principal, this work item, this lease and this
    // attempt, over a nonce no process that did not make the
    // claim can reproduce — including one holding the host key.
    // Only the commitment is persisted (in the supervision
    // record below); the token is handed to the worker child
    // alone. Without a host key (development posture only —
    // production already refused to start keyless in
    // work_cancel_key) the claim stays uncredentialed, the
    // legacy shape.
    let credential = match &key {
        Some(k) => match mint_claim_credential(
            k,
            &claimant,
            &work_id,
            &claim.lease_id,
            claim.attempt,
        ) {
            Ok(c) => Some(c),
            Err(e) => {
                eprintln!("dispatcher workrun: {e}");
                let _ = store.retire(
                    &claim.lease_id,
                    &claimant,
                    "claim credential minting failed",
                );
                return ExitCode::from(1);
            }
        },
        None => None,
    };
    println!(
        "workrun {work_id}: lease {} claimed by {claimant} (attempt {}, expires {}ms)",
        claim.lease_id, claim.attempt, claim.expires_at_ms
    );
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("dispatcher workrun: current_exe: {e}");
            return ExitCode::from(1);
        }
    };
    let argv: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let mut cmd = std::process::Command::new(&exe);
    cmd.args(&argv)
        .env(WORK_CHILD_ENV, "1")
        .env(WORK_LEASE_ENV, &claim.lease_id)
        .env(WORK_CLAIMANT_ENV, &claimant);
    if let Some(c) = &credential {
        // The claim credential token is handed to this claim's
        // worker alone (env-only, like the other worker
        // markers). It exists nowhere else: not in the config,
        // not in the lease store, not in the supervision record
        // (which carries only its commitment).
        cmd.env(WORK_CREDENTIAL_ENV, &c.token);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("dispatcher workrun: spawning worker: {e}");
            return ExitCode::from(1);
        }
    };
    let pid = child.id();
    // Supervision record (enforcement coverage): durable evidence
    // of who supervises this item and which worker process it
    // spawned — the input `reconcile` resolves from if THIS
    // supervisor dies before it can receipt the termination.
    let sup = SupervisionRecord {
        work_id: work_id.clone(),
        lease_id: claim.lease_id.clone(),
        claimant: claimant.clone(),
        supervisor_pid: std::process::id(),
        worker_pid: pid,
        started_at_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
        claim_commitment: credential.as_ref().map(|c| c.commitment.clone()),
    };
    if let Err(e) = write_supervision_record(&cdir, &sup) {
        eprintln!("dispatcher workrun: writing supervision record: {e}");
        let _ = child.kill();
        let _ = child.wait();
        return ExitCode::from(1);
    }
    let grace = std::time::Duration::from_millis(cfg.policy.cancel_grace_ms);
    let mut cancel_seen_at: Option<std::time::Instant> = None;
    let mut killed = false;
    // The content hash of the last rejected cancel token this
    // supervisor receipted: a forged token is receipted ONCE per
    // distinct content, not once per poll.
    let mut rejected_token_hash: Option<String> = None;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if cancel_seen_at.is_none() {
                    match evaluate_cancel(&cdir, &work_id, &claim.lease_id, &cfg.principal, key.as_ref()) {
                        (CancelVerdict::Authorized, _) => {
                            cancel_seen_at = Some(std::time::Instant::now());
                            println!(
                                "workrun {work_id}: authenticated cancel token observed; grace {}ms before kill fallback",
                                cfg.policy.cancel_grace_ms
                            );
                        }
                        (CancelVerdict::Rejected(why), _) => {
                            let raw = std::fs::read(cancel_token_path(&cdir, &work_id))
                                .unwrap_or_default();
                            let h = sha256_hex(&raw);
                            if rejected_token_hash.as_deref() != Some(h.as_str()) {
                                rejected_token_hash = Some(h);
                                eprintln!(
                                    "workrun {work_id}: cancel token REJECTED: {why} — work continues"
                                );
                                let sink = ReceiptSink::new(args.ledger.as_ref().unwrap());
                                let _ = sink.record_pipeline_outcome(
                                    &work_id,
                                    &cfg.principal,
                                    "Denied",
                                    &format!(
                                        "cancel token rejected by the supervisor: {why}"
                                    ),
                                );
                            }
                        }
                        (CancelVerdict::NotRequested, _) => {}
                    }
                }
                if let Some(t) = cancel_seen_at {
                    if t.elapsed() >= grace {
                        let _ = child.kill();
                        killed = true;
                        match child.wait() {
                            Ok(s) => break s,
                            Err(e) => {
                                eprintln!("dispatcher workrun: waiting after kill: {e}");
                                return ExitCode::from(1);
                            }
                        }
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => {
                eprintln!("dispatcher workrun: waiting on worker: {e}");
                return ExitCode::from(1);
            }
        }
    };
    // The worker is dead — wait() reaped it; the kernel confirms
    // the death this record names. Now fence the lease.
    let code = status.code();
    let signal = status.signal();
    let death = match (code, signal) {
        (Some(c), _) => format!("exit code {c}"),
        (_, Some(s)) => format!("signal {s}"),
        _ => "unknown".to_string(),
    };
    let effect_published = work_effect_path(args, &work_id)
        .map(|p| p.exists())
        .unwrap_or(false);
    let store = match WorkLeases::open(&leases_path, cfg.policy) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("dispatcher workrun: reopening lease store for fencing: {e}");
            return ExitCode::from(1);
        }
    };
    let item = match store.get(&work_id) {
        Ok(Some(i)) => i,
        Ok(None) => {
            eprintln!("dispatcher workrun: work item {work_id} vanished from lease store");
            return ExitCode::from(1);
        }
        Err(e) => {
            eprintln!("dispatcher workrun: reading work item: {e}");
            return ExitCode::from(1);
        }
    };
    let state_name = |i: &ref_lease_queue::Item| format!("{:?}", i.state).to_lowercase();
    let mut lease_state = state_name(&item);
    let mut fence_note = "lease already fenced".to_string();
    if lease_state == "leased" {
        if item.lease.as_ref().map(|l| l.lease_id.as_str()) == Some(claim.lease_id.as_str()) {
            match store.retire(
                &claim.lease_id,
                &claimant,
                &format!("terminated: worker {death}"),
            ) {
                Ok(outcome) => {
                    fence_note = format!("supervisor retired the lease: {outcome:?}");
                }
                Err(ref_lease_queue::QueueError::LeaseExpired(..)) => {
                    let _ = store.reap();
                    fence_note = "lease had expired; reaped".to_string();
                }
                Err(e) => {
                    eprintln!("dispatcher workrun: fencing lease: {e}");
                    return ExitCode::from(1);
                }
            }
            if let Ok(Some(i)) = store.get(&work_id) {
                lease_state = state_name(&i);
            }
        } else {
            fence_note = "lease re-claimed by a successor holder".to_string();
        }
    }
    // Claim-credential commitment integrity: the commitment
    // this supervisor stored at spawn must still be the one on
    // record for this claim. A changed or vanished commitment
    // means the claim's record was rewritten or removed under
    // it — since the R1 fix, a later claim PRESERVES this
    // claim's record under its (work, lease) name instead of
    // overwriting it, so supersession alone cannot explain a
    // mismatch — the fencing above proceeds regardless
    // (safety is never gated on evidence), but the discrepancy
    // is receipted, naming it.
    if let Some(c) = &credential {
        let on_record = list_supervision_records(&cdir)
            .into_iter()
            .find(|r| r.work_id == work_id && r.lease_id == claim.lease_id)
            .and_then(|r| r.claim_commitment);
        if on_record.as_deref() != Some(c.commitment.as_str()) {
            let detail = format!(
                "claim credential commitment for lease {} no longer matches the \
                 supervision record (the claim's record was rewritten or removed) — \
                 the claim's credential does not verify against its record",
                claim.lease_id
            );
            let sink = ReceiptSink::new(args.ledger.as_ref().unwrap());
            let _ = sink.record_pipeline_outcome(&work_id, &cfg.principal, "Denied", &detail);
            eprintln!("workrun {work_id}: {detail}");
        }
    }
    let cause = if code == Some(4) {
        "fenced-late-publication-refused"
    } else if lease_state == "done" {
        "completed"
    } else if killed {
        "cancelled-killed"
    } else if code == Some(3) {
        "cancelled-cooperative"
    } else if signal.is_some() {
        "crashed"
    } else {
        "child-exit"
    };
    let detail = format!(
        "worker pid {pid} reaped ({death}); supervisor kill fallback fired: {killed}; \
         {fence_note}; effect artifact present: {effect_published}"
    );
    let sink = ReceiptSink::new(args.ledger.as_ref().unwrap());
    if let Err(e) = sink.record_termination_verified(
        &work_id,
        &cfg.principal,
        &claim.lease_id,
        cause,
        &death,
        effect_published,
        &lease_state,
        &detail,
    ) {
        eprintln!(
            "dispatcher workrun: TERMINATION NOT VERIFIED — recording failed: {e}"
        );
        return ExitCode::from(1);
    }
    // Consume the cancel token: the Proof Ledger now carries the
    // termination record, so the token file's job is done — its
    // binding covers only this attempt's lease, and a token left
    // behind must never outlive the attempt it was minted in.
    // (Since the 5.5 fix the cancel mode mints no token at all
    // for a leaseless item, and evaluation refuses any token
    // naming lease "none"; consumption here remains the fence
    // for tokens minted against this live lease.)
    let _ = std::fs::remove_file(cancel_token_path(&cdir, &work_id));
    println!("workrun {work_id}: termination verified: cause={cause} death={death} lease_state={lease_state} effect_published={effect_published}");
    println!("workrun {work_id}: termination_verified receipted in the proof ledger");
    match cause {
        "completed" | "cancelled-cooperative" => ExitCode::from(0),
        "cancelled-killed" => ExitCode::from(2),
        "crashed" => ExitCode::from(3),
        _ => ExitCode::from(u8::try_from(code.unwrap_or(1)).unwrap_or(1)),
    }
}

/// The claim-credential gate's verdict for a worker child
/// presenting itself as the worker of one claim (dogfood
/// wave 2, finding W2-F1).
enum ClaimGate {
    /// The presented token verifies against the claim's
    /// recorded commitment: this process was handed the
    /// claim's credential by the supervisor that made it.
    Verified,
    /// The supervision record for this lease names a DIFFERENT
    /// claimant: the presenter is not this claim's worker at
    /// all, and the queue's holder check — not this gate — is
    /// the authority that refuses it (at heartbeat, exit 4, as
    /// before claim credentialing). The gate defers to it.
    NotThisClaim,
    /// The presenter claims to be this claim's worker (same
    /// principal string, same lease id) but cannot prove it:
    /// no token, a token that does not verify, or no record to
    /// verify against. Refused before any heartbeat.
    Refused(String),
}

/// Verify a worker child's claim credential against the
/// commitment in its claim's supervision record. The claiming
/// supervisor writes that record immediately after spawning
/// the worker, so the lookup waits briefly for the record
/// naming THIS lease to appear.
fn verify_worker_claim(
    cdir: &Path,
    work_id: &str,
    lease_id: &str,
    claimant: &str,
    token: &str,
) -> ClaimGate {
    let mut record = None;
    for _ in 0..100 {
        record = list_supervision_records(cdir)
            .into_iter()
            .find(|r| r.work_id == work_id && r.lease_id == lease_id);
        if record.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let record = match record {
        Some(r) => r,
        None => {
            return ClaimGate::Refused(format!(
                "no supervision record for lease {lease_id} — the claim's \
                 credential cannot be verified"
            ))
        }
    };
    if record.claimant != claimant {
        return ClaimGate::NotThisClaim;
    }
    match &record.claim_commitment {
        None => ClaimGate::Refused(
            "the claim's supervision record carries no claim credential \
             commitment — the claim was not credentialed"
                .to_string(),
        ),
        Some(c) if verify_claim_commitment(c, token) => ClaimGate::Verified,
        Some(_) => ClaimGate::Refused(
            "claim credential does not verify against the claim's commitment — \
             this process was not handed the claim's credential \
             (dogfood wave 2, W2-F1)"
                .to_string(),
        ),
    }
}

/// The worker child (Sun Eater P10): runs the work item under its
/// lease — heartbeating, polling the cancel token (unless the work
/// is stubborn), and publishing ONLY through the lease fence: the
/// effect artifact is written after `publish` (the queue's
/// completion) accepts, so a fenced holder writes nothing.
/// Exit codes: 0 published; 3 cooperative cancel stop; 4 lease
/// lost / publication refused by the fence.
fn work_child_mode(args: &Args) -> ExitCode {
    let work_id = match &args.work_id {
        Some(w) => w.clone(),
        None => {
            eprintln!("dispatcher work child: needs --work-id");
            return ExitCode::from(1);
        }
    };
    let duration_ms = args.duration_ms.unwrap_or(0);
    let leases_path = match &args.leases {
        Some(p) => p.clone(),
        None => {
            eprintln!("dispatcher work child: needs --leases");
            return ExitCode::from(1);
        }
    };
    let cfg = match work_cfg(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("dispatcher work child: {e}");
            return ExitCode::from(1);
        }
    };
    let key = match work_cancel_key(&cfg, "work child") {
        Ok(k) => k,
        Err(e) => {
            eprintln!("dispatcher work child: {e}");
            return ExitCode::from(1);
        }
    };
    let cdir = match cancel_dir(args) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("dispatcher work child: {e}");
            return ExitCode::from(1);
        }
    };
    let lease_id = std::env::var(WORK_LEASE_ENV).unwrap_or_default();
    let claimant = std::env::var(WORK_CLAIMANT_ENV).unwrap_or_default();
    if lease_id.is_empty() || claimant.is_empty() {
        eprintln!("dispatcher work child: lease env missing — not a supervised worker");
        return ExitCode::from(1);
    }
    // Principal binding (enforcement coverage): the claimant the
    // supervisor handed this worker must be the principal THIS
    // process's host config names. A worker re-parented under a
    // different principal's config refuses to act on the lease —
    // and even if it tried, the queue's holder check compares the
    // claimant against the lease record, which names the original
    // principal.
    if claimant != cfg.principal {
        eprintln!(
            "dispatcher work child: claimant {claimant} does not match this host config's \
             principal {} — refusing to act on another principal's lease",
            cfg.principal
        );
        return ExitCode::from(1);
    }
    let store = match WorkLeases::open(&leases_path, cfg.policy) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("dispatcher work child: opening lease store: {e}");
            return ExitCode::from(1);
        }
    };
    // Claim credential gate (dogfood wave 2, finding W2-F1):
    // when a host key is configured, this worker must present
    // the claim credential its supervisor minted for THIS
    // claim — the token from its environment, verified against
    // the commitment in the claim's supervision record — before
    // it heartbeats or publishes anything. A process that
    // merely copied the principal string (and even the lease
    // id) has no token and is refused here, receipted. Without
    // a host key (development posture only — production
    // refused to start keyless in work_cancel_key) claims are
    // uncredentialed and the gate is off: the legacy shape.
    let credential_token = std::env::var(WORK_CREDENTIAL_ENV).unwrap_or_default();
    let gate_active = key.is_some();
    if gate_active {
        match verify_worker_claim(&cdir, &work_id, &lease_id, &claimant, &credential_token) {
            ClaimGate::Verified | ClaimGate::NotThisClaim => {}
            ClaimGate::Refused(why) => {
                let detail = format!("worker refused at startup: {why}");
                if let Some(l) = &args.ledger {
                    let sink = ReceiptSink::new(l);
                    let _ = sink.record_pipeline_outcome(
                        &work_id,
                        &cfg.principal,
                        "Denied",
                        &detail,
                    );
                }
                eprintln!("dispatcher work child: {detail}");
                return ExitCode::from(1);
            }
        }
    }
    let crash_ms = std::env::var(WORK_CRASH_MS_ENV)
        .ok()
        .and_then(|v| v.parse::<u64>().ok());
    let pause_ms = std::env::var(WORK_PAUSE_MS_ENV)
        .ok()
        .and_then(|v| v.parse::<u64>().ok());
    let hb_every = std::time::Duration::from_millis((cfg.policy.lease_duration_ms / 3).max(50));
    let start = std::time::Instant::now();
    let mut last_hb = start - hb_every;
    let mut paused = false;
    println!(
        "work child {work_id}: running {duration_ms}ms under lease {lease_id} (stubborn={})",
        args.stubborn
    );
    loop {
        let elapsed = start.elapsed();
        if elapsed >= std::time::Duration::from_millis(duration_ms) {
            break;
        }
        if let Some(cm) = crash_ms {
            if elapsed >= std::time::Duration::from_millis(cm) {
                eprintln!("work child {work_id}: fault injection — aborting at {cm}ms");
                std::process::abort();
            }
        }
        if !paused {
            if let Some(pm) = pause_ms {
                if elapsed >= std::time::Duration::from_millis(1_000) {
                    println!("work child {work_id}: fault injection — stalling {pm}ms (no heartbeats)");
                    std::thread::sleep(std::time::Duration::from_millis(pm));
                    paused = true;
                    continue;
                }
            }
        }
        if !args.stubborn
            && matches!(
                evaluate_cancel(&cdir, &work_id, &lease_id, &cfg.principal, key.as_ref()).0,
                CancelVerdict::Authorized
            )
        {
            println!("work child {work_id}: authenticated cancel token observed — stopping cooperatively, publishing nothing");
            return ExitCode::from(3);
        }
        if last_hb.elapsed() >= hb_every {
            match store.heartbeat(&lease_id, &claimant) {
                Ok(_) => last_hb = std::time::Instant::now(),
                Err(e) => {
                    eprintln!(
                        "work child {work_id}: heartbeat refused ({e}) — lease lost; stopping without publishing"
                    );
                    return ExitCode::from(4);
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    // Re-verify the claim credential before publishing: the
    // claim's record may have been rewritten while this
    // worker ran. (Supersession alone no longer has that
    // effect: since the R1 fix a later claim preserves this
    // claim's record under its (work, lease) name, so a
    // superseded worker's credential still verifies here and
    // the queue's completion fence below is what refuses its
    // publication.) A worker whose claim no longer verifies
    // publishes nothing — the fence is the second layer of
    // the same check, and the refusal takes its exit shape (4).
    if gate_active {
        let still = list_supervision_records(&cdir)
            .into_iter()
            .find(|r| r.work_id == work_id && r.lease_id == lease_id);
        let verifies = match &still {
            Some(r) if r.claimant == claimant => match &r.claim_commitment {
                Some(c) => verify_claim_commitment(c, &credential_token),
                None => false,
            },
            _ => false,
        };
        if !verifies {
            eprintln!(
                "work child {work_id}: claim credential no longer verifies — \
                 the claim's supervision record was rewritten or removed; publishing nothing"
            );
            return ExitCode::from(4);
        }
    }
    // Publication: the lease completion IS the fence. Only an
    // accepted completion lets the effect artifact exist.
    let result = json!({
        "work_id": work_id,
        "duration_ms": duration_ms,
        "published_by": claimant,
        "lease_id": lease_id,
    });
    match store.publish(&lease_id, &claimant, result) {
        Ok(_) => {
            let path = match work_effect_path(args, &work_id) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("dispatcher work child: {e}");
                    return ExitCode::from(1);
                }
            };
            let body = format!(
                "{}\n",
                json!({ "work_id": work_id, "lease_id": lease_id, "effect": "published" })
            );
            if let Err(e) = std::fs::write(&path, body) {
                eprintln!("dispatcher work child: writing effect artifact: {e}");
                return ExitCode::from(1);
            }
            println!("work child {work_id}: published (lease completion accepted; effect artifact written)");
            ExitCode::from(0)
        }
        Err(e) => {
            eprintln!(
                "work child {work_id}: publication REFUSED by the lease fence ({e}) — no effect written"
            );
            ExitCode::from(4)
        }
    }
}

/// Cancel mode (Sun Eater P10): the governed cancellation
/// operation. Writes the durable cancel token the worker and its
/// supervisor poll, and appends the `cancellation_request` receipt
/// to the Proof Ledger — a cancel that is not receipted did not
/// happen, and a work item that does not exist cannot be cancelled.
///
/// Dogfood wave 2, finding 5.5: a cancel is idempotent per
/// attempt and never mints a token unbound to a live lease.
/// Against a live lease, a replay of an already-requested cancel
/// returns the existing state (no second receipt, no second
/// token). Against an item with no live lease — never claimed,
/// or Queued between attempts, the state a cooperatively
/// cancelled item retires into — the cancel records INTENT in
/// the Proof Ledger only and writes no token, so nothing a
/// replay leaves behind can cancel the item's next attempt.
/// Ownership is principal-bound in both cases, checked before
/// any `cancellation_request` is written: from the lease record
/// when one is live, else from the work's supervision record /
/// latest ledger record.
fn cancel_mode(args: &Args) -> ExitCode {
    let work_id = match &args.work_id {
        Some(w) => w.clone(),
        None => {
            eprintln!("dispatcher cancel: needs --work-id");
            return ExitCode::from(1);
        }
    };
    let leases_path = match &args.leases {
        Some(p) => p.clone(),
        None => {
            eprintln!("dispatcher cancel: needs --leases");
            return ExitCode::from(1);
        }
    };
    let cfg = match work_cfg(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("dispatcher cancel: {e}");
            return ExitCode::from(1);
        }
    };
    let cdir = match cancel_dir(args) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("dispatcher cancel: {e}");
            return ExitCode::from(1);
        }
    };
    let store = match WorkLeases::open(&leases_path, cfg.policy) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("dispatcher cancel: opening lease store: {e}");
            return ExitCode::from(1);
        }
    };
    let item = match store.get(&work_id) {
        Ok(Some(i)) => i,
        Ok(None) => {
            eprintln!("dispatcher cancel: no such work item {work_id} — refusing");
            return ExitCode::from(1);
        }
        Err(e) => {
            eprintln!("dispatcher cancel: reading work item: {e}");
            return ExitCode::from(1);
        }
    };
    // Enforcement coverage: a cancel is an authenticated,
    // principal-bound operation, not a file drop.
    let key = match work_cancel_key(&cfg, "cancel") {
        Ok(k) => k,
        Err(e) => {
            eprintln!("dispatcher cancel: {e}");
            return ExitCode::from(1);
        }
    };
    let sink = ReceiptSink::new(args.ledger.as_ref().unwrap());
    let reason = args
        .reason
        .clone()
        .unwrap_or_else(|| "operator cancel".to_string());
    // State handling is EXPLICIT over every item state (dogfood
    // wave 2, finding 5.5: the pre-fix check refused only
    // Done/Dead, but a cooperatively cancelled item retires to
    // Queued — the one state the check missed — so a replayed
    // cancel receipted a second request and armed a pre-claim
    // token that cancelled the item's next attempt):
    //   Done | Dead  — terminal: nothing to cancel, refuse.
    //   Leased       — a live attempt: principal-bound,
    //                  idempotent per (work, lease), token +
    //                  receipt against the live lease.
    //   Queued       — no live lease (never claimed, or between
    //                  attempts): principal-bound against the
    //                  recorded owner, idempotent per epoch,
    //                  INTENT ONLY in the ledger — never a token.
    if matches!(
        item.state,
        ref_lease_queue::ItemState::Done | ref_lease_queue::ItemState::Dead
    ) {
        eprintln!(
            "dispatcher cancel: work item {work_id} is already {:?} — nothing to cancel",
            item.state
        );
        return ExitCode::from(1);
    }
    match &item.lease {
        Some(lease) => {
            // Principal binding, checked BEFORE any
            // cancellation_request is written: the holder of the
            // live lease is a named principal; only that
            // principal may cancel the work. The refusal itself
            // is receipted as a Denied outcome (a refused attempt
            // is evidence), no cancellation_request is recorded,
            // no token is written, and the work is untouched.
            if lease.claimant != cfg.principal {
                let detail = format!(
                    "cancel refused: lease {} is held by principal {} — principal {} cannot \
                     cancel another principal's work",
                    lease.lease_id, lease.claimant, cfg.principal
                );
                let _ = sink.record_pipeline_outcome(&work_id, &cfg.principal, "Denied", &detail);
                eprintln!("dispatcher cancel: {detail}");
                return ExitCode::from(2);
            }
            // Idempotency: a cancellation_request already stands
            // for this (work, lease) — the cancel for this attempt
            // is in flight. A replay returns the existing state:
            // no second receipt, no second token. (A request
            // against a PREVIOUS attempt's lease does not block
            // this one — lease ids are unique per claim.)
            match sink.cancellation_requested(&work_id, &lease.lease_id) {
                Ok(true) => {
                    println!(
                        "cancel {work_id}: cancellation already requested for lease {} — \
                         the existing request stands; no new receipt, no new token",
                        lease.lease_id
                    );
                    return ExitCode::from(0);
                }
                Ok(false) => {}
                Err(e) => {
                    eprintln!("dispatcher cancel: reading the proof ledger: {e}");
                    return ExitCode::from(1);
                }
            }
            let token = match write_cancel_token(
                &cdir,
                &work_id,
                &lease.lease_id,
                &cfg.principal,
                &reason,
                key.as_ref(),
            ) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("dispatcher cancel: {e}");
                    return ExitCode::from(1);
                }
            };
            if let Err(e) =
                sink.record_cancellation_request(&work_id, &cfg.principal, &lease.lease_id, &reason)
            {
                eprintln!("dispatcher cancel: recording cancellation request: {e}");
                return ExitCode::from(1);
            }
            println!(
                "cancel {work_id}: durable token written at {}",
                token.display()
            );
            println!(
                "cancel {work_id}: cancellation_request receipted in the proof ledger (lease {})",
                lease.lease_id
            );
            ExitCode::from(0)
        }
        None => {
            // No live lease: nothing is running to stop, and NO
            // token may be minted — a token unbound to a live
            // lease is exactly the latent weapon finding 5.5
            // demonstrated. The cancel records INTENT in the
            // Proof Ledger, bound to the work identity only.
            //
            // Ownership is still principal-bound, checked BEFORE
            // any cancellation_request is written (finding 5.5's
            // foreign variant: a foreign principal receipted a
            // duplicate request against terminated work because,
            // with no lease, nothing named the owner). The owner
            // is the claimant of the work's most recent
            // supervision record, else the principal its latest
            // ledger record names. An item with neither has never
            // been governed-run and has no owner to protect.
            let owner = list_supervision_records(&cdir)
                .into_iter()
                .filter(|r| r.work_id == work_id)
                .max_by(|a, b| {
                    a.started_at_ms
                        .cmp(&b.started_at_ms)
                        .then_with(|| a.lease_id.cmp(&b.lease_id))
                })
                .map(|r| r.claimant)
                .or_else(|| sink.recorded_work_principal(&work_id).ok().flatten());
            if let Some(owner) = &owner {
                if *owner != cfg.principal {
                    let detail = format!(
                        "cancel refused: work item {work_id} is owned by principal {owner} \
                         (no live lease; ownership from its supervision/ledger record) — \
                         principal {} cannot cancel another principal's work",
                        cfg.principal
                    );
                    let _ =
                        sink.record_pipeline_outcome(&work_id, &cfg.principal, "Denied", &detail);
                    eprintln!("dispatcher cancel: {detail}");
                    return ExitCode::from(2);
                }
            }
            // Idempotency: one outstanding leaseless intent per
            // epoch. The intent is resolved by the work's next
            // termination (any cause); a replay before that
            // writes nothing.
            match sink.cancel_intent_outstanding(&work_id) {
                Ok(true) => {
                    println!(
                        "cancel {work_id}: a leaseless cancellation intent already stands \
                         in the proof ledger — no new receipt, no token"
                    );
                    return ExitCode::from(0);
                }
                Ok(false) => {}
                Err(e) => {
                    eprintln!("dispatcher cancel: reading the proof ledger: {e}");
                    return ExitCode::from(1);
                }
            }
            if let Err(e) =
                sink.record_cancellation_request(&work_id, &cfg.principal, "none", &reason)
            {
                eprintln!("dispatcher cancel: recording cancellation intent: {e}");
                return ExitCode::from(1);
            }
            println!(
                "cancel {work_id}: no live lease — cancellation intent receipted in the \
                 proof ledger (lease none); NO token written"
            );
            println!(
                "cancel {work_id}: the intent does not cancel any future attempt — \
                 cancel again once the item is claimed under a live lease"
            );
            ExitCode::from(0)
        }
    }
}

/// Probe mode (Sun Eater P6 assurance testing): execute one named
/// hostile-or-benign work unit through the same supervisor /
/// confinement seam as `run`, so the boundary's acceptance cases are
/// exercised against the production machinery, not a test double.
/// Kinds: `compute` (benign pure computation — must complete),
/// `socket` (a connect() — the seccomp filter kills the child; the
/// supervisor receipts it), `escape-read` (read a file outside the
/// Landlock paths — denied EACCES, receipted here as a governed
/// denial), `hang` (busy loop — RLIMIT_CPU or the wall watchdog
/// kills the child; the supervisor receipts it). The probe target
/// for escape-read defaults to /etc/passwd and can be overridden
/// with GUARDWIRE_PROBE_TARGET (environment-only).
fn probe_mode(args: &Args) -> ExitCode {
    let (config_path, ledger_path, kind) = match (&args.config, &args.ledger, &args.kind) {
        (Some(c), Some(l), Some(k)) => (c, l, k),
        _ => {
            eprintln!("dispatcher probe: needs --config, --ledger and --kind");
            return ExitCode::from(1);
        }
    };
    let config_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    let cfg = match read_json(config_path).and_then(|v| parse_host_config(&v, config_dir)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("dispatcher probe: {e}");
            return ExitCode::from(1);
        }
    };
    // P7: probe is an assurance-TESTING mode that executes hostile
    // work units on purpose. It exists in the binary for the
    // harness, under an explicit development posture only — a
    // production config never runs it.
    if cfg.production {
        eprintln!(
            "dispatcher probe: refused — probe is a development-posture assurance \
             tool; the host config does not declare \"posture\": \"development\" (Sun Eater P7)"
        );
        return ExitCode::from(1);
    }
    let confined = std::env::var_os(CONFINED_CHILD_ENV).is_some() && cfg.boundary.is_some();
    let mut boundary_note = "none".to_string();
    if confined {
        let b = cfg.boundary.unwrap();
        if let Some(parent) = ledger_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let spec = BoundarySpec {
            cpu_seconds: b.cpu_seconds,
            wall_seconds: b.wall_seconds,
            read_paths: vec![config_dir.to_path_buf()],
            write_paths: vec![ledger_path
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| PathBuf::from("."))],
        };
        match apply_execution_boundary(&spec) {
            Ok(rep) => {
                boundary_note = format!(
                    "landlock abi {} {} / seccomp {} syscalls / rlimit_cpu {}s",
                    rep.landlock_abi, rep.landlock_status, rep.seccomp_allowed_syscalls,
                    rep.rlimit_cpu_seconds
                );
                println!("probe: execution boundary applied: {boundary_note}");
            }
            Err(e) => {
                eprintln!("dispatcher probe: CONFINEMENT FAILED: {e}");
                return ExitCode::from(1);
            }
        }
    }
    let sink = ReceiptSink::new(ledger_path);
    let principal = args.principal.clone().unwrap_or_else(|| cfg.principal.clone());
    let run_id = format!("probe-{kind}-{}", std::process::id());
    let record = |outcome: &str, detail: &str| {
        if let Err(e) = sink.record_pipeline_outcome(&run_id, &principal, outcome, detail) {
            eprintln!("dispatcher probe: recording outcome: {e}");
            return false;
        }
        true
    };
    match kind.as_str() {
        "compute" => {
            let mut acc: u64 = 0x9e3779b97f4a7c15;
            for i in 0..20_000_000u64 {
                acc ^= i.wrapping_add(0x2545F4914F6CDD1D);
                acc = acc.rotate_left(7).wrapping_mul(0x100000001b3);
            }
            let detail = format!(
                "probe compute completed; boundary: {boundary_note}; checksum {acc:016x}"
            );
            println!("probe compute: COMPLETED ({detail})");
            if record("Done", &detail) {
                ExitCode::from(0)
            } else {
                ExitCode::from(1)
            }
        }
        "socket" => {
            // Under the boundary this connect() never returns: the
            // seccomp filter kills the process (SIGSYS) and the
            // supervisor receipts the BoundaryViolation.
            match std::net::TcpStream::connect(("127.0.0.1", 9u16)) {
                Ok(_) => {
                    let d = "probe socket: connect SUCCEEDED — no boundary stopped it".to_string();
                    eprintln!("{d}");
                    let _ = record("ProbeFailed", &d);
                    ExitCode::from(3)
                }
                Err(e) => {
                    let d = format!(
                        "probe socket: connect refused without a boundary kill ({e}); \
                         boundary: {boundary_note}"
                    );
                    eprintln!("{d}");
                    let _ = record("ProbeInconclusive", &d);
                    ExitCode::from(3)
                }
            }
        }
        "escape-read" => {
            let target = std::env::var("GUARDWIRE_PROBE_TARGET")
                .unwrap_or_else(|_| "/etc/passwd".to_string());
            match std::fs::read(&target) {
                Ok(bytes) => {
                    let d = format!(
                        "probe escape-read: read {} ({} bytes) — Landlock did NOT deny it; \
                         boundary: {boundary_note}",
                        target,
                        bytes.len()
                    );
                    eprintln!("{d}");
                    let _ = record("ProbeFailed", &d);
                    ExitCode::from(3)
                }
                Err(e) => {
                    let d = format!(
                        "probe escape-read: Landlock denied read of {target}: {e}; \
                         boundary: {boundary_note}"
                    );
                    println!("{d}");
                    if record("Denied", &d) {
                        ExitCode::from(2)
                    } else {
                        ExitCode::from(1)
                    }
                }
            }
        }
        "hang" => {
            let mut acc: u64 = 0;
            loop {
                for _ in 0..1_000_000 {
                    acc = acc.wrapping_add(1);
                }
                std::hint::black_box(acc);
            }
        }
        other => {
            eprintln!("dispatcher probe: unknown kind {other} (want compute | socket | escape-read | hang)");
            ExitCode::from(1)
        }
    }
}

fn verify_mode(args: &Args) -> ExitCode {
    let (ledger, journal_path, run_id) = match (&args.ledger, &args.journal, &args.run_id) {
        (Some(l), Some(j), Some(r)) => (l, j, r),
        _ => {
            eprintln!("dispatcher verify: needs --ledger, --journal and --run-id");
            return ExitCode::from(1);
        }
    };
    let sink = ReceiptSink::new(ledger);
    let mut ok = true;
    match sink.verify() {
        Ok(n) => println!("proof-ledger verify: PASS ({n} records, chain intact)"),
        Err(e) => {
            println!("proof-ledger verify: FAIL ({e})");
            ok = false;
        }
    }
    // Authenticated checkpoints (Sun Eater P4): when the host
    // configures a checkpoint key ($PL_CKPT_KEY, path to a 64-hex
    // host key file — the dogfood host-key pattern), every checkpoint
    // in the chain must authenticate against it. This is the check
    // that detects a rewritten history: the unkeyed chain above
    // cannot (PL RT-SWEEP-001).
    //
    // Posture (Sun Eater P7): verify is in PRODUCTION posture unless
    // `--posture development` is stated explicitly. In production
    // posture checkpoint authentication is not optional: no key is a
    // FAIL (a recorded signature whose verification can be skipped
    // by unsetting an environment variable is a default-off bypass),
    // and a chain carrying no checkpoint at all also fails — there
    // is no authenticated head to trust. Development posture keeps
    // the historical loud SKIPPED behaviour for pre-P4 chains.
    let production_verify = match args.posture.as_deref() {
        None | Some("production") => true,
        Some("development") => false,
        Some(other) => {
            eprintln!(
                "dispatcher verify: --posture {other:?} not recognized (want production | development)"
            );
            return ExitCode::from(1);
        }
    };
    match std::env::var("PL_CKPT_KEY") {
        Ok(p) if !p.is_empty() => match read_ckpt_key(&p) {
            Ok(key) => match sink.verify_checkpoints(&key) {
                Ok(0) if production_verify => {
                    println!(
                        "checkpoint verify: FAIL (no checkpoints in chain — production \
                         verify requires at least one authenticated checkpoint)"
                    );
                    ok = false;
                }
                Ok(n) => println!("checkpoint verify: PASS ({n} checkpoints authenticated)"),
                Err(e) => {
                    println!("checkpoint verify: FAIL ({e})");
                    ok = false;
                }
            },
            Err(e) => {
                println!("checkpoint verify: FAIL ({e})");
                ok = false;
            }
        },
        _ if production_verify => {
            println!(
                "checkpoint verify: FAIL (PL_CKPT_KEY not set — production verify \
                 requires authenticated checkpoints; --posture development restores \
                 the legacy skip for pre-P4 chains)"
            );
            ok = false;
        }
        _ => println!(
            "checkpoint verify: SKIPPED (PL_CKPT_KEY not set — checkpoints unauthenticated; development posture)"
        ),
    }
    match read_json(journal_path).and_then(|v| journal_from_json(&v)) {
        Ok(journal) => match sink.audit_journal(run_id, &journal) {
            Ok(n) => println!(
                "journal anchor audit: PASS (run {run_id}, {n} records match the ledger-committed anchor)"
            ),
            Err(e) => {
                println!("journal anchor audit: FAIL ({e})");
                ok = false;
            }
        },
        Err(e) => {
            println!("journal anchor audit: FAIL (reading journal: {e})");
            ok = false;
        }
    }
    match sink.head() {
        Ok((Some(h), n)) => println!("proof-ledger head: {h} ({n} records)"),
        Ok((None, _)) => println!("proof-ledger head: <empty>"),
        Err(e) => println!("proof-ledger head: unreadable ({e})"),
    }
    ExitCode::from(if ok { 0 } else { 1 })
}

/// Fault injection (Sun Eater P3 proof): when the operator's
/// environment sets `GUARDWIRE_DISPATCHER_CRASH_AFTER_INTENT`, die
/// immediately after the publication intent append has succeeded —
/// the crash between intent and effect. Nothing after the intent is
/// written; the restart's reconciliation must name the orphan.
fn crash_after_intent_hook(production: bool) {
    if std::env::var_os("GUARDWIRE_DISPATCHER_CRASH_AFTER_INTENT").is_some() {
        // P7: the fault-injection switch is a testing device. In
        // production posture it must never fire — run_mode already
        // refuses such a run before admission; reaching this point
        // in production means that check was bypassed, so stop the
        // run loudly instead of honouring the switch.
        if production {
            eprintln!(
                "dispatcher: FAULT INJECTION variable set under production posture — \
                 refusing to continue (Sun Eater P7)"
            );
            std::process::exit(1);
        }
        eprintln!(
            "dispatcher: FAULT INJECTION — aborting after publication intent \
             (GUARDWIRE_DISPATCHER_CRASH_AFTER_INTENT is set)"
        );
        std::process::abort();
    }
}

/// Fault injection (Sun Eater P3 verification): when the operator's
/// environment sets `GUARDWIRE_DISPATCHER_CRASH_AFTER_ANCHOR`, die
/// immediately after the merge delivery's journal-anchor commitment
/// has succeeded but BEFORE the pipeline outcome is recorded — the
/// crash window in which the effect is published and its evidence
/// committed, yet no outcome consumes the intent. The restart must
/// refuse a second publication of the same packet via the fence's
/// orphaned-but-anchored arm ([`PublicationState::Published`]).
/// Same production guard as the after-intent hook: never fires in
/// production posture.
fn crash_after_anchor_hook(production: bool) {
    if std::env::var_os("GUARDWIRE_DISPATCHER_CRASH_AFTER_ANCHOR").is_some() {
        if production {
            eprintln!(
                "dispatcher: FAULT INJECTION variable set under production posture — \
                 refusing to continue (Sun Eater P7)"
            );
            std::process::exit(1);
        }
        eprintln!(
            "dispatcher: FAULT INJECTION — aborting after journal anchor, \
             before pipeline outcome (GUARDWIRE_DISPATCHER_CRASH_AFTER_ANCHOR is set)"
        );
        std::process::abort();
    }
}

/// Fault injection (publication cluster P0 #2): when the operator's
/// environment sets `GUARDWIRE_DISPATCHER_RUN_STALL_BEFORE_COMMIT_MS`,
/// sleep that long — the merge seam calls this after its delivery,
/// before the destination confirmation, staging a holder that pauses
/// after its last check while a successor takes over and completes.
/// Same production guard as the other hooks: never fires in
/// production posture (run_mode refuses the run first; reaching this
/// point in production means that check was bypassed).
fn stall_before_commit_hook(production: bool) {
    if production {
        if std::env::var_os(RUN_STALL_BEFORE_COMMIT_ENV).is_some()
            || std::env::var_os(CRASH_AFTER_EFFECT_ENV).is_some()
        {
            eprintln!(
                "dispatcher: FAULT INJECTION variable set under production posture — \
                 refusing to continue (Sun Eater P7)"
            );
            std::process::exit(1);
        }
        return;
    }
    if let Some(ms) = std::env::var(RUN_STALL_BEFORE_COMMIT_ENV)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        eprintln!(
            "dispatcher: fault injection — stalling {ms}ms after delivery, \
             before destination confirmation"
        );
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}

/// Fault injection (publication cluster P0 #3): when the operator's
/// environment sets `GUARDWIRE_DISPATCHER_CRASH_AFTER_EFFECT`, die
/// after the seam's effect but before its destination ack — for the
/// merge seam, after delivery and before the effect-log
/// confirmation. The reservation stands UNKNOWN; the restart must
/// reconcile, never blindly re-perform. Same production guard.
fn crash_after_effect_hook(production: bool) {
    if std::env::var_os(CRASH_AFTER_EFFECT_ENV).is_some() {
        if production {
            eprintln!(
                "dispatcher: FAULT INJECTION variable set under production posture — \
                 refusing to continue (Sun Eater P7)"
            );
            std::process::exit(1);
        }
        eprintln!(
            "dispatcher: FAULT INJECTION — aborting after effect, before destination \
             ack (GUARDWIRE_DISPATCHER_CRASH_AFTER_EFFECT is set)"
        );
        std::process::abort();
    }
}

/// Restart reconciliation (Sun Eater P3): read the Proof Ledger chain
/// and the durable effect log as separate processes find them after a
/// crash, and name — distinctly —
///
/// * CONSUMED intents (an outcome followed the intent),
/// * ORPHANED intents (no outcome: the run died between intent and
///   outcome; for injections the effect log's state for the intent's
///   key says what can be known — PROVEN, still RESERVED-UNKNOWN, or
///   never reserved; an orphaned intent later superseded by a "Done"
///   publication of the same op_digest is named as such),
/// * ORPHANED effects: "Done" publications no intent declared, and
///   effect-log keys no intent names.
///
/// Exit 0 when nothing is orphaned, 3 when anything needs
/// reconciliation (the same code as RESERVED_UNKNOWN: reconcile,
/// never blindly re-perform). A JSON report is written to --out-dir
/// when one is given. Chains written before P3 carry no intents, so
/// every historical "Done" is listed as a publication without intent —
/// pre-fencing history, reported as such, not a fresh defect.
fn reconcile_mode(args: &Args) -> ExitCode {
    // --effects is optional (enforcement coverage): lease
    // resolution after a supervisor death needs only the ledger,
    // the lease store and the config. Without an effect log, the
    // publication reconciliation below runs against an empty log,
    // exactly as it does for a log with no reservations.
    let (ledger, effects_path) = match (&args.ledger, &args.effects) {
        (Some(l), Some(e)) => (l, e.clone()),
        (Some(l), None) => (l, PathBuf::new()),
        _ => {
            eprintln!("dispatcher reconcile: needs --ledger");
            return ExitCode::from(1);
        }
    };
    let effects_path = &effects_path;
    let sink = ReceiptSink::new(ledger);
    let recon = match sink.publication_reconciliation() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("dispatcher reconcile: reading the chain: {e}");
            return ExitCode::from(1);
        }
    };
    match sink.verify() {
        Ok(n) => println!("proof-ledger verify: PASS ({n} records, chain intact)"),
        Err(e) => {
            println!("proof-ledger verify: FAIL ({e})");
            return ExitCode::from(1);
        }
    }
    // The effect log's keys and states, read from the file as a
    // restart finds it (the same JSONL schema the fabric writes; a
    // missing file is an empty log — no effects were ever reserved).
    let mut effect_states: Vec<(String, String)> = Vec::new();
    if effects_path.exists() {
        let text = match std::fs::read_to_string(effects_path) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("dispatcher reconcile: reading {}: {e}", effects_path.display());
                return ExitCode::from(1);
            }
        };
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let rec: Value = match serde_json::from_str(line) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("dispatcher reconcile: effect log line unparseable: {e}");
                    return ExitCode::from(1);
                }
            };
            let key = rec.get("key").and_then(|v| v.as_str()).unwrap_or("");
            match rec.get("op").and_then(|v| v.as_str()) {
                Some("reserve") => {
                    effect_states.push((key.to_string(), "RESERVED".to_string()));
                }
                Some("confirm") => {
                    if let Some(slot) = effect_states.iter_mut().find(|(k, _)| k == key) {
                        slot.1 = "PROVEN".to_string();
                    } else {
                        effect_states.push((key.to_string(), "PROVEN".to_string()));
                    }
                }
                _ => {}
            }
        }
    }
    let effect_state_of = |key: &str| -> Option<&str> {
        effect_states
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, s)| s.as_str())
    };

    let mut orphans = 0usize;
    let mut report_intents: Vec<Value> = Vec::new();
    for i in &recon.intents {
        let fx = i
            .effect_key
            .as_deref()
            .and_then(|k| effect_state_of(k))
            .unwrap_or("ABSENT");
        let class = match &i.consumed_by {
            Some(o) => format!("CONSUMED by outcome {o}"),
            None => {
                orphans += 1;
                let mut c = format!(
                    "ORPHANED INTENT (no outcome followed it; effect-log state for its key: {fx}"
                );
                if i.anchored {
                    c.push_str("; journal anchor committed — the publication DID happen");
                }
                if i.superseded {
                    c.push_str("; superseded by a later Done publication of the same op_digest");
                }
                c.push(')');
                c
            }
        };
        println!(
            "intent run={} seam={} packet={}… op_digest={}… effect_key={} -> {class}",
            i.run_id,
            i.seam,
            &i.packet_hash[..12.min(i.packet_hash.len())],
            &i.op_digest[..12.min(i.op_digest.len())],
            i.effect_key.as_deref().unwrap_or("<none>"),
        );
        report_intents.push(json!({
            "run_id": i.run_id,
            "seam": i.seam,
            "packet_hash": i.packet_hash,
            "op_digest": i.op_digest,
            "effect_key": i.effect_key,
            "consumed_by": i.consumed_by,
            "anchored": i.anchored,
            "superseded": i.superseded,
            "effect_log_state": fx,
        }));
    }
    let mut report_orphan_effects: Vec<Value> = Vec::new();
    for (run_id, outcome) in &recon.publications_without_intent {
        orphans += 1;
        println!(
            "ORPHANED EFFECT: run {run_id} published outcome {outcome} with no prior publication intent"
        );
        report_orphan_effects.push(json!({
            "source": "proof_ledger",
            "run_id": run_id,
            "outcome": outcome,
        }));
    }
    let intent_keys: BTreeSet<&str> = recon
        .intents
        .iter()
        .filter_map(|i| i.effect_key.as_deref())
        .collect();
    for (key, state) in &effect_states {
        if !intent_keys.contains(key.as_str()) {
            orphans += 1;
            println!(
                "ORPHANED EFFECT: effect-log key {key} (state {state}) is named by no publication intent"
            );
            report_orphan_effects.push(json!({
                "source": "effect_log",
                "effect_key": key,
                "state": state,
            }));
        }
    }
    // -- lease resolution after supervisor death (Sun Eater
    // enforcement coverage). Before this lane, a workrun whose
    // supervisor died left its item Leased (until expiry) and its
    // termination UNRECORDED forever: no process owned the
    // receipt. Reconcile is that owner now. For every durable
    // supervision record whose supervisor is gone:
    //   - termination already receipted → nothing to do;
    //   - item Done → the worker published and exited before the
    //     supervisor died; reconcile witnesses the completion from
    //     the lease store and records termination_verified with
    //     cause `supervisor-lost-reconciled`;
    //   - worker gone, item not Done → reconcile fences the lease
    //     itself (retire under the recorded claimant, or the reap
    //     above already expired it) and records
    //     termination_verified, effect_published from the store
    //     state and the effect artifact;
    //   - worker STILL ALIVE → no termination is recorded (the
    //     kind's contract: death must be witnessed, and this
    //     worker's has not been); a bounded Unverified outcome is
    //     receipted instead. The worker still holds its lease:
    //     while it keeps heartbeating the lease stays live and
    //     it may still publish — exactly once, through the lease
    //     fence; the fence refuses it only once the lease
    //     expires or is retired. A later reconcile records the
    //     termination once the worker is gone. (Review #21, D2:
    //     an earlier wording of this branch claimed a
    //     heartbeating orphan's heartbeat and publication "will
    //     be refused" — false, and demonstrated false by
    //     scenario S4, where the orphan publishes.)
    // SUPERSEDED records (F1 residual R1): supervision records
    // are preserved per (work, lease) — when a later claim took
    // an item over, the dead attempt's record was archived at
    // takeover instead of being overwritten, so it is iterated
    // here like any other. A superseded attempt is resolved
    // from its own record, BEFORE the item-state branches
    // below (those describe the LATEST attempt's lease): if
    // its worker is also gone, its termination is recorded
    // here — it published nothing (a later claim exists only
    // because this attempt never completed the item: a
    // completed item is not claimable), so effect_published is
    // false and the lease_state is `superseded`; if its worker
    // still lives (wedged: alive but no longer heartbeating —
    // a heartbeating worker's lease could never have been
    // superseded), the bounded Unverified is receipted for
    // THAT lease: the worker is fenced, its expired lease
    // refuses heartbeat and publication, and a later reconcile
    // records the termination once the worker is gone.
    // A leased item with NO supervision record is a run-seam item:
    // its run process was its own supervisor, so there is no
    // worker to witness — it is reported, liveness UNKNOWN, and
    // its lease still expires on schedule.
    let mut lease_resolution: Vec<Value> = Vec::new();
    if let Some(leases_path) = &args.leases {
        let wcfg = match work_cfg(args) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("dispatcher reconcile: lease resolution needs a work config: {e}");
                return ExitCode::from(1);
            }
        };
        let store = match WorkLeases::open(leases_path, wcfg.policy) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("dispatcher reconcile: opening lease store: {e}");
                return ExitCode::from(1);
            }
        };
        let _ = store.reap();
        let cdir = match cancel_dir(args) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("dispatcher reconcile: {e}");
                return ExitCode::from(1);
            }
        };
        let records = list_supervision_records(&cdir);
        let supervised: BTreeSet<&str> = records.iter().map(|r| r.work_id.as_str()).collect();
        // The latest record per work item, by (started_at_ms,
        // lease): a record that is not its work item's latest
        // belongs to a superseded attempt (R1).
        let mut latest: BTreeMap<&str, (u64, &str)> = BTreeMap::new();
        for r in &records {
            let key = (r.started_at_ms, r.lease_id.as_str());
            let cur = latest.entry(r.work_id.as_str()).or_insert(key);
            if key > *cur {
                *cur = key;
            }
        }
        for rec in &records {
            if pid_alive(rec.supervisor_pid) {
                continue; // a live supervisor owns its own receipts
            }
            let wid = rec.work_id.as_str();
            match sink.termination_recorded(wid, &rec.lease_id) {
                Ok(true) => {
                    lease_resolution.push(json!({
                        "work_id": wid, "lease_id": rec.lease_id,
                        "resolution": "already-terminated",
                    }));
                    continue;
                }
                Ok(false) => {}
                Err(e) => {
                    eprintln!("dispatcher reconcile: reading the chain: {e}");
                    return ExitCode::from(1);
                }
            }
            let item = match store.get(wid) {
                Ok(Some(i)) => i,
                Ok(None) => {
                    orphans += 1;
                    lease_resolution.push(json!({
                        "work_id": wid, "lease_id": rec.lease_id,
                        "resolution": "item-missing-from-lease-store",
                    }));
                    continue;
                }
                Err(e) => {
                    eprintln!("dispatcher reconcile: reading work item {wid}: {e}");
                    return ExitCode::from(1);
                }
            };
            let state_name = format!("{:?}", item.state).to_lowercase();
            let worker_alive = pid_alive(rec.worker_pid);
            let superseded = latest
                .get(wid)
                .map(|&(t, l)| (t, l) != (rec.started_at_ms, rec.lease_id.as_str()))
                .unwrap_or(false);
            if superseded {
                // A superseded attempt (R1): resolve it from its
                // own preserved record. The item-state branches
                // below describe the LATEST attempt's lease and
                // must not be read as this attempt's outcome —
                // in particular the Done branch: if the item is
                // Done, the LATER attempt completed it.
                if worker_alive {
                    // Bounded UNVERIFIED, receipted once per
                    // (work, lease): the dedupe names this lease
                    // (the detail carries it), so one dead
                    // attempt's Unverified cannot suppress
                    // another attempt's.
                    let already = sink.entries().map(|es| {
                        es.iter().any(|e| {
                            e.get("kind").and_then(|v| v.as_str()) == Some("pipeline_outcome")
                                && e.get("run_id").and_then(|v| v.as_str()) == Some(wid)
                                && e.get("outcome").and_then(|v| v.as_str()) == Some("Unverified")
                                && e.get("detail").and_then(|v| v.as_str())
                                    .map(|d| d.contains("supervisor lost")
                                        && d.contains(rec.lease_id.as_str()))
                                    .unwrap_or(false)
                        })
                    }).unwrap_or(false);
                    if !already {
                        let detail = format!(
                            "supervisor lost (pid {} dead); worker pid {} still alive, \
                             but its lease {} was superseded by a later attempt before \
                             reconcile ran — termination UNVERIFIED-but-bounded: the \
                             worker is fenced (its lease expired or was retired, so \
                             its heartbeats and publication are refused by the lease \
                             fence); a later reconcile records termination once the \
                             worker is gone (witness = reconcile)",
                            rec.supervisor_pid, rec.worker_pid, rec.lease_id
                        );
                        let _ = sink.record_pipeline_outcome(wid, &wcfg.principal, "Unverified", &detail);
                    }
                    orphans += 1;
                    println!(
                        "lease resolution: work {wid} superseded attempt (lease {}) supervisor dead, worker pid {} ALIVE — worker fenced by its expired lease; termination UNVERIFIED-but-bounded",
                        rec.lease_id, rec.worker_pid
                    );
                    lease_resolution.push(json!({
                        "work_id": wid, "lease_id": rec.lease_id,
                        "resolution": "superseded-worker-alive-unverified",
                        "worker_pid": rec.worker_pid,
                    }));
                    continue;
                }
                // Both gone: record the dead attempt's
                // termination. effect_published is false — a
                // later claim exists only because this attempt
                // never completed the item (completion is
                // terminal; a Done item is not claimable), and
                // the death witness is this record's own pids.
                let death = format!(
                    "worker pid {} gone at reconcile (liveness probe: no such process); \
                     supervisor pid {} died before reaping",
                    rec.worker_pid, rec.supervisor_pid
                );
                let detail = format!(
                    "supervisor-lost reconciliation: supervisor pid {} and worker pid {} both \
                     dead; the attempt's lease {} expired and the work item was claimed by a \
                     later attempt before reconcile ran — termination recorded from the \
                     attempt's preserved supervision record; the attempt published nothing; \
                     witness = this reconcile check",
                    rec.supervisor_pid, rec.worker_pid, rec.lease_id
                );
                if let Err(e) = sink.record_termination_verified(
                    wid, &wcfg.principal, &rec.lease_id,
                    "supervisor-lost-reconciled", &death, false, "superseded", &detail,
                ) {
                    eprintln!("dispatcher reconcile: recording termination for {wid}: {e}");
                    return ExitCode::from(1);
                }
                println!(
                    "lease resolution: work {wid} superseded attempt (lease {}) supervisor + worker dead — termination_verified recorded (witness: reconcile)",
                    rec.lease_id
                );
                lease_resolution.push(json!({
                    "work_id": wid, "lease_id": rec.lease_id,
                    "resolution": "termination-verified-reconciled-superseded",
                    "effect_published": false, "lease_state": "superseded",
                }));
                continue;
            }
            if state_name == "done" {
                let death = format!(
                    "worker exit unobserved — supervisor pid {} died before reaping; \
                     completion witnessed by reconcile from the lease store",
                    rec.supervisor_pid
                );
                let detail = format!(
                    "supervisor-lost reconciliation: supervisor pid {} dead, worker pid {} \
                     liveness {} (already exited — its publication completed the item); \
                     witness = this reconcile check",
                    rec.supervisor_pid,
                    rec.worker_pid,
                    if worker_alive { "alive" } else { "gone" }
                );
                if let Err(e) = sink.record_termination_verified(
                    wid, &wcfg.principal, &rec.lease_id,
                    "supervisor-lost-reconciled", &death, true, "done", &detail,
                ) {
                    eprintln!("dispatcher reconcile: recording termination for {wid}: {e}");
                    return ExitCode::from(1);
                }
                println!(
                    "lease resolution: work {wid} supervisor dead; item Done — termination_verified recorded (witness: reconcile)"
                );
                lease_resolution.push(json!({
                    "work_id": wid, "lease_id": rec.lease_id,
                    "resolution": "termination-verified-reconciled",
                    "effect_published": true, "lease_state": "done",
                }));
                continue;
            }
            if worker_alive {
                // Bounded UNVERIFIED, receipted once per (work,
                // lease) — the matcher names this lease (the
                // detail below carries it), the same granularity
                // as the superseded branch: with records preserved
                // per attempt, a per-work dedupe would let one
                // attempt's Unverified suppress another's.
                let already = sink.entries().map(|es| {
                    es.iter().any(|e| {
                        e.get("kind").and_then(|v| v.as_str()) == Some("pipeline_outcome")
                            && e.get("run_id").and_then(|v| v.as_str()) == Some(wid)
                            && e.get("outcome").and_then(|v| v.as_str()) == Some("Unverified")
                            && e.get("detail").and_then(|v| v.as_str())
                                .map(|d| d.contains("supervisor lost")
                                    && d.contains(rec.lease_id.as_str()))
                                .unwrap_or(false)
                    })
                }).unwrap_or(false);
                if !already {
                    let detail = format!(
                        "supervisor lost (pid {} dead); worker pid {} still alive, \
                         holding lease {} — termination UNVERIFIED-but-bounded: \
                         the worker's heartbeats keep the lease live and it may \
                         still publish exactly once through the lease fence; the \
                         fence refuses it only once the lease expires or is \
                         retired; a later reconcile records termination once the \
                         worker is gone (witness = reconcile)",
                        rec.supervisor_pid, rec.worker_pid, rec.lease_id
                    );
                    let _ = sink.record_pipeline_outcome(wid, &wcfg.principal, "Unverified", &detail);
                }
                orphans += 1;
                println!(
                    "lease resolution: work {wid} supervisor dead, worker pid {} ALIVE — lease still held by the worker; termination UNVERIFIED-but-bounded",
                    rec.worker_pid
                );
                lease_resolution.push(json!({
                    "work_id": wid, "lease_id": rec.lease_id,
                    "resolution": "worker-alive-fenced-unverified",
                    "worker_pid": rec.worker_pid,
                }));
                continue;
            }
            // Worker gone, item not Done: fence the lease under
            // the recorded claimant, then record the termination.
            let mut lease_state = state_name.clone();
            if state_name == "leased"
                && item.lease.as_ref().map(|l| l.lease_id.as_str()) == Some(rec.lease_id.as_str())
            {
                match store.retire(&rec.lease_id, &rec.claimant, "supervisor and worker dead at reconcile") {
                    Ok(_) => {}
                    Err(ref_lease_queue::QueueError::LeaseExpired(..)) => {
                        let _ = store.reap();
                    }
                    Err(e) => {
                        eprintln!("dispatcher reconcile: fencing lease for {wid}: {e}");
                        return ExitCode::from(1);
                    }
                }
                if let Ok(Some(i)) = store.get(wid) {
                    lease_state = format!("{:?}", i.state).to_lowercase();
                }
            }
            let effect_published = work_effect_path(args, wid)
                .map(|p| p.exists())
                .unwrap_or(false);
            let death = format!(
                "worker pid {} gone at reconcile (liveness probe: no such process); \
                 supervisor pid {} died before reaping",
                rec.worker_pid, rec.supervisor_pid
            );
            let detail = format!(
                "supervisor-lost reconciliation: supervisor pid {} and worker pid {} both \
                 dead; lease fenced by reconcile (retire/reap under claimant {}); \
                 witness = this reconcile check",
                rec.supervisor_pid, rec.worker_pid, rec.claimant
            );
            if let Err(e) = sink.record_termination_verified(
                wid, &wcfg.principal, &rec.lease_id,
                "supervisor-lost-reconciled", &death, effect_published, &lease_state, &detail,
            ) {
                eprintln!("dispatcher reconcile: recording termination for {wid}: {e}");
                return ExitCode::from(1);
            }
            println!(
                "lease resolution: work {wid} supervisor + worker dead — termination_verified recorded (witness: reconcile), lease_state={lease_state} effect_published={effect_published}"
            );
            lease_resolution.push(json!({
                "work_id": wid, "lease_id": rec.lease_id,
                "resolution": "termination-verified-reconciled",
                "effect_published": effect_published, "lease_state": lease_state,
            }));
        }
        if let Ok(leased) = store.list(ref_lease_queue::ItemState::Leased) {
            for item in leased {
                if !supervised.contains(item.id.as_str()) {
                    println!(
                        "lease resolution: item {} is Leased with no supervision record (run-seam item; its run process was its own supervisor) — liveness UNKNOWN, lease expires on schedule",
                        item.id
                    );
                    lease_resolution.push(json!({
                        "work_id": item.id,
                        "resolution": "no-supervision-record-liveness-unknown",
                    }));
                }
            }
        }
    }
    println!(
        "reconciliation: {} intent(s), {} orphan(s) needing reconciliation",
        recon.intents.len(),
        orphans
    );
    if let Some(out_dir) = &args.out_dir {
        if let Err(e) = std::fs::create_dir_all(out_dir) {
            eprintln!("dispatcher reconcile: creating {}: {e}", out_dir.display());
            return ExitCode::from(1);
        }
        let report = json!({
            "intents": report_intents,
            "orphaned_effects": report_orphan_effects,
            "orphans": orphans,
            "lease_resolution": lease_resolution,
        });
        let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string());
        match text.and_then(|t| {
            std::fs::write(out_dir.join("reconciliation.json"), format!("{t}\n"))
                .map_err(|e| e.to_string())
        }) {
            Ok(()) => println!("reconciliation report: {}", out_dir.join("reconciliation.json").display()),
            Err(e) => {
                eprintln!("dispatcher reconcile: writing report: {e}");
                return ExitCode::from(1);
            }
        }
    }
    ExitCode::from(if orphans == 0 { 0 } else { 3 })
}

#[allow(clippy::too_many_lines)]
fn run_mode(args: &Args) -> ExitCode {
    let (config_path, request_path, ledger_path, effects_path, out_dir) = match (
        &args.config,
        &args.request,
        &args.ledger,
        &args.effects,
        &args.out_dir,
    ) {
        (Some(c), Some(r), Some(l), Some(e), Some(o)) => (c, r, l, e, o),
        _ => {
            eprintln!(
                "dispatcher run: needs --config, --request, --ledger, --effects and --out-dir"
            );
            return ExitCode::from(1);
        }
    };
    if let Err(e) = std::fs::create_dir_all(out_dir) {
        eprintln!("dispatcher: creating {}: {e}", out_dir.display());
        return ExitCode::from(1);
    }
    let mut rep = Reporter::new();

    // -- host setup: environment + host config file only ----------------
    let config_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    let cfg = match read_json(config_path).and_then(|v| parse_host_config(&v, config_dir)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("dispatcher: {e}");
            return ExitCode::from(1);
        }
    };
    // P7: the P3 fault-injection switch must never be live in a
    // production run. Refuse before anything is written — an
    // environment carrying a kill switch is a configuration error
    // in production posture, not a run outcome.
    if cfg.production && std::env::var_os("GUARDWIRE_DISPATCHER_CRASH_AFTER_INTENT").is_some() {
        eprintln!(
            "dispatcher: GUARDWIRE_DISPATCHER_CRASH_AFTER_INTENT is set under production \
             posture — refusing to run (fault injection is development-only, Sun Eater P7)"
        );
        return ExitCode::from(1);
    }
    if cfg.production && std::env::var_os("GUARDWIRE_DISPATCHER_CRASH_AFTER_ANCHOR").is_some() {
        eprintln!(
            "dispatcher: GUARDWIRE_DISPATCHER_CRASH_AFTER_ANCHOR is set under production \
             posture — refusing to run (fault injection is development-only, Sun Eater P7)"
        );
        return ExitCode::from(1);
    }
    if cfg.production && std::env::var_os(RUN_STALL_ENV).is_some() {
        eprintln!(
            "dispatcher: {RUN_STALL_ENV} is set under production posture — refusing \
             to run (fault injection is development-only, Sun Eater P7)"
        );
        return ExitCode::from(1);
    }
    if cfg.production && std::env::var_os(RUN_STALL_BEFORE_COMMIT_ENV).is_some() {
        eprintln!(
            "dispatcher: {RUN_STALL_BEFORE_COMMIT_ENV} is set under production posture — refusing \
             to run (fault injection is development-only, Sun Eater P7)"
        );
        return ExitCode::from(1);
    }
    if cfg.production && std::env::var_os(CRASH_AFTER_EFFECT_ENV).is_some() {
        eprintln!(
            "dispatcher: {CRASH_AFTER_EFFECT_ENV} is set under production posture — refusing \
             to run (fault injection is development-only, Sun Eater P7)"
        );
        return ExitCode::from(1);
    }
    if cfg.production && std::env::var_os(RUN_STALL_BEFORE_CONFIRM_ENV).is_some() {
        eprintln!(
            "dispatcher: {RUN_STALL_BEFORE_CONFIRM_ENV} is set under production posture — refusing \
             to run (fault injection is development-only, Sun Eater P7)"
        );
        return ExitCode::from(1);
    }
    // Work-lease engagement for the seams (enforcement coverage):
    // `--leases` on the command line opts this run into the P10
    // lease discipline — but only under a policy the host config
    // states. Asking for leases the host never declared is a
    // configuration error, never a silent unleased run.
    let run_lease = match (&args.leases, &cfg.work_lease) {
        (Some(path), Some(policy)) => Some(RunLeaseCfg {
            path: path.clone(),
            policy: *policy,
        }),
        (Some(_), None) => {
            eprintln!(
                "dispatcher: --leases given but the host config declares no work_lease \
                 policy — lease policy is host-stated, never defaulted (Sun Eater P10)"
            );
            return ExitCode::from(1);
        }
        (None, _) => None,
    };
    rep.set("posture", json!(if cfg.production { "production" } else { "development" }));
    let host = match build_host(&cfg) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("dispatcher: {e}");
            return ExitCode::from(1);
        }
    };
    let principal_name = args.principal.clone().unwrap_or_else(|| cfg.principal.clone());
    let principal = match host.config().registry().principal(&principal_name) {
        Some(p) => p,
        None => {
            eprintln!("dispatcher: principal {principal_name} is not registered in the host config");
            return ExitCode::from(1);
        }
    };

    // -- execution boundary (Sun Eater P6): the confined child
    // installs rlimits + Landlock + seccomp AFTER host construction
    // (config artifacts are already loaded) and BEFORE the request
    // is read or any seam runs. The Landlock paths are exactly the
    // run's declared paths: config dir + request/packet/evidence
    // parents readable; ledger, effect-log and out-dir parents
    // writable. Failure is fail-closed: no work runs unconfined
    // under a config that declared a boundary.
    if std::env::var_os(CONFINED_CHILD_ENV).is_some() {
        if let Some(b) = cfg.boundary {
            let parent_of = |p: &Path| p.parent().map(|x| x.to_path_buf());
            let mut read_paths: Vec<PathBuf> = vec![config_dir.to_path_buf()];
            let mut write_paths: Vec<PathBuf> = Vec::new();
            if let Some(p) = parent_of(request_path) {
                read_paths.push(p);
            }
            if let Some(p) = args.packet_in.as_ref().and_then(|x| parent_of(x)) {
                read_paths.push(p);
            }
            if let Some(e) = &args.evidence_dir {
                read_paths.push(e.clone());
            }
            for p in [ledger_path, effects_path] {
                if let Some(parent) = parent_of(p) {
                    let _ = std::fs::create_dir_all(&parent);
                    write_paths.push(parent);
                }
            }
            // A leased run's lease store is a declared run path
            // too (enforcement coverage): its parent is writable
            // inside the boundary, like the ledger's.
            if let Some(p) = args.leases.as_ref().and_then(|x| parent_of(x)) {
                let _ = std::fs::create_dir_all(&p);
                write_paths.push(p);
            }
            write_paths.push(out_dir.to_path_buf());
            if let Some(p) = args.packet_out.as_ref().and_then(|x| parent_of(x)) {
                write_paths.push(p);
            }
            let spec = BoundarySpec {
                cpu_seconds: b.cpu_seconds,
                wall_seconds: b.wall_seconds,
                read_paths,
                write_paths,
            };
            match apply_execution_boundary(&spec) {
                Ok(brep) => {
                    rep.set(
                        "execution_boundary",
                        json!({
                            "landlock_abi": brep.landlock_abi,
                            "landlock_status": brep.landlock_status,
                            "seccomp_allowed_syscalls": brep.seccomp_allowed_syscalls,
                            "seccomp_default": "KillProcess",
                            "rlimit_cpu_seconds": brep.rlimit_cpu_seconds,
                            "rlimit_nofile": brep.rlimit_nofile,
                            "wall_seconds": b.wall_seconds,
                            "enforced_by": "supervisor + confined child (P6)",
                        }),
                    );
                }
                Err(e) => {
                    eprintln!("dispatcher: CONFINEMENT FAILED: {e}");
                    return ExitCode::from(1);
                }
            }
        }
    }

    // -- admission: the request file is a ScenarioWork and nothing else --
    let request_bytes = match std::fs::read(request_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("dispatcher: reading {}: {e}", request_path.display());
            return ExitCode::from(1);
        }
    };
    let mut raw: Value = match serde_json::from_slice(&request_bytes) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("dispatcher: request is not JSON: {e}");
            return ExitCode::from(1);
        }
    };
    let run_id = format!(
        "run-{}-{}-{}",
        &sha256_hex(&request_bytes)[..12],
        now_secs(),
        std::process::id()
    );
    rep.set("run_id", json!(run_id));
    rep.set("principal", json!(principal_name));
    rep.set("policy_constraints", json!(cfg.predicates.len()));
    // CATE hooks (C5): the run's hook chain, from host-config policy
    // data. The report names the stated policy — points, handlers and
    // failure modes — the run executes under.
    let hook_chain = HookChain::new(cfg.hooks.clone());
    if !hook_chain.is_empty() {
        rep.set("hooks", hook_chain.describe());
    }
    let sink = ReceiptSink::new(ledger_path);

    // -- compiled-policy evaluation at admission (P1B): the pinned
    // clause set's predicates run against the RAW run request before
    // schema admission, so a request carrying a forbidden field is a
    // governed denial — exit 2, receipted in the Proof Ledger, naming
    // the violated constraint — instead of an unreceipted schema
    // error, and before any assembly, mint or effect.
    if let Some(detail) = evaluate_policy(&cfg.predicates, PolicySurface::Request, &raw) {
        eprintln!("dispatcher: POLICY DENIED: {detail}");
        rep.set("verdict", json!("DENIED"));
        rep.set("governor_applied", json!(false));
        rep.set("policy_violation", json!(detail));
        rep.set("error", ToolError::governed_denial(&detail).agent_projection());
        if let Err(e) = sink.record_pipeline_outcome(&run_id, &principal_name, "Denied", &detail) {
            eprintln!("dispatcher: recording policy denial: {e}");
            return ExitCode::from(1);
        }
        if let Ok(n) = sink.verify() {
            let _ = sink.record_audit_verdict(&run_id, &principal_name, "DENIED", n);
            if let Ok((head, count)) = sink.head() {
                rep.set("pl_head", json!(head));
                rep.set("pl_records", json!(count));
            }
        }
        println!("--- run report ---");
        for (k, v) in &rep.map {
            rep.line(k, v);
        }
        if let Err(e) = rep.finish(out_dir) {
            eprintln!("dispatcher: {e}");
            return ExitCode::from(1);
        }
        return ExitCode::from(2);
    }

    // -- CATE hooks at admission (C5): Access decides whether the
    // named seam is visible to this call at all; Pre gates the raw
    // request before schema admission. Both run after the compiled-
    // policy evaluation and before any admission, assembly, mint or
    // effect. A hook denial is a governed denial with the same shape
    // as a policy denial — exit 2, receipted in the Proof Ledger,
    // naming the hook. A hook *failure* follows the hook's stated
    // failure mode: fail_closed denies, fail_open proceeds with the
    // incident on the run's record.
    if !hook_chain.is_empty() {
        let seam_name = raw
            .get("constraint_log")
            .and_then(|c| c.get("seam"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let mut hook_incidents: Vec<Value> = Vec::new();
        let mut hook_denial: Option<String> = None;
        match hook_chain.run_access(&seam_name) {
            AccessOutcome::Allowed { incidents } => {
                hook_incidents.extend(incidents.iter().map(|i| i.to_json()));
            }
            AccessOutcome::Denied { detail, .. } => hook_denial = Some(detail),
        }
        if hook_denial.is_none() {
            match hook_chain.run_pre(&raw) {
                PreOutcome::Proceed { inputs, incidents } => {
                    hook_incidents.extend(incidents.iter().map(|i| i.to_json()));
                    if inputs != raw {
                        raw = inputs;
                    }
                }
                PreOutcome::Denied { detail, .. } => hook_denial = Some(detail),
            }
        }
        if !hook_incidents.is_empty() {
            rep.set("hook_incidents", json!(hook_incidents));
        }
        if let Some(detail) = hook_denial {
            eprintln!("dispatcher: HOOK DENIED: {detail}");
            rep.set("verdict", json!("DENIED"));
            rep.set("governor_applied", json!(false));
            rep.set("hook_violation", json!(detail));
            rep.set("error", ToolError::governed_denial(&detail).agent_projection());
            if let Err(e) = sink.record_pipeline_outcome(&run_id, &principal_name, "Denied", &detail) {
                eprintln!("dispatcher: recording hook denial: {e}");
                return ExitCode::from(1);
            }
            if let Ok(n) = sink.verify() {
                let _ = sink.record_audit_verdict(&run_id, &principal_name, "DENIED", n);
                if let Ok((head, count)) = sink.head() {
                    rep.set("pl_head", json!(head));
                    rep.set("pl_records", json!(count));
                }
            }
            println!("--- run report ---");
            for (k, v) in &rep.map {
                rep.line(k, v);
            }
            if let Err(e) = rep.finish(out_dir) {
                eprintln!("dispatcher: {e}");
                return ExitCode::from(1);
            }
            return ExitCode::from(2);
        }
    }

    let admitted = match admit_run_request(&raw) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("dispatcher: ADMISSION REFUSED: {e}");
            return ExitCode::from(1);
        }
    };
    rep.set(
        "admission_record_hash",
        admitted
            .record
            .get("hash")
            .cloned()
            .unwrap_or(Value::Null),
    );

    if let Err(e) = sink.record_admission(&run_id, &principal_name, &admitted.record) {
        eprintln!("dispatcher: recording admission receipt: {e}");
        return ExitCode::from(1);
    }

    // -- assembly: every kernel input is derived host-side ---------------
    let assembled = match host.assemble(&admitted, &principal, &cfg.assembly) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("dispatcher: ASSEMBLY REFUSED: {e}");
            let _ = sink.record_pipeline_outcome(&run_id, &principal_name, "Denied", &format!("assembly: {e}"));
            return ExitCode::from(2);
        }
    };

    rep.set("clause_set_digest", json!(assembled.clause_set));

    let seam = admitted
        .work
        .constraint_log
        .get("seam")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    rep.set("seam", json!(seam));

    // P7: injection provenance is the ingress trust classification.
    // Its CLI default ("operator", the MOST trusted class) exists
    // for development convenience; in production posture an
    // injection nobody classified must not inherit it — silence
    // selecting maximum trust is the AF-01 fail-open class. The
    // refusal is receipted like every other governed denial and
    // precedes any mint, intent or effect.
    if seam == "injection" && cfg.production && !args.provenance_explicit {
        let detail = "injection provenance not stated: production posture requires an \
                      explicit --provenance classification (the development default \
                      \"operator\" is not inherited) — Sun Eater P7";
        eprintln!("dispatcher: DENIED: {detail}");
        rep.set("verdict", json!("DENIED"));
        rep.set("governor_applied", json!(false));
        rep.set("error", ToolError::governed_denial(detail).agent_projection());
        let _ = sink.record_pipeline_outcome(&run_id, &principal_name, "Denied", detail);
        println!("--- run report ---");
        for (k, v) in &rep.map {
            rep.line(k, v);
        }
        if let Err(e) = rep.finish(out_dir) {
            eprintln!("dispatcher: {e}");
            return ExitCode::from(1);
        }
        return ExitCode::from(2);
    }

    let mut run = assembled;
    let mut code = match seam.as_str() {
        "injection" => run_injection(args, &mut rep, &sink, &run_id, &principal_name, &mut run, effects_path, out_dir, &cfg.predicates, cfg.production, run_lease.as_ref()),
        "merge" => run_merge(args, &mut rep, &sink, &run_id, &principal_name, &run, effects_path, out_dir, &cfg.predicates, cfg.production, &cfg.governor, run_lease.as_ref()),
        other => {
            eprintln!("dispatcher: constraint_log.seam {other:?} not recognized (want injection | merge)");
            let _ = sink.record_pipeline_outcome(
                &run_id,
                &principal_name,
                "Denied",
                &format!("unknown seam {other:?}"),
            );
            ExitCode::from(1)
        }
    };

    // -- the run's audit verdict binds the chain state it verified -------
    if let Ok(n) = sink.verify() {
        let verdict = rep
            .map
            .get("verdict")
            .and_then(|v| v.as_str())
            .unwrap_or("UNKNOWN")
            .to_string();
        let _ = sink.record_audit_verdict(&run_id, &principal_name, &verdict, n);
        if let Ok((head, count)) = sink.head() {
            rep.set("pl_head", json!(head));
            rep.set("pl_records", json!(count));
        }
    }

    // -- CATE Post hooks (C5): the report is the run's delivered
    // output, and Post hooks validate/transform delivered output.
    // They run after the audit verdict has bound the run's actual
    // outcome into the ledger (the audit binds what the run *did*;
    // Post governs what the report *delivers*). A fail-closed post
    // failure fails the delivery — exit 1, the failure named in the
    // report — while the run's effects and receipts stand exactly as
    // the audit recorded them. A fail-open failure is an incident on
    // the report and delivery proceeds.
    if !hook_chain.is_empty() {
        let output = Value::Object(rep.map.clone());
        match hook_chain.run_post(&output) {
            PostOutcome::Deliver { output, incidents } => {
                if !incidents.is_empty() {
                    let mut all: Vec<Value> = rep
                        .map
                        .get("hook_incidents")
                        .and_then(|v| v.as_array().cloned())
                        .unwrap_or_default();
                    all.extend(incidents.iter().map(|i| i.to_json()));
                    rep.set("hook_incidents", json!(all));
                }
                apply_post_output(&mut rep.map, output);
            }
            PostOutcome::Failed { hook, detail } => {
                eprintln!("dispatcher: POST HOOK FAILED (fail-closed): {detail}");
                rep.set("post_hook_failure", json!({"hook": hook, "detail": detail}));
                rep.set("error", ToolError::governed_denial(&detail).agent_projection());
                code = ExitCode::from(1);
            }
        }
    }
    println!("--- run report ---");
    for (k, v) in &rep.map {
        rep.line(k, v);
    }
    if let Err(e) = rep.finish(out_dir) {
        eprintln!("dispatcher: {e}");
        return ExitCode::from(1);
    }
    code
}

/// Persist the engine journal as a run artifact and commit its terminal
/// anchor into the ledger; returns the anchor for the report.
fn commit_journal(
    sink: &ReceiptSink,
    run_id: &str,
    principal: &str,
    engine: &DogfoodEngine,
    out_dir: &Path,
    rep: &mut Reporter,
    policy: &[CompiledConstraint],
) -> Result<JournalAnchor, String> {
    let journal = engine.journal();
    // P1B: the pinned set's journal predicates (K001–K003 class) are
    // evaluated against every record BEFORE the anchor is committed —
    // a record missing a required digest field never gets anchored.
    let records_json = journal_json(journal);
    if let Value::Array(recs) = &records_json {
        for rec in recs {
            if let Some(detail) = evaluate_policy(policy, PolicySurface::Journal, rec) {
                return Err(format!("{detail} — journal anchor refused"));
            }
        }
    }
    let text = serde_json::to_string_pretty(&records_json).map_err(|e| e.to_string())?;
    std::fs::write(out_dir.join("journal.json"), format!("{text}\n"))
        .map_err(|e| format!("writing journal: {e}"))?;
    let anchor = JournalAnchor::of(journal)
        .ok_or_else(|| "engine journal is empty; no anchor to commit".to_string())?;
    sink.record_journal_anchor(run_id, principal, &anchor)
        .map_err(|e| format!("recording journal anchor: {e}"))?;
    rep.set(
        "journal_anchor",
        json!({
            "records": anchor.records,
            "head_digest": hex::encode(anchor.head_digest),
            "head_state_digest": hex::encode(anchor.head_state_digest),
        }),
    );
    Ok(anchor)
}

#[allow(clippy::too_many_arguments)]
fn run_injection(
    args: &Args,
    rep: &mut Reporter,
    sink: &ReceiptSink,
    run_id: &str,
    principal: &str,
    run: &mut AssembledRun,
    effects_path: &Path,
    out_dir: &Path,
    policy: &[CompiledConstraint],
    production: bool,
    lease_cfg: Option<&RunLeaseCfg>,
) -> ExitCode {
    let spec = match run.work.constraint_log.get("injection") {
        Some(v) => v.clone(),
        None => {
            eprintln!("dispatcher: constraint_log.injection missing");
            return ExitCode::from(1);
        }
    };
    let dst = spec.get("dst").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let msg = match spec.get("message").ok_or("injection.message missing".to_string()).and_then(parse_sc_msg) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("dispatcher: {e}");
            return ExitCode::from(1);
        }
    };
    let provenance = match args.provenance.as_str() {
        "operator" => Provenance::Operator,
        "verified-tool" => Provenance::VerifiedTool,
        "retrieved" => Provenance::Retrieved,
        "untrusted" => Provenance::Untrusted,
        other => {
            eprintln!("dispatcher: --provenance {other} not recognized");
            return ExitCode::from(1);
        }
    };
    rep.set("provenance", json!(args.provenance));
    rep.set("origin", json!(args.origin));
    rep.set("destination", json!(dst));
    rep.set("message", json!(format!("{msg:?}")));

    let graph = dogfood_graph();
    let mut engine = settled_engine(&graph);
    let pre_values: Vec<i64> = engine.states().iter().map(|s| s.value).collect();

    let mut prepared = match prepare_injection(
        run,
        dst,
        &sha256_hex(&canonical_msg_bytes(&msg)),
        provenance,
        &args.origin,
        300,
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("dispatcher: preparing injection: {e}");
            return ExitCode::from(1);
        }
    };
    // Publication cluster P0 #1: the operation identity replaces the
    // content-only key prepare_injection derived. The identity binds
    // principal + operation id + seam + intent (the packet's op
    // digest); the prepared key becomes the identity's effect key,
    // extending the fabric derivation rather than duplicating it.
    // Two principals injecting identical content are now DIFFERENT
    // operations; the same principal re-presenting the same
    // operation (issued id, or identical content under the default)
    // is the SAME operation whenever it arrives.
    let identity = match operation_identity(
        principal,
        "injection",
        &prepared.packet.op_digest.clone(),
        &run.work.constraint_log,
    ) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("dispatcher: {e}");
            return ExitCode::from(1);
        }
    };
    prepared.key = identity.effect_key.clone();
    // Fault-injection flags for the seam (publication cluster
    // P0 #2/#3): env-gated here, refused under production posture in
    // run_mode before admission.
    prepared.stall_before_confirm_ms = std::env::var(RUN_STALL_BEFORE_CONFIRM_ENV)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    prepared.crash_after_effect = std::env::var_os(CRASH_AFTER_EFFECT_ENV).is_some();
    rep.set("operation_id", json!(identity.operation_id));
    rep.set("operation_id_issued", json!(identity.issued));
    rep.set("op_identity", json!(identity.identity_digest));
    rep.set("effect_key", json!(prepared.key.as_str()));
    // P1B: the minted packet is evaluated against the pinned set
    // (K004 class: it must carry `clause_set`) before its mint is
    // receipted and before the pipeline can produce any effect.
    if let Some(detail) =
        evaluate_policy(policy, PolicySurface::Packet, &packet_to_json(&prepared.packet))
    {
        eprintln!("dispatcher: POLICY DENIED: {detail}");
        rep.set("verdict", json!("DENIED"));
        rep.set("governor_applied", json!(false));
        rep.set("policy_violation", json!(detail));
        rep.set("engine_injected_total", json!(0));
        if let Err(e) = sink.record_pipeline_outcome(run_id, principal, "Denied", &detail) {
            eprintln!("dispatcher: recording policy denial: {e}");
            return ExitCode::from(1);
        }
        return ExitCode::from(2);
    }
    if let Err(e) = sink.record_packet_mint(run_id, principal, &prepared.packet, now_secs()) {
        eprintln!("dispatcher: recording packet mint: {e}");
        return ExitCode::from(1);
    }
    // P2 fail-closed: the effect may proceed only if the mint receipt
    // just written is present, well-formed and bound to THIS packet
    // in the canonical chain. Any failure is a receipted DENIED and
    // the seam is never entered — no reservation, no effect.
    if let Err(e) = sink.verify_mint_receipt(&prepared.packet, &run.clause_set) {
        let detail = format!("mint receipt check failed before effect: {e}");
        eprintln!("dispatcher: {detail}");
        rep.set("verdict", json!("DENIED"));
        rep.set("engine_injected_total", json!(engine.injected_total()));
        if let Err(e2) = sink.record_pipeline_outcome(run_id, principal, "Denied", &detail) {
            eprintln!("dispatcher: recording denial: {e2}");
            return ExitCode::from(1);
        }
        return ExitCode::from(2);
    }
    // Publication cluster P0 #1: an ISSUED operation id is bound to
    // the first operation identity it named for this principal. The
    // same id presented for a different intent is rejected here —
    // receipted, before any claim, intent or effect. (An unissued —
    // content-addressed — operation has no caller binding to
    // violate; its identity already contains its intent.)
    if identity.issued {
        match sink.operation_binding_conflict(
            principal,
            &identity.operation_id,
            &identity.identity_digest,
        ) {
            Ok(Some(bound)) => {
                let detail = format!(
                    "operation id {:?} is already bound to a different operation \
                     (identity {bound}…) for principal {principal} — the same key \
                     with a different intent is rejected (publication cluster P0 #1)",
                    identity.operation_id
                );
                eprintln!("dispatcher: {detail}");
                rep.set("verdict", json!("DENIED"));
                rep.set("engine_injected_total", json!(0));
                if let Err(e) = sink.record_pipeline_outcome(run_id, principal, "Denied", &detail) {
                    eprintln!("dispatcher: recording denial: {e}");
                    return ExitCode::from(1);
                }
                return ExitCode::from(2);
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("dispatcher: operation binding check failed: {e}");
                return ExitCode::from(1);
            }
        }
    }
    // Enforcement coverage: under a host-stated lease policy the
    // seam's work — identified by its effect key, the same
    // identity the intent and the effect log use — is claimed
    // BEFORE the publication intent, and publication will be the
    // lease's completion. A work item already Done was published
    // by an earlier holder: ALREADY_PERFORMED, engine untouched.
    let lease_work_id = prepared.key.as_str().to_string();
    let mut lease_hold: Option<(WorkLeases, String)> = None;
    let mut lease_generation: Option<u32> = None;
    match run_lease_claim(
        lease_cfg,
        &lease_work_id,
        principal,
        json!({ "seam": "injection", "run_id": run_id, "packet_hash": prepared.packet.packet_hash, "op_identity": identity.identity_digest }),
    ) {
        Ok(RunLeaseClaim::NotEngaged) => {}
        Ok(RunLeaseClaim::Held {
            store,
            lease_id,
            generation,
        }) => {
            rep.set("lease_id", json!(lease_id));
            rep.set("lease_claimant", json!(principal));
            rep.set("lease_generation", json!(generation));
            lease_hold = Some((store, lease_id));
            lease_generation = Some(generation);
        }
        Ok(RunLeaseClaim::AlreadyDone) => {
            rep.set("verdict", json!("ALREADY_PERFORMED"));
            rep.set("engine_injected_total", json!(0));
            let detail = "lease store already holds this effect key as Done — published \
                          by an earlier lease holder; engine untouched, no second effect";
            if let Err(e) = sink.record_pipeline_outcome(run_id, principal, "AlreadyPerformed", detail) {
                eprintln!("dispatcher: recording outcome: {e}");
                return ExitCode::from(1);
            }
            return ExitCode::from(0);
        }
        Ok(RunLeaseClaim::Denied(why)) => {
            rep.set("verdict", json!("DENIED"));
            rep.set("engine_injected_total", json!(0));
            if let Err(e) = sink.record_pipeline_outcome(run_id, principal, "Denied", &why) {
                eprintln!("dispatcher: recording denial: {e}");
                return ExitCode::from(1);
            }
            return ExitCode::from(2);
        }
        Err(e) => {
            eprintln!("dispatcher: {e}");
            return ExitCode::from(1);
        }
    }
    // Pre-effect fence: the holder proves it still holds the
    // lease immediately before the intent/effect sequence. A
    // stale holder (its lease expired and was re-claimed) is
    // refused here AND at publication — the publish attempt runs
    // the queue's same holder check, and a stale lease id can
    // never re-validate — so its late publication is refused on
    // the record, with no effect performed.
    if let Some((store, lease_id)) = &lease_hold {
        if let Err(hb) = store.heartbeat(lease_id, principal) {
            let pub_attempt = store.publish(
                lease_id,
                principal,
                json!({ "outcome": "fence-check", "run_id": run_id }),
            );
            let detail = format!(
                "lease fence refused before effect: heartbeat: {hb}; \
                 publication attempt: {} — a stale holder's late publication is refused",
                pub_attempt.err().map(|e| e.to_string()).unwrap_or_else(|| "ACCEPTED (unexpected)".to_string())
            );
            eprintln!("dispatcher: {detail}");
            rep.set("verdict", json!("DENIED"));
            if let Err(e) = sink.record_pipeline_outcome(run_id, principal, "Denied", &detail) {
                eprintln!("dispatcher: recording denial: {e}");
                return ExitCode::from(1);
            }
            return ExitCode::from(2);
        }
    }
    // P3 publication fencing: the durable intent is appended to the
    // Proof Ledger — fsync'd by PL's append — BEFORE the seam is
    // entered and its effect-log reservation is taken. An intent
    // write failure is a dispatcher error before any governed outcome
    // existed: no reservation, no effect. The intent binds the packet
    // and the effect-log key the seam will reserve under, so after a
    // crash the restart's reconciliation can name exactly what was
    // declared, what the effect log knows, and what never happened.
    if let Err(e) = sink.record_publication_intent(
        run_id,
        principal,
        "injection",
        &prepared.packet,
        Some(prepared.key.as_str()),
        None,
        "minted",
        Some(&identity.identity_digest),
        identity.issued.then_some(identity.operation_id.as_str()),
    ) {
        eprintln!("dispatcher: recording publication intent: {e}");
        return ExitCode::from(1);
    }
    crash_after_intent_hook(production);
    // Publication cluster P0 #2: the seam fences its reservation and
    // confirmation on the lease generation this run holds.
    prepared.generation = lease_generation;
    let mut effects = match DurableEffectLog::open(effects_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("dispatcher: opening effect log: {e}");
            return ExitCode::from(1);
        }
    };
    let task = match TaskId::new(format!("dispatch-{run_id}")) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("dispatcher: task id: {e}");
            return ExitCode::from(1);
        }
    };
    // Settle generously after the pipeline's own settle: the seam runs
    // its fixed settle, then we take the graph to its true fixed point
    // and check it against the from-scratch oracle.
    let outcome = execute_prepared(run, &mut engine, &mut effects, &task, &prepared, msg, 16, 3, 3);
    let outcome = match outcome {
        Ok(o) => o,
        Err(e) => {
            eprintln!("dispatcher: injection seam error: {e}");
            if let Some((store, lease_id)) = &lease_hold {
                run_lease_retire(store, lease_id, principal, &format!("seam error: {e}"));
            }
            let _ = sink.record_pipeline_outcome(run_id, principal, "Unverified", &format!("seam error: {e}"));
            rep.set("verdict", json!("UNVERIFIED"));
            return ExitCode::from(3);
        }
    };
    let word = outcome_word(&outcome);
    let (verdict, code, detail) = match &outcome {
        InjectionOutcome::Confirmed { receipt, delivered } => {
            run_until_quiet(&mut engine, 10_000);
            let oracle = oracle_values(&graph, &[(dst, match msg {
                ScMsg::Correct { new_value } => new_value,
                _ => pre_values[dst as usize],
            })]);
            let finals: Vec<i64> = engine.states().iter().map(|s| s.value).collect();
            let mismatches = finals.iter().zip(&oracle).filter(|(a, b)| a != b).count();
            rep.set("oracle_mismatches", json!(mismatches));
            rep.set("final_values", json!(finals));
            rep.set("delivered", json!(delivered));
            rep.set("effect_result_digest", json!(receipt.result_digest));
            (
                "COMPLETED",
                ExitCode::from(0),
                format!("confirmed; delivered={delivered}; journal head is the effect receipt digest; oracle mismatches={mismatches}"),
            )
        }
        InjectionOutcome::AlreadyPerformed(receipt) => {
            rep.set("effect_result_digest", json!(receipt.result_digest));
            (
                "ALREADY_PERFORMED",
                ExitCode::from(0),
                "effect log already holds this exact effect as PROVEN; engine untouched, no second effect".to_string(),
            )
        }
        InjectionOutcome::Denied(why) => (
            "DENIED",
            ExitCode::from(2),
            format!("denied before any effect: {why}"),
        ),
        InjectionOutcome::ReservedUnknown { key, reserved_ms } => (
            "RESERVED_UNKNOWN",
            ExitCode::from(3),
            format!("reservation {key} stands since {reserved_ms}ms with no confirmation; reconcile, never re-perform"),
        ),
        InjectionOutcome::Aborted(why) => (
            "ABORTED",
            ExitCode::from(3),
            format!("progress guard aborted: {why}"),
        ),
        InjectionOutcome::Unverified(why) => (
            "UNVERIFIED",
            ExitCode::from(3),
            format!("completion could not be verified: {why}"),
        ),
    };
    // Lease finish (enforcement coverage): publication IS the
    // lease completion. A confirmed (or already-performed) effect
    // is published through the fence — if the fence refuses (the
    // holder went stale mid-run), the run's verdict is UNVERIFIED,
    // never COMPLETED: the effect log and the lease store
    // disagree, and reconcile owns the truth. Every other outcome
    // retires the lease for the queue's retry/dead-letter policy.
    if let Some((store, lease_id)) = &lease_hold {
        let published_here = matches!(
            outcome,
            InjectionOutcome::Confirmed { .. } | InjectionOutcome::AlreadyPerformed(_)
        );
        if published_here {
            let result = json!({
                "outcome": word,
                "run_id": run_id,
                "packet_hash": prepared.packet.packet_hash,
            });
            if let Err(e) = store.publish(lease_id, principal, result) {
                let detail = format!(
                    "effect performed but lease publication REFUSED by the fence ({e}) — \
                     the run is UNVERIFIED; reconcile owns the disagreement"
                );
                eprintln!("dispatcher: {detail}");
                rep.set("verdict", json!("UNVERIFIED"));
                if let Err(e2) = sink.record_pipeline_outcome(run_id, principal, "Unverified", &detail) {
                    eprintln!("dispatcher: recording outcome: {e2}");
                    return ExitCode::from(1);
                }
                let _ = commit_journal(sink, run_id, principal, &engine, out_dir, rep, policy);
                return ExitCode::from(3);
            }
            rep.set("lease_published", json!(true));
        } else {
            run_lease_retire(store, lease_id, principal, word);
        }
    }
    rep.set("verdict", json!(verdict));
    rep.set("engine_injected_total", json!(engine.injected_total()));
    // The effect's post-state, read back from the durable log.
    let state = match effects.check(&prepared.key) {
        IdempotentOutcome::FirstTime => "FirstTime (no reservation, no effect)",
        IdempotentOutcome::AlreadyPerformed(_) => "PROVEN (performed exactly once)",
        IdempotentOutcome::ReservedUnknown { .. } => "ReservedUnknown",
    };
    rep.set("effect_state", json!(state));
    if let Err(e) = sink.record_pipeline_outcome(run_id, principal, word, &detail) {
        eprintln!("dispatcher: recording outcome: {e}");
        return ExitCode::from(1);
    }
    // The journal is a run artifact either way — on a denial it is the
    // evidence that the engine was untouched.
    if let Err(e) = commit_journal(sink, run_id, principal, &engine, out_dir, rep, policy) {
        eprintln!("dispatcher: {e}");
        return ExitCode::from(1);
    }
    if let Ok(anchor) = sink.committed_anchor(run_id) {
        let audited = sink.audit_journal(run_id, engine.journal());
        rep.set(
            "anchor_audit",
            json!(match audited {
                Ok(n) => format!("PASS ({n} records against anchor {}…)", hex::encode(&anchor.head_digest[..4])),
                Err(e) => format!("FAIL ({e})"),
            }),
        );
    }
    code
}

/// Leased-run engagement for the `run` seams (Sun Eater
/// enforcement coverage): the config + store path a `run`
/// invocation executes under when `--leases` is passed and the
/// host config states a `work_lease` policy.
struct RunLeaseCfg {
    path: PathBuf,
    policy: WorkLeasePolicy,
}

/// A run's OPERATION IDENTITY (publication cluster P0 #1): the
/// durable identity of the publication this run performs, derived
/// from the principal, the caller-issued operation id, the seam and
/// the seam's intent digest. Mint time is NOT an input — it remains
/// evidence on the mint receipt, never identity — so the same
/// operation re-presented at any later second is the same operation.
///
/// The caller-issued id comes from the request's
/// `constraint_log.operation_id`. When none is issued, the operation
/// defaults to content-addressed identity: the operation id IS the
/// intent digest, so identical intent from the same principal is the
/// same operation (an idempotent replay), and a deliberate repeat of
/// an already-published operation REQUIRES a fresh issued id. The
/// effect key extends the fabric's existing derivation — the
/// identity digest takes the envelope-digest slot of
/// [`IdempotencyLog::derive_key`] — so the lease store, the P3
/// publication intent and the effect log all name the same work.
struct OperationIdentity {
    /// The operation id in force: the issued id, or the intent
    /// digest when none was issued.
    operation_id: String,
    /// True when the caller issued the id (binding checks apply).
    issued: bool,
    /// sha256 over the identity preimage — the identity itself.
    identity_digest: String,
    /// The effect-log / lease-store key derived from the identity.
    effect_key: fabric_dispatch::idem::IdempotencyKey,
}

fn operation_identity(
    principal: &str,
    seam: &str,
    intent_digest: &str,
    constraint_log: &Value,
) -> Result<OperationIdentity, String> {
    let (operation_id, issued) = match constraint_log.get("operation_id") {
        None => (intent_digest.to_string(), false),
        Some(v) => {
            let s = v.as_str().ok_or_else(|| {
                "constraint_log.operation_id must be a string".to_string()
            })?;
            if s.is_empty() || s.len() > 128 {
                return Err(
                    "constraint_log.operation_id must be 1..=128 characters".to_string(),
                );
            }
            if !s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
            {
                return Err(
                    "constraint_log.operation_id carries characters outside [A-Za-z0-9-_.:]"
                        .to_string(),
                );
            }
            (s.to_string(), true)
        }
    };
    let identity_digest = sha256_hex(
        format!("guardwire-op/1\n{principal}\n{operation_id}\n{seam}\n{intent_digest}").as_bytes(),
    );
    let effect_key = IdempotencyLog::derive_key(&identity_digest, EffectKind::ExternalPost, 1)
        .map_err(|e| format!("deriving operation effect key: {e}"))?;
    Ok(OperationIdentity {
        operation_id,
        issued,
        identity_digest,
        effect_key,
    })
}

/// The outcome of engaging the lease discipline for one seam run.
enum RunLeaseClaim {
    /// No lease engagement (legacy run, exactly as before).
    NotEngaged,
    /// This run holds the lease; publication = its completion.
    /// `generation` is the claim's attempt number — the fencing
    /// generation the committing destination checks (publication
    /// cluster P0 #2).
    Held {
        store: WorkLeases,
        lease_id: String,
        generation: u32,
    },
    /// The work item is already Done in the lease store: the
    /// effect was published by an earlier holder — the seam's
    /// verdict is ALREADY_PERFORMED without touching the engine.
    AlreadyDone,
    /// Engagement refused (another live holder, an exhausted
    /// item, or a store claimed for a different item): a governed
    /// denial, receipted by the caller.
    Denied(String),
}

/// Register + claim the seam's work item under the run's
/// principal. The work identity is the seam's OPERATION identity
/// (publication cluster P0 #1) — the identity-derived effect key
/// for both seams — so the lease store, the P3 publication intent
/// and the effect log all name the same work. (Before the cluster,
/// the merge seam claimed under its packet hash, which binds the
/// mint second: the same operation a second later was a different
/// work item. The packet hash remains on the claim payload and the
/// intent as evidence.)
fn run_lease_claim(
    lease_cfg: Option<&RunLeaseCfg>,
    work_id: &str,
    principal: &str,
    payload: Value,
) -> Result<RunLeaseClaim, String> {
    let cfg = match lease_cfg {
        None => return Ok(RunLeaseClaim::NotEngaged),
        Some(c) => c,
    };
    let store = WorkLeases::open(&cfg.path, cfg.policy)
        .map_err(|e| format!("opening lease store for leased run: {e}"))?;
    store
        .register(work_id, payload)
        .map_err(|e| format!("registering leased work item: {e}"))?;
    if let Ok(Some(item)) = store.get(work_id) {
        if matches!(item.state, ref_lease_queue::ItemState::Done) {
            return Ok(RunLeaseClaim::AlreadyDone);
        }
    }
    match store.claim(principal) {
        Ok(Some(claim)) if claim.item_id == work_id => {
            // Claim credentialing (dogfood wave 2, W2-F1): a
            // resumed claim is a live lease another process
            // holds; this run did not make that claim and
            // cannot present its credential. Refused — the
            // callers receipt the Denied. A run whose
            // predecessor died recovers through lease expiry
            // and a fresh claim (the enforcement lane's stale-
            // holder case), never through re-attachment.
            if claim.resumed {
                return Ok(RunLeaseClaim::Denied(format!(
                    "lease {} on this work item is a live claim held by another \
                     process — cross-process re-attachment to a live lease is \
                     refused (claim credentialing, dogfood wave 2 W2-F1)",
                    claim.lease_id
                )));
            }
            let lease_id = claim.lease_id.clone();
            let generation = claim.attempt;
            // Fault injection (development only): stall as a
            // lease holder whose lease will expire mid-run.
            if let Some(ms) = std::env::var(RUN_STALL_ENV)
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
            {
                eprintln!(
                    "dispatcher: fault injection — stalling {ms}ms after claiming lease {lease_id}"
                );
                std::thread::sleep(std::time::Duration::from_millis(ms));
            }
            Ok(RunLeaseClaim::Held {
                store,
                lease_id,
                generation,
            })
        }
        Ok(Some(other)) => Ok(RunLeaseClaim::Denied(format!(
            "lease store claim returned item {} — this store serves another work item; \
             a leased run's store is per-work-item by host arrangement",
            other.item_id
        ))),
        Ok(None) => match store.get(work_id) {
            Ok(Some(item)) if matches!(item.state, ref_lease_queue::ItemState::Done) => {
                Ok(RunLeaseClaim::AlreadyDone)
            }
            Ok(Some(item)) => Ok(RunLeaseClaim::Denied(format!(
                "work item is {:?} under another holder — a concurrent leased run holds it",
                item.state
            ))),
            _ => Ok(RunLeaseClaim::Denied(
                "no lease claimable for this work item".to_string(),
            )),
        },
        Err(e) => Err(format!("claiming lease: {e}")),
    }
}

/// Best-effort lease retirement for a run that produced no
/// publication (denial, abort, unverified): the queue re-queues
/// or dead-letters per the host's stated max_attempts.
fn run_lease_retire(store: &WorkLeases, lease_id: &str, principal: &str, reason: &str) {
    let _ = store.retire(lease_id, principal, reason);
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_arguments)]
fn run_merge(
    args: &Args,
    rep: &mut Reporter,
    sink: &ReceiptSink,
    run_id: &str,
    principal: &str,
    run: &AssembledRun,
    effects_path: &Path,
    out_dir: &Path,
    policy: &[CompiledConstraint],
    production: bool,
    governor_cfg: &GovernorCfg,
    lease_cfg: Option<&RunLeaseCfg>,
) -> ExitCode {
    let spec = match run.work.constraint_log.get("merge") {
        Some(v) => v.clone(),
        None => {
            eprintln!("dispatcher: constraint_log.merge missing");
            return ExitCode::from(1);
        }
    };
    let proposer_id = spec.get("proposer_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let proposer_name = spec
        .get("proposer_name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let target = spec.get("target").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let new_value = spec.get("new_value").and_then(|v| v.as_i64()).unwrap_or(0);
    rep.set("proposer", json!(proposer_name));
    rep.set("target", json!(target));
    rep.set("new_value", json!(new_value));

    // Publication cluster P0 #1: the merge's OPERATION identity.
    // The intent digest covers the merge's semantic content — who
    // proposes setting which target to what value — and nothing
    // else: not the packet (which binds the mint second and the
    // admission hash), not the evidence set (supporting material
    // that may rotate without changing what the operation IS).
    // Before the cluster, merge publication identity WAS the packet
    // hash, so the same operation re-presented one second later was
    // a new operation and published again.
    let merge_intent_digest = sha256_hex(
        format!("guardwire-merge-intent/1\n{proposer_id}\n{target}\n{new_value}").as_bytes(),
    );
    let identity = match operation_identity(
        principal,
        "merge",
        &merge_intent_digest,
        &run.work.constraint_log,
    ) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("dispatcher: {e}");
            return ExitCode::from(1);
        }
    };
    rep.set("operation_id", json!(identity.operation_id));
    rep.set("operation_id_issued", json!(identity.issued));
    rep.set("op_identity", json!(identity.identity_digest));
    rep.set("effect_key", json!(identity.effect_key.as_str()));

    // The host evidence store: populated from the host's evidence
    // directory (deposit index names file + issuer), never from the
    // proposal. Digests are computed here from the bytes.
    let mut store = EvidenceStore::new();
    if let Some(dir) = &args.evidence_dir {
        let index = match read_json(&dir.join("index.json")) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("dispatcher: {e}");
                return ExitCode::from(1);
            }
        };
        let empty = Vec::new();
        let artifacts = index
            .get("artifacts")
            .and_then(|v| v.as_array())
            .unwrap_or(&empty);
        for a in artifacts {
            let file = a.get("file").and_then(|v| v.as_str()).unwrap_or("");
            let issuer = a.get("issuer").and_then(|v| v.as_str()).unwrap_or("");
            match std::fs::read(dir.join(file)) {
                Ok(bytes) => {
                    store.register(issuer, bytes);
                }
                Err(e) => {
                    eprintln!("dispatcher: reading evidence {file}: {e}");
                    return ExitCode::from(1);
                }
            }
        }
    }

    let mut refs = Vec::new();
    if let Some(ds) = spec.get("evidence_digests").and_then(|v| v.as_array()) {
        for d in ds {
            let h = d.as_str().unwrap_or("");
            let bytes = match hex::decode(h) {
                Ok(b) if b.len() == 32 => b,
                _ => {
                    eprintln!("dispatcher: evidence digest {h:?} is not 32-byte hex");
                    return ExitCode::from(1);
                }
            };
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&bytes);
            refs.push(EvidenceRef {
                digest,
                class: EvidenceClass::External,
            });
        }
    }

    let graph = dogfood_graph();
    let snapshot = GraphSnapshot::from_sc_graph(&graph);
    // The Governor's policy is host policy data (Sun Eater P7
    // audit): the PERMISSION-01 gate enforces when the host config's
    // governor_policy says so — production posture requires that it
    // does — and the configured grants are issued into the
    // Governor's journal before selection, so the gate evaluates
    // against journal-visible authority, never against a default.
    // (Before this fix the Governor was constructed from
    // GovernorPolicy::default(), whose enforce_permissions is
    // false: the gate silently never ran in the production
    // composition.)
    let mut gov_policy = GovernorPolicy::default();
    gov_policy.enforce_permissions = governor_cfg.enforce_permissions;
    let mut governor = Governor::new(gov_policy);
    rep.set(
        "governor_enforce_permissions",
        json!(governor_cfg.enforce_permissions),
    );
    let mut issued_grants: Vec<(u32, PermissionClass, [u8; 32])> = Vec::new();
    for g in &governor_cfg.grants {
        let grant = Grant::new(
            g.subject,
            g.class,
            g.scope,
            g.context,
            g.issuer,
            g.issued_at,
            g.expiry,
            None,
        );
        let grant_id = grant.grant_id;
        governor.issue_grant(1, grant);
        issued_grants.push((g.subject, g.class, grant_id));
    }
    let proposal = MergeProposal::new(
        proposer_id,
        MergeKind::CorrectEvidence,
        target,
        PropositionContext::default(),
        ProposalPayload::SetValue { new_value },
        0,
        None,
        refs,
        Vec::new(),
    );
    // The proposal names the grant it claims: the configured grant
    // issued above to this proposer for the class this kind
    // exercises. No matching configured grant → the proposal claims
    // none, and an enforcing gate refuses it (PERMISSION-01).
    let proposal = match issued_grants
        .iter()
        .find(|(subject, class, _)| *subject == proposer_id && *class == proposal.permission_class)
    {
        Some((_, _, grant_id)) => proposal.with_grant_ref(Some(*grant_id)),
        None => proposal,
    };
    governor.submit(1, proposal.clone());
    let journal_digests: BTreeSet<[u8; 32]> = BTreeSet::new();
    let decisions = governor.select(1, &snapshot, &journal_digests);
    let decision = decisions.first().cloned();
    rep.set(
        "governor_decision",
        json!(match &decision {
            Some(d) => format!("{:?}", d.verdict),
            None => "none".to_string(),
        }),
    );

    // The packet: minted here at the boundary — or PRESENTED from a
    // file (task 3.6): a packet an earlier process minted, carried
    // across a possible policy rotation. A presented packet is not
    // re-minted and earns no mint receipt in this run; the seam's
    // pinned verification decides what it is worth now.
    let (packet, presented) = if let Some(pin) = &args.packet_in {
        // P1B: the presented packet's RAW JSON is evaluated against
        // the pinned set before it is parsed into a ControlPacket —
        // a packet missing its `clause_set` (K004) or carrying a
        // forbidden field is a governed denial naming the constraint,
        // not a parse error or a silently ignored extra field.
        let raw_packet = match read_json(pin) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("dispatcher: {e}");
                return ExitCode::from(1);
            }
        };
        // P5: the packet's signature — its HMAC seal, exported as
        // `packet_hash` — is REQUIRED at presentation. A packet file
        // with the seal stripped (or emptied, or mistyped) is not a
        // parse error: a signature absent where required fails closed
        // as a governed, receipted denial, like every other refusal
        // on this path. (Before P5 this died in `packet_from_json`
        // as an unreceipted exit-1 parse failure.)
        let sig_absent = match raw_packet.get("packet_hash") {
            Some(v) => v.as_str().map(|s| s.is_empty()).unwrap_or(true),
            None => true,
        };
        if sig_absent {
            let detail = "presented packet refused: packet signature (packet_hash) \
                          absent, empty, or not a string — a signed packet is \
                          required (P5)"
                .to_string();
            eprintln!("dispatcher: {detail}");
            rep.set("verdict", json!("DENIED"));
            rep.set(
                "governor_applied",
                json!(governor.is_applied(&proposal.proposal_id)),
            );
            if let Err(e2) = sink.record_pipeline_outcome(run_id, principal, "Denied", &detail) {
                eprintln!("dispatcher: recording denial: {e2}");
                return ExitCode::from(1);
            }
            rep.set("engine_injected_total", json!(0));
            return ExitCode::from(2);
        }
        if let Some(detail) = evaluate_policy(policy, PolicySurface::Packet, &raw_packet) {
            eprintln!("dispatcher: POLICY DENIED: {detail}");
            rep.set("verdict", json!("DENIED"));
            rep.set("governor_applied", json!(governor.is_applied(&proposal.proposal_id)));
            rep.set("policy_violation", json!(detail));
            if let Err(e2) = sink.record_pipeline_outcome(run_id, principal, "Denied", &detail) {
                eprintln!("dispatcher: recording policy denial: {e2}");
                return ExitCode::from(1);
            }
            rep.set("engine_injected_total", json!(0));
            return ExitCode::from(2);
        }
        match packet_from_json(&raw_packet) {
            Ok(p) => (p, true),
            Err(e) => {
                eprintln!("dispatcher: {e}");
                return ExitCode::from(1);
            }
        }
    } else {
        let p = match materialization_packet(run, &proposal, None) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("dispatcher: minting materialization packet: {e:?}");
                return ExitCode::from(1);
            }
        };
        if let Err(e) = sink.record_packet_mint(run_id, principal, &p, now_secs()) {
            eprintln!("dispatcher: recording packet mint: {e}");
            return ExitCode::from(1);
        }
        // P2 fail-closed (minted path): proceed only if the mint
        // receipt just written verifies as present, well-formed and
        // bound to this packet. Checked here, before the packet is
        // exported or presented to the seam.
        if let Err(e) = sink.verify_mint_receipt(&p, &run.clause_set) {
            let detail = format!("mint receipt check failed before effect: {e}");
            eprintln!("dispatcher: {detail}");
            rep.set("verdict", json!("DENIED"));
            rep.set("governor_applied", json!(false));
            rep.set("engine_injected_total", json!(0));
            if let Err(e2) = sink.record_pipeline_outcome(run_id, principal, "Denied", &detail) {
                eprintln!("dispatcher: recording denial: {e2}");
                return ExitCode::from(1);
            }
            return ExitCode::from(2);
        }
        if let Some(pout) = &args.packet_out {
            let text = serde_json::to_string_pretty(&packet_to_json(&p))
                .map_err(|e| e.to_string());
            match text.and_then(|t| {
                std::fs::write(pout, format!("{t}\n")).map_err(|e| e.to_string())
            }) {
                Ok(()) => rep.set("packet_out", json!(pout.display().to_string())),
                Err(e) => {
                    eprintln!("dispatcher: writing packet file: {e}");
                    return ExitCode::from(1);
                }
            }
        }
        (p, false)
    };
    rep.set("packet_source", json!(if presented { "presented (file)" } else { "minted" }));
    rep.set("packet_clause_set", json!(packet.clause_set));
    rep.set("packet_hash", json!(packet.packet_hash));

    // P5: a PRESENTED packet's seal is verified HERE — at the seam
    // where the signed object is consumed, before policy evaluation
    // of the parsed packet, the mint-receipt check, the publication
    // fence, and any durable intent. Before P5 the seal was first
    // verified inside `materialize`, after the Governor had run and
    // P3 had written a publication intent for a packet whose
    // signature nobody had yet checked; a field tampered outside the
    // mint receipt's binding list (e.g. `expires_at`, `prev_hash`)
    // passed every earlier check on a forged packet. Tampered,
    // transplanted, wrong-key, expired, or superseded-set seals are
    // now refused at presentation with the kernel's own verdict,
    // receipted, governor untouched, no intent written.
    if presented {
        if let Err(e) = packet.verify_pinned(&run.packet_key, run.now, Some(&run.clause_set)) {
            let detail = format!(
                "presented packet refused at its signature: seal does not verify: {e:?} (P5)"
            );
            eprintln!("dispatcher: {detail}");
            rep.set("verdict", json!("DENIED"));
            rep.set(
                "governor_applied",
                json!(governor.is_applied(&proposal.proposal_id)),
            );
            if let Err(e2) = sink.record_pipeline_outcome(run_id, principal, "Denied", &detail) {
                eprintln!("dispatcher: recording denial: {e2}");
                return ExitCode::from(1);
            }
            rep.set("engine_injected_total", json!(0));
            return ExitCode::from(2);
        }
    }

    // P1B: the packet that will be presented to the merge seam —
    // minted here or carried in — is evaluated against the pinned
    // set before materialization (the seam's effect). A violation is
    // a governed denial, receipted like every other refusal.
    if let Some(detail) = evaluate_policy(policy, PolicySurface::Packet, &packet_to_json(&packet)) {
        eprintln!("dispatcher: POLICY DENIED: {detail}");
        rep.set("verdict", json!("DENIED"));
        rep.set("governor_applied", json!(governor.is_applied(&proposal.proposal_id)));
        rep.set("policy_violation", json!(detail));
        if let Err(e2) = sink.record_pipeline_outcome(run_id, principal, "Denied", &detail) {
            eprintln!("dispatcher: recording policy denial: {e2}");
            return ExitCode::from(1);
        }
        rep.set("engine_injected_total", json!(0));
        return ExitCode::from(2);
    }

    // H-06 + P2: a PRESENTED packet is checked STRICTLY against its
    // mint receipt in the canonical chain before the seam is entered.
    // Missing receipt, malformed receipt, a receipt bound to a
    // different packet/effect, a policy (clause-set) mismatch, or a
    // chain that fails verification ALL fail closed here: receipted
    // DENIED, no materialization, no effect. (This supersedes the
    // H-06 policy-only check on this governed path, under which a
    // packet with no mint receipt in the chain passed on its own
    // seal alone; `verify_mint_receipt_policy` remains for callers
    // that only need the policy question answered.)
    if presented {
        if let Err(e) = sink.verify_mint_receipt(&packet, &run.clause_set) {
            let detail = format!("presented packet refused at its mint receipt: {e}");
            eprintln!("dispatcher: {detail}");
            rep.set("verdict", json!("DENIED"));
            rep.set(
                "governor_applied",
                json!(governor.is_applied(&proposal.proposal_id)),
            );
            if let Err(e2) = sink.record_pipeline_outcome(run_id, principal, "Denied", &detail)
            {
                eprintln!("dispatcher: recording denial: {e2}");
                return ExitCode::from(1);
            }
            rep.set("engine_injected_total", json!(0));
            return ExitCode::from(2);
        }
    }

    // Publication cluster P0 #1: the OPERATION fence runs before the
    // packet fence. First the binding: an issued operation id already
    // bound to a different intent for this principal is rejected —
    // the same key with a different intent never reaches the seam.
    if identity.issued {
        match sink.operation_binding_conflict(
            principal,
            &identity.operation_id,
            &identity.identity_digest,
        ) {
            Ok(Some(bound)) => {
                let detail = format!(
                    "operation id {:?} is already bound to a different operation \
                     (identity {bound}…) for principal {principal} — the same key \
                     with a different intent is rejected (publication cluster P0 #1)",
                    identity.operation_id
                );
                eprintln!("dispatcher: {detail}");
                rep.set("verdict", json!("DENIED"));
                rep.set("governor_applied", json!(governor.is_applied(&proposal.proposal_id)));
                rep.set("engine_injected_total", json!(0));
                if let Err(e2) = sink.record_pipeline_outcome(run_id, principal, "Denied", &detail) {
                    eprintln!("dispatcher: recording denial: {e2}");
                    return ExitCode::from(1);
                }
                return ExitCode::from(2);
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("dispatcher: operation binding check failed: {e}");
                return ExitCode::from(1);
            }
        }
    }
    // Then the identity fence: what does this chain already know
    // about THIS OPERATION's publication — under any packet, at any
    // mint time? An operation already published is refused as
    // ALREADY_PERFORMED before materialization, however it is
    // re-presented. This is the timing-independent replay protection
    // the packet fence alone could not give (the packet hash changes
    // with the mint second; the identity does not).
    match sink.publication_state_by_identity(&identity.identity_digest, run_id) {
        Ok(PublicationState::Published { run_id: prior_run }) => {
            let detail = format!(
                "operation fence: operation {}… was already published by run {prior_run} \
                 in this chain — refused before materialization (publication cluster P0 #1)",
                &identity.identity_digest[..16]
            );
            eprintln!("dispatcher: {detail}");
            rep.set("verdict", json!("ALREADY_PERFORMED"));
            rep.set("governor_applied", json!(governor.is_applied(&proposal.proposal_id)));
            rep.set("engine_injected_total", json!(0));
            if let Err(e2) = sink.record_pipeline_outcome(run_id, principal, "AlreadyPerformed", &detail) {
                eprintln!("dispatcher: recording fence refusal: {e2}");
                return ExitCode::from(1);
            }
            return ExitCode::from(0);
        }
        Ok(state) => {
            rep.set("prior_identity_state", json!(format!("{state:?}")));
        }
        Err(e) => {
            eprintln!("dispatcher: operation fence check failed: {e}");
            return ExitCode::from(1);
        }
    }
    // P3 publication fencing (merge seam). First the FENCE: what does
    // this chain already know about THIS packet's publication? A
    // packet already published here — intent consumed by "Done", or
    // an orphaned intent whose run committed a journal anchor (the
    // delivery evidence precedes the outcome record, so the anchor
    // alone proves publication) — is refused as ALREADY_PERFORMED
    // before materialization: no second materialization, no second
    // delivery, governor untouched. This is the replay protection
    // merges never had (the effect log covers injections only).
    // Prior denials and orphaned-unanchored intents do not fence: no
    // durable effect happened under them, so a retry is safe and the
    // orphan stays on the record for reconciliation.
    match sink.publication_state(&packet.packet_hash, run_id) {
        Ok(PublicationState::Published { run_id: prior_run }) => {
            let detail = format!(
                "publication fence: packet {}… was already published by run {prior_run} \
                 in this chain — refused before materialization (P3)",
                &packet.packet_hash[..16.min(packet.packet_hash.len())]
            );
            eprintln!("dispatcher: {detail}");
            rep.set("verdict", json!("ALREADY_PERFORMED"));
            rep.set("governor_applied", json!(governor.is_applied(&proposal.proposal_id)));
            rep.set("engine_injected_total", json!(0));
            if let Err(e2) = sink.record_pipeline_outcome(run_id, principal, "AlreadyPerformed", &detail) {
                eprintln!("dispatcher: recording fence refusal: {e2}");
                return ExitCode::from(1);
            }
            return ExitCode::from(0);
        }
        Ok(state) => {
            rep.set("prior_publication_state", json!(format!("{state:?}")));
        }
        Err(e) => {
            eprintln!("dispatcher: publication fence check failed: {e}");
            return ExitCode::from(1);
        }
    }
    // Enforcement coverage + publication cluster: under a
    // host-stated lease policy the operation's publication is ALSO
    // claimed as leased work — identity = the OPERATION identity's
    // effect key (publication cluster P0 #1; before the cluster it
    // was the packet hash, the same mint-second-bound identity the
    // P3 fence used) — before the intent is written. The fences
    // compose, none replaces another: the identity fence is the
    // chain's memory of the operation; the packet fence is its
    // memory of the presented artifact; the lease is the live
    // holder discipline (claim, expiry, fencing) across processes.
    // An item already Done in the lease store was published by an
    // earlier holder: ALREADY_PERFORMED, like the fences' refusal.
    let mut lease_hold: Option<(WorkLeases, String)> = None;
    let mut lease_generation: Option<u32> = None;
    match run_lease_claim(
        lease_cfg,
        identity.effect_key.as_str(),
        principal,
        json!({ "seam": "merge", "run_id": run_id, "packet_hash": packet.packet_hash, "op_identity": identity.identity_digest }),
    ) {
        Ok(RunLeaseClaim::NotEngaged) => {}
        Ok(RunLeaseClaim::Held {
            store,
            lease_id,
            generation,
        }) => {
            rep.set("lease_id", json!(lease_id));
            rep.set("lease_claimant", json!(principal));
            rep.set("lease_generation", json!(generation));
            lease_hold = Some((store, lease_id));
            lease_generation = Some(generation);
        }
        Ok(RunLeaseClaim::AlreadyDone) => {
            let detail = "lease fence: this packet's work item is already Done in the \
                          lease store — published by an earlier lease holder; refused \
                          before materialization (enforcement coverage)"
                .to_string();
            eprintln!("dispatcher: {detail}");
            rep.set("verdict", json!("ALREADY_PERFORMED"));
            rep.set("governor_applied", json!(governor.is_applied(&proposal.proposal_id)));
            rep.set("engine_injected_total", json!(0));
            if let Err(e2) = sink.record_pipeline_outcome(run_id, principal, "AlreadyPerformed", &detail) {
                eprintln!("dispatcher: recording fence refusal: {e2}");
                return ExitCode::from(1);
            }
            return ExitCode::from(0);
        }
        Ok(RunLeaseClaim::Denied(why)) => {
            rep.set("verdict", json!("DENIED"));
            rep.set("governor_applied", json!(governor.is_applied(&proposal.proposal_id)));
            rep.set("engine_injected_total", json!(0));
            if let Err(e2) = sink.record_pipeline_outcome(run_id, principal, "Denied", &why) {
                eprintln!("dispatcher: recording denial: {e2}");
                return ExitCode::from(1);
            }
            return ExitCode::from(2);
        }
        Err(e) => {
            eprintln!("dispatcher: {e}");
            return ExitCode::from(1);
        }
    }
    // Pre-effect fence, as on the injection seam: a stale holder
    // is refused here AND at publication, receipted, no effect.
    if let Some((store, lease_id)) = &lease_hold {
        if let Err(hb) = store.heartbeat(lease_id, principal) {
            let pub_attempt = store.publish(
                lease_id,
                principal,
                json!({ "outcome": "fence-check", "run_id": run_id }),
            );
            let detail = format!(
                "lease fence refused before effect: heartbeat: {hb}; \
                 publication attempt: {} — a stale holder's late publication is refused",
                pub_attempt.err().map(|e| e.to_string()).unwrap_or_else(|| "ACCEPTED (unexpected)".to_string())
            );
            eprintln!("dispatcher: {detail}");
            rep.set("verdict", json!("DENIED"));
            if let Err(e2) = sink.record_pipeline_outcome(run_id, principal, "Denied", &detail) {
                eprintln!("dispatcher: recording denial: {e2}");
                return ExitCode::from(1);
            }
            return ExitCode::from(2);
        }
    }
    // Then the INTENT: durable, fsync'd by PL's append, bound to the
    // packet and the Governor decision it rests on, written BEFORE
    // materialize — the merge seam's effect. A write failure is a
    // dispatcher error before any governed outcome existed.
    let intent_decision_digest = decision.as_ref().map(|d| hex::encode(d.digest));
    if let Err(e) = sink.record_publication_intent(
        run_id,
        principal,
        "merge",
        &packet,
        lease_hold
            .is_some()
            .then_some(identity.effect_key.as_str()),
        intent_decision_digest.as_deref(),
        if presented { "presented" } else { "minted" },
        Some(&identity.identity_digest),
        identity.issued.then_some(identity.operation_id.as_str()),
    ) {
        eprintln!("dispatcher: recording publication intent: {e}");
        return ExitCode::from(1);
    }
    crash_after_intent_hook(production);

    // Publication cluster P0 #2/#3: a LEASED merge engages the
    // destination outbox — the durable effect log — as its
    // committing destination. The reservation is staged in the
    // destination's own durable store under the operation identity,
    // fenced on this run's lease generation, BEFORE the effect
    // (materialization + delivery); the confirmation lands after
    // the delivery, and only then do the lease publication and the
    // journal anchor follow. Before the cluster the merge seam had
    // NO destination store at all: its only durable traces were the
    // PL intent and the journal anchor, and the anchor was committed
    // before the lease fence was consulted, so a stale holder's
    // anchor reached the ledger before the fence refused its
    // outcome. An unleased merge keeps the P3-only discipline
    // (named residual in the cluster receipt).
    let merge_task = match TaskId::new(format!("dispatch-{run_id}")) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("dispatcher: task id: {e}");
            return ExitCode::from(1);
        }
    };
    let mut merge_effects: Option<DurableEffectLog> = None;
    if lease_hold.is_some() {
        let gen = lease_generation.unwrap_or(0);
        let mut effects = match DurableEffectLog::open(effects_path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("dispatcher: opening effect log: {e}");
                return ExitCode::from(1);
            }
        };
        match effects.reserve_fenced(
            identity.effect_key.clone(),
            EffectKind::ExternalPost,
            merge_task.clone(),
            1,
            run.now.saturating_mul(1000),
            gen,
        ) {
            Ok(IdempotentOutcome::FirstTime) => {
                rep.set(
                    "effect_state",
                    json!(format!(
                        "RESERVED at destination under lease generation {gen}"
                    )),
                );
                merge_effects = Some(effects);
            }
            Ok(IdempotentOutcome::AlreadyPerformed(r)) => {
                // The destination already holds this operation as
                // PROVEN (an earlier generation completed it; this
                // run's claim resumed after the completion landed).
                // Publish through the lease and receipt
                // ALREADY_PERFORMED — governor untouched from here,
                // no materialization, no second delivery.
                rep.set("effect_result_digest", json!(r.result_digest));
                rep.set("effect_state", json!("PROVEN (destination)"));
                rep.set("verdict", json!("ALREADY_PERFORMED"));
                rep.set("governor_applied", json!(governor.is_applied(&proposal.proposal_id)));
                rep.set("engine_injected_total", json!(0));
                let detail = "destination effect log already holds this operation as \
                              PROVEN — published by an earlier lease generation; no \
                              second materialization or delivery (publication cluster)";
                if let Some((store, lease_id)) = &lease_hold {
                    let result = json!({
                        "outcome": "AlreadyPerformed",
                        "run_id": run_id,
                        "packet_hash": packet.packet_hash,
                        "op_identity": identity.identity_digest,
                    });
                    if let Err(e) = store.publish(lease_id, principal, result) {
                        let detail2 = format!(
                            "destination holds the effect as PROVEN but lease publication \
                             REFUSED by the fence ({e}) — the run is UNVERIFIED; reconcile \
                             owns the disagreement"
                        );
                        eprintln!("dispatcher: {detail2}");
                        rep.set("verdict", json!("UNVERIFIED"));
                        if let Err(e2) = sink.record_pipeline_outcome(run_id, principal, "Unverified", &detail2) {
                            eprintln!("dispatcher: recording outcome: {e2}");
                            return ExitCode::from(1);
                        }
                        return ExitCode::from(3);
                    }
                    rep.set("lease_published", json!(true));
                }
                if let Err(e2) = sink.record_pipeline_outcome(run_id, principal, "AlreadyPerformed", detail) {
                    eprintln!("dispatcher: recording fence refusal: {e2}");
                    return ExitCode::from(1);
                }
                return ExitCode::from(0);
            }
            Ok(IdempotentOutcome::ReservedUnknown { reserved_ms }) => {
                // A reservation stands UNKNOWN at the destination
                // under this generation (a crash between effect and
                // ack, or a takeover that has not yet resolved it):
                // never blind-retry into a possible second effect.
                let detail = format!(
                    "destination effect log holds this operation as RESERVED-UNKNOWN \
                     since {reserved_ms}ms — the effect may already have happened; \
                     reconcile with delivery evidence, never re-perform blindly \
                     (publication cluster P0 #3)"
                );
                eprintln!("dispatcher: {detail}");
                rep.set("verdict", json!("RESERVED_UNKNOWN"));
                rep.set("engine_injected_total", json!(0));
                if let Some((store, lease_id)) = &lease_hold {
                    run_lease_retire(store, lease_id, principal, "ReservedUnknown");
                }
                if let Err(e2) = sink.record_pipeline_outcome(run_id, principal, "Unverified", &detail) {
                    eprintln!("dispatcher: recording outcome: {e2}");
                    return ExitCode::from(1);
                }
                return ExitCode::from(3);
            }
            Err(e) => {
                // Stale generation (or a destination error): this
                // run must not perform the effect at all.
                let detail = format!(
                    "destination refused the reservation: {e} — this run performs no \
                     effect (publication cluster P0 #2)"
                );
                eprintln!("dispatcher: {detail}");
                rep.set("verdict", json!("UNVERIFIED"));
                rep.set("engine_injected_total", json!(0));
                if let Some((store, lease_id)) = &lease_hold {
                    run_lease_retire(store, lease_id, principal, "destination refused reservation");
                }
                if let Err(e2) = sink.record_pipeline_outcome(run_id, principal, "Unverified", &detail) {
                    eprintln!("dispatcher: recording outcome: {e2}");
                    return ExitCode::from(1);
                }
                return ExitCode::from(3);
            }
        }
    }

    match materialize(run, &mut governor, &proposal, &proposer_name, &store, &journal_digests, &packet, 2) {
        Ok(m) => {
            rep.set("decision_digest", json!(m.decision_digest));
            rep.set("evidence_verdict", json!("Proven"));
            let detail = format!(
                "materialized; decision {}…; application message {:?}",
                &m.decision_digest[..16.min(m.decision_digest.len())],
                m.message
            );
            // Deliver the materialized message to a settled engine over
            // the same graph — the Governor door's effect.
            // P3 ordering: the pipeline outcome is recorded only AFTER
            // this delivery and its journal-anchor commitment, so a
            // "Done" outcome in the chain implies the effect happened
            // and its evidence is committed. (Before P3 the outcome was
            // recorded first: a crash between outcome and delivery left
            // the chain claiming Done for an effect that never ran,
            // with nothing naming the gap. A crash now leaves the
            // intent orphaned — reconcilable, never a false Done.)
            let mut verdict = "COMPLETED";
            // Publication cluster P0 #2: when this run is leased, the
            // destination confirmation (fenced on the lease
            // generation) is attempted after the effect and BEFORE
            // the journal anchor and the lease publication — so a
            // stale holder is refused by the destination itself, and
            // its delivery is never anchored as published.
            let mut confirm_failure: Option<String> = None;
            let has_message = m.message.is_some();
            if let Some(msg) = m.message {
                let mut engine = settled_engine(&graph);
                let delivered = engine.inject(target, msg);
                run_until_quiet(&mut engine, 10_000);
                let oracle = oracle_values(&graph, &[(target, new_value)]);
                let finals: Vec<i64> = engine.states().iter().map(|s| s.value).collect();
                let mismatches = finals.iter().zip(&oracle).filter(|(a, b)| a != b).count();
                rep.set("delivered", json!(delivered));
                rep.set("oracle_mismatches", json!(mismatches));
                rep.set("final_values", json!(finals));
                rep.set("engine_injected_total", json!(engine.injected_total()));
                if !delivered || mismatches > 0 {
                    verdict = "UNVERIFIED";
                }
                if verdict == "COMPLETED" {
                    if let (Some(effects), Some(gen)) = (&mut merge_effects, lease_generation) {
                        // The reviewer's decisive-test window: the
                        // delivery is done, the ack has not landed.
                        stall_before_commit_hook(production);
                        crash_after_effect_hook(production);
                        let head = engine
                            .journal()
                            .last()
                            .map(|r| hex::encode(r.digest))
                            .unwrap_or_default();
                        match EffectReceipt::new(
                            identity.effect_key.clone(),
                            EffectKind::ExternalPost,
                            merge_task.clone(),
                            1,
                            run.now.saturating_mul(1000),
                            head,
                        ) {
                            Ok(receipt) => match effects.confirm_fenced(receipt, None, gen) {
                                Ok(()) => rep.set(
                                    "effect_state",
                                    json!(format!(
                                        "PROVEN at destination under lease generation {gen}"
                                    )),
                                ),
                                Err(e) => {
                                    confirm_failure = Some(format!(
                                        "destination REFUSED the merge confirmation: {e}"
                                    ))
                                }
                            },
                            Err(e) => {
                                confirm_failure =
                                    Some(format!("building the destination receipt: {e}"))
                            }
                        }
                    }
                }
                if confirm_failure.is_none() {
                    if let Err(e) = commit_journal(sink, run_id, principal, &engine, out_dir, rep, policy) {
                        eprintln!("dispatcher: {e}");
                        if let Some((store, lease_id)) = &lease_hold {
                            run_lease_retire(store, lease_id, principal, "journal commitment failed after delivery");
                        }
                        return ExitCode::from(1);
                    }
                    if sink.audit_journal(run_id, engine.journal()).is_ok() {
                        rep.set("anchor_audit", json!("PASS"));
                    }
                    // P3 verification fault point: die in the window
                    // between the anchor commitment and the outcome —
                    // the delivery is published and evidenced, the
                    // intent not yet consumed.
                    crash_after_anchor_hook(production);
                }
            }
            if !has_message && verdict == "COMPLETED" {
                // No application message: the materialization itself
                // is the effect, and its destination record is the
                // confirmation under the decision digest.
                if let (Some(effects), Some(gen)) = (&mut merge_effects, lease_generation) {
                    stall_before_commit_hook(production);
                    crash_after_effect_hook(production);
                    match EffectReceipt::new(
                        identity.effect_key.clone(),
                        EffectKind::ExternalPost,
                        merge_task.clone(),
                        1,
                        run.now.saturating_mul(1000),
                        m.decision_digest.clone(),
                    ) {
                        Ok(receipt) => match effects.confirm_fenced(receipt, None, gen) {
                            Ok(()) => rep.set(
                                "effect_state",
                                json!(format!(
                                    "PROVEN at destination under lease generation {gen}"
                                )),
                            ),
                            Err(e) => {
                                confirm_failure = Some(format!(
                                    "destination REFUSED the merge confirmation: {e}"
                                ))
                            }
                        },
                        Err(e) => {
                            confirm_failure =
                                Some(format!("building the destination receipt: {e}"))
                        }
                    }
                }
            }
            // Lease finish (enforcement coverage): a COMPLETED
            // merge publishes through the lease fence BEFORE its
            // "Done" outcome is recorded — publication = lease
            // completion, so a Done in the chain implies the fence
            // accepted. A refusal demotes the run to Unverified:
            // the delivery happened but no live holder may claim
            // it. A non-completed verdict retires the lease.
            let mut outcome_word = if verdict == "COMPLETED" { "Done" } else { "Unverified" };
            let mut detail = detail;
            if let Some(failure) = &confirm_failure {
                // Publication cluster P0 #2: the destination itself
                // refused this run's confirmation — the run is
                // UNVERIFIED however clean its own delivery looked,
                // the journal was deliberately NOT anchored (the
                // chain must not call this publication published),
                // and the lease retires for the current generation.
                verdict = "UNVERIFIED";
                outcome_word = "Unverified";
                detail = format!(
                    "{detail}; {failure} — the destination did not accept this run's \
                     publication; reconcile owns the disagreement"
                );
                rep.set("verdict", json!(verdict));
                if let Some((store, lease_id)) = &lease_hold {
                    run_lease_retire(store, lease_id, principal, "destination refused confirmation");
                }
            } else if let Some((store, lease_id)) = &lease_hold {
                if verdict == "COMPLETED" {
                    let result = json!({
                        "outcome": "Done",
                        "run_id": run_id,
                        "packet_hash": packet.packet_hash,
                        "op_identity": identity.identity_digest,
                    });
                    match store.publish(lease_id, principal, result) {
                        Ok(_) => rep.set("lease_published", json!(true)),
                        Err(e) => {
                            verdict = "UNVERIFIED";
                            outcome_word = "Unverified";
                            detail = format!(
                                "{detail}; lease publication REFUSED by the fence ({e}) — \
                                 the delivery is unclaimed; reconcile owns the disagreement"
                            );
                            rep.set("verdict", json!(verdict));
                        }
                    }
                } else {
                    run_lease_retire(store, lease_id, principal, outcome_word);
                }
            }
            if let Err(e) = sink.record_pipeline_outcome(run_id, principal, outcome_word, &detail) {
                eprintln!("dispatcher: recording outcome: {e}");
                return ExitCode::from(1);
            }
            rep.set("verdict", json!(verdict));
            if verdict == "COMPLETED" {
                ExitCode::from(0)
            } else {
                ExitCode::from(3)
            }
        }
        Err(e) => {
            let (verdict, detail) = match &e {
                MaterializeError::EvidenceNotProven(r) => {
                    let notes: Vec<String> = r
                        .items
                        .iter()
                        .map(|i| format!("{:?}: {}", i.verdict, i.note))
                        .collect();
                    rep.set("evidence_verdict", json!(format!("{:?}", r.verdict)));
                    rep.set("evidence_notes", json!(notes));
                    (
                        "DENIED",
                        format!("evidence resolved {:?}, not Proven (K01/K10)", r.verdict),
                    )
                }
                MaterializeError::NotAccepted(_) => {
                    // Name the Governor's refusal rule in the
                    // receipted denial — a PERMISSION-01 rejection
                    // must be identifiable as a permission denial
                    // from the chain alone, not only from the run
                    // report (Sun Eater P7 audit).
                    match &decision {
                        Some(d) => match &d.verdict {
                            GovVerdict::Reject { reason, rule } => (
                                "DENIED",
                                format!("governor rejected under {rule}: {reason}"),
                            ),
                            v => (
                                "DENIED",
                                format!("materialization refused: {e}; governor verdict {v:?}"),
                            ),
                        },
                        None => ("DENIED", format!("materialization refused: {e}")),
                    }
                }
                other => ("DENIED", format!("materialization refused: {other}")),
            };
            if let Some((store, lease_id)) = &lease_hold {
                run_lease_retire(store, lease_id, principal, &detail);
            }
            rep.set("verdict", json!(verdict));
            rep.set("governor_applied", json!(governor.is_applied(&proposal.proposal_id)));
            if let Err(e2) = sink.record_pipeline_outcome(run_id, principal, "Denied", &detail) {
                eprintln!("dispatcher: recording denial: {e2}");
                return ExitCode::from(1);
            }
            // No engine was ever built on this path: untouched by
            // construction, and the denial is receipted above.
            rep.set("engine_injected_total", json!(0));
            ExitCode::from(2)
        }
    }
}
