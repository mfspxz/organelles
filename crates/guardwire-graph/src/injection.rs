//! The injection seam — WIRING-DESIGN §1.2, wave 2 task 2.4
//! (register W20/G05, T-cluster).
//!
//! Every world-changing injection into a graphapp engine passes through
//! ONE function here, [`execute_injection`]: host assembly (task 2.2) →
//! an op descriptor built from (destination, canonical digest of the
//! message bytes) → a durable effect reservation → the kernel's
//! `pipeline::execute` with `Engine::inject` as the work closure and a
//! host-built journal/snapshot projection as the observer → confirm in
//! the effect log only after the settled journal verifies against the
//! anchor pinned at the start.
//!
//! The kernel prerequisite (gap 4 from task 2.2) was resolved IN THE
//! KERNEL, minimally and additively: `resource::Op` gained an
//! `Inject { actor, digest }` variant (Write-class, costed as one call),
//! and `Effect::GraphMaterialize` now covers exactly that op and nothing
//! else. Previously graph effects covered no operation at all, so no
//! packet could ever authorize an injection through the pipeline. The
//! change cites register W20, touches no existing variant's semantics,
//! and the frozen scenario verdicts are unchanged (the wire's scenarios
//! never construct an Inject op).
//!
//! Provenance is assigned HERE, at the boundary, never by the payload's
//! author (design §1.2): the caller of this seam — host-layer code —
//! states a [`Provenance`], and Operator/VerifiedTool provenance can
//! only attach via the assembled run's `RootMint`, which content never
//! sees. An injection is Write-class because every `Engine::inject`
//! mutates a mailbox: retrieved or untrusted provenance can never
//! authorize one, whatever the payload says.
//!
//! Reservation discipline: the composition pre-flights every stateless
//! check `pipeline::execute` performs before its work loop (taint
//! authorization, root attestation, packet validity/binding/coverage,
//! and — via the guard's read-only usage/budgets — the calls budget for
//! this op shape), so a request the pipeline would deny is denied
//! BEFORE any reservation exists: a denial never strands an effect key.
//! The kernel exposes no validate-without-executing API, so the
//! pre-flight mirrors `execute`'s pre-loop checks with the same kernel
//! functions; the tests pin the denial behavior of both layers. Once
//! the reservation IS taken, every non-completion (crash, unverified
//! observation, abort) leaves it standing as ReservedUnknown — the
//! effect may or may not have happened, and the only exit is
//! reconciliation against journal evidence ([`reconcile_injection`]),
//! never a blind re-performance.

use crate::AssembledRun;
use fabric_dispatch::idem::{
    DurableEffectLog, EffectKind, EffectReceipt, IdempotentOutcome, IdempotencyLog,
};
use fabric_types::TaskId;
use graphapp::journal::{verify_against_anchor, verify_chain, JournalAnchor};
use graphapp::{ActorClass, Backend, Engine};
use ref_guards::{
    packet::{self, AuthorityClass, ControlPacket, Effect, PacketError},
    pipeline::{self, Outcome},
    progress::ProgressGuard,
    replay,
    resource::{Op, ResourceGuard},
    taint::{self, ActionClass, Tainted},
};
use serde_json::{json, Value};
use std::cell::RefCell;

/// The effect kind an injection is reserved under in the Dispatch
/// fabric's log: from the graph's perspective the host is an external
/// sender posting a message in — the fabric's guarded at-most-once path.
pub const INJECTION_EFFECT: EffectKind = EffectKind::ExternalPost;
/// Packet lane for injections.
pub const INJECTION_LANE: &str = "graph";
/// Packet action for injections.
pub const INJECTION_ACTION: &str = "inject";
/// Effect-log attempt number. Retries of the same injection reuse the
/// attempt-1 key by design (a new key would mean a new effect).
pub const INJECTION_ATTEMPT: u32 = 1;

/// Provenance the boundary assigns to an injection request. Assignment
/// is a host-layer act: Operator and VerifiedTool attach only through
/// the assembled run's `RootMint` mints, which are never exposed to
/// content-handling code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provenance {
    Operator,
    VerifiedTool,
    Retrieved,
    Untrusted,
}

/// An injection fully prepared at the boundary: the op descriptor, the
/// packet bound to it, the tainted instruction the pipeline will
/// authorize, and the effect-log key derived from the packet's op
/// digest. Constructed only by [`prepare_injection`].
#[derive(Debug)]
pub struct PreparedInjection {
    pub dst: u32,
    pub msg_digest: String,
    pub provenance: Provenance,
    pub op: Op,
    pub packet: ControlPacket,
    pub instruction: Tainted<String>,
    pub key: fabric_dispatch::idem::IdempotencyKey,
    /// Publication cluster P0 #1/#2: the caller-issued operation
    /// identity has already been folded into `key` by the dispatcher
    /// (the key IS the identity's effect key). `generation` is the
    /// work-lease attempt this execution holds, when the run is
    /// leased: the effect log fences the reservation and the
    /// confirmation on it, so a superseded holder's late confirmation
    /// is refused BY THE DESTINATION. `None` = unleased execution,
    /// pre-fencing semantics.
    pub generation: Option<u32>,
    /// Fault injection (publication cluster P0 #2/#3 proofs): sleep
    /// this long after the effect is performed, before confirming —
    /// the window in which a lease takeover must fence this holder
    /// out. Set only from the dispatcher's env hooks, which
    /// production posture refuses. 0 = off.
    pub stall_before_confirm_ms: u64,
    /// Fault injection (P0 #3): abort the process after the effect is
    /// performed, before the confirmation — the crash window between
    /// effect and ack. Env-gated like the stall. False = off.
    pub crash_after_effect: bool,
}

#[derive(Debug)]
pub enum InjectionOutcome {
    /// Performed under governance and confirmed in the effect log; the
    /// receipt's result digest is the settled journal's head digest.
    /// `delivered` is the engine's own accounting of the injection:
    /// false means the destination mailbox overflowed and the drop was
    /// counted — a receipted non-delivery, not a silent success.
    Confirmed { receipt: EffectReceipt, delivered: bool },
    /// This exact effect was already performed and confirmed earlier.
    /// The engine was not touched.
    AlreadyPerformed(EffectReceipt),
    /// A reservation stands with no confirmation: the effect may or
    /// may not have happened. The engine was not touched. Reconcile
    /// against the journal; never re-perform blindly.
    ReservedUnknown { key: String, reserved_ms: u64 },
    /// Refused before any effect (taint, packet, or policy). No
    /// reservation was taken for this refusal.
    Denied(String),
    /// The progress guard aborted. A reservation stands (the work may
    /// have run), so the effect key is ReservedUnknown from here.
    Aborted(&'static str),
    /// The pipeline ran but completion could not be verified against
    /// observed state, or the settled journal failed its anchor check.
    /// A reservation stands, unconfirmed.
    Unverified(String),
}

#[derive(Debug)]
pub enum InjectionError {
    /// `msg_digest` is not a 64-character hex sha256.
    BadDigest(String),
    /// The kernel refused to mint the injection packet (e.g. the
    /// assembled grant's cap is below GraphMaterialize's minimum).
    Mint(PacketError),
    /// The durable effect log refused or failed.
    EffectLog(String),
    /// The engine's journal is empty — there is no genesis anchor to
    /// pin, so no completion claim can ever be verified.
    EmptyJournal,
}

impl std::fmt::Display for InjectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InjectionError::BadDigest(d) => write!(f, "message digest is not sha256 hex: {d}"),
            InjectionError::Mint(e) => write!(f, "packet mint refused: {e:?}"),
            InjectionError::EffectLog(e) => write!(f, "effect log: {e}"),
            InjectionError::EmptyJournal => write!(f, "engine journal is empty; no anchor to pin"),
        }
    }
}

impl std::error::Error for InjectionError {}

fn effect_err<E: std::fmt::Display>(e: E) -> InjectionError {
    InjectionError::EffectLog(e.to_string())
}

/// Prepare an injection at the boundary: build the op descriptor from
/// (destination, message digest), mint the GraphMaterialize packet
/// bound to exactly that op (prev-hashed to this run's admission
/// record), assign the instruction's provenance under the run's root,
/// and derive the effect-log key from the packet's op digest.
pub fn prepare_injection(
    run: &AssembledRun,
    dst: u32,
    msg_digest: &str,
    provenance: Provenance,
    origin: &str,
    packet_ttl_secs: u64,
) -> Result<PreparedInjection, InjectionError> {
    if msg_digest.len() != 64 || !msg_digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(InjectionError::BadDigest(msg_digest.to_string()));
    }
    let op = Op::Inject {
        actor: dst.to_string(),
        digest: msg_digest.to_string(),
    };
    let op_digest = packet::op_digest(INJECTION_ACTION, Effect::GraphMaterialize, &op);
    let prev_hash = run
        .admission_record
        .get("hash")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let packet = ControlPacket::mint_pinned(
        &run.packet_key,
        &run.grant,
        INJECTION_LANE,
        INJECTION_ACTION,
        Effect::GraphMaterialize,
        AuthorityClass::Operator,
        &op_digest,
        prev_hash,
        Some(packet_ttl_secs),
        run.now,
        &run.clause_set,
    )
    .map_err(InjectionError::Mint)?;
    let text = format!("inject actor {dst} msg {msg_digest}");
    let instruction = match provenance {
        Provenance::Operator => {
            Tainted::from_operator(text, origin, &run.root.operator())
        }
        Provenance::VerifiedTool => Tainted::from_tool(text, origin, &run.root.tool()),
        Provenance::Retrieved => Tainted::from_retrieved(text, origin),
        Provenance::Untrusted => Tainted::from_untrusted(text, origin),
    };
    let key = IdempotencyLog::derive_key(&op_digest, INJECTION_EFFECT, INJECTION_ATTEMPT)
        .map_err(effect_err)?;
    Ok(PreparedInjection {
        dst,
        msg_digest: msg_digest.to_string(),
        provenance,
        op,
        packet,
        instruction,
        key,
        generation: None,
        stall_before_confirm_ms: 0,
        crash_after_effect: false,
    })
}

/// Mirror of `pipeline::execute`'s pre-loop checks (plus the calls
/// budget for the Inject op shape, read through the guard's read-only
/// usage/budgets): everything that can deny this op BEFORE the work
/// closure runs. Running it before the reservation means a denial
/// never strands an effect key in ReservedUnknown.
fn preflight(run: &AssembledRun, resources: &ResourceGuard, p: &PreparedInjection) -> Result<(), String> {
    let action = p.op.class();
    taint::authorize(&p.instruction, action)?;
    if action != ActionClass::Read && !run.root.attest(&p.instruction) {
        return Err("provenance does not attest under the host root".into());
    }
    // Pinned verification (task 3.6): a packet minted under a superseded
    // clause set is refused here, before any reservation exists, with the
    // distinct ClauseSetMismatch error named in the denial.
    p.packet
        .verify_pinned(&run.packet_key, run.now, Some(&run.clause_set))
        .map_err(|e| format!("packet invalid: {e:?}"))?;
    if p.packet.op_digest != packet::op_digest(&p.packet.action, p.packet.effect, &p.op) {
        return Err("packet is not bound to this operation".into());
    }
    if !p.packet.effect.covers(&p.op) {
        return Err("packet effect does not cover this operation".into());
    }
    if resources.usage().calls.saturating_add(1) > resources.budgets().calls {
        return Err("call budget exhausted".into());
    }
    Ok(())
}

/// The host-built completion projection (design §1.4): engine accessors
/// and the journal head only — never anything the actor class reports.
/// The key set is fixed, because the pipeline's completion diff treats
/// an extra observed key as a divergence. `delivered_plus_dropped` is
/// the deterministic form of the delivery counters: an injection
/// increments exactly one of them by exactly one.
fn projection<A: ActorClass, B: Backend, const C: usize>(engine: &Engine<A, B, C>) -> Value {
    let journal = engine.journal();
    let (head, state) = match journal.last() {
        Some(r) => (hex::encode(r.digest), hex::encode(r.state_digest)),
        None => (String::new(), String::new()),
    };
    json!({
        "processed_total": engine.processed_total(),
        "injected_total": engine.injected_total(),
        "delivered_plus_dropped": engine.delivered_total() + engine.dropped_total(),
        "journal_records": journal.len() as u64,
        "journal_head": head,
        "state_digest": state,
    })
}

/// Execute a prepared injection. This is the choke point's second
/// half: [`execute_injection`] is prepare + this function, and tests
/// drive this function directly when they need to present a prepared
/// (e.g. deliberately mis-bound) packet.
pub fn execute_prepared<A, B, const C: usize>(
    run: &mut AssembledRun,
    engine: &mut Engine<A, B, C>,
    effects: &mut DurableEffectLog,
    task_id: &TaskId,
    prepared: &PreparedInjection,
    msg: A::Msg,
    settle_ticks: u64,
    max_attempts: u32,
    stall_limit: u32,
) -> Result<InjectionOutcome, InjectionError>
where
    A: ActorClass,
    B: Backend,
{
    // KE003-WIRE Lane D patch (2026-12-04): destination range check FIRST,
    // before idempotency, reservation, or any engine touch. graphapp's
    // Engine::inject -> deliver() indexes headers/mailboxes by dst with
    // no bounds check, so an admissible-but-nonexistent actor (dst=5 on a
    // 5-actor engine, Lane 2 failure note 2) panicked the dispatcher
    // (exit 101) instead of producing a governed denial. A Denied outcome
    // here maps to the dispatcher's DENIED verdict (exit 2) with its
    // report + pipeline-outcome receipt, and strands no effect key.
    if prepared.dst >= engine.num_actors() {
        return Ok(InjectionOutcome::Denied(format!(
            "destination actor {} out of range (engine has {} actors)",
            prepared.dst,
            engine.num_actors()
        )));
    }
    // Idempotency first: a performed effect is never re-performed, and
    // an uncertain one is never blindly re-performed.
    match effects.check(&prepared.key) {
        IdempotentOutcome::AlreadyPerformed(r) => {
            return Ok(InjectionOutcome::AlreadyPerformed(r));
        }
        IdempotentOutcome::ReservedUnknown { reserved_ms } => {
            // Publication cluster P0 #2: a leased retry holding a
            // HIGHER generation than the reservation's registers its
            // takeover AT THE DESTINATION before returning — the
            // superseded holder's late confirmation is then refused
            // by the log itself. The effect is NOT re-performed and
            // the outcome stays ReservedUnknown: supersession moves
            // the fence, it does not resolve the uncertainty. A stale
            // generation (we are the superseded ones) surfaces as an
            // effect-log error: this execution must not proceed.
            if let Some(g) = prepared.generation {
                match effects.reserve_fenced(
                    prepared.key.clone(),
                    INJECTION_EFFECT,
                    task_id.clone(),
                    INJECTION_ATTEMPT,
                    run.now.saturating_mul(1000),
                    g,
                ) {
                    Ok(IdempotentOutcome::FirstTime) => {
                        // Takeover registered; reservation now ours,
                        // effect still UNKNOWN.
                        return Ok(InjectionOutcome::ReservedUnknown {
                            key: prepared.key.as_str().to_string(),
                            reserved_ms: run.now.saturating_mul(1000),
                        });
                    }
                    Ok(IdempotentOutcome::AlreadyPerformed(r)) => {
                        return Ok(InjectionOutcome::AlreadyPerformed(r));
                    }
                    Ok(IdempotentOutcome::ReservedUnknown { .. }) => {}
                    Err(e) => return Err(effect_err(e)),
                }
            }
            return Ok(InjectionOutcome::ReservedUnknown {
                key: prepared.key.as_str().to_string(),
                reserved_ms,
            });
        }
        IdempotentOutcome::FirstTime => {}
    }
    // The host pins the genesis anchor before anything can move
    // (design §1.4): the bare chain cannot detect a recomputed rewrite
    // of the history that precedes this run; the pinned anchor can.
    let genesis: JournalAnchor = run
        .pin_genesis_anchor(engine)
        .ok_or(InjectionError::EmptyJournal)?;
    let pre = projection(engine);
    // Denials happen before the reservation, or not at all.
    if let Err(e) = preflight(run, &run.resources, prepared) {
        return Ok(InjectionOutcome::Denied(e));
    }
    let now_ms = run.now.saturating_mul(1000);
    let reserve_outcome = match prepared.generation {
        Some(g) => effects.reserve_fenced(
            prepared.key.clone(),
            INJECTION_EFFECT,
            task_id.clone(),
            INJECTION_ATTEMPT,
            now_ms,
            g,
        ),
        None => effects.reserve(
            prepared.key.clone(),
            INJECTION_EFFECT,
            task_id.clone(),
            INJECTION_ATTEMPT,
            now_ms,
        ),
    };
    match reserve_outcome.map_err(effect_err)? {
        IdempotentOutcome::FirstTime => {}
        IdempotentOutcome::AlreadyPerformed(r) => {
            return Ok(InjectionOutcome::AlreadyPerformed(r));
        }
        IdempotentOutcome::ReservedUnknown { reserved_ms } => {
            return Ok(InjectionOutcome::ReservedUnknown {
                key: prepared.key.as_str().to_string(),
                reserved_ms,
            });
        }
    }
    // From here on, every non-completion leaves the reservation
    // standing: the effect may have happened, and only reconciliation
    // may say otherwise.
    let expected = {
        let mut e = pre.clone();
        e["injected_total"] = json!(pre["injected_total"].as_u64().unwrap_or(0) + 1);
        e["delivered_plus_dropped"] =
            json!(pre["delivered_plus_dropped"].as_u64().unwrap_or(0) + 1);
        e
    };
    let completion = json!({"==": [{"var": "injected_total"}, expected["injected_total"]]});
    let engine_cell = RefCell::new(engine);
    let mut slot = Some(msg);
    let dst = prepared.dst;
    let outcome: Outcome<bool> = pipeline::execute(
        &prepared.instruction,
        &prepared.op,
        &mut run.resources,
        // A fresh guard per execution: a ProgressGuard is single-execution
        // state (its attempt count is the execution's), so the seam takes
        // the host's bounds as parameters rather than consuming the
        // assembled run's guard, which belongs to the run's own op.
        ProgressGuard::new(max_attempts, stall_limit),
        &run.root,
        &prepared.packet,
        &run.packet_key,
        run.now,
        || {
            match slot.take() {
                Some(m) => {
                    let delivered = engine_cell.borrow_mut().inject(dst, m);
                    (1.0, Some(delivered))
                }
                None => (0.0, None),
            }
        },
        &completion,
        &expected,
        || projection(&engine_cell.borrow()),
    );
    let engine = engine_cell.into_inner();
    match outcome {
        Outcome::Done(delivered) => {
            // Settle, then verify the journal the way the wire verifies
            // a file: the chain on its own terms, and the pre-run
            // history against the anchor pinned before the run.
            engine.run(settle_ticks);
            let journal = engine.journal();
            if let Err(i) = verify_chain(journal) {
                return Ok(InjectionOutcome::Unverified(format!(
                    "journal chain fails at record {i}"
                )));
            }
            let prefix = &journal[..genesis.records as usize];
            if let Err(e) = verify_against_anchor(prefix, &genesis) {
                return Ok(InjectionOutcome::Unverified(format!(
                    "pre-run journal history moved against its pinned anchor: {e:?}"
                )));
            }
            let head = journal
                .last()
                .map(|r| hex::encode(r.digest))
                .unwrap_or_default();
            let receipt = EffectReceipt::new(
                prepared.key.clone(),
                INJECTION_EFFECT,
                task_id.clone(),
                INJECTION_ATTEMPT,
                now_ms,
                head,
            )
            .map_err(effect_err)?;
            // Fault-injection window (publication cluster P0 #2/#3):
            // the effect is performed; the ack (confirm) has not
            // landed. A stall here is where a lease takeover must
            // fence this holder out; a crash here must leave the
            // reservation UNKNOWN, never a silent second effect.
            if prepared.stall_before_confirm_ms > 0 {
                std::thread::sleep(std::time::Duration::from_millis(
                    prepared.stall_before_confirm_ms,
                ));
            }
            if prepared.crash_after_effect {
                std::process::abort();
            }
            let confirm_result = match prepared.generation {
                Some(g) => effects.confirm_fenced(receipt.clone(), None, g),
                None => effects.confirm(receipt.clone(), None),
            };
            match confirm_result {
                Ok(()) => Ok(InjectionOutcome::Confirmed { receipt, delivered }),
                Err(e) => Ok(InjectionOutcome::Unverified(format!(
                    "destination refused the confirmation: {e}"
                ))),
            }
        }
        Outcome::Denied(e) => Ok(InjectionOutcome::Denied(e)),
        Outcome::Aborted(why) => Ok(InjectionOutcome::Aborted(why)),
        Outcome::Unverified(d) => Ok(InjectionOutcome::Unverified(format!("{d:?}"))),
    }
}

/// THE guarded injection entry point (design §1.2): every
/// world-changing injection into an engine passes through here. The
/// message's provenance is assigned by the caller — host-layer code —
/// via `provenance`/`origin`; the digest is computed here from the
/// canonical message bytes the caller supplies, so the packet binds
/// the payload that is actually delivered.
#[allow(clippy::too_many_arguments)]
pub fn execute_injection<A, B, const C: usize>(
    run: &mut AssembledRun,
    engine: &mut Engine<A, B, C>,
    effects: &mut DurableEffectLog,
    task_id: &TaskId,
    dst: u32,
    msg: A::Msg,
    msg_bytes: &[u8],
    provenance: Provenance,
    origin: &str,
    packet_ttl_secs: u64,
    settle_ticks: u64,
    max_attempts: u32,
    stall_limit: u32,
) -> Result<InjectionOutcome, InjectionError>
where
    A: ActorClass,
    B: Backend,
{
    let digest = replay::sha256_hex(msg_bytes);
    let prepared = prepare_injection(run, dst, &digest, provenance, origin, packet_ttl_secs)?;
    execute_prepared(
        run,
        engine,
        effects,
        task_id,
        &prepared,
        msg,
        settle_ticks,
        max_attempts,
        stall_limit,
    )
}

/// Reconcile a ReservedUnknown injection against journal evidence —
/// the ONLY way an uncertain injection leaves UNKNOWN (fabric
/// protocol). The caller supplies the settled journal head digest
/// they observed for the run; this function performs the protocol
/// transition (UNKNOWN → PROVEN) with that digest as the receipt's
/// evidence. It never touches an engine and never re-performs the
/// effect. Confirming a key that was never reserved is refused by the
/// log itself (forgery-shaped), as is a conflicting digest under a
/// proven key.
pub fn reconcile_injection(
    effects: &mut DurableEffectLog,
    prepared: &PreparedInjection,
    task_id: &TaskId,
    observed_journal_head: &str,
    now_ms: u64,
) -> Result<EffectReceipt, InjectionError> {
    let receipt = EffectReceipt::new(
        prepared.key.clone(),
        INJECTION_EFFECT,
        task_id.clone(),
        INJECTION_ATTEMPT,
        now_ms,
        observed_journal_head,
    )
    .map_err(effect_err)?;
    effects.confirm(receipt.clone(), None).map_err(effect_err)?;
    Ok(receipt)
}

/// Fenced reconcile (publication cluster P0 #2/#3): resolve an
/// UNKNOWN effect with journal evidence, presented under the lease
/// generation that currently owns the reservation. A stale
/// generation's reconciliation is refused by the log, exactly like a
/// stale confirmation — evidence presented by an obsolete holder does
/// not move the destination either.
pub fn reconcile_injection_fenced(
    effects: &mut DurableEffectLog,
    prepared: &PreparedInjection,
    task_id: &TaskId,
    observed_journal_head: &str,
    now_ms: u64,
    generation: u32,
) -> Result<EffectReceipt, InjectionError> {
    reconcile_effect_fenced(
        effects,
        &prepared.key,
        task_id,
        observed_journal_head,
        now_ms,
        generation,
    )
}

/// Key-level fenced reconcile: the same transition as
/// [`reconcile_injection_fenced`] for callers that hold the effect key
/// (the operation identity's key) rather than a prepared injection —
/// e.g. a reconciliation worker resolving an orphaned intent named by
/// the dispatcher's reconcile mode.
pub fn reconcile_effect_fenced(
    effects: &mut DurableEffectLog,
    key: &fabric_dispatch::idem::IdempotencyKey,
    task_id: &TaskId,
    observed_journal_head: &str,
    now_ms: u64,
    generation: u32,
) -> Result<EffectReceipt, InjectionError> {
    let receipt = EffectReceipt::new(
        key.clone(),
        INJECTION_EFFECT,
        task_id.clone(),
        INJECTION_ATTEMPT,
        now_ms,
        observed_journal_head,
    )
    .map_err(effect_err)?;
    effects
        .confirm_fenced(receipt.clone(), None, generation)
        .map_err(effect_err)?;
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{admit_run_request, AssemblyOptions, Host, ResourcePolicy};
    use graphapp::classes::{Counter, CounterState, Ping};
    use host_boundary::{CapabilityRef, PrincipalSpec, ResourcePolicyRef};
    use ref_guards::progress::ProgressGuard;
    use ref_guards::resource::Budgets;
    use serde_json::Value;

    fn spec(name: &str, caps: &[&str]) -> PrincipalSpec {
        PrincipalSpec {
            name: name.to_string(),
            display_name: format!("{name} (test)"),
            max_capabilities: caps.iter().map(|c| c.to_string()).collect(),
            audience: None,
        }
    }

    fn opts() -> AssemblyOptions {
        AssemblyOptions {
            max_class: AuthorityClass::Operator,
            grant_ttl_secs: 300,
            packet_ttl_secs: 300,
            max_attempts: 3,
            stall_limit: 3,
        }
    }

    fn host() -> Host {
        let mut h = Host::with_key(
            [7u8; 32],
            "test-key-1",
            "operator",
            &[
                spec("operator", &["packet.mint", "promote", "ledger.write"]),
                spec("worker", &["ledger.write"]),
            ],
            ResourcePolicyRef("manifest:test".to_string()),
            CapabilityRef("grant:operator".to_string()),
        )
        .unwrap();
        h.register_policy(
            "manifest:test",
            ResourcePolicy {
                allow: vec!["/data".to_string()],
                protect: vec![],
                budgets: Budgets {
                    disk_bytes: 1 << 20,
                    calls: 16,
                },
            },
        );
        h
    }

    fn work_json() -> Value {
        serde_json::json!({
            "brief_markdown": "write the report",
            "constraint_log": {"version": 1},
            "operation": {"kind": "ReceiptWrite", "path": "/data/out/report.json",
                          "content_sha256": "ab".repeat(32)},
            "claim_text": "the report is written"
        })
    }

    fn assembled(h: &Host) -> AssembledRun {
        let admitted = admit_run_request(&work_json()).unwrap();
        let worker = h.config().registry().principal("worker").unwrap();
        h.assemble(&admitted, &worker, &opts()).unwrap()
    }

    fn engine() -> Engine<Counter, graphapp::SequentialBackend, 16> {
        Engine::new(
            Counter { n: 2 },
            graphapp::SequentialBackend,
            2,
            |_| CounterState::default(),
        )
    }

    fn temp_log(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!(
            "guardwire-graph-inject-{tag}-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    fn digest_of(v: u32) -> String {
        replay::sha256_hex(&v.to_le_bytes())
    }

    // -- (a) taint at the boundary --------------------------------------

    #[test]
    fn untrusted_and_retrieved_provenance_are_denied_and_touch_nothing() {
        for prov in [Provenance::Untrusted, Provenance::Retrieved] {
            let h = host();
            let mut run = assembled(&h);
            let mut eng = engine();
            let path = temp_log("denied");
            let mut fx = DurableEffectLog::open(&path).unwrap();
            let task = TaskId::new("task-inject-denied").unwrap();
            let out = execute_injection(
                &mut run,
                &mut eng,
                &mut fx,
                &task,
                0,
                Ping(7),
                &7u32.to_le_bytes(),
                prov,
                "content://retrieved-page",
                300,
                1,
                3,
                3,
            )
            .unwrap();
            assert!(
                matches!(out, InjectionOutcome::Denied(_)),
                "{prov:?} must be denied, got {out:?}"
            );
            // Engine untouched: no injection counted, journal is genesis only.
            assert_eq!(eng.injected_total(), 0);
            assert_eq!(eng.journal().len(), 1);
            // And the denial stranded no reservation: the key is still FirstTime.
            let prepared =
                prepare_injection(&run, 0, &digest_of(7), prov, "content://retrieved-page", 300)
                    .unwrap();
            assert_eq!(fx.check(&prepared.key), IdempotentOutcome::FirstTime);
            std::fs::remove_file(&path).ok();
        }
    }

    // -- (b) the trusted path --------------------------------------------

    #[test]
    fn trusted_injection_completes_confirms_and_replay_is_already_performed() {
        let h = host();
        let mut run = assembled(&h);
        let mut eng = engine();
        let path = temp_log("trusted");
        let mut fx = DurableEffectLog::open(&path).unwrap();
        let task = TaskId::new("task-inject-1").unwrap();
        let out = execute_injection(
            &mut run,
            &mut eng,
            &mut fx,
            &task,
            0,
            Ping(7),
            &7u32.to_le_bytes(),
            Provenance::Operator,
            "operator console",
            300,
            1,
            3,
            3,
        )
        .unwrap();
        let receipt = match out {
            InjectionOutcome::Confirmed { receipt, delivered } => {
                assert!(delivered, "mailbox had room; delivery must be counted");
                receipt
            }
            other => panic!("expected Confirmed, got {other:?}"),
        };
        // Settled: actor 0 processed the ping.
        assert_eq!(eng.states()[0].count, 1);
        assert_eq!(eng.injected_total(), 1);
        // The confirmation digest IS the settled journal's head — and the
        // run's own anchor verification already passed inside the seam.
        let head = hex::encode(eng.journal().last().unwrap().digest);
        assert_eq!(receipt.result_digest, head);
        // Exactly one confirmed effect in the log, under the derived key.
        let prepared =
            prepare_injection(&run, 0, &digest_of(7), Provenance::Operator, "operator console", 300)
                .unwrap();
        assert_eq!(
            fx.check(&prepared.key),
            IdempotentOutcome::AlreadyPerformed(receipt)
        );
        // Replay of the identical request: AlreadyPerformed, engine untouched.
        let out2 = execute_injection(
            &mut run,
            &mut eng,
            &mut fx,
            &task,
            0,
            Ping(7),
            &7u32.to_le_bytes(),
            Provenance::Operator,
            "operator console",
            300,
            1,
            3,
            3,
        )
        .unwrap();
        assert!(matches!(out2, InjectionOutcome::AlreadyPerformed(_)), "{out2:?}");
        assert_eq!(eng.injected_total(), 1);
        std::fs::remove_file(&path).ok();
    }

    // -- (3.6) a packet prepared before a policy rotation is refused -----

    #[test]
    fn packet_prepared_under_a_superseded_clause_set_is_denied() {
        // Prepare under host A (genesis set).
        let ha = host();
        let run_a = assembled(&ha);
        let prepared = prepare_injection(
            &run_a,
            0,
            &digest_of(9),
            Provenance::Operator,
            "operator console",
            300,
        )
        .unwrap();
        // Host B: same key, rotated clause set. Presenting A's prepared
        // packet to B's seam is refused in preflight — before any
        // reservation — with the mismatch named, and nothing is stranded.
        let mut hb = host();
        let next = ref_guards::packet::clause_set_digest(
            b"{\"base\":{\"constraints\":[]},\"log\":[[{\"op\":\"add\"}]]}\n",
            ref_guards::packet::EMPTY_PREDICATES_JSON,
        );
        hb.set_clause_set_digest(&next).unwrap();
        let mut run_b = assembled(&hb);
        let mut eng = engine();
        let path = temp_log("rotated");
        let mut fx = DurableEffectLog::open(&path).unwrap();
        let task = TaskId::new("task-inject-rotated").unwrap();
        let out = execute_prepared(
            &mut run_b,
            &mut eng,
            &mut fx,
            &task,
            &prepared,
            Ping(9),
            1,
            3,
            3,
        )
        .unwrap();
        match out {
            InjectionOutcome::Denied(why) => {
                assert!(why.contains("ClauseSetMismatch"), "denial must name the mismatch: {why}")
            }
            other => panic!("expected Denied(ClauseSetMismatch), got {other:?}"),
        }
        assert_eq!(eng.injected_total(), 0);
        assert_eq!(fx.check(&prepared.key), IdempotentOutcome::FirstTime);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn tool_provenance_injection_also_completes() {
        // VerifiedTool provenance attested under the host root may drive
        // a Write-class injection; only retrieved/untrusted are refused.
        let h = host();
        let mut run = assembled(&h);
        let mut eng = engine();
        let path = temp_log("tool");
        let mut fx = DurableEffectLog::open(&path).unwrap();
        let task = TaskId::new("task-inject-tool").unwrap();
        let out = execute_injection(
            &mut run,
            &mut eng,
            &mut fx,
            &task,
            1,
            Ping(3),
            &3u32.to_le_bytes(),
            Provenance::VerifiedTool,
            "tool://sensor-feed",
            300,
            1,
            3,
            3,
        )
        .unwrap();
        assert!(matches!(out, InjectionOutcome::Confirmed { .. }), "{out:?}");
        assert_eq!(eng.states()[1].count, 1);
        std::fs::remove_file(&path).ok();
    }

    // -- (c) crash / ReservedUnknown --------------------------------------

    #[test]
    fn crash_between_reserve_and_confirm_leaves_reserved_unknown_and_retry_never_reperforms() {
        let h = host();
        let mut run = assembled(&h);
        let path = temp_log("crash");
        let task = TaskId::new("task-inject-crash").unwrap();
        let prepared = prepare_injection(
            &run,
            0,
            &digest_of(7),
            Provenance::Operator,
            "operator console",
            300,
        )
        .unwrap();
        // The interrupted attempt: the reservation is durable, then the
        // process "dies" (log dropped) before any confirmation.
        {
            let mut fx = DurableEffectLog::open(&path).unwrap();
            let out = fx
                .reserve(prepared.key.clone(), INJECTION_EFFECT, task.clone(), 1, 1_000)
                .unwrap();
            assert_eq!(out, IdempotentOutcome::FirstTime);
        }
        // Restart: the reservation survived reopening; the state is
        // UNKNOWN — not FirstTime, not Performed.
        let mut fx = DurableEffectLog::open(&path).unwrap();
        assert!(matches!(
            fx.check(&prepared.key),
            IdempotentOutcome::ReservedUnknown { .. }
        ));
        // A retry of the same injection is refused as ReservedUnknown
        // and does NOT touch the engine.
        let mut eng = engine();
        let out = execute_prepared(&mut run, &mut eng, &mut fx, &task, &prepared, Ping(7), 1, 3, 3)
            .unwrap();
        assert!(matches!(out, InjectionOutcome::ReservedUnknown { .. }), "{out:?}");
        assert_eq!(eng.injected_total(), 0);
        // Reconciliation: the caller confirms with the journal head they
        // observed as evidence. No re-performance is involved.
        let head = hex::encode(eng.journal().last().unwrap().digest);
        let receipt = reconcile_injection(&mut fx, &prepared, &task, &head, 2_000).unwrap();
        assert_eq!(
            fx.check(&prepared.key),
            IdempotentOutcome::AlreadyPerformed(receipt)
        );
        // The executor now reports AlreadyPerformed — still without
        // touching the engine.
        let out = execute_prepared(&mut run, &mut eng, &mut fx, &task, &prepared, Ping(7), 1, 3, 3)
            .unwrap();
        assert!(matches!(out, InjectionOutcome::AlreadyPerformed(_)), "{out:?}");
        assert_eq!(eng.injected_total(), 0);
        std::fs::remove_file(&path).ok();
    }

    // -- (d) packet binding ------------------------------------------------

    #[test]
    fn packet_does_not_transfer_across_destination_or_payload() {
        let h = host();
        let mut run = assembled(&h);
        let task = TaskId::new("task-inject-xfer").unwrap();
        let pa = prepare_injection(
            &run,
            0,
            &digest_of(7),
            Provenance::Operator,
            "operator console",
            300,
        )
        .unwrap();
        // The packet minted for (actor 0, Ping 7), presented against a
        // different destination and against a different payload.
        for (dst, digest) in [(1u32, digest_of(7)), (0u32, digest_of(8))] {
            let mut p = prepare_injection(
                &run,
                dst,
                &digest,
                Provenance::Operator,
                "operator console",
                300,
            )
            .unwrap();
            p.packet = pa.packet.clone();
            let mut eng = engine();
            let path = temp_log("xfer");
            let mut fx = DurableEffectLog::open(&path).unwrap();
            let out = execute_prepared(&mut run, &mut eng, &mut fx, &task, &p, Ping(7), 1, 3, 3).unwrap();
            assert!(
                matches!(out, InjectionOutcome::Denied(_)),
                "transferred packet must be denied, got {out:?}"
            );
            assert_eq!(eng.injected_total(), 0);
            std::fs::remove_file(&path).ok();
        }
        // The kernel itself denies the transfer, independent of the
        // seam's preflight: pipeline::execute with the mis-bound packet
        // returns Denied and never runs the work closure.
        let mut p = prepare_injection(
            &run,
            1,
            &digest_of(7),
            Provenance::Operator,
            "operator console",
            300,
        )
        .unwrap();
        p.packet = pa.packet.clone();
        let mut guard =
            ResourceGuard::new(vec![], vec![], Budgets { disk_bytes: 0, calls: 16 }).unwrap();
        let outcome: Outcome<String> = pipeline::execute(
            &p.instruction,
            &p.op,
            &mut guard,
            ProgressGuard::new(3, 3),
            &run.root,
            &p.packet,
            &run.packet_key,
            run.now,
            || -> (f64, Option<String>) { panic!("work closure must not run for a transferred packet") },
            &json!(true),
            &Value::Null,
            || Value::Null,
        );
        match outcome {
            Outcome::Denied(e) => assert!(e.contains("not bound"), "denial: {e}"),
            other => panic!("expected Denied, got {:?}", match other {
                Outcome::Done(v) => format!("Done({v})"),
                Outcome::Aborted(w) => format!("Aborted({w})"),
                Outcome::Unverified(d) => format!("Unverified({d:?})"),
                Outcome::Denied(e) => format!("Denied({e})"),
            }),
        }
    }

    // -- (e) KE003-WIRE Wave 1B PROPERTY: nonexistent actor is DENIED,
    // never a panic -- Regression test for Lane 2 failure note 2:
    // injection dst=5 into a 5-actor graphapp engine panicked the
    // dispatcher (index out of bounds, exit 101). Property form (from
    // Lane D's prepared test): EVERY out-of-range destination — the
    // full sweep just past the end, far values, and the u32 extremes —
    // must return a receipted Denied and touch nothing. The test engine
    // here has 2 actors (indices 0-1), so every dst >= 2 is invalid.
    #[test]
    fn property_out_of_range_actor_is_denied_and_touches_nothing() {
        let mut dsts: Vec<u32> = (2..=64).collect();
        dsts.extend([1_000, 65_535, u32::MAX - 1, u32::MAX]);
        for dst in dsts {
            let h = host();
            let mut run = assembled(&h);
            let mut eng = engine();
            let path = temp_log("oor");
            let mut fx = DurableEffectLog::open(&path).unwrap();
            let task = TaskId::new("task-inject-oor").unwrap();
            let out = execute_injection(
                &mut run,
                &mut eng,
                &mut fx,
                &task,
                dst,
                Ping(7),
                &7u32.to_le_bytes(),
                Provenance::Operator,
                "test",
                300,
                1,
                3,
                3,
            )
            .unwrap();
            match out {
                InjectionOutcome::Denied(why) => {
                    assert!(why.contains("out of range"), "denial: {why}");
                }
                other => panic!("expected Denied for dst={dst}, got {other:?}"),
            }
            // Engine untouched: no injection counted, journal is genesis only.
            assert_eq!(eng.injected_total(), 0);
            assert_eq!(eng.journal().len(), 1);
        }
    }
}
