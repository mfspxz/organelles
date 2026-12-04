//! Sun Eater §7 wiring lane — production-path acceptance tests for
//! the guards that were built but not wired by the prevention lane.
//! Each test runs against the real production consumer named in the
//! taxonomy row's remaining deficiency:
//!
//!   AM-06 → organelle-host `authorize`: the callee's declared
//!           execution model is now checked against the calling
//!           surface's declared model (`CallContext`) on every
//!           dispatch — the host is the estate's production composer
//!           of surface→organelle calls.
//!   AM-03 → organelle-host surface registry: `register` populates
//!           the pin registry from each manifest's real contract op
//!           set; `RoutePolicy::Pinned` dispatch consults it, and
//!           composers consult it via `Host::check_surface_pin`.
//!   AM-10 → organelle-host state-contract gate over the REAL
//!           ref-kv-store organelle: read-before-write on a fresh
//!           store is refused at dispatch; the first successful
//!           write clears freshness and reads execute.
//!
//! Control arms (the same scenarios against the pre-wiring host
//! build, demonstrating the failure shapes) live with the lane's
//! evidence in sun-eater/integration/scratch/pain-wiring/ — they
//! assert the OLD behaviour, so they are not part of this suite.

use organelle_host::{
    CallContext, CallVerdict, Host, HostRef, Organelle, OrganelleError, RoutePolicy,
};
use organelle_manifest::{
    Authority, Contract, ContractAnnotations, ExecutionModel, ManifestAnnotations, MutationClass,
    OrganelleManifest, ReadBeforeWrite, ReceiptPolicy, StateContract, StateDurability,
    ToolIdentityPin, Transport, Valence, MANIFEST_SCHEMA_VERSION, RECEIPT_ALGORITHM,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

struct Stub {
    manifest: OrganelleManifest,
    calls: Arc<AtomicUsize>,
}

fn contract(op: &str, input_schema: Value) -> Contract {
    Contract {
        op: op.to_string(),
        description: op.to_string(),
        input_schema,
        mutation_class: None,
        required_capability: None,
    }
}

fn stub_manifest() -> OrganelleManifest {
    OrganelleManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        name: "painstub".to_string(),
        codon: "ps".to_string(),
        version: "1.0.0".to_string(),
        description: "§7 wiring fixture".to_string(),
        contracts: vec![
            contract(
                "echo_typed",
                json!({
                    "type": "object",
                    "required": ["count", "mode"],
                    "properties": {
                        "count": {"type": "integer"},
                        "mode": {"type": "string"}
                    }
                }),
            ),
            contract("stream", json!({"type": "object"})),
        ],
        authority: Authority {
            mutation_class: MutationClass::ReadOnly,
            declared_valence: Valence::Candidate,
            required_capability: None,
            granted_capabilities: vec![],
        },
        transports: vec![Transport::Native],
        receipt_policy: ReceiptPolicy {
            content_addressed: true,
            algorithm: RECEIPT_ALGORITHM.to_string(),
            chain: true,
        },
    }
}

impl Organelle for Stub {
    fn manifest(&self) -> OrganelleManifest {
        self.manifest.clone()
    }
    fn handle(
        &self,
        _ctx: &CallContext,
        _host: &dyn HostRef,
        _op: &str,
        _input: Value,
    ) -> Result<Value, OrganelleError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(json!({"ok": true}))
    }
}

fn host_with_stub() -> (Arc<Host>, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let h = Host::new();
    h.register(Arc::new(Stub {
        manifest: stub_manifest(),
        calls: calls.clone(),
    }))
    .unwrap();
    (h, calls)
}

fn annotate(h: &Arc<Host>, m: &OrganelleManifest, op: &str, ann: ContractAnnotations) {
    annotate_map(h, m, vec![(op, ann)]);
}

/// Register one annotation set carrying several ops. (Re-registering
/// a set for the same identity replaces it, so multi-op annotation
/// must arrive as a single set.)
fn annotate_map(h: &Arc<Host>, m: &OrganelleManifest, ops: Vec<(&str, ContractAnnotations)>) {
    let id = m.tool_identity();
    let mut contracts = BTreeMap::new();
    for (op, ann) in ops {
        contracts.insert(op.to_string(), ann);
    }
    h.register_annotations(ManifestAnnotations {
        identity: ToolIdentityPin {
            fqn: id.fqn,
            digest: id.digest,
        },
        contracts,
    })
    .unwrap();
}

fn ctx() -> CallContext {
    CallContext::new("pain-wiring", vec![])
}

// ---------------------------------------------------------------------------
// AM-06 — execution-model agreement, enforced at authorize.
// A Sync surface (the default CallContext: every estate surface
// dispatches synchronously today) can no longer drive an Async or
// Streaming op in silence; a surface that declares the matching
// model composes and executes.
// ---------------------------------------------------------------------------

#[test]
fn am06_execution_model_enforced_at_authorize() {
    use ExecutionModel::*;
    let (h, calls) = host_with_stub();
    let mut ann = ContractAnnotations::default();
    ann.execution_model = Some(Async);
    annotate(&h, &stub_manifest(), "echo_typed", ann);

    // Sync caller (default) × Async callee: refused pre-execution,
    // naming AM-06; the stub never runs.
    let e = h
        .call(&ctx(), "ps", "echo_typed", json!({"count": 1, "mode": "x"}))
        .unwrap_err();
    assert_eq!(e.verdict, CallVerdict::Denied);
    assert!(
        e.reason.contains("AM-06") && e.reason.contains("mismatch"),
        "typed AM-06 refusal missing: {}",
        e.reason
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "mismatched call must not execute"
    );

    // Async caller × Async callee: composes and executes.
    let actx = CallContext::new("pain-wiring", vec![]).with_execution_model(Async, false);
    assert!(h
        .call(&actx, "ps", "echo_typed", json!({"count": 1, "mode": "x"}))
        .is_ok());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn am06_streaming_consumer_enforced_at_authorize() {
    use ExecutionModel::*;
    let (h, calls) = host_with_stub();
    let mut ann = ContractAnnotations::default();
    ann.execution_model = Some(Streaming);
    ann.requires_consumer = Some(true);
    annotate(&h, &stub_manifest(), "stream", ann);

    // Streaming caller without a declared consumer: refused.
    let no_consumer =
        CallContext::new("pain-wiring", vec![]).with_execution_model(Streaming, false);
    let e = h.call(&no_consumer, "ps", "stream", json!({})).unwrap_err();
    assert!(
        e.reason.contains("AM-06") && e.reason.contains("consumer"),
        "consumer refusal missing: {}",
        e.reason
    );
    // Streaming caller with a declared consumer: executes.
    let consumer = CallContext::new("pain-wiring", vec![]).with_execution_model(Streaming, true);
    assert!(h.call(&consumer, "ps", "stream", json!({})).is_ok());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // Sync caller × Streaming callee: refused as a mismatch.
    let e = h.call(&ctx(), "ps", "stream", json!({})).unwrap_err();
    assert!(e.reason.contains("AM-06"), "{}", e.reason);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

// ---------------------------------------------------------------------------
// AM-03 — version-pinned surface registry, populated from real
// manifests at register() and consulted on the pinned dispatch
// path. The real surface here is ref-kv-store@1.0.0's own contract
// set; the removed-symbol arm pins a route to a v2 manifest whose
// surface dropped `delete`.
// ---------------------------------------------------------------------------

/// A kv-store v2 fixture: same name/codon, version 2.0.0, and a
/// surface without `delete` (the removed symbol).
struct KvV2;

fn kv_v2_manifest() -> OrganelleManifest {
    let mut m = ref_kv_store_manifest();
    m.version = "2.0.0".to_string();
    m.contracts.retain(|c| c.op != "delete");
    m
}

fn ref_kv_store_manifest() -> OrganelleManifest {
    ref_kv_store::organelle().manifest()
}

impl Organelle for KvV2 {
    fn manifest(&self) -> OrganelleManifest {
        kv_v2_manifest()
    }
    fn handle(
        &self,
        _ctx: &CallContext,
        _host: &dyn HostRef,
        _op: &str,
        _input: Value,
    ) -> Result<Value, OrganelleError> {
        Ok(json!({"v": 2}))
    }
}

#[test]
fn am03_surface_registry_and_pinned_route_enforcement() {
    let h = Host::new();
    h.register(ref_kv_store::organelle()).unwrap();

    // The registry holds kv@1.0.0's REAL surface — the contract ops
    // of the manifest that was actually registered.
    assert!(h
        .check_surface_pin("kv", "1.0.0", &["put", "get", "delete", "list"])
        .is_ok());
    // A symbol the version never had: rejected, naming it + version.
    let errs = h.check_surface_pin("kv", "1.0.0", &["purge"]).unwrap_err();
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].class_id, "AM-03");
    assert!(errs[0].field.contains("purge"), "{}", errs[0].field);
    assert!(errs[0].message.contains("1.0.0"), "{}", errs[0].message);
    // An unregistered pin fails closed.
    assert!(h.check_surface_pin("kv", "9.9.9", &["get"]).is_err());

    // Register v2 (surface without `delete`) and pin the route to it:
    // composition against the v1 surface now meets the pin gate.
    h.register(Arc::new(KvV2)).unwrap();
    h.set_route("kv", RoutePolicy::Pinned("2.0.0".to_string()))
        .unwrap();
    let wctx = CallContext::new("pain-wiring", vec!["kv.write".to_string()]);

    // `get` exists in the pinned surface: executes (the v2 fixture).
    let ok = h.call(&wctx, "kv", "get", json!({"key": "a"})).unwrap();
    assert_eq!(ok.output, json!({"v": 2}));

    // `delete` was removed in the pinned version: refused
    // pre-execution with the typed AM-03 violation naming the
    // symbol and the pinned version — not an untyped unknown-op
    // failure at execution time.
    let e = h
        .call(&wctx, "kv", "delete", json!({"key": "a"}))
        .unwrap_err();
    assert_eq!(e.verdict, CallVerdict::Denied);
    assert!(
        e.reason.contains("AM-03") && e.reason.contains("delete") && e.reason.contains("2.0.0"),
        "typed AM-03 pin refusal missing: {}",
        e.reason
    );

    // Pin back to v1: `delete` is in that surface and executes
    // against the real store.
    h.set_route("kv", RoutePolicy::Pinned("1.0.0".to_string()))
        .unwrap();
    assert!(h.call(&wctx, "kv", "delete", json!({"key": "a"})).is_ok());
}

// ---------------------------------------------------------------------------
// AM-10 — state-contract gate on the production dispatch path over
// the real ref-kv-store: a read of a fresh store under
// read_before_write=reject is refused pre-execution; the first
// successful write clears freshness and the read then executes and
// returns the written value.
// ---------------------------------------------------------------------------

#[test]
fn am10_state_gate_over_real_kv_store() {
    let h = Host::new();
    h.register(ref_kv_store::organelle()).unwrap();
    let m = ref_kv_store_manifest();
    let contract = StateContract {
        durability: StateDurability::Persistent,
        read_before_write: ReadBeforeWrite::Reject,
    };
    let mut get_ann = ContractAnnotations::default();
    get_ann.state_contract = Some(contract);
    let mut put_ann = ContractAnnotations::default();
    put_ann.state_contract = Some(contract);
    annotate_map(&h, &m, vec![("get", get_ann), ("put", put_ann)]);

    let wctx = CallContext::new("pain-wiring", vec!["kv.write".to_string()]);

    // Fresh store: the read is refused pre-execution, naming AM-10.
    // (Ungated, this read executes and returns found:false — an
    // absent result downstream code misreads as authoritative
    // state. The control arm in the lane evidence shows exactly
    // that against the pre-wiring host.)
    let e = h.call(&wctx, "kv", "get", json!({"key": "a"})).unwrap_err();
    assert_eq!(e.verdict, CallVerdict::Denied);
    assert!(
        e.reason.contains("AM-10") && e.reason.contains("read before any write"),
        "typed AM-10 refusal missing: {}",
        e.reason
    );

    // The write executes (a Write on a fresh store is the
    // contract-conforming first use) and clears freshness.
    assert!(h
        .call(&wctx, "kv", "put", json!({"key": "a", "value": 1}))
        .is_ok());

    // The same read now executes and returns the written value.
    let got = h.call(&wctx, "kv", "get", json!({"key": "a"})).unwrap();
    assert_eq!(got.output["found"], json!(true));
    assert_eq!(got.output["value"], json!(1));

    // Documented limit, asserted so it cannot silently change: the
    // contract's Persistent durability half is NOT ref-kv-store's to
    // claim — it is an in-memory store, so a fresh instance (the
    // restart boundary) has lost the value. The wired gate governs
    // usage order on the dispatch path; binding a Persistent
    // contract to a volatile backing store remains detectable only
    // by this kind of conformance evidence (see the DurableEffectLog
    // restart-conformance harness in the lane receipt, which proves
    // the estate's durable store does satisfy it).
    let h2 = Host::new();
    h2.register(ref_kv_store::organelle()).unwrap();
    let gone = h2
        .call(&wctx, "kv", "get", json!({"key": "a"}))
        .unwrap()
        .output;
    assert_eq!(gone["found"], json!(false));
}
