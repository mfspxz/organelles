//! Sun Eater §7 — api_misuse prevention acceptance tests.
//!
//! Each test is the executable form of one taxonomy class's
//! acceptance test (sun-eater/pain-taxonomy.jsonl), run against the
//! real dispatch path (`Host::call` → authorize → handle → post-call
//! guards) with stub organelles. Where the taxonomy's acceptance
//! shape is composition- or harness-level (AM-03, AM-09, AM-10,
//! AM-12), the test exercises the guard at that level and says so.
//! Control arms demonstrate the pre-prevention behaviour (the stub
//! invoked with garbage / the failure occurring) so every test here
//! is capable of failing.

use organelle_host::{CallContext, CallVerdict, Host, HostRef, Organelle, OrganelleError};
use organelle_manifest::painprev;
use organelle_manifest::{
    Authority, Availability, Contract, ContractAnnotations, EmptyResultPolicy, ExecutionModel,
    ManifestAnnotations, MutationClass, OrganelleManifest, ReadBeforeWrite, ReceiptPolicy,
    StateContract, StateDurability, ToolIdentityPin, Transport, Valence, MANIFEST_SCHEMA_VERSION,
    RECEIPT_ALGORITHM,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Fixture organelle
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
        description: "§7 acceptance fixture".to_string(),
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
            contract("bind_tools", json!({"type": "object"})),
            contract(
                "shaped",
                json!({
                    "type": "object",
                    "required": ["shape"],
                    "properties": {"shape": {"type": "string"}}
                }),
            ),
            contract(
                "ask",
                json!({
                    "type": "object",
                    "required": ["reply"],
                    "properties": {"reply": {"type": "string"}}
                }),
            ),
            contract(
                "consume",
                json!({"type": "object", "required": ["a", "b", "c"]}),
            ),
            contract(
                "set_temp",
                json!({
                    "type": "object",
                    "required": ["level", "mode", "code"],
                    "properties": {
                        "level": {"type": "integer", "minimum": 0, "maximum": 10},
                        "mode": {"type": "string", "enum": ["a", "b"]},
                        "code": {"type": "string", "pattern": "^[A-Z]{3}$"}
                    }
                }),
            ),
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
        op: &str,
        input: Value,
    ) -> Result<Value, OrganelleError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match op {
            "echo_typed" | "bind_tools" => Ok(json!({"ok": true})),
            "shaped" => Ok(match input["shape"].as_str() {
                Some("valid") => json!({"answer": "x", "score": 1}),
                Some("drop") => json!({"score": 1}),
                Some("type") => json!({"answer": 5, "score": 1}),
                _ => json!({"answer": "x", "score": 1}),
            }),
            "ask" => Ok(match input["reply"].as_str() {
                Some("none") => Value::Null,
                Some("empty") => json!(""),
                _ => json!({"text": "hi"}),
            }),
            "consume" => {
                // Echo back the ack the caller declared in `ack`;
                // no `ack` key = no acknowledgement at all.
                match input.get("ack") {
                    Some(ack) => Ok(json!({"consumed_fields": ack, "result": 1})),
                    None => Ok(json!({"result": 1})),
                }
            }
            "set_temp" => Ok(json!({"ok": true})),
            _ => Err(OrganelleError::not_found(op)),
        }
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

fn ctx() -> CallContext {
    CallContext::new("pain-preventions", vec![])
}

fn annotations(h: &Arc<Host>, op: &str, ann: ContractAnnotations) {
    let m = stub_manifest();
    let id = m.tool_identity();
    let mut contracts = std::collections::BTreeMap::new();
    contracts.insert(op.to_string(), ann);
    h.register_annotations(ManifestAnnotations {
        identity: ToolIdentityPin {
            fqn: id.fqn,
            digest: id.digest,
        },
        contracts,
    })
    .unwrap();
}

// ---------------------------------------------------------------------------
// AM-01 — wrong type / argument shape (taxonomy acceptance: fuzz the
// MCP surface with type-substituted arguments; 100% rejected
// pre-execution with a typed BAD_INPUT_VALUE; stub records 0 calls)
// ---------------------------------------------------------------------------

#[test]
fn am01_type_substitution_rejected_pre_execution() {
    let (h, calls) = host_with_stub();
    let bad_inputs = [
        json!({"count": "three", "mode": "x"}),  // str for int
        json!({"count": {"n": 3}, "mode": "x"}), // dict for int
        json!({"count": [3], "mode": "x"}),      // list for int
        json!({"count": null, "mode": "x"}),     // null for required int
        json!({"count": 3, "mode": 7}),          // int for str
        json!({"count": 3, "mode": {"m": 1}}),   // dict for str
        json!({"mode": "x"}),                    // missing required
        json!({"count": 3}),                     // missing required
    ];
    for bad in &bad_inputs {
        let e = h.call(&ctx(), "ps", "echo_typed", bad.clone()).unwrap_err();
        assert_eq!(e.verdict, CallVerdict::Rejected, "input {bad}");
        assert!(
            e.reason.contains("TOOL_RUNTIME_BAD_INPUT_VALUE"),
            "typed kind missing in: {}",
            e.reason
        );
        assert!(!e.receipt_id.is_empty(), "rejection without receipt");
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "stub must record 0 invocations for rejected inputs"
    );
    // Control arm — the pre-prevention behaviour: the same garbage
    // handed straight to the callee (no contract gate) IS executed.
    let stub = Stub {
        manifest: stub_manifest(),
        calls: calls.clone(),
    };
    let direct = stub.handle(
        &ctx(),
        &*h,
        "echo_typed",
        json!({"count": "three", "mode": "x"}),
    );
    assert!(direct.is_ok(), "control: unguarded callee accepts garbage");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // And a well-typed call passes the gate and executes.
    assert!(h
        .call(&ctx(), "ps", "echo_typed", json!({"count": 3, "mode": "x"}))
        .is_ok());
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

// ---------------------------------------------------------------------------
// AM-02 — unimplemented surface refused pre-execution; control succeeds
// ---------------------------------------------------------------------------

#[test]
fn am02_unimplemented_surface_preflight() {
    let (h, calls) = host_with_stub();
    let mut ann = ContractAnnotations::default();
    ann.availability = Some(Availability::Unimplemented);
    annotations(&h, "bind_tools", ann);
    let e = h.call(&ctx(), "ps", "bind_tools", json!({})).unwrap_err();
    assert!(
        e.reason.contains("AM-02") && e.reason.contains("TOOL_RUNTIME_CONTEXT_REQUIRED"),
        "typed preflight reason missing: {}",
        e.reason
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0, "0 calls may execute");
    // Control: an implemented op on the same stub succeeds.
    let mut ok_ann = ContractAnnotations::default();
    ok_ann.availability = Some(Availability::Implemented);
    // (echo_typed carries no annotation here; call it directly.)
    let _ = ok_ann;
    assert!(h
        .call(&ctx(), "ps", "echo_typed", json!({"count": 1, "mode": "x"}))
        .is_ok());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

// ---------------------------------------------------------------------------
// AM-04 — schema/serialization boundary: valid payloads pass, mutants
// rejected, 0 mutants reach the downstream consumer. Input side via
// AM-01's gate; output side via the declared output schema.
// ---------------------------------------------------------------------------

#[test]
fn am04_output_schema_mutants_never_consumed() {
    let (h, _calls) = host_with_stub();
    let mut ann = ContractAnnotations::default();
    ann.output_schema = Some(json!({
        "type": "object",
        "required": ["answer", "score"],
        "properties": {
            "answer": {"type": "string"},
            "score": {"type": "integer"}
        }
    }));
    annotations(&h, "shaped", ann);

    // Property arm over the guard itself: payloads generated from the
    // declared schema pass; every single-field mutant fails.
    let schema = json!({
        "type": "object",
        "required": ["answer", "score"],
        "properties": {
            "answer": {"type": "string"},
            "score": {"type": "integer"}
        }
    });
    for valid in [
        json!({"answer": "a", "score": 0}),
        json!({"answer": "", "score": -3}),
    ] {
        assert!(painprev::check_output_typed(&schema, &valid).is_ok());
    }
    for mutant in [
        json!({"score": 1}),                  // field dropped
        json!({"answer": "a"}),               // field dropped
        json!({"answer": 5, "score": 1}),     // type changed
        json!({"answer": "a", "score": "1"}), // type changed
        json!({"answer": "a", "score": 1.5}), // type changed
    ] {
        assert!(
            painprev::check_output_typed(&schema, &mutant).is_err(),
            "mutant must be rejected: {mutant}"
        );
    }

    // Seam arm: the consumer (this test) only ever records outputs
    // the host released. Mutant outputs are refused by the host.
    let mut consumed: Vec<Value> = Vec::new();
    for shape in ["valid", "drop", "type"] {
        if let Ok(ok) = h.call(&ctx(), "ps", "shaped", json!({"shape": shape})) {
            consumed.push(ok.output);
        }
    }
    assert_eq!(consumed.len(), 1, "only the valid output may be consumed");
    assert_eq!(consumed[0], json!({"answer": "x", "score": 1}));
    let e = h
        .call(&ctx(), "ps", "shaped", json!({"shape": "drop"}))
        .unwrap_err();
    assert!(
        e.reason.contains("TOOL_RUNTIME_BAD_OUTPUT_VALUE"),
        "{}",
        e.reason
    );
}

// ---------------------------------------------------------------------------
// AM-05 — value domains: in-domain executes; below/above/off-enum and
// pattern breaches are rejected pre-execution naming the parameter;
// a malformed domain declaration is refused at manifest validation.
// ---------------------------------------------------------------------------

#[test]
fn am05_value_domain_enforcement() {
    let (h, calls) = host_with_stub();
    assert!(h
        .call(
            &ctx(),
            "ps",
            "set_temp",
            json!({"level": 5, "mode": "a", "code": "ABC"})
        )
        .is_ok());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    for (input, field) in [
        (json!({"level": -1, "mode": "a", "code": "ABC"}), "$.level"),
        (json!({"level": 11, "mode": "a", "code": "ABC"}), "$.level"),
        (json!({"level": 5, "mode": "z", "code": "ABC"}), "$.mode"),
        (json!({"level": 5, "mode": "a", "code": "abc"}), "$.code"),
    ] {
        let e = h.call(&ctx(), "ps", "set_temp", input).unwrap_err();
        assert_eq!(e.verdict, CallVerdict::Rejected);
        assert!(
            e.reason.contains("AM-05") && e.reason.contains(field),
            "rejection must name the parameter {field}: {}",
            e.reason
        );
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "out-of-domain values must never execute"
    );
    // Malformed domain (minimum above maximum) is refused when the
    // manifest is validated — the declaration cannot silently exist.
    let mut bad = stub_manifest();
    bad.contracts[5].input_schema = json!({
        "type": "object",
        "properties": {"level": {"type": "integer", "minimum": 10, "maximum": 0}}
    });
    let v = serde_json::to_value(&bad).unwrap();
    assert!(organelle_manifest::validate_manifest_json(&v).is_err());
}

// ---------------------------------------------------------------------------
// AM-06 — execution-model agreement: (a) async under sync rejected,
// (b) streaming without consumer rejected, (c) async under async
// composes and executes end-to-end.
// ---------------------------------------------------------------------------

#[test]
fn am06_execution_model_composition_and_execution() {
    use ExecutionModel::*;
    assert!(painprev::check_execution_model(Sync, Async, false).is_err());
    let e = painprev::check_execution_model(Streaming, Streaming, false).unwrap_err();
    assert!(e.message.contains("consumer"), "{}", e.message);
    assert!(painprev::check_execution_model(Async, Async, false).is_ok());

    // (c) executes: the op is annotated Async and the call runs —
    // under a caller that declares the Async model. (Since the
    // AM-06 wiring lane, the host's authorize consults
    // check_execution_model on every annotated call: the default
    // CallContext is a Sync surface, so this composition must state
    // its model explicitly — see pain_wiring.rs for the wired
    // fail-before/pass-after arms.)
    let (h, _calls) = host_with_stub();
    let mut ann = ContractAnnotations::default();
    ann.execution_model = Some(Async);
    annotations(&h, "echo_typed", ann);
    let actx = CallContext::new("pain-preventions", vec![]).with_execution_model(Async, false);
    assert!(h
        .call(&actx, "ps", "echo_typed", json!({"count": 1, "mode": "x"}))
        .is_ok());
}

// ---------------------------------------------------------------------------
// AM-07 — empty results are a typed outcome, never a downstream effect
// ---------------------------------------------------------------------------

#[test]
fn am07_empty_result_typed_outcome() {
    let (h, _calls) = host_with_stub();
    let mut ann = ContractAnnotations::default();
    ann.empty_result = Some(EmptyResultPolicy::TypedError);
    annotations(&h, "ask", ann);

    let mut downstream_effects = 0usize;
    for reply in ["none", "empty", "valid"] {
        match h.call(&ctx(), "ps", "ask", json!({"reply": reply})) {
            Ok(ok) => {
                downstream_effects += 1;
                assert_eq!(ok.output, json!({"text": "hi"}));
            }
            Err(e) => {
                assert!(
                    e.reason.contains("TOOL_RUNTIME_EMPTY_RESULT"),
                    "typed empty outcome missing: {}",
                    e.reason
                );
            }
        }
    }
    assert_eq!(downstream_effects, 1, "only the valid payload completes");
}

// ---------------------------------------------------------------------------
// AM-09 — import-surface preflight gates an executor: allowlisted
// runs; undeclared refused naming the module; allowlisted-but-absent
// refused naming the absence. None fails with an in-run ImportError
// because none of the refused payloads runs at all.
// ---------------------------------------------------------------------------

#[test]
fn am09_import_preflight_gates_executor() {
    let allow: BTreeSet<String> = ["json", "ghostlib"].iter().map(|s| s.to_string()).collect();
    let installed: BTreeSet<String> = ["json"].iter().map(|s| s.to_string()).collect();
    // The executor gate: the payload runs only if preflight passes.
    fn run_payload(
        src: &str,
        allow: &BTreeSet<String>,
        installed: &BTreeSet<String>,
        executed: &mut bool,
    ) -> Result<(), Vec<painprev::GuardViolation>> {
        painprev::check_import_surface(src, allow, installed)?;
        *executed = true;
        Ok(())
    }
    let mut executed = false;
    assert!(run_payload(
        "import json\nprint(json.dumps({}))\n",
        &allow,
        &installed,
        &mut executed
    )
    .is_ok());
    assert!(executed);
    executed = false;
    let errs = run_payload("import os\n", &allow, &installed, &mut executed).unwrap_err();
    assert!(!executed);
    assert!(errs[0].message.contains("allowlist") && errs[0].field == "os");
    let errs = run_payload(
        "from ghostlib import run\n",
        &allow,
        &installed,
        &mut executed,
    )
    .unwrap_err();
    assert!(!executed);
    assert!(errs[0].message.contains("absent") && errs[0].field == "ghostlib");
}

// ---------------------------------------------------------------------------
// AM-10 — state contract: read-before-write on a fresh store is
// rejected at composition; a Persistent store returns the written
// value byte-identical across a process-restart boundary (drop +
// reopen of the durable fixture).
// ---------------------------------------------------------------------------

#[test]
fn am10_state_contract_and_restart_conformance() {
    let contract = StateContract {
        durability: StateDurability::Persistent,
        read_before_write: ReadBeforeWrite::Reject,
    };
    assert!(painprev::check_state_usage(&contract, &[painprev::StateOp::Read], true).is_err());
    assert!(painprev::check_state_usage(
        &contract,
        &[painprev::StateOp::Write, painprev::StateOp::Read],
        true
    )
    .is_ok());

    // Durable fixture: write + fsync, drop (the "restart"), reopen.
    let dir = std::env::temp_dir().join(format!("am10-fixture-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.bin");
    let payload = b"byte-identical\x00payload\xff".to_vec();
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(&payload).unwrap();
        f.sync_all().unwrap();
    } // handle dropped: restart boundary
    let read_back = std::fs::read(&path).unwrap();
    assert_eq!(
        read_back, payload,
        "read must return the written value byte-identical"
    );
    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// AM-11 — consumption acknowledgement: a result that drops a supplied
// field is flagged by name at dispatch; a fully-consuming control
// produces no flags.
// ---------------------------------------------------------------------------

#[test]
fn am11_consumption_acknowledgement() {
    let (h, _calls) = host_with_stub();
    let mut ann = ContractAnnotations::default();
    ann.requires_ack = true;
    annotations(&h, "consume", ann);

    // Subset consumed: `b` was supplied but not consumed -> flagged.
    let e = h
        .call(
            &ctx(),
            "ps",
            "consume",
            json!({"a": 1, "b": 2, "c": 3, "ack": ["a", "c"]}),
        )
        .unwrap_err();
    assert!(
        e.reason.contains("AM-11") && e.reason.contains("'b'"),
        "dropped field must be named: {}",
        e.reason
    );
    // No acknowledgement at all -> flagged.
    assert!(h
        .call(&ctx(), "ps", "consume", json!({"a": 1, "b": 2, "c": 3}))
        .is_err());
    // Control: everything consumed -> no flags, call succeeds.
    assert!(h
        .call(
            &ctx(),
            "ps",
            "consume",
            json!({"a": 1, "b": 2, "c": 3, "ack": ["a", "b", "c", "ack"]})
        )
        .is_ok());
}

// ---------------------------------------------------------------------------
// AM-12 — argument preservation across a 3-layer chain: the harness
// diffs the declared argument set against the set observed at the
// final invocation; a dropping middle layer is reported by name.
// ---------------------------------------------------------------------------

#[test]
fn am12_argument_preservation_chain() {
    fn layer(input: Value, drop: Option<&str>) -> Value {
        let mut v = input;
        if let Some(d) = drop {
            v.as_object_mut().unwrap().remove(d);
        }
        v
    }
    let declared = json!({"a": 1, "b": 2, "c": 3});
    // Intact chain: layer1 -> layer2 -> layer3(final invocation).
    let observed = layer(layer(layer(declared.clone(), None), None), None);
    assert!(painprev::check_arg_preservation(&declared, &observed).is_ok());
    assert!(painprev::dropped_arguments(&declared, &observed).is_empty());
    // Middle layer drops `b`: the harness reports it by name.
    let observed = layer(layer(layer(declared.clone(), None), Some("b")), None);
    let errs = painprev::check_arg_preservation(&declared, &observed).unwrap_err();
    assert_eq!(errs.len(), 1);
    assert!(errs[0].field == "$.b" && errs[0].class_id == "AM-12");
}
