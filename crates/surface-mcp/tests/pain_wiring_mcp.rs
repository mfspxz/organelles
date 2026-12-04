//! Sun Eater §7 wiring lane — AM-12 production-path acceptance test.
//!
//! The production consumer is this surface itself: the MCP
//! forwarding layer between the composing client and the host. It
//! strips the envelope keys (`grant` / `caller` / `capabilities`)
//! from every `tools/call` argument object before forwarding — a
//! layer that mutates the argument set, previously with nothing
//! verifying the mutation stayed within its declared contract.
//! Forwarding is now instrumented with the canonical AM-12 guard
//! (`painprev::check_arg_preservation`): a supplied argument whose
//! name collides with an envelope key while being a genuine
//! property of the target contract's own schema is refused at the
//! surface, naming the field, and never reaches the host.
//!
//! The control arm (same messages against the pre-wiring surface
//! build, where the colliding argument is silently dropped and the
//! call executes without it) lives with the lane's evidence in
//! sun-eater/integration/scratch/pain-wiring/.

use organelle_host::{CallContext, Host, HostRef, Organelle, OrganelleError};
use organelle_manifest::{
    Authority, Contract, MutationClass, OrganelleManifest, ReceiptPolicy, Transport, Valence,
    MANIFEST_SCHEMA_VERSION, RECEIPT_ALGORITHM,
};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

/// Fixture organelle with two ops:
/// - `relay`: its contract genuinely declares a `caller` DATA
///   property (an argument the envelope strip would eat).
/// - `echo`: an ordinary op (no envelope-named properties).
/// Both record the exact input object they were invoked with.
struct Relay {
    seen: Arc<Mutex<Vec<Value>>>,
}

fn relay_manifest() -> OrganelleManifest {
    OrganelleManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        name: "relay".to_string(),
        codon: "rl".to_string(),
        version: "1.0.0".to_string(),
        description: "§7 AM-12 wiring fixture".to_string(),
        contracts: vec![
            Contract {
                op: "relay".to_string(),
                description: "genuine caller data field".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "caller": {"type": "string"},
                        "note": {"type": "string"}
                    }
                }),
                mutation_class: None,
                required_capability: None,
            },
            Contract {
                op: "echo".to_string(),
                description: "ordinary op".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "note": {"type": "string"},
                        "flag": {"type": "boolean"}
                    }
                }),
                mutation_class: None,
                required_capability: None,
            },
        ],
        authority: Authority {
            mutation_class: MutationClass::ReadOnly,
            declared_valence: Valence::Candidate,
            required_capability: None,
            granted_capabilities: vec![],
        },
        transports: vec![Transport::Mcp],
        receipt_policy: ReceiptPolicy {
            content_addressed: true,
            algorithm: RECEIPT_ALGORITHM.to_string(),
            chain: true,
        },
    }
}

impl Organelle for Relay {
    fn manifest(&self) -> OrganelleManifest {
        relay_manifest()
    }
    fn handle(
        &self,
        _ctx: &CallContext,
        _host: &dyn HostRef,
        _op: &str,
        input: Value,
    ) -> Result<Value, OrganelleError> {
        self.seen.lock().unwrap().push(input);
        Ok(json!({"ok": true}))
    }
}

fn setup() -> (Arc<Host>, Vec<surface_mcp::McpTool>, Arc<Mutex<Vec<Value>>>, String) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let h = Host::new();
    h.register(Arc::new(Relay { seen: seen.clone() })).unwrap();
    let tools = surface_mcp::generate_tools(&h);
    let grant = h.issue_grant("client", vec![], 600);
    (h, tools, seen, grant)
}

fn call_msg(name: &str, arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments}
    })
}

#[test]
fn am12_envelope_collision_refused_at_forwarding() {
    let (h, tools, seen, grant) = setup();
    // The client supplies `caller` as TOOL DATA (the relay contract
    // declares it) plus a valid envelope grant. Pre-wiring, the
    // surface stripped `caller` as envelope and the call executed
    // without the argument. Now: refused at forwarding, naming the
    // field with the typed AM-12 violation; the tool never runs.
    let resp = surface_mcp::dispatch(
        &h,
        &tools,
        &call_msg(
            "relay.relay",
            json!({"caller": "payload-value", "note": "x", "grant": grant}),
        ),
    )
    .unwrap();
    let err = resp.get("error").expect("collision must be refused");
    assert_eq!(err["code"], json!(-32602));
    let msg = err["message"].as_str().unwrap();
    assert!(
        msg.contains("AM-12") && msg.contains("$.caller"),
        "typed AM-12 refusal must name the dropped field: {msg}"
    );
    assert!(
        seen.lock().unwrap().is_empty(),
        "a refused forwarding must never reach the tool"
    );
}

#[test]
fn am12_envelope_forwarding_preserves_tool_arguments() {
    let (h, tools, seen, grant) = setup();
    // Ordinary call: envelope fields are consumed by the surface;
    // every tool argument arrives intact at the invocation.
    let resp = surface_mcp::dispatch(
        &h,
        &tools,
        &call_msg(
            "relay.echo",
            json!({"note": "hello", "flag": true, "grant": grant, "caller": "client"}),
        ),
    )
    .unwrap();
    let result = resp.get("result").expect("ordinary call must succeed");
    assert_eq!(result["isError"], json!(false));
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0], json!({"note": "hello", "flag": true}));
}
