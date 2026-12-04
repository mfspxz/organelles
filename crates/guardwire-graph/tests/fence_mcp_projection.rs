//! Byproduct sanity check (DOOMSDAY order 2026-12-02): the fence
//! lookup is an ordinary function on `ReceiptSink`; this test only
//! proves that ordinary host-op registration lets surface-mcp's
//! data-driven generator project it — `tools/list` shows the ops
//! with no hand-written tool entry, and MCP-surface calls agree
//! with the direct in-process function on hit and miss.
//!
//! The direct-path proof (no MCP, no grant) lives in `fence.rs`'s
//! own unit tests.

use guardwire_graph::fence;
use guardwire_graph::ReceiptSink;
use organelle_host::Host;
use ref_guards::packet::{AuthorityClass, ControlPacket, Effect, PacketKey};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_ledger(name: &str) -> std::path::PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "guardwire-fence-mcp-{}-{name}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("ledger.jsonl")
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

fn digest(i: usize) -> String {
    format!("{i:064x}")
}

fn tools_call(host: &Host, tools: &[surface_mcp::McpTool], id: u64, name: &str, args: Value) -> Value {
    let msg = json!({
        "jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": {"name": name, "arguments": args},
    });
    let resp = surface_mcp::dispatch(host, tools, &msg).expect("response");
    let result = &resp["result"];
    assert_eq!(result["isError"], json!(false), "call {name}: {resp}");
    let text = result["content"][0]["text"].as_str().unwrap();
    serde_json::from_str(text).unwrap()
}

#[test]
fn fence_ops_project_through_generate_tools_and_agree_with_direct_calls() {
    // A chain with four publication intents.
    let path = temp_ledger("projection");
    let sink = ReceiptSink::new(path.clone());
    let packet = minted_packet();
    for i in 0..4 {
        sink.record_publication_intent(
            &format!("run-{i}"),
            "worker",
            "merge",
            &packet,
            None,
            None,
            "test",
            Some(&digest(i)),
            None,
        )
        .unwrap();
    }

    // Ordinary registration on a host; the generator does the rest.
    let host = Host::new();
    host.register(fence::organelle(path.clone())).unwrap();
    let tools = surface_mcp::generate_tools(&host);
    let seen_tool = tools
        .iter()
        .find(|t| t.name == "publication-fence.seen")
        .expect("generate_tools projects publication-fence.seen");
    assert_eq!(seen_tool.codon, "pf");
    assert_eq!(seen_tool.op, "seen");
    assert!(tools
        .iter()
        .any(|t| t.name == "publication-fence.seen_many"));

    // tools/list over the wire shape carries both, generated.
    let list = surface_mcp::dispatch(
        &host,
        &tools,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
    )
    .unwrap();
    let listed = list["result"]["tools"].as_array().unwrap();
    assert!(listed.iter().any(|t| t["name"] == "publication-fence.seen"));
    assert!(listed
        .iter()
        .any(|t| t["name"] == "publication-fence.seen_many"));

    // MCP-surface calls (grant-bound, as every host call is) agree
    // with the direct in-process function, on hit and on miss.
    let grant = host.issue_grant("agent", vec![], 300);
    for (i, d) in [digest(2), digest(999)].iter().enumerate() {
        let out = tools_call(
            &host,
            &tools,
            10 + i as u64,
            "publication-fence.seen",
            json!({"grant": grant, "caller": "agent", "digest": d}),
        );
        assert_eq!(out["seen"], json!(sink.seen(d).unwrap()), "digest {d}");
        assert_eq!(out["digest"], json!(d));
    }
    let out = tools_call(
        &host,
        &tools,
        20,
        "publication-fence.seen_many",
        json!({"grant": grant, "caller": "agent",
               "digests": [digest(0), digest(3), digest(555)]}),
    );
    let mcp_seen: Vec<String> = serde_json::from_value(out["seen"].clone()).unwrap();
    let direct = sink
        .seen_many(&[&digest(0), &digest(3), &digest(555)])
        .unwrap();
    assert_eq!(mcp_seen, direct.into_iter().collect::<Vec<_>>());

    // And without a grant the surface refuses, as it does for every
    // op — no unauthenticated fence lookup.
    let resp = surface_mcp::dispatch(
        &host,
        &tools,
        &json!({"jsonrpc": "2.0", "id": 30, "method": "tools/call",
                "params": {"name": "publication-fence.seen",
                           "arguments": {"caller": "agent", "digest": digest(0)}}}),
    )
    .unwrap();
    assert_eq!(resp["result"]["isError"], json!(true));
}
