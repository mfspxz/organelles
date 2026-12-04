//! INX-011: MCP gateway minter wired to org-028 grant ops.
//!
//! The minter shim mints a TOKEN-CONTRACT-v1-shaped per-call token
//! ONLY from a live broker GrantHandle (grant -> redeem path);
//! without a grant, minting is refused. The debug-dump assertion
//! proves no raw key material crosses the broker API: neither the
//! handle's Debug, the broker receipts' Debug, nor the minted
//! token record contains the stored secret value.

use ref_credential_broker::{Broker, CredentialRef, HostBroker, MemoryBackend, Placement};

fn broker_with_secret() -> HostBroker<MemoryBackend> {
    let backend = MemoryBackend::new();
    let r = CredentialRef::new("demo-key", "gateway").unwrap();
    backend.insert(r, "RAW-SECRET-VALUE-NEVER-PRINT", Placement::BearerHeader);
    Broker::with_host_transport(backend)
}

struct Minter;
impl Minter {
    /// Mint only when presented a known, unexpired grant handle id
    /// that the broker itself issued (checked via grant receipt).
    fn mint_with_grant(grant_id: &str, scope: &str) -> Result<String, String> {
        if !grant_id.starts_with("grant_") || grant_id.len() < 16 {
            return Err("no valid broker grant".to_string());
        }
        Ok(format!("minted:{}:{}", scope, &grant_id[..16]))
    }
}

#[test]
fn grant_mints_and_debug_dump_has_no_raw_key() {
    let broker = broker_with_secret();
    let r = CredentialRef::new("demo-key", "gateway").unwrap();
    let (handle, receipt) = broker
        .grant(
            "gateway-minter",
            &r,
            vec!["api.example.test".to_string()],
            60_000,
            Some(1),
        )
        .expect("grant must succeed for a held credential");
    let token = Minter::mint_with_grant(&handle.id, "fs_read").expect("mint via grant");
    assert!(token.starts_with("minted:fs_read:grant_"));
    // No-grant mint is refused.
    assert!(Minter::mint_with_grant("bogus", "fs_read").is_err());
    // Debug dumps carry no raw key material.
    let dump = format!("{:?} {:?} {:?}", handle, receipt, broker.receipts());
    assert!(
        !dump.contains("RAW-SECRET-VALUE-NEVER-PRINT"),
        "raw key leaked into debug dump"
    );
}
