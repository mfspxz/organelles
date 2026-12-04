//! Acceptance predicate, OPERATION MITOCHONDRIA PREP 5.1, written as
//! an external consumer: read the advertisement FILE from disk, verify
//! the Ed25519 signature, validate the embedded manifest against the
//! organelle-manifest schema, and enumerate the discovered devices.
//! The consumer uses only the crate's public verify path plus
//! `organelle-manifest` — no internal state, no shared memory with
//! the producer beyond the file itself.

use organelle_host::{CallContext, Host};
use ref_device_discovery::{organelle_with_signer, verify_advertisement, DeviceKind};
use ref_keystore::{KeyRole, Keystore};
use std::sync::Arc;

#[test]
fn consumer_reads_verifies_and_enumerates_advertisement_file() {
    // Producer side: a host with the organelle registered and the
    // advertise capability granted.
    let host = Host::new();
    let ks = Keystore::create("consumer-check-passphrase").unwrap();
    host.register(organelle_with_signer(ks, KeyRole::Personal))
        .unwrap();
    let ctx = CallContext::new("consumer-check", vec!["device.advertise".to_string()]);
    let host: Arc<Host> = host;

    let path = std::env::temp_dir().join(format!(
        "dd-advertisement-consumer-{}.json",
        std::process::id()
    ));
    let out = host
        .call(
            &ctx,
            "dd",
            "advertise",
            serde_json::json!({"path": path.to_string_lossy()}),
        )
        .unwrap()
        .output;
    assert_eq!(out["ok"], serde_json::json!(true));

    // Consumer side: nothing but the file.
    let text = std::fs::read_to_string(&path).unwrap();
    let file_json: serde_json::Value = serde_json::from_str(&text).unwrap();
    let verified = verify_advertisement(&file_json).expect("signature must verify");

    // The embedded manifest validates against the estate schema.
    assert!(
        organelle_manifest::validate_manifest_json(&verified.manifest_json).is_ok(),
        "advertisement manifest must validate against manifest-json-schema"
    );

    // Enumerate: exactly one CPU device, with measured figures.
    let cpus: Vec<_> = verified
        .devices
        .iter()
        .filter(|d| d.kind == DeviceKind::Cpu)
        .collect();
    assert_eq!(cpus.len(), 1, "exactly one CPU device advertised");
    let cpu = cpus[0];
    let cores = cpu.capabilities["cores"].as_u64().unwrap();
    assert_eq!(
        cores,
        std::thread::available_parallelism().unwrap().get() as u64,
        "advertised cores must match the host's real parallelism"
    );
    assert!(cpu.capabilities["ram_bytes"].as_u64().unwrap() > 1 << 30);
    assert_eq!(cpu.capabilities["arch"].as_str().unwrap(), std::env::consts::ARCH);

    // Accelerators: the file's list and the verified view agree, and
    // on this VM both are honestly empty.
    assert_eq!(verified.accelerators.len(), file_json["accelerators"].as_array().unwrap().len());

    // A consumer who tampers with the file is caught by the signature.
    let mut tampered = file_json.clone();
    tampered["host"]["hostname"] = serde_json::json!("someone-else");
    assert!(verify_advertisement(&tampered).is_err());

    std::fs::remove_file(&path).ok();
}
