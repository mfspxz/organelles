//! Reference organelle: device-discovery (codon `dd`).
//!
//! OPERATION MITOCHONDRIA PREP step 5.1 (contracts 1 + 2: compute
//! discovery + capability advertisement).
//!
//! Enumerates the local host's compute devices — the CPU first, as the
//! proven target — and emits a **signed, exportable capability
//! advertisement file**: the organelle manifest (organelle-manifest
//! format, validates against `manifest-json-schema.json`) plus the
//! discovered device list, signed with Ed25519 through the estate's
//! existing keystore machinery (`ref-keystore`'s pure API — this crate
//! implements no cryptography of its own).
//!
//! Honesty rules, enforced in code:
//!   - An accelerator (GPU/ROCm) device is advertised only when it can
//!     actually be enumerated (rocm-smi JSON output). Device-node or
//!     tool *presence* is recorded in the probe log, never promoted to
//!     a device entry on its own.
//!   - Requesting a device kind that discovery did not find returns a
//!     typed refusal (`device_unavailable`), never a silent fallback
//!     to another device.
//!   - The signing key never crosses the organelle boundary: the
//!     signer is constructor-injected as a live `Keystore`
//!     ([`organelle_with_signer`]), mirroring the estate's
//!     constructor-injection pattern. The default [`organelle`] has
//!     no signer and its `advertise` op fails closed.
//!
//! Pure API: [`discover`], [`build_advertisement`],
//! [`sign_advertisement`], [`write_advertisement`],
//! [`verify_advertisement`], [`select_device`].

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use organelle_host::{CallContext, HostRef, Organelle, OrganelleError};
use organelle_manifest::{
    Authority, Contract, MutationClass, OrganelleManifest, ReceiptPolicy, Transport, Valence,
    MANIFEST_SCHEMA_VERSION, RECEIPT_ALGORITHM,
};
use ref_keystore::{KeyRole, Keystore};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Advertisement file format identifier.
pub const ADVERTISEMENT_FORMAT: &str = "cute-city/compute-advertisement";
/// Advertisement file format version.
pub const ADVERTISEMENT_VERSION: u64 = 1;

// ---------------------------------------------------------------------------
// Discovery types
// ---------------------------------------------------------------------------

/// The kind of a discovered compute device. `Gpu` is part of the
/// contract shape now; on hosts without an enumerable accelerator no
/// `Gpu` device is ever produced (see the probe log).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceKind {
    Cpu,
    Gpu,
}

impl DeviceKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            DeviceKind::Cpu => "cpu",
            DeviceKind::Gpu => "gpu",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "cpu" => Some(DeviceKind::Cpu),
            "gpu" => Some(DeviceKind::Gpu),
            _ => None,
        }
    }
}

/// One discovered compute device and its measured capabilities.
/// Capability values are measured facts about the host (core count,
/// RAM bytes, SIMD flags, VRAM bytes), never estimates.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComputeDevice {
    /// Stable per-host id, e.g. `cpu-0`, `gpu-0`.
    pub id: String,
    pub kind: DeviceKind,
    /// Human-readable model name as reported by the host.
    pub name: String,
    /// Measured capability facts, keyed by name.
    pub capabilities: Map<String, Value>,
}

/// One accelerator probe: what was checked, where, and what was found.
/// The probe log ships in the advertisement so a consumer can see
/// *how* an empty accelerator list was arrived at.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeResult {
    pub probe: String,
    pub target: String,
    pub found: bool,
}

/// The result of one discovery pass over the local host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiscoveryReport {
    pub hostname: String,
    pub os: String,
    pub arch: String,
    /// Unix seconds at the start of the discovery pass.
    pub probed_unix: u64,
    /// All discovered devices (CPU devices plus enumerated accelerators).
    pub devices: Vec<ComputeDevice>,
    /// The accelerator subset of `devices` (empty when none enumerated).
    pub accelerators: Vec<ComputeDevice>,
    /// Every accelerator probe performed, found or not.
    pub accelerator_probes: Vec<ProbeResult>,
}

// ---------------------------------------------------------------------------
// Discovery (pure, local host)
// ---------------------------------------------------------------------------

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

/// Parse `/proc/cpuinfo` once: (model name, SIMD flags of interest).
fn cpuinfo() -> (Option<String>, Vec<String>) {
    let Ok(text) = std::fs::read_to_string("/proc/cpuinfo") else {
        return (None, Vec::new());
    };
    let mut model = None;
    let mut flags_line = None;
    for line in text.lines() {
        if model.is_none() && line.starts_with("model name") {
            model = line.split(':').nth(1).map(|s| s.trim().to_string());
        }
        if flags_line.is_none() && (line.starts_with("flags") || line.starts_with("Features")) {
            flags_line = line.split(':').nth(1).map(|s| s.to_string());
        }
        if model.is_some() && flags_line.is_some() {
            break;
        }
    }
    let wanted = ["sse4_2", "avx", "avx2", "avx512f", "fma", "neon"];
    let flags = match &flags_line {
        Some(f) => wanted
            .iter()
            .filter(|w| f.split_whitespace().any(|t| t == **w))
            .map(|w| w.to_string())
            .collect(),
        None => Vec::new(),
    };
    (model, flags)
}

/// Total RAM in bytes from `/proc/meminfo` (`MemTotal`), if readable.
fn ram_bytes() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest.trim().trim_end_matches("kB").trim().parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

fn cpu_device() -> ComputeDevice {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get() as u64)
        .unwrap_or(1);
    let (model, simd) = cpuinfo();
    let mut caps = Map::new();
    caps.insert("cores".into(), Value::from(cores));
    caps.insert(
        "arch".into(),
        Value::from(std::env::consts::ARCH.to_string()),
    );
    if let Some(ram) = ram_bytes() {
        caps.insert("ram_bytes".into(), Value::from(ram));
    }
    if !simd.is_empty() {
        caps.insert(
            "simd".into(),
            Value::Array(simd.iter().map(|s| Value::from(s.clone())).collect()),
        );
    }
    ComputeDevice {
        id: "cpu-0".to_string(),
        kind: DeviceKind::Cpu,
        name: model.unwrap_or_else(|| format!("{} CPU", std::env::consts::ARCH)),
        capabilities: caps,
    }
}

fn on_path(tool: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(tool))
        .find(|p| p.is_file())
}

/// Enumerate AMD GPUs via `rocm-smi` JSON output. Returns devices only
/// when the tool exists *and* its output parses into cards — anything
/// less is recorded in the probe log, not promoted to a device.
fn enumerate_rocm(smi: &std::path::Path) -> Vec<ComputeDevice> {
    let Ok(out) = std::process::Command::new(smi)
        .args(["--showproductname", "--showmeminfo", "vram", "--json"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let Ok(v) = serde_json::from_slice::<Value>(&out.stdout) else {
        return Vec::new();
    };
    let Some(cards) = v.as_object() else {
        return Vec::new();
    };
    let mut devs = Vec::new();
    let mut keys: Vec<&String> = cards.keys().collect();
    keys.sort();
    for k in keys {
        let card = &cards[k];
        let name = card["Card Series"]
            .as_str()
            .or_else(|| card["Card Model"].as_str())
            .unwrap_or("AMD GPU")
            .to_string();
        let mut caps = Map::new();
        caps.insert("vendor".into(), Value::from("amd"));
        caps.insert("runtime".into(), Value::from("rocm"));
        if let Some(vram) = card["VRAM Total Memory (B)"]
            .as_str()
            .and_then(|s| s.parse::<u64>().ok())
        {
            caps.insert("vram_bytes".into(), Value::from(vram));
        }
        devs.push(ComputeDevice {
            id: format!("gpu-{}", devs.len()),
            kind: DeviceKind::Gpu,
            name,
            capabilities: caps,
        });
    }
    devs
}

/// Probe for accelerators. On a host with no enumerable GPU this
/// returns an empty device list and a complete probe log saying so.
fn probe_accelerators() -> (Vec<ComputeDevice>, Vec<ProbeResult>) {
    let mut probes = Vec::new();
    let mut record = |probe: &str, target: String, found: bool| {
        probes.push(ProbeResult {
            probe: probe.to_string(),
            target,
            found,
        });
    };

    let kfd = std::path::Path::new("/dev/kfd").exists();
    record("device_node", "/dev/kfd".into(), kfd);

    let mut render = false;
    if let Ok(rd) = std::fs::read_dir("/dev/dri") {
        render = rd
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with("renderD"));
    }
    record("device_node", "/dev/dri/renderD*".into(), render);

    let rocm_smi = on_path("rocm-smi");
    record(
        "tool_on_path",
        "rocm-smi".into(),
        rocm_smi.is_some(),
    );
    record(
        "tool_on_path",
        "hipconfig".into(),
        on_path("hipconfig").is_some(),
    );
    record(
        "tool_on_path",
        "nvidia-smi".into(),
        on_path("nvidia-smi").is_some(),
    );

    // A device entry requires actual enumeration, not presence.
    let devices = match &rocm_smi {
        Some(smi) => enumerate_rocm(smi),
        None => Vec::new(),
    };
    (devices, probes)
}

/// Discover the local host's compute devices.
pub fn discover() -> DiscoveryReport {
    let (accelerators, accelerator_probes) = probe_accelerators();
    let mut devices = vec![cpu_device()];
    devices.extend(accelerators.iter().cloned());
    DiscoveryReport {
        hostname: hostname(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        probed_unix: unix_now(),
        devices,
        accelerators,
        accelerator_probes,
    }
}

/// Select a device of `kind` from a discovery report. Typed refusal —
/// `device_unavailable` — when discovery found none; never a fallback
/// to a different kind.
pub fn select_device(
    report: &DiscoveryReport,
    kind: DeviceKind,
) -> Result<ComputeDevice, OrganelleError> {
    report
        .devices
        .iter()
        .find(|d| d.kind == kind)
        .cloned()
        .ok_or_else(|| {
            OrganelleError::new(
                "device_unavailable",
                format!(
                    "no {} device discovered on host {} ({} probe(s) recorded; \
                     refusing to substitute another device kind)",
                    kind.as_str(),
                    report.hostname,
                    report.accelerator_probes.len()
                ),
            )
        })
}

// ---------------------------------------------------------------------------
// Canonical JSON (same construction as the capability registry's
// canonical form: sorted keys, serde scalar rendering). Serialization
// only — no cryptography lives here.
// ---------------------------------------------------------------------------

/// Canonical JSON rendering of `v`: object keys sorted recursively.
pub fn canonical_json(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap(),
                        canonical_json(&m[*k])
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(a) => {
            let parts: Vec<String> = a.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        other => serde_json::to_string(other).unwrap(),
    }
}

// ---------------------------------------------------------------------------
// Signed capability advertisement (a file — exportable by construction)
// ---------------------------------------------------------------------------

/// Build the unsigned advertisement body for a discovery report: the
/// organelle manifest in organelle-manifest format (the exportable
/// form of the local advertisement contract) plus the device list.
pub fn build_advertisement(report: &DiscoveryReport) -> Value {
    let body = serde_json::json!({
        "format": ADVERTISEMENT_FORMAT,
        "version": ADVERTISEMENT_VERSION,
        "issued_unix": unix_now(),
        "host": {
            "hostname": report.hostname,
            "os": report.os,
            "arch": report.arch,
            "probed_unix": report.probed_unix,
        },
        "manifest": serde_json::to_value(manifest()).unwrap(),
        "devices": serde_json::to_value(&report.devices).unwrap(),
        "accelerators": serde_json::to_value(&report.accelerators).unwrap(),
        "accelerator_probes": serde_json::to_value(&report.accelerator_probes).unwrap(),
    });
    body
}

/// Sign an advertisement body with a keystore role key (Ed25519, via
/// `ref-keystore`). The signature covers the canonical JSON of the
/// body; the returned value is the body plus a `signature` object
/// carrying everything a consumer needs to verify standalone.
pub fn sign_advertisement(
    body: &Value,
    keystore: &Keystore,
    role: KeyRole,
) -> Result<Value, OrganelleError> {
    let signing_input = canonical_json(body);
    let sig: Signature = keystore
        .sign(role, signing_input.as_bytes())
        .map_err(|e| OrganelleError::failed(format!("keystore sign failed: {e}")))?;
    let pubkey = keystore
        .pubkey(role)
        .map_err(|e| OrganelleError::failed(format!("keystore pubkey failed: {e}")))?;
    let mut out = body.clone();
    out.as_object_mut()
        .ok_or_else(|| OrganelleError::failed("advertisement body is not an object"))?
        .insert(
            "signature".into(),
            serde_json::json!({
                "algorithm": "ed25519",
                "role": role.as_str(),
                "pubkey_hex": hex::encode(pubkey.to_bytes()),
                "signed": "canonical_json(advertisement without \"signature\")",
                "signature_hex": hex::encode(sig.to_bytes()),
            }),
        );
    Ok(out)
}

/// Discover, build, sign, and write the advertisement file. Returns
/// the signed advertisement value that was written.
pub fn write_advertisement(
    path: &std::path::Path,
    keystore: &Keystore,
    role: KeyRole,
) -> Result<Value, OrganelleError> {
    let report = discover();
    let signed = sign_advertisement(&build_advertisement(&report), keystore, role)?;
    let text = serde_json::to_string_pretty(&signed)
        .map_err(|e| OrganelleError::failed(format!("serialize advertisement: {e}")))?;
    std::fs::write(path, text)
        .map_err(|e| OrganelleError::failed(format!("write advertisement: {e}")))?;
    Ok(signed)
}

/// Verify a signed advertisement as an independent consumer would:
/// extract the signature, recompute the canonical signing input from
/// the body, and check the Ed25519 signature against the embedded
/// public key. Returns the parsed advertisement on success.
pub fn verify_advertisement(v: &Value) -> Result<SignedAdvertisement, String> {
    let obj = v.as_object().ok_or("advertisement is not a JSON object")?;
    if obj.get("format").and_then(|f| f.as_str()) != Some(ADVERTISEMENT_FORMAT) {
        return Err(format!("unexpected format: {:?}", obj.get("format")));
    }
    let sig = obj
        .get("signature")
        .ok_or("advertisement carries no signature")?;
    if sig.get("algorithm").and_then(|a| a.as_str()) != Some("ed25519") {
        return Err("signature algorithm is not ed25519".into());
    }
    let pubkey_hex = sig
        .get("pubkey_hex")
        .and_then(|p| p.as_str())
        .ok_or("signature has no pubkey_hex")?;
    let pk_bytes: [u8; 32] = hex::decode(pubkey_hex)
        .map_err(|e| format!("pubkey_hex decode: {e}"))?
        .try_into()
        .map_err(|_| "pubkey is not 32 bytes".to_string())?;
    let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|e| format!("pubkey: {e}"))?;
    let sig_hex = sig
        .get("signature_hex")
        .and_then(|s| s.as_str())
        .ok_or("signature has no signature_hex")?;
    let sig_bytes: [u8; 64] = hex::decode(sig_hex)
        .map_err(|e| format!("signature_hex decode: {e}"))?
        .try_into()
        .map_err(|_| "signature is not 64 bytes".to_string())?;
    let signature = Signature::from_bytes(&sig_bytes);

    let mut body = obj.clone();
    body.remove("signature");
    let signing_input = canonical_json(&Value::Object(body));
    vk.verify(signing_input.as_bytes(), &signature)
        .map_err(|e| format!("signature verification failed: {e}"))?;

    let manifest_v = v
        .get("manifest")
        .ok_or("advertisement has no manifest")?
        .clone();
    let devices: Vec<ComputeDevice> = serde_json::from_value(
        v.get("devices")
            .ok_or("advertisement has no devices")?
            .clone(),
    )
    .map_err(|e| format!("devices parse: {e}"))?;
    let accelerators: Vec<ComputeDevice> = serde_json::from_value(
        v.get("accelerators")
            .ok_or("advertisement has no accelerators")?
            .clone(),
    )
    .map_err(|e| format!("accelerators parse: {e}"))?;
    Ok(SignedAdvertisement {
        manifest_json: manifest_v,
        devices,
        accelerators,
        signer_pubkey_hex: pubkey_hex.to_string(),
        signer_role: sig
            .get("role")
            .and_then(|r| r.as_str())
            .unwrap_or("")
            .to_string(),
    })
}

/// A signature-verified advertisement, as a consumer sees it.
#[derive(Debug, Clone)]
pub struct SignedAdvertisement {
    /// The embedded organelle manifest (organelle-manifest format).
    pub manifest_json: Value,
    pub devices: Vec<ComputeDevice>,
    pub accelerators: Vec<ComputeDevice>,
    pub signer_pubkey_hex: String,
    pub signer_role: String,
}

// ---------------------------------------------------------------------------
// Organelle trait surface (glue)
// ---------------------------------------------------------------------------

fn manifest() -> OrganelleManifest {
    OrganelleManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        name: "device-discovery".to_string(),
        codon: "dd".to_string(),
        version: "1.0.0".to_string(),
        description: "compute-device discovery: enumerate local CPU/accelerator devices and emit a signed, exportable capability advertisement file (OPERATION MITOCHONDRIA PREP 5.1)".to_string(),
        contracts: vec![
            Contract {
                op: "discover".to_string(),
                description: "enumerate local compute devices (CPU always; accelerators only when enumerable) with measured capabilities and the accelerator probe log".to_string(),
                input_schema: serde_json::json!({"type": "object"}),
                mutation_class: None,
                required_capability: None,
            },
            Contract {
                op: "request_device".to_string(),
                description: "select a discovered device by kind (cpu|gpu); a kind discovery did not find returns a typed device_unavailable refusal, never a fallback".to_string(),
                input_schema: serde_json::json!({
                    "type": "object", "required": ["kind"],
                    "properties": {"kind": {"type": "string", "enum": ["cpu", "gpu"]}}
                }),
                mutation_class: None,
                required_capability: None,
            },
            Contract {
                op: "advertise".to_string(),
                description: "write the signed capability advertisement (manifest + devices, Ed25519 via ref-keystore) to a caller-supplied file path; fails closed when no signer is configured".to_string(),
                input_schema: serde_json::json!({
                    "type": "object", "required": ["path"],
                    "properties": {"path": {"type": "string"}}
                }),
                mutation_class: Some(MutationClass::Write),
                required_capability: Some("device.advertise".to_string()),
            },
        ],
        authority: Authority {
            mutation_class: MutationClass::ReadOnly,
            declared_valence: Valence::Candidate,
            required_capability: None,
            granted_capabilities: vec![],
        },
        transports: Transport::all().to_vec(),
        receipt_policy: ReceiptPolicy {
            content_addressed: true,
            algorithm: RECEIPT_ALGORITHM.to_string(),
            chain: true,
        },
    }
}

pub struct DeviceDiscovery {
    manifest: OrganelleManifest,
    /// Constructor-injected signer (live keystore + role). The
    /// passphrase that unlocks the keystore never enters this crate's
    /// surface; signing happens inside ref-keystore.
    signer: Option<(Keystore, KeyRole)>,
}

/// Fresh device-discovery instance with no signer configured:
/// `discover` and `request_device` work; `advertise` fails closed.
pub fn organelle() -> Arc<dyn Organelle> {
    Arc::new(DeviceDiscovery {
        manifest: manifest(),
        signer: None,
    })
}

/// Device-discovery instance with a constructor-injected signing
/// keystore (the estate's fail-closed injection pattern: capability
/// arrives by construction, never by op input).
pub fn organelle_with_signer(keystore: Keystore, role: KeyRole) -> Arc<dyn Organelle> {
    Arc::new(DeviceDiscovery {
        manifest: manifest(),
        signer: Some((keystore, role)),
    })
}

impl Organelle for DeviceDiscovery {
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
        match op {
            "discover" => {
                let report = discover();
                serde_json::to_value(&report).map_err(|e| {
                    OrganelleError::failed(format!("serialize discovery report: {e}"))
                })
            }
            "request_device" => {
                let kind_s = input["kind"].as_str().unwrap_or("");
                let kind = DeviceKind::parse(kind_s).ok_or_else(|| {
                    OrganelleError::new(
                        "invalid_input",
                        format!("kind must be \"cpu\" or \"gpu\", got {kind_s:?}"),
                    )
                })?;
                let report = discover();
                let device = select_device(&report, kind)?;
                serde_json::to_value(&device).map_err(|e| {
                    OrganelleError::failed(format!("serialize device: {e}"))
                })
            }
            "advertise" => {
                let (keystore, role) = self.signer.as_ref().ok_or_else(|| {
                    OrganelleError::denied(
                        "no signing keystore configured (construct via organelle_with_signer)",
                    )
                })?;
                let path = input["path"].as_str().filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        OrganelleError::new("invalid_input", "advertise requires a non-empty \"path\"")
                    })?;
                let signed = write_advertisement(std::path::Path::new(path), keystore, *role)?;
                Ok(serde_json::json!({
                    "ok": true,
                    "path": path,
                    "signer_pubkey_hex": signed["signature"]["pubkey_hex"],
                    "devices": signed["devices"],
                    "accelerators": signed["accelerators"],
                }))
            }
            _ => Err(OrganelleError::not_found(format!("unknown op {op}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use organelle_host::Host;

    #[test]
    fn manifest_validates() {
        let m = serde_json::to_value(manifest()).unwrap();
        assert!(organelle_manifest::validate_manifest_json(&m).is_ok());
    }

    #[test]
    fn discover_finds_one_cpu_with_measured_figures() {
        let report = discover();
        let cpus: Vec<&ComputeDevice> = report
            .devices
            .iter()
            .filter(|d| d.kind == DeviceKind::Cpu)
            .collect();
        assert_eq!(cpus.len(), 1, "exactly one CPU device: {report:?}");
        let cpu = cpus[0];
        let expected_cores = std::thread::available_parallelism().unwrap().get() as u64;
        assert_eq!(cpu.capabilities["cores"], Value::from(expected_cores));
        assert_eq!(cpu.capabilities["arch"], Value::from(report.arch.clone()));
        // RAM figure must agree with an independent re-read of /proc/meminfo.
        let ram = cpu.capabilities["ram_bytes"].as_u64().unwrap();
        assert_eq!(Some(ram), ram_bytes());
        assert!(ram > 1 << 30, "implausible RAM figure: {ram}");
    }

    #[test]
    fn accelerator_list_matches_probes() {
        // Every advertised accelerator must trace to enumeration, and
        // the probe log must show the checks were actually performed.
        let report = discover();
        assert!(
            report.accelerator_probes.len() >= 5,
            "probe log incomplete: {:?}",
            report.accelerator_probes
        );
        assert_eq!(
            report.accelerators.len(),
            report
                .devices
                .iter()
                .filter(|d| d.kind == DeviceKind::Gpu)
                .count()
        );
        for acc in &report.accelerators {
            assert!(acc.capabilities.contains_key("vram_bytes"));
        }
    }

    #[test]
    fn select_cpu_ok_and_gpu_refusal_is_typed() {
        let report = discover();
        let cpu = select_device(&report, DeviceKind::Cpu).unwrap();
        assert_eq!(cpu.id, "cpu-0");
        if report.accelerators.is_empty() {
            let err = select_device(&report, DeviceKind::Gpu).unwrap_err();
            assert_eq!(err.code, "device_unavailable");
        }
    }

    #[test]
    fn gpu_selection_works_when_a_gpu_is_in_the_report() {
        // Contract-shape test: selection logic over a synthetic report
        // (no live GPU exists on this host; nothing here claims one).
        let mut caps = Map::new();
        caps.insert("vendor".into(), Value::from("amd"));
        caps.insert("runtime".into(), Value::from("rocm"));
        caps.insert("vram_bytes".into(), Value::from(16u64 << 30));
        let gpu = ComputeDevice {
            id: "gpu-0".into(),
            kind: DeviceKind::Gpu,
            name: "Synthetic Fixture GPU".into(),
            capabilities: caps,
        };
        let report = DiscoveryReport {
            hostname: "fixture".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            probed_unix: 0,
            devices: vec![gpu.clone()],
            accelerators: vec![gpu.clone()],
            accelerator_probes: vec![],
        };
        let got = select_device(&report, DeviceKind::Gpu).unwrap();
        assert_eq!(got.capabilities["vram_bytes"], Value::from(16u64 << 30));
    }

    fn host_with(caps: &[&str], signer: bool) -> (Arc<Host>, CallContext) {
        let h = Host::new();
        if signer {
            let ks = Keystore::create("test-passphrase").unwrap();
            h.register(organelle_with_signer(ks, KeyRole::Personal))
                .unwrap();
        } else {
            h.register(organelle()).unwrap();
        }
        let ctx = CallContext::new(
            "test",
            caps.iter().map(|s| s.to_string()).collect(),
        );
        (h, ctx)
    }

    #[test]
    fn host_discover_and_request_device() {
        let (h, ctx) = host_with(&[], false);
        let out = h
            .call(&ctx, "dd", "discover", serde_json::json!({}))
            .unwrap()
            .output;
        assert_eq!(out["devices"].as_array().unwrap().len(), 1);
        let cpu = h
            .call(&ctx, "dd", "request_device", serde_json::json!({"kind": "cpu"}))
            .unwrap()
            .output;
        assert_eq!(cpu["id"], "cpu-0");
        // GPU request against this host: typed refusal, no fallback.
        let report = discover();
        if report.accelerators.is_empty() {
            let r = h.call(
                &ctx,
                "dd",
                "request_device",
                serde_json::json!({"kind": "gpu"}),
            );
            match r {
                Ok(rec) => panic!("gpu request must not succeed: {rec:?}"),
                Err(e) => assert!(
                    format!("{e:?}").contains("device_unavailable") || e.verdict == organelle_host::CallVerdict::Failed,
                    "unexpected error shape: {e:?}"
                ),
            }
        }
    }

    #[test]
    fn advertise_without_capability_denied() {
        let (h, ctx) = host_with(&[], true);
        let e = h
            .call(
                &ctx,
                "dd",
                "advertise",
                serde_json::json!({"path": "/tmp/dd-should-not-exist.json"}),
            )
            .unwrap_err();
        assert_eq!(e.verdict, organelle_host::CallVerdict::Denied);
        assert!(!std::path::Path::new("/tmp/dd-should-not-exist.json").exists());
    }

    #[test]
    fn advertise_without_signer_fails_closed() {
        let (h, ctx) = host_with(&["device.advertise"], false);
        let r = h.call(
            &ctx,
            "dd",
            "advertise",
            serde_json::json!({"path": "/tmp/dd-no-signer.json"}),
        );
        assert!(r.is_err(), "unconfigured signer must fail: {r:?}");
        assert!(!std::path::Path::new("/tmp/dd-no-signer.json").exists());
    }

    #[test]
    fn sign_and_verify_roundtrip_and_tamper_detection() {
        let ks = Keystore::create("test-passphrase").unwrap();
        let report = discover();
        let signed = sign_advertisement(&build_advertisement(&report), &ks, KeyRole::Master)
            .unwrap();
        let verified = verify_advertisement(&signed).unwrap();
        assert_eq!(verified.devices.len(), 1);
        assert_eq!(verified.signer_role, "master");
        // Tamper: change the advertised core count — signature must fail.
        let mut tampered = signed.clone();
        tampered["devices"][0]["capabilities"]["cores"] = Value::from(9999u64);
        assert!(verify_advertisement(&tampered).is_err());
    }
}
