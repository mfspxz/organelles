//! guardwire-graph — the composition crate of the composed organism
//! (WIRING-DESIGN §2, wave 2 task 2.2).
//!
//! The dependency shape the design mandates: this crate depends on the
//! ref-guards kernel, the graphapp substrate and the host boundary, and is
//! depended on by *nothing*. Everything that must never appear in run data
//! — secret material, the host clock, grants, resource policy — lives here
//! at the host layer. The run side supplies [`ScenarioWork`] and nothing
//! else.
//!
//! Two operations, in order:
//!
//! 1. **Admission** ([`admit_run_request`]): the only input type is
//!    host-boundary's `ScenarioWork`. A raw run-request JSON carrying
//!    authority-shaped fields (`host_secret`, `by`, `now`, promotion
//!    fields, …) is a *schema error* before any assembly — the type's
//!    `deny_unknown_fields` discipline — and the admitted operation is
//!    sealed as a kernel `records` record under the §56 allowlist
//!    discipline (required fields present, nothing outside the allowlist),
//!    the same pattern as the wire's `admit_records`.
//! 2. **Assembly** ([`Host::assemble`]): given a [`HostConfig`], a
//!    registered principal and admitted work, produce everything the
//!    kernel's `pipeline::execute` needs — `RootMint`, `PacketKey`, a
//!    grant-capped `MintGrant`, the `Op`, a `ResourceGuard` resolved from
//!    the config's `ResourcePolicyRef`, a `ProgressGuard`, the
//!    operator-attested instruction, and the host-sampled `now`. There is
//!    no path from `ScenarioWork` to any of those values that does not go
//!    through `Host` — the work describes, the host authorizes.
//!
//! Assembly also discharges the check task 2.1 left to this crate: the
//! config's promotion capability ([`CapabilityRef`]) is verified against
//! the principal registry on every assembly. The ref names a principal —
//! bare (`"operator"`) or in the estate's grant-ref style
//! (`"grant:operator"`). That principal must be registered, active, and
//! hold a promotion capability (`promote`/`promotion`) inside its
//! registered ceiling, or assembly fails closed.

pub mod confine;
pub mod fence;
pub mod hooks;
pub mod receipts;
pub mod toolerr;
pub mod worklease;

pub use receipts::{
    IntentReport, PublicationReconciliation, PublicationState, ReceiptError, ReceiptRef,
    ReceiptSink,
};

use graphapp::journal::JournalAnchor;
use host_boundary::{
    CapabilityRef, HostConfig, HostError, OpKind, PrincipalId, PrincipalSpec, PrincipalStatus,
    ResourcePolicyRef, ScenarioWork,
};
use ref_guards::{
    packet::{self, AuthorityClass, ControlPacket, Effect, MintGrant, PacketError, PacketKey},
    progress::ProgressGuard,
    records,
    replay,
    resource::{Budgets, Op, ResourceGuard},
    taint::{RootMint, Tainted},
};
use serde_json::{Map, Value};
use std::collections::HashMap;

pub mod merge;

pub mod injection;

// ---------------------------------------------------------------------------
// Admission (§56 allowlist discipline over the operation descriptor)
// ---------------------------------------------------------------------------

/// Record kind tag for an admitted operation.
pub const OP_RECORD_KIND: &str = "operation";
/// Fields an operation record must carry (present and non-empty).
pub const OP_RECORD_REQUIRED: &[&str] = &["kind", "op_kind", "path", "content_sha256"];
/// The allowlist: anything outside it is rejected, since unknown fields can
/// smuggle semantics into a governing record (the §56 rationale). The chain
/// fields are allowlisted because admission seals the record.
pub const OP_RECORD_ALLOWED: &[&str] = &[
    "kind",
    "op_kind",
    "path",
    "content_sha256",
    "brief_sha256",
    "claim_sha256",
    "prev_hash",
    "hash",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionError {
    /// The raw run request is not a `ScenarioWork` — including any
    /// authority-shaped field, which the schema rejects outright.
    Schema(String),
    /// The operation record failed §56 admission.
    Record(String),
    /// `content_sha256` is not a 64-character hex digest.
    BadContentDigest,
}

impl std::fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AdmissionError::Schema(e) => write!(f, "run request schema error: {e}"),
            AdmissionError::Record(e) => write!(f, "operation record refused: {e}"),
            AdmissionError::BadContentDigest => {
                write!(f, "content_sha256 must be 64 hex characters")
            }
        }
    }
}

impl std::error::Error for AdmissionError {}

/// Work that survived admission, plus its sealed admission record. Carries
/// no secret, authority, or clock value — by construction it cannot: its
/// only source is the run side's `ScenarioWork`.
#[derive(Debug, Clone)]
pub struct AdmittedWork {
    pub work: ScenarioWork,
    pub record: Map<String, Value>,
}

fn op_kind_name(kind: OpKind) -> &'static str {
    match kind {
        OpKind::Read => "Read",
        OpKind::ReceiptWrite => "ReceiptWrite",
        OpKind::Call => "Call",
    }
}

/// Admit a raw run request. The ONLY input type is `ScenarioWork`: the
/// request is first deserialized through that schema (authority-shaped
/// fields are errors, not ignored values), then the operation descriptor
/// is admitted as a sealed kernel record under the §56 allowlist.
pub fn admit_run_request(raw: &Value) -> Result<AdmittedWork, AdmissionError> {
    let work: ScenarioWork =
        serde_json::from_value(raw.clone()).map_err(|e| AdmissionError::Schema(e.to_string()))?;
    let digest = &work.operation.content_sha256;
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AdmissionError::BadContentDigest);
    }
    let mut record = Map::new();
    record.insert("kind".into(), Value::String(OP_RECORD_KIND.into()));
    record.insert(
        "op_kind".into(),
        Value::String(op_kind_name(work.operation.kind).into()),
    );
    record.insert("path".into(), Value::String(work.operation.path.clone()));
    record.insert("content_sha256".into(), Value::String(digest.clone()));
    // Run-side text enters the record as digests only — the record admits
    // evidence about the work, never the work's own assertions of authority.
    record.insert(
        "brief_sha256".into(),
        Value::String(replay::canonical_hash(&Value::String(
            work.brief_markdown.clone(),
        ))),
    );
    record.insert(
        "claim_sha256".into(),
        Value::String(replay::canonical_hash(&Value::String(work.claim_text.clone()))),
    );
    records::validate_record(OP_RECORD_KIND, &record, OP_RECORD_REQUIRED, OP_RECORD_ALLOWED)
        .map_err(AdmissionError::Record)?;
    let record = records::seal(record, None);
    Ok(AdmittedWork { work, record })
}

// ---------------------------------------------------------------------------
// Host-side resource policy (the table a ResourcePolicyRef names)
// ---------------------------------------------------------------------------

/// One host-side resource policy: the allow/protect path sets and budgets a
/// `ResourceGuard` is built from. Host data — a run can name nothing here;
/// it cannot even name the ref (that lives in `HostConfig`).
#[derive(Debug, Clone)]
pub struct ResourcePolicy {
    pub allow: Vec<String>,
    pub protect: Vec<String>,
    pub budgets: Budgets,
}

// ---------------------------------------------------------------------------
// Assembly
// ---------------------------------------------------------------------------

/// Host-chosen assembly parameters. No defaults are provided for the
/// authority-bearing fields: the host states the grant cap and lifetimes
/// explicitly, every run.
#[derive(Debug, Clone)]
pub struct AssemblyOptions {
    /// Ceiling for the kernel mint grant issued to the requesting principal.
    pub max_class: AuthorityClass,
    /// Lifetime of the mint grant (mandatory, bounded — kernel-enforced).
    pub grant_ttl_secs: u64,
    /// Lifetime stamped on packets minted from the assembled run.
    pub packet_ttl_secs: u64,
    pub max_attempts: u32,
    pub stall_limit: u32,
}

#[derive(Debug, PartialEq)]
pub enum AssemblyError {
    /// The requesting principal is not in this host's registry.
    UnknownPrincipal(String),
    /// The requesting principal has been revoked.
    PrincipalRevoked(String),
    /// The config's promotion capability names a principal the registry
    /// does not know.
    PromotionPrincipalUnknown(String),
    /// The config's promotion capability names a revoked principal.
    PromotionPrincipalRevoked(String),
    /// The named promotion principal's registered ceiling holds no
    /// promotion capability.
    PromotionCapabilityNotHeld(String),
    /// The config's resource-policy ref names no host-registered policy.
    UnknownResourcePolicy(String),
    /// The resolved policy could not build a `ResourceGuard`.
    ResourcePolicy(String),
    /// The kernel refused the mint grant.
    Grant(PacketError),
    /// The host's clause-set digest is not a well-formed SHA-256 digest
    /// (task 3.6): a host that cannot name its policy set exactly does
    /// not assemble runs.
    BadClauseSet(String),
}

impl std::fmt::Display for AssemblyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AssemblyError::UnknownPrincipal(n) => write!(f, "unknown principal: {n}"),
            AssemblyError::PrincipalRevoked(n) => write!(f, "principal revoked: {n}"),
            AssemblyError::PromotionPrincipalUnknown(n) => {
                write!(f, "promotion capability names unregistered principal: {n}")
            }
            AssemblyError::PromotionPrincipalRevoked(n) => {
                write!(f, "promotion capability names revoked principal: {n}")
            }
            AssemblyError::PromotionCapabilityNotHeld(n) => {
                write!(f, "principal {n} holds no promotion capability in its ceiling")
            }
            AssemblyError::UnknownResourcePolicy(r) => {
                write!(f, "no host policy registered under ref: {r}")
            }
            AssemblyError::ResourcePolicy(e) => write!(f, "resource policy refused: {e}"),
            AssemblyError::Grant(e) => write!(f, "mint grant refused: {e:?}"),
            AssemblyError::BadClauseSet(d) => {
                write!(f, "malformed clause-set digest: {d:?}")
            }
        }
    }
}

impl std::error::Error for AssemblyError {}

/// Everything `pipeline::execute` needs, assembled on the host side. The
/// kernel inputs exist only because a `Host` built them: the `RootMint`
/// and `PacketKey` derive from the host's key, the grant is capped by host
/// option, the clock was sampled by the host, and the instruction's
/// provenance was assigned here (operator-issued, under the host root) —
/// never by the run.
pub struct AssembledRun {
    pub work: ScenarioWork,
    pub admission_record: Map<String, Value>,
    pub principal: PrincipalId,
    pub root: RootMint,
    pub packet_key: PacketKey,
    pub grant: MintGrant,
    pub op: Op,
    pub resources: ResourceGuard,
    pub progress: ProgressGuard,
    /// The host's compiled clause-set digest (task 3.6), copied from the
    /// `Host` at assembly: packets minted for this run bind it, and the
    /// seams verify presented packets against it. Host material — it
    /// entered through the host's config, never through run data.
    pub clause_set: String,
    /// Host-sampled once at assembly (A15).
    pub now: u64,
    packet_ttl_secs: u64,
    instruction: Tainted<String>,
}

impl AssembledRun {
    /// The run's instruction, attested under the host root.
    pub fn instruction(&self) -> &Tainted<String> {
        &self.instruction
    }

    /// Mint the packet for this run's operation, under the assembled
    /// grant. The op digest is computed here from the assembled op, so
    /// the packet binds this exact operation (design §1.2/§1.5: minting
    /// happens at the boundary, nowhere else).
    pub fn mint_packet(
        &self,
        lane: &str,
        action: &str,
        effect: Effect,
        requested: AuthorityClass,
        prev_hash: Option<String>,
    ) -> Result<ControlPacket, PacketError> {
        let digest = packet::op_digest(action, effect, &self.op);
        ControlPacket::mint_pinned(
            &self.packet_key,
            &self.grant,
            lane,
            action,
            effect,
            requested,
            &digest,
            prev_hash,
            Some(self.packet_ttl_secs),
            self.now,
            &self.clause_set,
        )
    }

    /// Mint the packet for an operation whose binding digest the caller
    /// computed from the operation itself rather than from this run's
    /// assembled `Op` — the merge seam's case (task 2.5): the digest
    /// binds a proposal's `encode()` digest, so authority for one
    /// proposal can never materialize another. Minting still happens
    /// here, at the boundary, under the assembled grant — nowhere else.
    pub fn mint_packet_with_digest(
        &self,
        lane: &str,
        action: &str,
        effect: Effect,
        requested: AuthorityClass,
        op_digest: &str,
        prev_hash: Option<String>,
    ) -> Result<ControlPacket, PacketError> {
        ControlPacket::mint_pinned(
            &self.packet_key,
            &self.grant,
            lane,
            action,
            effect,
            requested,
            op_digest,
            prev_hash,
            Some(self.packet_ttl_secs),
            self.now,
            &self.clause_set,
        )
    }

    /// Pin the graphapp journal's genesis anchor for a run about to start
    /// (design §1.4): the host — this composition — is the caller that
    /// pins the anchor the bare hash chain cannot provide for itself.
    pub fn pin_genesis_anchor<A, B, const C: usize>(
        &self,
        engine: &graphapp::Engine<A, B, C>,
    ) -> Option<JournalAnchor>
    where
        A: graphapp::ActorClass,
        B: graphapp::Backend,
    {
        JournalAnchor::of(engine.journal())
    }
}

// ---------------------------------------------------------------------------
// Host — the composition's bootstrap: HostConfig + the material it hides
// ---------------------------------------------------------------------------

/// The composition's host. Owns the `HostConfig` (the only entry for
/// A01–A05 values), the key material the config deliberately never exposes
/// (kept here because `RootMint`/`PacketKey` derivation needs the bytes,
/// and this crate *is* the host layer they belong to), and the
/// resource-policy table the config's `ResourcePolicyRef` names.
///
/// The key bytes never leave this struct: there is no accessor, and
/// `Debug` shows handles only.
pub struct Host {
    config: HostConfig,
    key: [u8; 32],
    policies: HashMap<String, ResourcePolicy>,
    /// The host's compiled clause-set digest (task 3.6): the executable
    /// policy version every packet this host mints is pinned to. Defaults
    /// to the GENESIS set (the canonical empty compiled set); a host with
    /// a real compiled policy rotates it via
    /// [`Host::set_clause_set_digest`], and from that moment packets
    /// minted under the old set stop verifying at this host's seams.
    clause_set: String,
}

impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Host")
            .field("config", &self.config)
            .field("key", &"<redacted>")
            .field("policies", &self.policies.keys().collect::<Vec<_>>())
            .field("clause_set", &self.clause_set)
            .finish()
    }
}

impl Host {
    /// Build a host from an explicit 256-bit key (operator-provided, e.g.
    /// from a secrets manager). The same key seeds the config's grant
    /// authority and is retained — host-side only — for kernel mint
    /// derivation at assembly.
    pub fn with_key(
        key: [u8; 32],
        key_id: &str,
        operator: &str,
        principals: &[PrincipalSpec],
        resource_policy: ResourcePolicyRef,
        promotion_capability: CapabilityRef,
    ) -> Result<Self, HostError> {
        let config = HostConfig::with_key(
            key,
            key_id,
            operator,
            principals,
            resource_policy,
            promotion_capability,
        )?;
        Ok(Host {
            config,
            key,
            policies: HashMap::new(),
            clause_set: packet::genesis_clause_set_digest(),
        })
    }

    /// The clause-set digest this host currently pins its packets to.
    pub fn clause_set_digest(&self) -> &str {
        &self.clause_set
    }

    /// Rotate the host's compiled clause set (task 3.6): the digest the
    /// host read from `mf compile`'s output on disk. Malformed digests
    /// are refused — the host must name its policy set exactly. After
    /// rotation, packets minted under the previous set fail verification
    /// at this host's seams with `PacketError::ClauseSetMismatch`.
    pub fn set_clause_set_digest(&mut self, digest: &str) -> Result<(), AssemblyError> {
        if !packet::valid_clause_set_digest(digest) {
            return Err(AssemblyError::BadClauseSet(digest.to_string()));
        }
        self.clause_set = digest.to_string();
        Ok(())
    }

    /// Build a host from a named environment variable holding the key as
    /// 64 hex characters, read on the host at construction time only.
    pub fn from_env_var(
        var: &str,
        key_id: &str,
        operator: &str,
        principals: &[PrincipalSpec],
        resource_policy: ResourcePolicyRef,
        promotion_capability: CapabilityRef,
    ) -> Result<Self, HostError> {
        let raw = std::env::var(var).map_err(|_| HostError::MissingEnvKey(var.to_string()))?;
        let bytes =
            hex::decode(raw.trim()).map_err(|_| HostError::MalformedEnvKey(var.to_string()))?;
        let key: [u8; 32] = bytes
            .try_into()
            .map_err(|_| HostError::MalformedEnvKey(var.to_string()))?;
        Self::with_key(key, key_id, operator, principals, resource_policy, promotion_capability)
    }

    pub fn config(&self) -> &HostConfig {
        &self.config
    }

    pub fn config_mut(&mut self) -> &mut HostConfig {
        &mut self.config
    }

    /// Register a host-side resource policy under the name a
    /// `ResourcePolicyRef` will resolve against at assembly.
    pub fn register_policy(&mut self, name: &str, policy: ResourcePolicy) {
        self.policies.insert(name.to_string(), policy);
    }

    /// The principal a `CapabilityRef` names: bare (`"operator"`) or in
    /// the estate's grant-ref style (`"grant:operator"`).
    fn promotion_principal_name(cap: &CapabilityRef) -> &str {
        cap.0.strip_prefix("grant:").unwrap_or(&cap.0)
    }

    /// Task 2.1's deferred check, discharged here: the config's promotion
    /// capability must name a registered, active principal whose ceiling
    /// actually holds a promotion capability.
    fn verify_promotion_capability(&self) -> Result<(), AssemblyError> {
        let name = Self::promotion_principal_name(&self.config.promotion_capability);
        let registry = self.config.registry();
        let id = registry
            .principal(name)
            .ok_or_else(|| AssemblyError::PromotionPrincipalUnknown(name.to_string()))?;
        let record = registry
            .record(&id)
            .ok_or_else(|| AssemblyError::PromotionPrincipalUnknown(name.to_string()))?;
        if record.status == PrincipalStatus::Revoked {
            return Err(AssemblyError::PromotionPrincipalRevoked(name.to_string()));
        }
        if !record
            .max_capabilities
            .iter()
            .any(|c| c == "promote" || c == "promotion")
        {
            return Err(AssemblyError::PromotionCapabilityNotHeld(name.to_string()));
        }
        Ok(())
    }

    /// Assemble a run: verify the requesting principal and the config's
    /// promotion capability against the registry, resolve the resource
    /// policy, and derive every kernel input from host material.
    pub fn assemble(
        &self,
        admitted: &AdmittedWork,
        principal: &PrincipalId,
        opts: &AssemblyOptions,
    ) -> Result<AssembledRun, AssemblyError> {
        let registry = self.config.registry();
        let record = registry
            .record(principal)
            .ok_or_else(|| AssemblyError::UnknownPrincipal(principal.to_string()))?;
        if record.status == PrincipalStatus::Revoked {
            return Err(AssemblyError::PrincipalRevoked(principal.to_string()));
        }
        self.verify_promotion_capability()?;

        let policy_ref = &self.config.resource_policy.0;
        let policy = self
            .policies
            .get(policy_ref)
            .ok_or_else(|| AssemblyError::UnknownResourcePolicy(policy_ref.clone()))?;

        let now = self.config.clock.now();
        let root = RootMint::from_secret(&self.key);
        let packet_key = PacketKey::from_secret(&self.key);
        let grant = packet_key
            .issue_grant(principal.as_str(), opts.max_class, opts.grant_ttl_secs, now)
            .map_err(AssemblyError::Grant)?;
        let instruction = Tainted::from_operator(
            admitted.work.brief_markdown.clone(),
            principal.as_str(),
            &root.operator(),
        );
        let op = match admitted.work.operation.kind {
            OpKind::Read => Op::Read {
                path: admitted.work.operation.path.clone(),
            },
            // The descriptor carries a content digest but no byte count;
            // write budgets therefore account 0 bytes until the descriptor
            // grows a size field (reported as a gap, not silently fixed).
            OpKind::ReceiptWrite => Op::Write {
                path: admitted.work.operation.path.clone(),
                bytes: 0,
                digest: admitted.work.operation.content_sha256.clone(),
            },
            OpKind::Call => Op::Call {
                name: admitted.work.operation.path.clone(),
            },
        };
        let resources = ResourceGuard::new(
            policy.allow.clone(),
            policy.protect.clone(),
            policy.budgets.clone(),
        )
        .map_err(AssemblyError::ResourcePolicy)?;
        Ok(AssembledRun {
            work: admitted.work.clone(),
            admission_record: admitted.record.clone(),
            principal: principal.clone(),
            root,
            packet_key,
            grant,
            op,
            resources,
            progress: ProgressGuard::new(opts.max_attempts, opts.stall_limit),
            clause_set: self.clause_set.clone(),
            now,
            packet_ttl_secs: opts.packet_ttl_secs,
            instruction,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ref_guards::pipeline::{self, Outcome};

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

    /// A host whose promotion capability names the operator, with the
    /// config's resource-policy ref backed by a real policy.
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

    // -- (a) schema rejection before assembly ------------------------------

    #[test]
    fn authority_shaped_run_requests_are_schema_errors() {
        for smuggled in [
            serde_json::json!({"host_secret": "deadbeef"}),
            serde_json::json!({"by": "Operator"}),
            serde_json::json!({"now": 1700000000u64}),
            serde_json::json!({"promotion_capability": "grant:operator"}),
            serde_json::json!({"promotion": {"authority": "Operator"}}),
        ] {
            let mut raw = work_json();
            for (k, v) in smuggled.as_object().unwrap() {
                raw.as_object_mut().unwrap().insert(k.clone(), v.clone());
            }
            let err = admit_run_request(&raw).unwrap_err();
            assert!(
                matches!(err, AdmissionError::Schema(_)),
                "field set {smuggled} must be a schema error, got {err:?}"
            );
        }
        // Authority smuggled inside the operation descriptor is rejected too.
        let mut raw = work_json();
        raw["operation"]
            .as_object_mut()
            .unwrap()
            .insert("authority".into(), Value::String("Operator".into()));
        assert!(matches!(
            admit_run_request(&raw),
            Err(AdmissionError::Schema(_))
        ));
        // And the honest shape admits, with a sealed, chain-verifiable record.
        let admitted = admit_run_request(&work_json()).unwrap();
        assert_eq!(admitted.work.operation.path, "/data/out/report.json");
        let chain = vec![admitted.record.clone()];
        assert_eq!(records::verify_chain(&chain), Ok(1));
        records::validate_record(
            OP_RECORD_KIND,
            &admitted.record,
            OP_RECORD_REQUIRED,
            OP_RECORD_ALLOWED,
        )
        .unwrap();
    }

    #[test]
    fn admission_rejects_bad_content_digest() {
        let mut raw = work_json();
        raw["operation"]
            .as_object_mut()
            .unwrap()
            .insert("content_sha256".into(), Value::String("short".into()));
        assert_eq!(
            admit_run_request(&raw).unwrap_err(),
            AdmissionError::BadContentDigest
        );
    }

    // -- (b) assembly against the registry ---------------------------------

    #[test]
    fn assembly_succeeds_for_registered_active_principal() {
        let h = host();
        let admitted = admit_run_request(&work_json()).unwrap();
        let worker = h.config().registry().principal("worker").unwrap();
        let run = h.assemble(&admitted, &worker, &opts()).unwrap();
        assert_eq!(run.principal.as_str(), "worker");
        assert_eq!(run.grant.grantee(), "worker");
        assert!(matches!(run.op, Op::Write { .. }));
        // The instruction attests under the assembled host root.
        assert!(run.root.attest(run.instruction()));
    }

    #[test]
    fn assembly_fails_for_unknown_and_revoked_principals() {
        let h = host();
        let admitted = admit_run_request(&work_json()).unwrap();
        // A PrincipalId minted by a foreign host's registry means nothing here.
        let foreign = Host::with_key(
            [9u8; 32],
            "foreign-key",
            "mallory",
            &[spec("mallory", &["promote"])],
            ResourcePolicyRef("manifest:test".to_string()),
            CapabilityRef("grant:mallory".to_string()),
        )
        .unwrap();
        let mallory = foreign.config().registry().principal("mallory").unwrap();
        assert_eq!(
            h.assemble(&admitted, &mallory, &opts()).err().unwrap(),
            AssemblyError::UnknownPrincipal("mallory".to_string())
        );
        // A registered principal, revoked after registration, fails too.
        let mut h = host();
        let worker = h.config().registry().principal("worker").unwrap();
        h.config_mut().registry_mut().revoke_principal(&worker).unwrap();
        assert_eq!(
            h.assemble(&admitted, &worker, &opts()).err().unwrap(),
            AssemblyError::PrincipalRevoked("worker".to_string())
        );
    }

    #[test]
    fn assembly_fails_when_promotion_capability_names_unknown_or_revoked_principal() {
        let admitted = admit_run_request(&work_json()).unwrap();
        // Unregistered promotion principal.
        let ghost = Host::with_key(
            [5u8; 32],
            "k",
            "operator",
            &[spec("operator", &["promote"])],
            ResourcePolicyRef("manifest:test".to_string()),
            CapabilityRef("grant:ghost".to_string()),
        )
        .unwrap();
        let op = ghost.config().operator.clone();
        assert_eq!(
            ghost.assemble(&admitted, &op, &opts()).err().unwrap(),
            AssemblyError::PromotionPrincipalUnknown("ghost".to_string())
        );
        // Registered promotion principal, revoked after construction.
        let mut h = host();
        let operator = h.config().operator.clone();
        h.config_mut()
            .registry_mut()
            .revoke_principal(&operator)
            .unwrap();
        // Revoking the operator trips the principal check first when the
        // operator is also the requester — use the worker as requester to
        // isolate the promotion check.
        let worker = h.config().registry().principal("worker").unwrap();
        assert_eq!(
            h.assemble(&admitted, &worker, &opts()).err().unwrap(),
            AssemblyError::PromotionPrincipalRevoked("operator".to_string())
        );
        // A promotion principal whose ceiling holds no promotion capability.
        let weak = Host::with_key(
            [6u8; 32],
            "k",
            "operator",
            &[
                spec("operator", &["promote"]),
                spec("clerk", &["ledger.write"]),
            ],
            ResourcePolicyRef("manifest:test".to_string()),
            CapabilityRef("grant:clerk".to_string()),
        )
        .unwrap();
        let op = weak.config().operator.clone();
        assert_eq!(
            weak.assemble(&admitted, &op, &opts()).err().unwrap(),
            AssemblyError::PromotionCapabilityNotHeld("clerk".to_string())
        );
    }

    #[test]
    fn assembly_fails_for_unregistered_resource_policy() {
        let h = Host::with_key(
            [4u8; 32],
            "k",
            "operator",
            &[spec("operator", &["promote"])],
            ResourcePolicyRef("manifest:missing".to_string()),
            CapabilityRef("grant:operator".to_string()),
        )
        .unwrap();
        let admitted = admit_run_request(&work_json()).unwrap();
        let op = h.config().operator.clone();
        assert_eq!(
            h.assemble(&admitted, &op, &opts()).err().unwrap(),
            AssemblyError::UnknownResourcePolicy("manifest:missing".to_string())
        );
    }

    // -- (c) the only path to kernel inputs is through the host ------------

    #[test]
    fn admitted_work_carries_no_authority_surface() {
        let admitted = admit_run_request(&work_json()).unwrap();
        // The admitted work serializes to exactly the four work fields.
        let value = serde_json::to_value(&admitted.work).unwrap();
        let mut keys: Vec<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(|k| k.as_str())
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec!["brief_markdown", "claim_text", "constraint_log", "operation"]
        );
        // The admission record carries digests of the run-side text, never
        // the text itself and never an authority value.
        for (k, v) in &admitted.record {
            assert!(OP_RECORD_ALLOWED.contains(&k.as_str()), "field {k} outside allowlist");
            assert_ne!(v.as_str(), Some("write the report"));
        }
    }

    #[test]
    fn kernel_inputs_come_from_the_host_not_the_work() {
        // Same admitted work, two hosts with different keys: each host's
        // packet verifies only under its own host's key. The work is
        // identical — the authority is the host's.
        let admitted = admit_run_request(&work_json()).unwrap();
        let ha = host();
        let mut hb = Host::with_key(
            [8u8; 32],
            "test-key-2",
            "operator",
            &[
                spec("operator", &["packet.mint", "promote", "ledger.write"]),
                spec("worker", &["ledger.write"]),
            ],
            ResourcePolicyRef("manifest:test".to_string()),
            CapabilityRef("grant:operator".to_string()),
        )
        .unwrap();
        hb.register_policy(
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
        let wa = ha.config().registry().principal("worker").unwrap();
        let wb = hb.config().registry().principal("worker").unwrap();
        let ra = ha.assemble(&admitted, &wa, &opts()).unwrap();
        let rb = hb.assemble(&admitted, &wb, &opts()).unwrap();
        let pa = ra
            .mint_packet("graph", "write", Effect::ReceiptWrite, AuthorityClass::Operator, None)
            .unwrap();
        assert!(pa.verify(&ra.packet_key, ra.now).is_ok());
        assert!(pa.verify(&rb.packet_key, rb.now).is_err());
    }

    // -- assembly is real: the assembled inputs drive the kernel pipeline --

    #[test]
    fn assembled_run_executes_through_the_kernel_pipeline() {
        let h = host();
        let admitted = admit_run_request(&work_json()).unwrap();
        let worker = h.config().registry().principal("worker").unwrap();
        let run = h.assemble(&admitted, &worker, &opts()).unwrap();
        let packet = run
            .mint_packet("graph", "write", Effect::ReceiptWrite, AuthorityClass::Operator, None)
            .unwrap();
        let expected = serde_json::json!({"written": "/data/out/report.json"});
        let AssembledRun {
            root,
            packet_key,
            op,
            now,
            instruction,
            mut resources,
            ..
        } = run;
        let outcome: Outcome<String> = pipeline::execute(
            &instruction,
            &op,
            &mut resources,
            ProgressGuard::new(3, 3),
            &root,
            &packet,
            &packet_key,
            now,
            || (1.0, Some("work-result".to_string())),
            &serde_json::json!({"==": [{"var": "written"}, "/data/out/report.json"]}),
            &expected,
            || expected.clone(),
        );
        assert!(matches!(outcome, Outcome::Done(_)), "outcome: {:?}", match &outcome {
            Outcome::Done(v) => format!("Done({v})"),
            Outcome::Denied(e) => format!("Denied({e})"),
            Outcome::Aborted(e) => format!("Aborted({e})"),
            Outcome::Unverified(d) => format!("Unverified({d:?})"),
        });
    }

    // -- (3.6) policy-version pinning at the composition boundary ----------

    #[test]
    fn assembled_run_binds_the_host_clause_set() {
        let admitted = admit_run_request(&work_json()).unwrap();
        // Default host: the GENESIS set (canonical empty compiled set).
        let h = host();
        assert_eq!(h.clause_set_digest(), packet::genesis_clause_set_digest());
        let worker = h.config().registry().principal("worker").unwrap();
        let run = h.assemble(&admitted, &worker, &opts()).unwrap();
        assert_eq!(run.clause_set, packet::genesis_clause_set_digest());
        let p = run
            .mint_packet("graph", "write", Effect::ReceiptWrite, AuthorityClass::Operator, None)
            .unwrap();
        assert_eq!(p.clause_set, packet::genesis_clause_set_digest());

        // Rotated host: the run and its packets bind the new set.
        let next = packet::clause_set_digest(b"{\"base\":{\"constraints\":[]},\"log\":[[{\"op\":\"add\"}]]}\n", packet::EMPTY_PREDICATES_JSON);
        let mut h2 = host();
        h2.set_clause_set_digest(&next).unwrap();
        let worker2 = h2.config().registry().principal("worker").unwrap();
        let run2 = h2.assemble(&admitted, &worker2, &opts()).unwrap();
        let p2 = run2
            .mint_packet("graph", "write", Effect::ReceiptWrite, AuthorityClass::Operator, None)
            .unwrap();
        assert_eq!(p2.clause_set, next);
        assert_eq!(
            p2.verify_pinned(&run2.packet_key, run2.now, Some(&next)),
            Ok(())
        );
        // The pre-rotation packet is refused by the rotated host's pin —
        // ClauseSetMismatch, not BadHash.
        assert_eq!(
            p.verify_pinned(&run2.packet_key, run2.now, Some(&next)),
            Err(PacketError::ClauseSetMismatch)
        );
        // A malformed digest never becomes host state.
        assert!(matches!(
            h2.set_clause_set_digest("not-a-digest"),
            Err(AssemblyError::BadClauseSet(_))
        ));
        assert_eq!(h2.clause_set_digest(), next);
    }

    #[test]
    fn genesis_anchor_pins_from_a_live_engine() {
        use graphapp::classes::{Counter, Ping};
        let h = host();
        let admitted = admit_run_request(&work_json()).unwrap();
        let worker = h.config().registry().principal("worker").unwrap();
        let run = h.assemble(&admitted, &worker, &opts()).unwrap();
        let mut engine: graphapp::Engine<Counter, graphapp::SequentialBackend, 16> =
            graphapp::Engine::new(
                Counter { n: 2 },
                graphapp::SequentialBackend,
                2,
                |_| graphapp::classes::CounterState::default(),
            );
        assert!(engine.inject(0, Ping(1)));
        engine.run(1);
        let anchor = run.pin_genesis_anchor(&engine).expect("journal non-empty after a tick");
        graphapp::journal::verify_against_anchor(engine.journal(), &anchor)
            .expect("journal verifies against its own pinned anchor");
    }
}
