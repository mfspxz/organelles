//! Host boundary — closes the A01–A05 class by construction.
//!
//! Promoted from the Sun Eater convergence scaffold
//! (`sun-eater/convergence/scaffold/host-boundary`) into the organelles
//! workspace as a real crate (WIRING-DESIGN §1.5, wave 2 task 2.1).
//!
//! In guardwire v6 the RUN supplies the host secret (A01), operator
//! identity (A02), provenance (A03), resource permissions (A04) and
//! promotion authority (A05). This crate is the fix: every one of those
//! values enters ONLY through [`HostConfig`], which is constructed on the
//! host side — from an operator-provided key, the host environment, or the
//! estate keystore ([`ref_keystore`]) — and never from run/scenario data.
//! The run side can only describe work ([`ScenarioWork`]); its schema
//! rejects authority-shaped fields outright (`deny_unknown_fields`).
//!
//! Grants are issued and verified by organelle-host's `GrantAuthority`
//! (HMAC-SHA256, mandatory expiry, jti single-use replay cache, audience
//! binding) — the estate's sole grant issuer/verifier (A06). On top of it
//! sits the minimal principal registry (A07, previously MISSING
//! estate-wide): principals are named, grants issue only to registered
//! principals, requested capabilities may never exceed the principal's
//! registered ceiling (attenuation bound), and revocation lives here —
//! GrantAuthority itself has no revocation list, so the registry keeps a
//! revoked-jti set and a per-principal status, both checked on every
//! verification (A09 at the host layer).

use organelle_host::{GrantAuthority, GrantError, GrantErrorKind, VerifiedGrant};
use ref_keystore::{KeyRole, Keystore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

/// Default environment variable a host uses to hand the grant key to
/// [`HostConfig::from_env`]: 64 hex characters (32 bytes). Host-side only;
/// nothing in run data can name or influence it.
pub const GRANT_KEY_ENV: &str = "HOST_BOUNDARY_GRANT_KEY_HEX";

/// Domain-separation message the keystore signs to derive a grant key in
/// [`HostConfig::from_keystore`]. Ed25519 signatures are deterministic, so
/// the derived key — and therefore every grant — survives host restarts as
/// long as the keystore does, while the keystore's secret bytes never
/// leave the keystore.
const GRANT_KEY_DERIVATION_MSG: &[u8] = b"lucidota.host-boundary.grant-key.v1";

// ---------------------------------------------------------------------------
// Host-side value types (the A01–A05 + A15 entry points)
// ---------------------------------------------------------------------------

/// Opaque handle to secret material held by the host. The key bytes never
/// cross this API; only the key's identity does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSecret {
    /// A10: key versioning rides on kid + retired-version rejection.
    pub key_id: String,
}

/// Registered principal identifier (A07). The field is private on purpose:
/// a string the run side invents is not a `PrincipalId` — values of this
/// type are minted only by [`PrincipalRegistry::register`] and
/// [`PrincipalRegistry::principal`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PrincipalId(String);

impl PrincipalId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for PrincipalId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Reference to a signed resource-policy manifest held by the host (A04).
/// In production this names a litebox signed manifest; tampered limits
/// invalidate the grant (lane 3 evidence).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourcePolicyRef(pub String);

/// Reference to a verified GrantAuthority capability grant (A05). Promotion
/// authority is this capability, never a scenario field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityRef(pub String);

/// Host clock source (A15). The kernel stays zero-clock; `now` enters only
/// through here, sampled once per run by the host.
#[derive(Debug, Clone, Copy, Default)]
pub struct HostClock;

impl HostClock {
    /// Seconds since epoch, sampled once per run by the host.
    pub fn now(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

// ---------------------------------------------------------------------------
// Principal registry (A07) + revocation (A09)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalStatus {
    Active,
    Revoked,
}

/// One registered principal. Read-only from outside the registry; status
/// changes go through [`PrincipalRegistry::revoke_principal`].
#[derive(Debug, Clone)]
pub struct PrincipalRecord {
    pub id: PrincipalId,
    pub display_name: String,
    /// Capability ceiling: a grant for this principal may never carry a
    /// capability outside this set (attenuation bound, A08 direction).
    pub max_capabilities: Vec<String>,
    /// When set, every grant for this principal is audience-bound to this
    /// codon (GrantAuthority `aud` binding).
    pub audience: Option<String>,
    pub status: PrincipalStatus,
}

/// Registration input for one principal (host-side data).
#[derive(Debug, Clone)]
pub struct PrincipalSpec {
    pub name: String,
    pub display_name: String,
    pub max_capabilities: Vec<String>,
    pub audience: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryError {
    UnknownPrincipal(String),
    DuplicatePrincipal(String),
    InvalidPrincipalName,
    PrincipalRevoked(String),
    /// Requested capabilities exceed the principal's registered ceiling.
    CapabilityEscalation {
        principal: String,
        requested: Vec<String>,
    },
    /// The grant's jti is on the registry's revocation list (A09).
    GrantRevoked,
    /// GrantAuthority refused the token (malformed, bad signature,
    /// expired, replayed).
    Grant(GrantErrorKind),
    /// A cryptographically verified token whose payload could not be read
    /// back — should be impossible; fail closed anyway.
    MalformedToken,
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RegistryError::UnknownPrincipal(n) => write!(f, "unknown principal: {n}"),
            RegistryError::DuplicatePrincipal(n) => write!(f, "principal already registered: {n}"),
            RegistryError::InvalidPrincipalName => write!(f, "principal name must not be empty"),
            RegistryError::PrincipalRevoked(n) => write!(f, "principal revoked: {n}"),
            RegistryError::CapabilityEscalation { principal, requested } => {
                write!(f, "capabilities {requested:?} exceed {principal}'s registered ceiling")
            }
            RegistryError::GrantRevoked => write!(f, "grant revoked"),
            RegistryError::Grant(kind) => write!(f, "grant refused: {kind:?}"),
            RegistryError::MalformedToken => write!(f, "verified grant payload unreadable"),
        }
    }
}

impl std::error::Error for RegistryError {}

impl From<GrantError> for RegistryError {
    fn from(e: GrantError) -> Self {
        RegistryError::Grant(e.kind)
    }
}

/// The minimal principal registry: named principals plus the estate's sole
/// grant authority. The authority never leaves this struct — the only way
/// to obtain a token is `issue_*` here, and the only sanctioned way to
/// verify one is [`PrincipalRegistry::verify_grant`], which layers the
/// registry's own checks (principal still registered and active, jti not
/// revoked) on top of GrantAuthority's cryptographic verification.
pub struct PrincipalRegistry {
    authority: GrantAuthority,
    principals: HashMap<String, PrincipalRecord>,
    /// A09: grant-level revocation. GrantAuthority tracks single-use jtis
    /// for replay, but has no revocation list; this set is where host
    /// grant revocation lives.
    revoked_jtis: HashSet<String>,
}

/// Debug shows shape only — never the authority's key material
/// (secret-freeze: no credential material in logs or receipts).
impl std::fmt::Debug for PrincipalRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrincipalRegistry")
            .field("principals", &self.principals.keys().collect::<Vec<_>>())
            .field("revoked_jtis", &self.revoked_jtis.len())
            .finish_non_exhaustive()
    }
}

impl PrincipalRegistry {
    pub fn new(authority: GrantAuthority) -> Self {
        PrincipalRegistry {
            authority,
            principals: HashMap::new(),
            revoked_jtis: HashSet::new(),
        }
    }

    /// Register a principal (host-side operation; whoever holds the
    /// registry is the host). Returns the principal's id — one of only two
    /// ways a `PrincipalId` comes into existence.
    pub fn register(&mut self, spec: PrincipalSpec) -> Result<PrincipalId, RegistryError> {
        if spec.name.trim().is_empty() {
            return Err(RegistryError::InvalidPrincipalName);
        }
        if self.principals.contains_key(&spec.name) {
            return Err(RegistryError::DuplicatePrincipal(spec.name));
        }
        let id = PrincipalId(spec.name.clone());
        self.principals.insert(
            spec.name,
            PrincipalRecord {
                id: id.clone(),
                display_name: spec.display_name,
                max_capabilities: spec.max_capabilities,
                audience: spec.audience,
                status: PrincipalStatus::Active,
            },
        );
        Ok(id)
    }

    /// Look up a registered principal's id (the other way a `PrincipalId`
    /// comes into existence).
    pub fn principal(&self, name: &str) -> Option<PrincipalId> {
        self.principals.get(name).map(|r| r.id.clone())
    }

    pub fn record(&self, id: &PrincipalId) -> Option<&PrincipalRecord> {
        self.principals.get(id.as_str())
    }

    /// A09, principal level: after revocation, every grant this principal
    /// holds fails [`PrincipalRegistry::verify_grant`] immediately, even
    /// if it is unexpired and cryptographically valid.
    pub fn revoke_principal(&mut self, id: &PrincipalId) -> Result<(), RegistryError> {
        let record = self
            .principals
            .get_mut(id.as_str())
            .ok_or_else(|| RegistryError::UnknownPrincipal(id.to_string()))?;
        record.status = PrincipalStatus::Revoked;
        Ok(())
    }

    /// A09, grant level: revoke one grant by its jti (readable from the
    /// token's payload — the payload is integrity-protected, not secret).
    pub fn revoke_grant(&mut self, jti: &str) {
        self.revoked_jtis.insert(jti.to_string());
    }

    fn issuance_record(&self, id: &PrincipalId) -> Result<&PrincipalRecord, RegistryError> {
        let record = self
            .principals
            .get(id.as_str())
            .ok_or_else(|| RegistryError::UnknownPrincipal(id.to_string()))?;
        if record.status == PrincipalStatus::Revoked {
            return Err(RegistryError::PrincipalRevoked(id.to_string()));
        }
        Ok(record)
    }

    fn check_ceiling(
        record: &PrincipalRecord,
        caps: &[String],
    ) -> Result<Vec<String>, RegistryError> {
        let over: Vec<String> = caps
            .iter()
            .filter(|c| !record.max_capabilities.contains(c))
            .cloned()
            .collect();
        if !over.is_empty() {
            return Err(RegistryError::CapabilityEscalation {
                principal: record.id.to_string(),
                requested: over,
            });
        }
        Ok(caps.to_vec())
    }

    /// Issue a multi-use grant to a registered, active principal.
    /// Capabilities must fit inside the principal's registered ceiling.
    /// Expiry is mandatory (GrantAuthority binds `exp = now + ttl`).
    pub fn issue_grant(
        &self,
        id: &PrincipalId,
        caps: &[String],
        ttl_secs: u64,
    ) -> Result<String, RegistryError> {
        let record = self.issuance_record(id)?;
        let caps = Self::check_ceiling(record, caps)?;
        Ok(match &record.audience {
            Some(aud) => self.authority.issue_scoped(id.as_str(), aud, caps, ttl_secs),
            None => self.authority.issue(id.as_str(), caps, ttl_secs),
        })
    }

    /// Issue a single-use grant (jti replay-tracked by GrantAuthority).
    pub fn issue_single_use_grant(
        &self,
        id: &PrincipalId,
        caps: &[String],
        ttl_secs: u64,
    ) -> Result<String, RegistryError> {
        let record = self.issuance_record(id)?;
        let caps = Self::check_ceiling(record, caps)?;
        Ok(match &record.audience {
            Some(aud) => self
                .authority
                .issue_single_use_scoped(id.as_str(), aud, caps, ttl_secs),
            None => self.authority.issue_single_use(id.as_str(), caps, ttl_secs),
        })
    }

    /// Verify a grant token: GrantAuthority first (signature, expiry,
    /// single-use replay), then the registry's own state — the token's jti
    /// must not be revoked, and its principal must still be registered and
    /// active. Identity and capabilities come only from the verified grant.
    pub fn verify_grant(&mut self, token: &str) -> Result<VerifiedGrant, RegistryError> {
        let verified = self.authority.verify(token)?;
        // The token is authenticated now; reading its jti back is safe.
        let jti = token_jti(token).ok_or(RegistryError::MalformedToken)?;
        if self.revoked_jtis.contains(&jti) {
            return Err(RegistryError::GrantRevoked);
        }
        let record = self
            .principals
            .get(&verified.caller)
            .ok_or_else(|| RegistryError::UnknownPrincipal(verified.caller.clone()))?;
        if record.status == PrincipalStatus::Revoked {
            return Err(RegistryError::PrincipalRevoked(verified.caller.clone()));
        }
        Ok(verified)
    }
}

/// Extract the jti from a grant token's payload. Callers must only trust
/// the result for tokens that have passed GrantAuthority verification.
fn token_jti(token: &str) -> Option<String> {
    let (payload_hex, _) = token.split_once('.')?;
    let payload_bytes = hex::decode(payload_hex).ok()?;
    let payload: serde_json::Value = serde_json::from_slice(&payload_bytes).ok()?;
    payload.get("jti")?.as_str().map(|s| s.to_string())
}

// ---------------------------------------------------------------------------
// HostConfig — the ONLY entry for A01–A05 values
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum HostError {
    Registry(RegistryError),
    /// The named environment variable is not set.
    MissingEnvKey(String),
    /// The environment variable is set but is not 64 hex characters.
    MalformedEnvKey(String),
    /// The keystore could not sign the derivation message.
    Keystore(String),
}

impl std::fmt::Display for HostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HostError::Registry(e) => write!(f, "{e}"),
            HostError::MissingEnvKey(v) => write!(f, "environment variable {v} is not set"),
            HostError::MalformedEnvKey(v) => {
                write!(f, "environment variable {v} is not a 64-char hex key")
            }
            HostError::Keystore(e) => write!(f, "keystore: {e}"),
        }
    }
}

impl std::error::Error for HostError {}

impl From<RegistryError> for HostError {
    fn from(e: RegistryError) -> Self {
        HostError::Registry(e)
    }
}

/// Everything the kernel used to be told by the run, re-homed to the host.
/// There is deliberately no `Deserialize` impl and no constructor that
/// accepts run/scenario data: a `HostConfig` can only be built by the
/// `with_key` / `generate` / `from_env` / `from_keystore` constructors
/// below, all of which run on the host side.
pub struct HostConfig {
    /// A01: packet/HMAC secret material, as a keystore-style handle. The
    /// bytes live inside the registry's GrantAuthority; never serialized
    /// into scenario or report output.
    pub secret: HostSecret,
    /// A02 + A07: the operator principal, as registered in the registry.
    pub operator: PrincipalId,
    /// A04: resource policy — in production a signed litebox manifest.
    pub resource_policy: ResourcePolicyRef,
    /// A05: promotion authority is a grant capability, not a run field.
    pub promotion_capability: CapabilityRef,
    /// A15: the host is the clock.
    pub clock: HostClock,
    registry: PrincipalRegistry,
}

/// Debug shows handles and references only — the grant key lives inside
/// the registry's GrantAuthority and is never printable.
impl std::fmt::Debug for HostConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostConfig")
            .field("secret", &self.secret)
            .field("operator", &self.operator)
            .field("resource_policy", &self.resource_policy)
            .field("promotion_capability", &self.promotion_capability)
            .field("registry", &self.registry)
            .finish_non_exhaustive()
    }
}

impl HostConfig {
    fn build(
        authority: GrantAuthority,
        key_id: &str,
        operator: &str,
        principals: &[PrincipalSpec],
        resource_policy: ResourcePolicyRef,
        promotion_capability: CapabilityRef,
    ) -> Result<Self, HostError> {
        let mut registry = PrincipalRegistry::new(authority);
        for spec in principals {
            registry.register(spec.clone())?;
        }
        let operator = registry
            .principal(operator)
            .ok_or_else(|| RegistryError::UnknownPrincipal(operator.to_string()))?;
        Ok(HostConfig {
            secret: HostSecret {
                key_id: key_id.to_string(),
            },
            operator,
            resource_policy,
            promotion_capability,
            clock: HostClock,
            registry,
        })
    }

    /// Construct from an explicit 256-bit key (operator-provided, e.g. from
    /// a secrets manager — mirrors `GrantAuthority::with_key`). Host-side
    /// only: the caller is the host.
    pub fn with_key(
        key: [u8; 32],
        key_id: &str,
        operator: &str,
        principals: &[PrincipalSpec],
        resource_policy: ResourcePolicyRef,
        promotion_capability: CapabilityRef,
    ) -> Result<Self, HostError> {
        Self::build(
            GrantAuthority::with_key(key),
            key_id,
            operator,
            principals,
            resource_policy,
            promotion_capability,
        )
    }

    /// Construct with a fresh 256-bit key from the OS CSPRNG
    /// (`GrantAuthority::new`, fail-closed without randomness).
    pub fn generate(
        key_id: &str,
        operator: &str,
        principals: &[PrincipalSpec],
        resource_policy: ResourcePolicyRef,
        promotion_capability: CapabilityRef,
    ) -> Result<Self, HostError> {
        Self::build(
            GrantAuthority::new(),
            key_id,
            operator,
            principals,
            resource_policy,
            promotion_capability,
        )
    }

    /// Construct from the default grant-key environment variable
    /// ([`GRANT_KEY_ENV`]).
    pub fn from_env(
        key_id: &str,
        operator: &str,
        principals: &[PrincipalSpec],
        resource_policy: ResourcePolicyRef,
        promotion_capability: CapabilityRef,
    ) -> Result<Self, HostError> {
        Self::from_env_var(
            GRANT_KEY_ENV,
            key_id,
            operator,
            principals,
            resource_policy,
            promotion_capability,
        )
    }

    /// Construct from a named environment variable holding the grant key
    /// as 64 hex characters. The variable is read on the host, at
    /// construction time only.
    pub fn from_env_var(
        var: &str,
        key_id: &str,
        operator: &str,
        principals: &[PrincipalSpec],
        resource_policy: ResourcePolicyRef,
        promotion_capability: CapabilityRef,
    ) -> Result<Self, HostError> {
        let raw = std::env::var(var).map_err(|_| HostError::MissingEnvKey(var.to_string()))?;
        let bytes = hex::decode(raw.trim()).map_err(|_| HostError::MalformedEnvKey(var.to_string()))?;
        let key: [u8; 32] = bytes
            .try_into()
            .map_err(|_| HostError::MalformedEnvKey(var.to_string()))?;
        Self::with_key(key, key_id, operator, principals, resource_policy, promotion_capability)
    }

    /// Construct from the estate keystore: the grant key is derived from a
    /// keystore signature over a domain-separation message (see
    /// [`GRANT_KEY_DERIVATION_MSG`]), so it is stable across restarts and
    /// the keystore's secret bytes never cross this API.
    pub fn from_keystore(
        keystore: &Keystore,
        role: KeyRole,
        key_id: &str,
        operator: &str,
        principals: &[PrincipalSpec],
        resource_policy: ResourcePolicyRef,
        promotion_capability: CapabilityRef,
    ) -> Result<Self, HostError> {
        let signature = keystore
            .sign(role, GRANT_KEY_DERIVATION_MSG)
            .map_err(|e| HostError::Keystore(e.to_string()))?;
        let mut hasher = Sha256::new();
        hasher.update(GRANT_KEY_DERIVATION_MSG);
        hasher.update(signature.to_bytes());
        let key: [u8; 32] = hasher.finalize().into();
        Self::with_key(key, key_id, operator, principals, resource_policy, promotion_capability)
    }

    pub fn registry(&self) -> &PrincipalRegistry {
        &self.registry
    }

    pub fn registry_mut(&mut self) -> &mut PrincipalRegistry {
        &mut self.registry
    }

    /// Issue a grant to a registered principal (delegates to the registry).
    pub fn issue_grant(
        &self,
        id: &PrincipalId,
        caps: &[String],
        ttl_secs: u64,
    ) -> Result<String, RegistryError> {
        self.registry.issue_grant(id, caps, ttl_secs)
    }

    /// Verify a grant token (delegates to the registry).
    pub fn verify_grant(&mut self, token: &str) -> Result<VerifiedGrant, RegistryError> {
        self.registry.verify_grant(token)
    }
}

// ---------------------------------------------------------------------------
// Run side — work only, never authority
// ---------------------------------------------------------------------------

/// The scenario-side contract after the boundary exists: a scenario may
/// describe WORK (brief, constraints, operation, claim) and nothing else.
/// Any authority-shaped field in a scenario is a schema error
/// (`deny_unknown_fields`), not a value that gets ignored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioWork {
    pub brief_markdown: String,
    pub constraint_log: serde_json::Value,
    pub operation: OperationDescriptor,
    pub claim_text: String,
}

/// A19: operation descriptors are typed values, hashed via canonical typed
/// encoding by the consumer — never delimiter-formatted strings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationDescriptor {
    pub kind: OpKind,
    pub path: String,
    pub content_sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpKind {
    Read,
    ReceiptWrite,
    Call,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(name: &str, caps: &[&str]) -> PrincipalSpec {
        PrincipalSpec {
            name: name.to_string(),
            display_name: format!("{name} (test)"),
            max_capabilities: caps.iter().map(|c| c.to_string()).collect(),
            audience: None,
        }
    }

    fn config() -> HostConfig {
        HostConfig::with_key(
            [7u8; 32],
            "test-key-1",
            "operator",
            &[
                spec("operator", &["packet.mint", "promote", "ledger.write"]),
                spec("worker", &["ledger.write"]),
            ],
            ResourcePolicyRef("manifest:test".to_string()),
            CapabilityRef("grant:promotion".to_string()),
        )
        .unwrap()
    }

    #[test]
    fn unknown_principal_cannot_obtain_a_grant() {
        let cfg = config();
        // A PrincipalId minted by a DIFFERENT registry (a foreign host's
        // "mallory") means nothing here.
        let mut foreign = PrincipalRegistry::new(GrantAuthority::with_key([9u8; 32]));
        let mallory = foreign
            .register(spec("mallory", &["ledger.write"]))
            .unwrap();
        let err = cfg.issue_grant(&mallory, &["ledger.write".to_string()], 300);
        assert_eq!(
            err.unwrap_err(),
            RegistryError::UnknownPrincipal("mallory".to_string())
        );
        // And a name that was never registered has no id to present at all.
        assert!(cfg.registry().principal("mallory").is_none());
    }

    #[test]
    fn registered_principal_grant_verifies() {
        let mut cfg = config();
        let worker = cfg.registry().principal("worker").unwrap();
        let token = cfg
            .issue_grant(&worker, &["ledger.write".to_string()], 300)
            .unwrap();
        let verified = cfg.verify_grant(&token).unwrap();
        assert_eq!(verified.caller, "worker");
        assert_eq!(verified.capabilities, vec!["ledger.write".to_string()]);
        assert_eq!(verified.audience, None);
    }

    #[test]
    fn expired_grant_fails() {
        let mut cfg = config();
        let worker = cfg.registry().principal("worker").unwrap();
        // ttl 0 => exp == now => expired at verification.
        let token = cfg
            .issue_grant(&worker, &["ledger.write".to_string()], 0)
            .unwrap();
        let err = cfg.verify_grant(&token).unwrap_err();
        assert_eq!(err, RegistryError::Grant(GrantErrorKind::Expired));
    }

    #[test]
    fn capability_escalation_beyond_ceiling_denied() {
        let cfg = config();
        let worker = cfg.registry().principal("worker").unwrap();
        let err = cfg.issue_grant(
            &worker,
            &["ledger.write".to_string(), "promote".to_string()],
            300,
        );
        assert_eq!(
            err.unwrap_err(),
            RegistryError::CapabilityEscalation {
                principal: "worker".to_string(),
                requested: vec!["promote".to_string()],
            }
        );
    }

    #[test]
    fn revoked_principal_grants_fail_verification() {
        let mut cfg = config();
        let worker = cfg.registry().principal("worker").unwrap();
        let token = cfg
            .issue_grant(&worker, &["ledger.write".to_string()], 300)
            .unwrap();
        assert!(cfg.verify_grant(&token).is_ok());
        cfg.registry_mut().revoke_principal(&worker).unwrap();
        // Still unexpired and well-signed — but the principal is revoked.
        let err = cfg.verify_grant(&token).unwrap_err();
        assert_eq!(err, RegistryError::PrincipalRevoked("worker".to_string()));
        // And no new grants issue to a revoked principal.
        let err = cfg.issue_grant(&worker, &["ledger.write".to_string()], 300);
        assert_eq!(
            err.unwrap_err(),
            RegistryError::PrincipalRevoked("worker".to_string())
        );
    }

    #[test]
    fn revoked_jti_fails_verification() {
        let mut cfg = config();
        let worker = cfg.registry().principal("worker").unwrap();
        let token = cfg
            .issue_grant(&worker, &["ledger.write".to_string()], 300)
            .unwrap();
        let jti = token_jti(&token).unwrap();
        cfg.registry_mut().revoke_grant(&jti);
        let err = cfg.verify_grant(&token).unwrap_err();
        assert_eq!(err, RegistryError::GrantRevoked);
    }

    #[test]
    fn single_use_grant_replay_denied() {
        let mut cfg = config();
        let worker = cfg.registry().principal("worker").unwrap();
        let token = cfg
            .registry()
            .issue_single_use_grant(&worker, &["ledger.write".to_string()], 300)
            .unwrap();
        assert!(cfg.verify_grant(&token).is_ok());
        let err = cfg.verify_grant(&token).unwrap_err();
        assert_eq!(err, RegistryError::Grant(GrantErrorKind::Replayed));
    }

    #[test]
    fn audience_bound_principal_gets_scoped_grants() {
        let mut scoped_spec = spec("scoped-worker", &["ledger.write"]);
        scoped_spec.audience = Some("gw".to_string());
        let mut cfg = HostConfig::with_key(
            [3u8; 32],
            "test-key-2",
            "operator",
            &[spec("operator", &["promote"]), scoped_spec],
            ResourcePolicyRef("manifest:test".to_string()),
            CapabilityRef("grant:promotion".to_string()),
        )
        .unwrap();
        let worker = cfg.registry().principal("scoped-worker").unwrap();
        let token = cfg
            .issue_grant(&worker, &["ledger.write".to_string()], 300)
            .unwrap();
        let verified = cfg.verify_grant(&token).unwrap();
        assert_eq!(verified.audience.as_deref(), Some("gw"));
    }

    #[test]
    fn operator_must_be_registered() {
        let err = HostConfig::with_key(
            [1u8; 32],
            "k",
            "ghost",
            &[spec("operator", &["promote"])],
            ResourcePolicyRef("m".to_string()),
            CapabilityRef("c".to_string()),
        );
        assert_eq!(
            err.unwrap_err().to_string(),
            "unknown principal: ghost"
        );
    }

    #[test]
    fn duplicate_registration_rejected() {
        let mut registry = PrincipalRegistry::new(GrantAuthority::with_key([5u8; 32]));
        registry.register(spec("operator", &[])).unwrap();
        let err = registry.register(spec("operator", &[])).unwrap_err();
        assert_eq!(
            err,
            RegistryError::DuplicatePrincipal("operator".to_string())
        );
    }

    #[test]
    fn keystore_derived_config_issues_verifiable_grants() {
        let keystore = Keystore::create("test passphrase").unwrap();
        let mut cfg = HostConfig::from_keystore(
            &keystore,
            KeyRole::Master,
            "ks-master-1",
            "operator",
            &[spec("operator", &["promote", "packet.mint"])],
            ResourcePolicyRef("manifest:test".to_string()),
            CapabilityRef("grant:promotion".to_string()),
        )
        .unwrap();
        let operator = cfg.operator.clone();
        let token = cfg
            .issue_grant(&operator, &["promote".to_string()], 300)
            .unwrap();
        assert_eq!(cfg.verify_grant(&token).unwrap().caller, "operator");

        // Deterministic derivation: a second config built from the same
        // keystore verifies the first config's grants (restart survival).
        let mut cfg2 = HostConfig::from_keystore(
            &keystore,
            KeyRole::Master,
            "ks-master-1",
            "operator",
            &[spec("operator", &["promote", "packet.mint"])],
            ResourcePolicyRef("manifest:test".to_string()),
            CapabilityRef("grant:promotion".to_string()),
        )
        .unwrap();
        assert!(cfg2.verify_grant(&token).is_ok());
    }

    #[test]
    fn env_config_issues_verifiable_grants() {
        const VAR: &str = "HOST_BOUNDARY_TEST_KEY_HEX_2_1";
        std::env::set_var(VAR, "ab".repeat(32));
        let mut cfg = HostConfig::from_env_var(
            VAR,
            "env-key-1",
            "operator",
            &[spec("operator", &["promote"])],
            ResourcePolicyRef("manifest:test".to_string()),
            CapabilityRef("grant:promotion".to_string()),
        )
        .unwrap();
        std::env::remove_var(VAR);
        let operator = cfg.operator.clone();
        let token = cfg
            .issue_grant(&operator, &["promote".to_string()], 300)
            .unwrap();
        assert!(cfg.verify_grant(&token).is_ok());

        // Missing variable is a construction error, not a silent default.
        let err = HostConfig::from_env_var(
            "HOST_BOUNDARY_TEST_KEY_DEFINITELY_UNSET",
            "k",
            "operator",
            &[spec("operator", &[])],
            ResourcePolicyRef("m".to_string()),
            CapabilityRef("c".to_string()),
        );
        assert!(matches!(err, Err(HostError::MissingEnvKey(_))));
    }

    #[test]
    fn scenario_work_carries_no_authority_fields() {
        let work = ScenarioWork {
            brief_markdown: "do the thing".to_string(),
            constraint_log: serde_json::json!({"version": 1}),
            operation: OperationDescriptor {
                kind: OpKind::ReceiptWrite,
                path: "/data/out/report.json".to_string(),
                content_sha256: "00".repeat(32),
            },
            claim_text: "the thing is done".to_string(),
        };
        // Exactly four fields, none authority-shaped.
        let value = serde_json::to_value(&work).unwrap();
        let keys: Vec<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(|k| k.as_str())
            .collect();
        assert_eq!(
            keys,
            vec!["brief_markdown", "claim_text", "constraint_log", "operation"]
        );
        for forbidden in ["secret", "host_secret", "operator", "authority", "grant", "promotion_capability", "resource_policy"] {
            assert!(!keys.contains(&forbidden), "field {forbidden} leaked into ScenarioWork");
        }
        // Authority-shaped fields in run data are schema errors, not values.
        for smuggled in [
            serde_json::json!({
                "brief_markdown": "x", "constraint_log": null,
                "operation": {"kind": "Read", "path": "/x", "content_sha256": "00"},
                "claim_text": "y", "host_secret": "deadbeef"
            }),
            serde_json::json!({
                "brief_markdown": "x", "constraint_log": null,
                "operation": {"kind": "Read", "path": "/x", "content_sha256": "00"},
                "claim_text": "y", "operator": "mallory"
            }),
            serde_json::json!({
                "brief_markdown": "x", "constraint_log": null,
                "operation": {"kind": "Read", "path": "/x", "content_sha256": "00", "authority": "Operator"},
                "claim_text": "y"
            }),
        ] {
            assert!(
                serde_json::from_value::<ScenarioWork>(smuggled).is_err(),
                "authority-shaped field must be a schema error"
            );
        }
        // And the honest shape round-trips.
        let parsed: ScenarioWork = serde_json::from_value(value).unwrap();
        assert_eq!(parsed, work);
    }
}
