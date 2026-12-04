//! Control packets — absorbed from diogenes-kernel/src/authority.rs (RFC-050); the clock
//! is caller-injected so the crate stays clock-free. A packet is portable permission: one
//! lane + one action + one typed Effect + the digest of the exact operation, sealed with
//! an HMAC-SHA-256 (RustCrypto) under the host's PacketKey over a length-prefixed,
//! domain-separated encoding — issuer authenticity, not mere integrity: content-handling
//! code without the host secret can neither mint nor alter a packet. Tag comparison is
//! constant-time. Authority is never caller-supplied (A06): minting requires a
//! MintGrant — a keyed, expiring capability the host issues at its boundary — and the
//! packet's authority class is DERIVED from the grant's cap, bounded by the request.
//! Minting refuses when the derived class is below the effect's minimum.
//!
//! Policy-version pinning (wave 3 task 3.6, I02/I13): every packet also binds the
//! digest of the host's compiled clause set — the executable policy produced by
//! Manual Forge's clause compiler (`mf compile`: constraints.json + predicates.json).
//! The digest is a HOST-supplied binding input at mint/verify time, like the packet
//! key: it never travels in run data. A packet minted under clause set *N* carries
//! *N* inside its sealed preimage; a verifier pinned to *N+1* refuses it with the
//! distinct `ClauseSetMismatch` error — policy rotation is never confused with
//! forgery (`BadHash`). Packets minted without a clause set (the legacy `mint`)
//! bind the GENESIS set: the digest of the canonical empty compiled artifacts,
//! byte-for-byte what `mf compile` emits for a manual with zero compilable
//! constraints — so "no policy supplied" is itself a pinned, named set.
use crate::replay::sha256_hex;
use crate::resource::Op;
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// The digest a packet binds to: the canonical descriptor of the ONE operation it
/// authorizes (action, effect, the op's own fields). Inside the packet hash, so it
/// cannot be swapped without breaking the seal; authority for one op never transfers.
pub fn op_digest(action: &str, effect: Effect, op: &Op) -> String {
    let desc = match op {
        Op::Read { path } => format!("read:{path}"),
        Op::Write { path, bytes, digest } => format!("write:{path}:{bytes}:{digest}"),
        Op::Delete { path } => format!("delete:{path}"),
        Op::Call { name } => format!("call:{name}"),
        Op::Inject { actor, digest } => format!("inject:{actor}:{digest}"),
    };
    sha256_hex(format!("{action}|{effect:?}|{desc}").as_bytes())
}

/// The digest of one compiled clause set, over the EXACT artifact bytes
/// `mf compile` writes to disk (each artifact is its serialized JSON plus the
/// trailing newline the writer appends). Framing is the A19 typed encoding —
/// domain-separated, length-prefixed — so no pair of artifacts can alias
/// another pair. The digest binds the EXECUTABLE policy only: a prose-only
/// manual edit that leaves both artifacts byte-identical leaves the digest
/// unchanged, and a one-byte change to either artifact changes it.
pub fn clause_set_digest(constraints_json: &[u8], predicates_json: &[u8]) -> String {
    let mut frame = Vec::with_capacity(constraints_json.len() + predicates_json.len() + 64);
    frame.extend_from_slice(b"lucidota-clause-set-v1|");
    frame.extend_from_slice(format!("{}:", constraints_json.len()).as_bytes());
    frame.extend_from_slice(constraints_json);
    frame.extend_from_slice(b"|");
    frame.extend_from_slice(format!("{}:", predicates_json.len()).as_bytes());
    frame.extend_from_slice(predicates_json);
    sha256_hex(&frame)
}

/// The canonical empty compiled artifacts: byte-for-byte what `mf compile`
/// emits for a manual whose clauses compile to zero constraints (the
/// composed-organism manual's actual output today). Pinned by tests on both
/// sides of the bridge (kernel-proof recomputes over mf's real files).
pub const EMPTY_CONSTRAINTS_JSON: &[u8] = b"{\"base\":{\"constraints\":[]},\"log\":[]}\n";
pub const EMPTY_PREDICATES_JSON: &[u8] = b"{}\n";

/// The GENESIS clause set: the digest a packet binds when its minter supplied
/// no clause set. Absence is a named, pinned set — never an unbound packet.
pub fn genesis_clause_set_digest() -> String {
    clause_set_digest(EMPTY_CONSTRAINTS_JSON, EMPTY_PREDICATES_JSON)
}

/// A clause-set digest is a 64-character lowercase hex SHA-256. Host material
/// that is not shaped like one is refused at mint time (fail closed).
pub fn valid_clause_set_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuthorityClass { ModelDraft = 0, System = 1, Policy = 2, Operator = 3 }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect { Read, ReceiptWrite, Enqueue, GraphCandidate, GraphMaterialize, Export, ExternalMessage, Destructive }
impl Effect {
    pub fn min_authority(&self) -> AuthorityClass {
        use AuthorityClass::*;
        match self { Effect::Read => ModelDraft, Effect::ReceiptWrite => System, Effect::Enqueue | Effect::GraphCandidate => Policy, _ => Operator }
    }
    /// Which resource operations this effect authorizes. Default-deny: graph effects cover
    /// no filesystem operations, a Read effect never covers a Write, Destructive covers all.
    /// GraphMaterialize covers exactly the graph Inject op — the one operation whose
    /// whole meaning is materializing a message into a graph (wave 2 task 2.4, W20).
    pub fn covers(&self, op: &Op) -> bool {
        match (self, op) {
            (Effect::Destructive, _) => true,
            (Effect::Read, Op::Read { .. }) | (Effect::Export, Op::Read { .. }) => true,
            (Effect::ReceiptWrite, Op::Write { .. }) => true,
            (Effect::ExternalMessage, Op::Call { .. }) => true,
            (Effect::GraphMaterialize, Op::Inject { .. }) => true,
            _ => false,
        }
    }
}

/// The host's packet-issuing key, created once at the trust boundary from a host-held
/// secret (vault/env, never from content) — the RootMint discipline applied to packets.
/// Without it, minting is impossible and verification fails: packets are unforgeable.
pub struct PacketKey { secret: [u8; 32] }
impl PacketKey {
    pub fn from_secret(secret: &[u8; 32]) -> Self { Self { secret: *secret } }
    /// Issue a minting grant at the trust boundary. This is the ONLY way authority
    /// enters the packet system: the grant names a grantee, caps the authority class
    /// it may derive, and expires — a grant without a lifetime is not issued.
    pub fn issue_grant(&self, grantee: &str, max_class: AuthorityClass, ttl_secs: u64, now: u64) -> Result<MintGrant, PacketError> {
        if grantee.is_empty() { return Err(PacketError::BadGrant); }
        if ttl_secs == 0 { return Err(PacketError::BadTtl); }
        let mut g = MintGrant { grantee: grantee.into(), max_class, issued_at: now,
            expires_at: now.saturating_add(ttl_secs), tag: String::new() };
        g.tag = g.compute_tag(self);
        Ok(g)
    }
}

/// A host-issued minting grant (A06). Fields are private and there is no public
/// constructor: a grant exists only because a PacketKey issued it, sealed with the
/// same HMAC discipline as packets. The kernel keeps NO revocation list (A09):
/// immediate revocation lives at the host layer (the credential broker revokes by
/// fingerprint and stops presenting the grant); what the kernel enforces is
/// unforgeability, the class cap, and a mandatory bounded lifetime, which bounds
/// the revocation window to the grant's TTL.
#[derive(Clone, Debug, PartialEq)]
pub struct MintGrant {
    grantee: String, max_class: AuthorityClass, issued_at: u64, expires_at: u64, tag: String,
}
impl MintGrant {
    pub fn grantee(&self) -> &str { &self.grantee }
    pub fn max_class(&self) -> AuthorityClass { self.max_class }
    pub fn expires_at(&self) -> u64 { self.expires_at }
    /// The grant's fingerprint — its keyed tag. The host layer keys revocation on
    /// this value; presenting a revoked grant is the host's check to make before
    /// mint, the kernel's expiry check is the backstop.
    pub fn fingerprint(&self) -> &str { &self.tag }
    fn compute_tag(&self, key: &PacketKey) -> String {
        let f = |s: &str| format!("{}:{}", s.len(), s);
        let msg = format!("lucidota-grant-v1|{}|{:?}|{}|{}", f(&self.grantee), self.max_class, self.issued_at, self.expires_at);
        let mut mac = Hmac::<Sha256>::new_from_slice(&key.secret).expect("HMAC accepts a 32-byte key");
        mac.update(msg.as_bytes());
        mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }
    fn verify(&self, key: &PacketKey, now: u64) -> Result<(), PacketError> {
        let expected = self.compute_tag(key);
        if !unhex(&self.tag).map(|t| ct_eq(&t, &unhex(&expected).unwrap_or_default())).unwrap_or(false) { return Err(PacketError::BadGrant); }
        if self.issued_at > now { return Err(PacketError::BadGrant); } // not yet valid
        if now > self.expires_at { return Err(PacketError::GrantExpired); }
        Ok(())
    }
}

/// Constant-time equality over tag bytes (A18): no early exit on a mismatching byte.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 { return None; }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

#[derive(Clone, Debug, PartialEq)]
pub struct ControlPacket {
    pub lane: String, pub action: String, pub effect: Effect, pub op_digest: String,
    pub authorized_by: AuthorityClass, pub authorized_by_id: String,
    pub packet_hash: String, pub prev_hash: Option<String>,
    pub issued_at: u64, pub expires_at: Option<u64>,
    /// Digest of the compiled clause set this packet was minted under
    /// (task 3.6). Sealed inside `packet_hash`; a pinned verifier naming a
    /// different set refuses the packet with `ClauseSetMismatch`.
    pub clause_set: String,
}
#[derive(Debug, PartialEq)]
pub enum PacketError { BadHash, Expired, InsufficientAuthority, BadLane, BadTtl, NotYetValid, BadGrant, GrantExpired, ClauseSetMismatch, BadClauseSet }
impl ControlPacket {
    /// Keyed, length-prefixed field encoding: no delimiter collisions (a field containing
    /// '|' can never alias two other fields), and the host key's tag is inside the hash.
    fn compute_hash(&self, key: &PacketKey) -> String {
        let f = |s: &str| format!("{}:{}", s.len(), s);
        // Preimage (v4 = v3 + the clause-set digest as the final length-prefixed
        // field, task 3.6): domain | lane | action | effect | op_digest |
        // authorized_by | authorized_by_id | prev_hash | expires_at |
        // issued_at | clause_set. The domain bump keeps a v3-era tag from
        // ever verifying against a v4 preimage.
        let msg = format!("lucidota-packet-v4|{}|{}|{:?}|{}|{:?}|{}|{}|{}|{}|{}", f(&self.lane), f(&self.action), self.effect, f(&self.op_digest),
            self.authorized_by, f(&self.authorized_by_id), self.prev_hash.as_deref().unwrap_or("-"),
            self.expires_at.map(|e| e.to_string()).unwrap_or_else(|| "-".into()), self.issued_at, f(&self.clause_set));
        let mut mac = Hmac::<Sha256>::new_from_slice(&key.secret).expect("HMAC accepts a 32-byte key");
        mac.update(msg.as_bytes());
        mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }
    /// Mint under a verified grant (A06). `requested` is only a request: the packet's
    /// authority class is min(requested, grant cap), its authorizing identity is the
    /// grant's grantee, and minting refuses when the derived class is below the
    /// effect's minimum. There is no caller-supplied-authority path.
    pub fn mint(key: &PacketKey, grant: &MintGrant, lane: &str, action: &str, effect: Effect, requested: AuthorityClass, op_digest: &str,
                prev_hash: Option<String>, ttl_secs: Option<u64>, now: u64) -> Result<Self, PacketError> {
        // The unpinned mint binds the GENESIS clause set (the canonical empty
        // compiled set): absence of a policy is a named set, not an unbound packet.
        Self::mint_pinned(key, grant, lane, action, effect, requested, op_digest, prev_hash, ttl_secs, now, &genesis_clause_set_digest())
    }
    /// Mint bound to a host-supplied compiled clause set (task 3.6). The digest
    /// is host material, like the key: callers pass the digest their host read
    /// from the compiler's output on disk, never a value from run data. A
    /// malformed digest is refused — a packet is never minted under a set the
    /// host cannot name exactly.
    pub fn mint_pinned(key: &PacketKey, grant: &MintGrant, lane: &str, action: &str, effect: Effect, requested: AuthorityClass, op_digest: &str,
                prev_hash: Option<String>, ttl_secs: Option<u64>, now: u64, clause_set: &str) -> Result<Self, PacketError> {
        if !valid_clause_set_digest(clause_set) { return Err(PacketError::BadClauseSet); }
        grant.verify(key, now)?;
        if lane.is_empty() || action.is_empty() { return Err(PacketError::BadLane); }
        // A13: expiry is mandatory. A packet that never expires is not minted.
        let ttl = match ttl_secs { Some(t) if t > 0 => t, _ => return Err(PacketError::BadTtl) };
        let by = requested.min(grant.max_class);
        if by < effect.min_authority() { return Err(PacketError::InsufficientAuthority); }
        let mut p = Self { lane: lane.into(), action: action.into(), effect, op_digest: op_digest.into(),
            authorized_by: by, authorized_by_id: grant.grantee.clone(), packet_hash: String::new(), prev_hash,
            issued_at: now, expires_at: Some(now.saturating_add(ttl)), clause_set: clause_set.into() };
        p.packet_hash = p.compute_hash(key);
        Ok(p)
    }
    pub fn verify(&self, key: &PacketKey, now: u64) -> Result<(), PacketError> {
        self.verify_pinned(key, now, None)
    }
    /// Verify, optionally pinned to the verifier's current clause set. With
    /// `expected = Some(set)`, an authentic packet minted under any other set
    /// is refused with `ClauseSetMismatch` — the policy-rotation signal,
    /// distinct from `BadHash` (forgery/tampering). The set check runs only
    /// AFTER the tag verifies, so `ClauseSetMismatch` is reported exclusively
    /// for genuine packets bound to a superseded set; a tampered packet is
    /// `BadHash` whatever set the verifier expected. `None` checks internal
    /// consistency only (the pre-3.6 behavior, kept for unpinned callers).
    pub fn verify_pinned(&self, key: &PacketKey, now: u64, expected: Option<&str>) -> Result<(), PacketError> {
        if self.lane.is_empty() || self.action.is_empty() { return Err(PacketError::BadLane); }
        let expected_hash = self.compute_hash(key);
        if !unhex(&self.packet_hash).map(|h| ct_eq(&h, &unhex(&expected_hash).unwrap_or_default())).unwrap_or(false) { return Err(PacketError::BadHash); }
        if let Some(set) = expected {
            if self.clause_set != set { return Err(PacketError::ClauseSetMismatch); }
        }
        // A14: a packet from the future is not valid yet, whatever its hash says.
        if self.issued_at > now { return Err(PacketError::NotYetValid); }
        // A13 (verify side): a deserialized packet with no expiry is refused.
        match self.expires_at { Some(exp) => if now > exp { return Err(PacketError::Expired); }, None => return Err(PacketError::BadTtl) }
        if self.authorized_by < self.effect.min_authority() { return Err(PacketError::InsufficientAuthority); }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource::Op;

    fn key() -> PacketKey { PacketKey::from_secret(&[7u8; 32]) }
    fn grant() -> MintGrant { key().issue_grant("op", AuthorityClass::Operator, 3600, 0).unwrap() }
    fn digest() -> String { op_digest("act", Effect::ReceiptWrite, &Op::Write { path: "/data/x".into(), bytes: 1, digest: "d".into() }) }
    fn mint_under(set: &str) -> ControlPacket {
        ControlPacket::mint_pinned(&key(), &grant(), "lane", "act", Effect::ReceiptWrite, AuthorityClass::Operator,
            &digest(), None, Some(600), 0, set).unwrap()
    }
    /// A second, distinct, well-formed clause set (set "N+1").
    fn other_set() -> String { clause_set_digest(b"{\"base\":{\"constraints\":[]},\"log\":[[{\"op\":\"add\"}]]}\n", EMPTY_PREDICATES_JSON) }

    #[test]
    fn genesis_is_the_digest_of_the_canonical_empty_artifacts() {
        assert_eq!(genesis_clause_set_digest(), clause_set_digest(EMPTY_CONSTRAINTS_JSON, EMPTY_PREDICATES_JSON));
        assert!(valid_clause_set_digest(&genesis_clause_set_digest()));
        assert_ne!(genesis_clause_set_digest(), other_set());
    }

    #[test]
    fn unpinned_mint_binds_genesis() {
        let p = ControlPacket::mint(&key(), &grant(), "lane", "act", Effect::ReceiptWrite, AuthorityClass::Operator,
            &digest(), None, Some(600), 0).unwrap();
        assert_eq!(p.clause_set, genesis_clause_set_digest());
        assert_eq!(p.verify_pinned(&key(), 0, Some(&genesis_clause_set_digest())), Ok(()));
    }

    #[test]
    fn packet_verifies_under_its_own_set_and_fails_the_next_with_mismatch() {
        let n = genesis_clause_set_digest();
        let p = mint_under(&n);
        assert_eq!(p.verify_pinned(&key(), 0, Some(&n)), Ok(()));
        assert_eq!(p.verify(&key(), 0), Ok(()));
        // Rotated verifier: distinct mismatch error, NOT BadHash.
        assert_eq!(p.verify_pinned(&key(), 0, Some(&other_set())), Err(PacketError::ClauseSetMismatch));
    }

    #[test]
    fn tampered_packet_is_bad_hash_even_under_the_wrong_set() {
        // Forgery and rotation stay distinguishable: tampering breaks the tag
        // first, so the error is BadHash whatever the verifier's set is.
        let mut p = mint_under(&genesis_clause_set_digest());
        p.op_digest = op_digest("act", Effect::ReceiptWrite, &Op::Write { path: "/data/evil".into(), bytes: 1, digest: "d".into() });
        assert_eq!(p.verify_pinned(&key(), 0, Some(&other_set())), Err(PacketError::BadHash));
        // Rebinding the clause_set field itself is equally a forgery.
        let mut q = mint_under(&genesis_clause_set_digest());
        q.clause_set = other_set();
        assert_eq!(q.verify_pinned(&key(), 0, Some(&other_set())), Err(PacketError::BadHash));
    }

    #[test]
    fn malformed_clause_set_is_refused_at_mint() {
        for bad in ["", "xyz", &"A".repeat(64), &"ab".repeat(31)] {
            let r = ControlPacket::mint_pinned(&key(), &grant(), "lane", "act", Effect::ReceiptWrite, AuthorityClass::Operator,
                &digest(), None, Some(600), 0, bad);
            assert_eq!(r.unwrap_err(), PacketError::BadClauseSet, "set {bad:?} must be refused");
        }
    }

    #[test]
    fn one_byte_in_either_artifact_changes_the_digest() {
        let base = clause_set_digest(EMPTY_CONSTRAINTS_JSON, EMPTY_PREDICATES_JSON);
        let mut c = EMPTY_CONSTRAINTS_JSON.to_vec(); c[10] ^= 1;
        assert_ne!(clause_set_digest(&c, EMPTY_PREDICATES_JSON), base);
        let mut p = EMPTY_PREDICATES_JSON.to_vec(); p[0] ^= 1;
        assert_ne!(clause_set_digest(EMPTY_CONSTRAINTS_JSON, &p), base);
        // Byte-identical artifacts (a prose-only manual edit recompiled) do not.
        assert_eq!(clause_set_digest(EMPTY_CONSTRAINTS_JSON, EMPTY_PREDICATES_JSON), base);
    }
}
