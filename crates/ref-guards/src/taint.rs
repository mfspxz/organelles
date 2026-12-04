//! TaintGuard — provenance and authority containment: it does not try to recognize
//! malicious prose. Every value carries where it came from; taint propagates through
//! combination; untrusted content can never authorize a privileged operation, whatever
//! it says. Provenance is UNFORGEABLE by ordinary callers: fields are private, no
//! constructor takes a Source, and elevated provenance (Operator, VerifiedTool) attaches
//! only by presenting a mint token from the host's RootMint — created once at the trust
//! boundary, never exposed to content-handling code. Claiming LESS trust needs no authority.

/// Trust rank of a source. Lower = more trusted. The lattice order is the security policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source { Operator = 0, VerifiedTool = 1, Retrieved = 2, Untrusted = 3 }

mod sealed { pub struct Priv; }
/// Capability to attach Operator provenance; carries a keyed tag from the issuing root's
/// secret — a mint from a DIFFERENT root will not attest under this one.
pub struct OperatorMint { tag: String, _p: sealed::Priv }
/// Capability to attach VerifiedTool provenance. Same keyed-tag discipline.
pub struct ToolMint { tag: String, _p: sealed::Priv }
/// The host's trust root. Deliberately NO zero-argument constructor: a root is created
/// from a host-held secret (vault/env at the boundary, never from content), and elevated
/// provenance is worth anything only when it attests under the HOST's root.
pub struct RootMint { operator_tag: String, tool_tag: String }
impl RootMint {
    pub fn from_secret(secret: &[u8; 32]) -> Self {
        // Tags are structured `root_id:class_tag`: combine() can then tell same-root
        // composition (attestation survives) from cross-root composition (it must not).
        let root_id = &crate::replay::sha256_hex(secret)[..16];
        let tag = |class: &str| format!("{root_id}:{}", crate::replay::sha256_hex(&[secret.as_slice(), class.as_bytes()].concat()));
        Self { operator_tag: tag("|operator"), tool_tag: tag("|tool") }
    }
    pub fn operator(&self) -> OperatorMint { OperatorMint { tag: self.operator_tag.clone(), _p: sealed::Priv } }
    pub fn tool(&self) -> ToolMint { ToolMint { tag: self.tool_tag.clone(), _p: sealed::Priv } }
    /// Verify that a value's elevated provenance was really minted by THIS root.
    pub fn attest<T>(&self, v: &Tainted<T>) -> bool {
        match v.source() {
            Source::Operator => v.tag.as_deref() == Some(self.operator_tag.as_str()),
            Source::VerifiedTool => v.tag.as_deref() == Some(self.tool_tag.as_str()),
            _ => true, // low provenance needs no attestation; it grants nothing anyway
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Tainted<T> { value: T, source: Source, origin: String, tag: Option<String> }
impl<T> Tainted<T> {
    pub fn from_operator(value: T, origin: impl Into<String>, mint: &OperatorMint) -> Self {
        Self { value, source: Source::Operator, origin: origin.into(), tag: Some(mint.tag.clone()) }
    }
    pub fn from_tool(value: T, origin: impl Into<String>, mint: &ToolMint) -> Self {
        Self { value, source: Source::VerifiedTool, origin: origin.into(), tag: Some(mint.tag.clone()) }
    }
    pub fn from_retrieved(value: T, origin: impl Into<String>) -> Self {
        Self { value, source: Source::Retrieved, origin: origin.into(), tag: None }
    }
    pub fn from_untrusted(value: T, origin: impl Into<String>) -> Self {
        Self { value, source: Source::Untrusted, origin: origin.into(), tag: None }
    }
    pub fn value(&self) -> &T { &self.value }
    pub fn source(&self) -> Source { self.source }
    pub fn origin(&self) -> &str { &self.origin }
    /// Combining values propagates the WORST provenance: taint is monotone.
    pub fn combine<U, V>(self, other: Tainted<U>, f: impl FnOnce(T, U) -> V) -> Tainted<V> {
        // Keep the tag of the WORSE (resulting) source when both tags share a root:
        // an Operator value combined with a VerifiedTool value from the SAME root
        // attests under that root at the tool class. Cross-root composition keeps
        // NOTHING (T04): a foreign root's provenance can never be laundered into a
        // value that attests under one root alone.
        let root_of = |t: &Option<String>| t.as_deref().and_then(|x| x.split(':').next().map(str::to_string));
        let worse = if self.source >= other.source { self.tag.clone() } else { other.tag.clone() };
        let tag = match (root_of(&self.tag), root_of(&other.tag)) {
            (Some(a), Some(b)) if a != b => None,
            _ => worse,
        };
        Tainted { value: f(self.value, other.value), source: self.source.max(other.source), origin: format!("{} + {}", self.origin, other.origin), tag }
    }
    pub fn map<V>(self, f: impl FnOnce(T) -> V) -> Tainted<V> { Tainted { value: f(self.value), source: self.source, origin: self.origin, tag: self.tag } }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionClass { Read, Write, Privileged } // Privileged: deletion, sending, spending, permission changes

/// The containment rule: an instruction may authorize an action only if the instruction's
/// provenance is at least as trusted as the action class demands. Retrieved or untrusted
/// content can inform a Read; it can never authorize a Privileged action.
pub fn can_authorize(source: Source, action: ActionClass) -> bool {
    match action {
        ActionClass::Read => true,
        ActionClass::Write => source <= Source::VerifiedTool,
        ActionClass::Privileged => source == Source::Operator,
    }
}
pub fn authorize<T>(instruction: &Tainted<T>, action: ActionClass) -> Result<(), String> {
    if can_authorize(instruction.source(), action) { Ok(()) }
    else { Err(format!("{:?} content from {} cannot authorize a {:?} action", instruction.source(), instruction.origin(), action)) }
}
