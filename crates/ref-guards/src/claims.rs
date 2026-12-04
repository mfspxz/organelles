//! Claim discipline and the promotion gate — absorbed from diogenes-kernel claims.rs
//! (ABBA3^5) and spine.rs (RFC-020). A factual claim with no provenance cannot even be
//! CONSTRUCTED, and promotion is a three-valued gate (Promote / HoldCandidate / Refuse)
//! requiring a promotable claim, a registered Materializer, and Operator authority —
//! byte custody is not truth promotion, and Policy authority cannot materialize.
use crate::packet::{AuthorityClass, Effect};

#[derive(Clone, Debug, PartialEq)]
pub enum ClaimState { Claim, Observation, Inference, Hypothesis, Suggestion, Candidate, SupersededByBypass { by: String } }

#[derive(Clone, Debug, PartialEq)]
/// Fields are PRIVATE: a claim's state and provenance change only through new() and
/// supersede(), so the construction invariants (receipted, non-blank provenance) cannot
/// be bypassed by struct literals or later mutation.
pub struct Claim { state: ClaimState, text: String, provenance: Vec<String>, confidence: Option<f64> }
#[derive(Debug, PartialEq)]
pub enum ClaimError { UnreceiptedClaim, BadConfidence, BadSupersede, BlankProvenance, BlankText }
impl Claim {
    pub fn new(state: ClaimState, text: impl Into<String>, provenance: Vec<String>, confidence: Option<f64>) -> Result<Self, ClaimError> {
        let text = text.into();
        if text.trim().is_empty() { return Err(ClaimError::BlankText); } // K17
        if state == ClaimState::Claim && provenance.is_empty() { return Err(ClaimError::UnreceiptedClaim); }
        if provenance.iter().any(|e| e.trim().is_empty()) { return Err(ClaimError::BlankProvenance); }
        if let Some(c) = confidence { if !(0.0..=1.0).contains(&c) { return Err(ClaimError::BadConfidence); } }
        Ok(Self { state, text, provenance, confidence })
    }
    pub fn state(&self) -> &ClaimState { &self.state }
    pub fn text(&self) -> &str { &self.text }
    pub fn provenance(&self) -> &[String] { &self.provenance }
    pub fn confidence(&self) -> Option<f64> { self.confidence }
    pub fn promotable(&self) -> bool {
        match self.state {
            ClaimState::Claim | ClaimState::Observation | ClaimState::Inference => !self.provenance.is_empty(),
            _ => false, // Hypothesis/Suggestion/Candidate never promote bare; Superseded never, ever.
        }
    }
    /// In-place defeat (R-1): appended to the claim's own provenance; text preserved;
    /// a defeated claim can never promote again.
    pub fn supersede(&mut self, by: impl Into<String>) -> Result<(), ClaimError> {
        let by = by.into();
        if by.trim().is_empty() || !self.promotable() { return Err(ClaimError::BadSupersede); }
        self.provenance.push(format!("superseded-by: {by}"));
        self.state = ClaimState::SupersededByBypass { by };
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum MutationClass { ReadOnly, ReceiptOnly, CustodyWriter, QueueWriter, CandidateWriter, AuthorityGate, Materializer, ExternalEffect }
impl MutationClass {
    /// Default-deny effect matrix, exactly as spine.rs declares it — Materializer may ONLY
    /// materialize (not even Read); ExternalEffect may not Read either.
    pub fn allows(&self, e: Effect) -> bool {
        use Effect::*;
        match self {
            MutationClass::ReadOnly => e == Read,
            MutationClass::ReceiptOnly | MutationClass::CustodyWriter => matches!(e, Read | ReceiptWrite),
            MutationClass::QueueWriter => matches!(e, Read | Enqueue),
            MutationClass::CandidateWriter | MutationClass::AuthorityGate => matches!(e, Read | GraphCandidate),
            MutationClass::Materializer => e == GraphMaterialize,
            MutationClass::ExternalEffect => matches!(e, ExternalMessage | Destructive),
        }
    }
}

pub struct Component { pub name: String, pub class: MutationClass, pub contract: String }
#[derive(Debug, PartialEq)]
pub enum GateVerdict { Promote, HoldCandidate, Refuse(String) }
pub struct PromotionGate { components: Vec<Component> }
impl PromotionGate {
    pub fn new(components: Vec<Component>) -> Self { Self { components } }
    pub fn check(&self, component: &str, effect: Effect) -> Result<(), String> {
        let c = self.components.iter().find(|c| c.name == component).ok_or_else(|| format!("unknown component {component}"))?;
        if c.class.allows(effect) { Ok(()) } else { Err(format!("{component} ({:?}) may not cause {effect:?}", c.class)) }
    }
    /// The ONLY promotion decision: every provenance entry must RESOLVE through the
    /// caller's resolver (a receipt hash in the chain, a packet hash, a state digest —
    /// the host's resolver is also where relevance lives: an entry that resolves to an
    /// artifact that does not support this claim must resolve false there). An
    /// unresolvable entry is a Refuse, not a hold: the claim asserted evidence that
    /// does not exist. There is deliberately no class-only variant.
    pub fn decide_with(&self, claim: &Claim, authority: AuthorityClass, materializer: &str, resolve: &dyn Fn(&str) -> bool) -> GateVerdict {
        if !claim.promotable() { return GateVerdict::HoldCandidate; }
        for entry in &claim.provenance { if !resolve(entry) { return GateVerdict::Refuse(format!("unresolvable provenance: {entry}")); } }
        if let Err(e) = self.check(materializer, Effect::GraphMaterialize) { return GateVerdict::Refuse(e); }
        if authority != AuthorityClass::Operator { return GateVerdict::Refuse(format!("materialization needs Operator authority, have {authority:?}")); }
        GateVerdict::Promote
    }
}
