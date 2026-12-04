//! The merge seam (WIRING-DESIGN §1.3 + §4; wave 2 task 2.5).
//!
//! A graphapp merge proposal *is* a claim, and its application *is*
//! materialization. This module gates the Governor's two materialization
//! transitions — `mark_applied` and `application_message` — behind the
//! kernel's promotion law:
//!
//! 1. **Proposal → kernel Claim** ([`proposal_claim`]): the claim's
//!    provenance entries are the proposal's evidence refs plus the
//!    digest of the `GovernorPolicy` the decision will be judged under —
//!    the policy is cited as provenance, so a decision cannot later be
//!    re-read under a different policy (§1.3 step 1).
//! 2. **Trinary resolution** ([`resolve_evidence`]): every evidence ref
//!    is dereferenced, Claim-Reconciler-style — the referenced artifact
//!    must exist and its SHA-256 must match the ref's pinned digest;
//!    self-attested evidence (issuer == proposer) is refused (K10).
//!    The per-item verdict is the trinary type of design §4. Existence
//!    alone never proves (K01): the aggregate is `Proven` only when
//!    *every* item is `Proven`.
//! 3. **Materialization gate** ([`materialize`]): the Governor's
//!    `Accept` decision takes effect only when the evidence resolves
//!    `Proven`, the kernel `PromotionGate` promotes the claim under an
//!    Operator-authority packet, and that packet's `op_digest` binds
//!    *this* proposal's `encode()` digest — a packet minted for one
//!    proposal can never materialize another (§1.3 step 3).
//!
//! The Governor's own grant machinery stays what it is — domain
//! authority inside the merge game. The packet that lets a decision
//! touch the world comes only from the host boundary (§1.5): it is
//! minted by [`AssembledRun::mint_packet_with_digest`] under the
//! grant-required mint of task 2.3, and presented here.
//!
//! **2.6 handoff point:** [`materialize`] returns a materialization
//! receipt record sealed onto the run's admission record under the
//! kernel `records` chain law. The chain
//! `[admission_record, materialization_record]` (and the Governor's
//! exported decision chain, via `graphapp::kernel_export`) is exactly
//! what Proof Ledger ingestion (task 2.6, design §3) appends — this
//! module stops at sealing the records; the PL append is 2.6's.

use graphapp::merge::{
    EvidenceClass, EvidenceRef, Governor, MergeProposal, Verdict as GovVerdict,
};
use graphapp::sha256::sha256;
use graphapp::util::hex32;
use graphapp::ScMsg;
use ref_guards::claims::{
    Claim, ClaimError, ClaimState, Component, GateVerdict, MutationClass, PromotionGate,
};
use ref_guards::packet::{self, AuthorityClass, ControlPacket, Effect, PacketError};
use ref_guards::records;
use ref_guards::resource::Op;
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashMap};

use crate::AssembledRun;

// ---------------------------------------------------------------------------
// The trinary verdict (design §4)
// ---------------------------------------------------------------------------

/// The resolver's verdict type: lucidota-core `gate.rs`'s trinary
/// vocabulary — Proven / Disproven / Unknown, nothing else — which
/// design §4 names as the resolver's type ("the trinary verdict becomes
/// the resolver's type").
///
/// Re-declared here rather than imported from lucidota-core: that crate
/// is a standalone crate outside this workspace, and §4 retires its
/// gate *as a decision path* — what survives is the vocabulary, and a
/// three-variant enum is not worth coupling the composition to the
/// whole crate (fleet, correction store, and the retired gate itself)
/// to import. Same reason the kernel's `PromotionGate::decide_with`
/// still takes a boolean resolver in this wave: §4 schedules that type
/// change for the kernel under the Precision Remainder discipline
/// (finding ID + regression test + frozen sweep), not for this lane.
/// The bridge is [`EvidenceResolution`]: the composition resolves
/// trinary, and the boolean the kernel gate consumes is exactly
/// `verdict == Proven` per entry — Unknown fails closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Proven,
    Disproven,
    Unknown,
}

// ---------------------------------------------------------------------------
// Evidence store — the host's dereferenceable artifacts
// ---------------------------------------------------------------------------

/// One artifact in the host's evidence store: the bytes, the issuer
/// that stands behind them, and the digest they were registered under.
/// The registered digest is a *claim about* the bytes (design §4:
/// caller labels may be submitted, they are never believed) — the
/// resolver recomputes the SHA-256 at dereference time, every time.
#[derive(Clone, Debug)]
pub struct EvidenceArtifact {
    pub claimed_digest: [u8; 32],
    pub issuer: String,
    pub bytes: Vec<u8>,
}

/// The host-side store the resolver dereferences external evidence
/// refs against. Journal-internal refs do not live here: they are
/// verified against the trusted engine journal's digest set, the same
/// set the Governor's selection receives.
#[derive(Default)]
pub struct EvidenceStore {
    by_digest: HashMap<[u8; 32], EvidenceArtifact>,
}

impl EvidenceStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an artifact honestly: its digest is computed from the
    /// bytes. Returns the digest a proposal should cite.
    pub fn register(&mut self, issuer: &str, bytes: Vec<u8>) -> [u8; 32] {
        let digest = sha256(&bytes);
        self.insert_claimed(digest, issuer, bytes);
        digest
    }

    /// Insert an artifact under a claimed digest without trusting the
    /// claim — this models a store that was handed bytes under a name,
    /// and is how a hash mismatch can exist at all. Resolution never
    /// trusts it: the hash is recomputed and compared (the Claim
    /// Reconciler's probe discipline: a probe must name a real artifact
    /// whose SHA-256 matches, or it is refused).
    pub fn insert_claimed(&mut self, claimed_digest: [u8; 32], issuer: &str, bytes: Vec<u8>) {
        self.by_digest.insert(
            claimed_digest,
            EvidenceArtifact {
                claimed_digest,
                issuer: issuer.to_string(),
                bytes,
            },
        );
    }

    pub fn get(&self, digest: &[u8; 32]) -> Option<&EvidenceArtifact> {
        self.by_digest.get(digest)
    }
}

// ---------------------------------------------------------------------------
// Trinary resolution (design §4 over Claim Reconciler dereferencing)
// ---------------------------------------------------------------------------

/// One evidence ref, resolved.
#[derive(Clone, Debug)]
pub struct EvidenceItem {
    pub reference: EvidenceRef,
    pub verdict: Verdict,
    pub note: String,
}

/// The resolution of a proposal's whole evidence set.
///
/// Aggregation follows lucidota-core's gate shape, tightened by design
/// §4: contradiction beats support (any `Disproven` ⇒ `Disproven`);
/// `Proven` requires *every* load-bearing item `Proven` — one verified
/// item among unknowns proves nothing; anything else is `Unknown`, and
/// Unknown fails closed at the gate. A proposal citing no evidence at
/// all is `Unknown` and flagged `claim_laundering_suspect` — §4 absorbs
/// lucidota-core's laundering rule: a claim with no evidence is not
/// merely unproven, it is flagged.
#[derive(Clone, Debug)]
pub struct EvidenceResolution {
    pub items: Vec<EvidenceItem>,
    pub verdict: Verdict,
    pub claim_laundering_suspect: bool,
}

impl EvidenceResolution {
    pub fn proven(&self) -> bool {
        self.verdict == Verdict::Proven
    }
}

/// Dereference every evidence ref of `proposal` and return the trinary
/// verdict per item plus the aggregate.
///
/// `proposer` is the identity the composition attributes the proposal
/// to — self-attestation is detected here, in the resolver, by
/// comparing it against each external artifact's recorded issuer: an
/// artifact whose issuer is the proposer is the proposer attesting
/// their own claim, and the Claim Reconciler's rule applies — refused:
/// it proves nothing (verdict `Unknown`, refusal named in the note),
/// so a claim resting only on self-attested evidence can never reach
/// `Proven` (K10).
///
/// Journal-internal refs are attested by the substrate journal itself,
/// not by the proposer: `Proven` iff the digest names a record of the
/// trusted engine journal (`journal_digests`, the set selection was
/// given), `Unknown` otherwise.
pub fn resolve_evidence(
    proposal: &MergeProposal,
    proposer: &str,
    store: &EvidenceStore,
    journal_digests: &BTreeSet<[u8; 32]>,
) -> EvidenceResolution {
    let mut items: Vec<EvidenceItem> = Vec::with_capacity(proposal.evidence_refs.len());
    for r in &proposal.evidence_refs {
        let (verdict, note) = match r.class {
            EvidenceClass::JournalInternal => {
                if journal_digests.contains(&r.digest) {
                    (
                        Verdict::Proven,
                        "names a record of the trusted engine journal".to_string(),
                    )
                } else {
                    (
                        Verdict::Unknown,
                        "journal-internal ref names no digest of the trusted engine journal"
                            .to_string(),
                    )
                }
            }
            EvidenceClass::External => match store.get(&r.digest) {
                None => (
                    Verdict::Unknown,
                    "no artifact under the cited digest — the evidence does not exist"
                        .to_string(),
                ),
                Some(a) => {
                    let actual = sha256(&a.bytes);
                    if actual != r.digest {
                        (
                            Verdict::Disproven,
                            format!(
                                "artifact under the cited digest hashes to {} — the citation is false",
                                hex32(&actual)
                            ),
                        )
                    } else if a.issuer == proposer {
                        (
                            Verdict::Unknown,
                            format!(
                                "self-attested evidence refused: issuer {proposer} is the proposer (K10)"
                            ),
                        )
                    } else {
                        (
                            Verdict::Proven,
                            format!(
                                "artifact hash-matches; issuer {} is independent of proposer {proposer}",
                                a.issuer
                            ),
                        )
                    }
                }
            },
        };
        items.push(EvidenceItem {
            reference: *r,
            verdict,
            note,
        });
    }
    let claim_laundering_suspect = items.is_empty();
    let verdict = if items.iter().any(|i| i.verdict == Verdict::Disproven) {
        Verdict::Disproven
    } else if !items.is_empty() && items.iter().all(|i| i.verdict == Verdict::Proven) {
        Verdict::Proven
    } else {
        Verdict::Unknown
    };
    EvidenceResolution {
        items,
        verdict,
        claim_laundering_suspect,
    }
}

// ---------------------------------------------------------------------------
// Proposal → kernel Claim (§1.3 step 1)
// ---------------------------------------------------------------------------

/// The claim provenance entry for one evidence ref — the same
/// prefix discipline as the Governor's own kernel export
/// (`decision:`/`policy:`/`grant:`), so a resolver can dispatch on
/// artifact class from the entry alone.
pub fn evidence_provenance_entry(r: &EvidenceRef) -> String {
    let class = match r.class {
        EvidenceClass::JournalInternal => "journal-internal",
        EvidenceClass::External => "external",
    };
    format!("evidence:{}:{class}", hex32(&r.digest))
}

/// The claim provenance entry for the policy a decision is judged
/// under.
pub fn policy_provenance_entry(policy_digest: &[u8; 32]) -> String {
    format!("policy:{}", hex32(policy_digest))
}

/// Build the kernel `Claim` a merge proposal makes: "this proposal
/// applies to its target under this policy", resting on its evidence
/// refs plus the policy digest. Construction goes through
/// `Claim::new`, so the kernel's construction law applies unchanged —
/// non-blank text, and a `Claim`-state claim must carry provenance
/// (it always does: the policy entry alone guarantees non-emptiness,
/// so even a zero-evidence proposal is constructible — and then
/// unprovable, per the laundering rule in [`resolve_evidence`]).
pub fn proposal_claim(
    proposal: &MergeProposal,
    policy_digest: &[u8; 32],
) -> Result<Claim, ClaimError> {
    let mut provenance: Vec<String> = proposal
        .evidence_refs
        .iter()
        .map(evidence_provenance_entry)
        .collect();
    provenance.push(policy_provenance_entry(policy_digest));
    let text = format!(
        "merge proposal {} applies {:?} to target {} under policy {}",
        hex32(&proposal.proposal_id),
        proposal.kind,
        proposal.target,
        hex32(policy_digest)
    );
    Claim::new(ClaimState::Claim, text, provenance, None)
}

// ---------------------------------------------------------------------------
// The materialization packet (§1.3 step 3)
// ---------------------------------------------------------------------------

/// Lane/action the materialization packet is minted under.
pub const MATERIALIZE_LANE: &str = "merge";
pub const MATERIALIZE_ACTION: &str = "materialize";

/// The binding digest for a proposal's materialization packet: the
/// kernel `op_digest` over a call-op naming the SHA-256 of the
/// proposal's canonical `encode()` — the packet authorizes *this
/// proposal's bytes*, so authority for one proposal never transfers
/// to another, even of the same kind (§1.3 step 3).
pub fn proposal_binding_digest(proposal: &MergeProposal) -> String {
    let encode_digest = sha256(&proposal.encode());
    let op = Op::Call {
        name: format!("proposal:{}", hex32(&encode_digest)),
    };
    packet::op_digest(MATERIALIZE_ACTION, Effect::GraphMaterialize, &op)
}

/// Mint the materialization packet for `proposal` from an assembled
/// run — at the host boundary, under the run's grant (task 2.3's
/// grant-required mint), requesting Operator (the minimum authority
/// `Effect::GraphMaterialize` demands; the grant cap decides what is
/// actually derived).
pub fn materialization_packet(
    run: &AssembledRun,
    proposal: &MergeProposal,
    prev_hash: Option<String>,
) -> Result<ControlPacket, PacketError> {
    run.mint_packet_with_digest(
        MATERIALIZE_LANE,
        MATERIALIZE_ACTION,
        Effect::GraphMaterialize,
        AuthorityClass::Operator,
        &proposal_binding_digest(proposal),
        prev_hash,
    )
}

// ---------------------------------------------------------------------------
// The materialization gate (§1.3 steps 2–3)
// ---------------------------------------------------------------------------

/// The registered materializer component the kernel `PromotionGate`
/// checks: this composition, class `Materializer` — the only class
/// whose effect matrix allows `GraphMaterialize`.
pub const MATERIALIZER_NAME: &str = "guardwire-graph";
pub const MATERIALIZER_CONTRACT: &str =
    "graphapp Governor materialization behind evidence + packet (WIRING-DESIGN §1.3)";

/// Record kind tag for a materialization receipt.
pub const MATERIALIZE_RECORD_KIND: &str = "materialization";
/// Fields a materialization record must carry (§56 admission).
pub const MATERIALIZE_RECORD_REQUIRED: &[&str] = &[
    "kind",
    "proposal_id",
    "decision_digest",
    "packet_hash",
    "evidence_verdict",
];
/// The materialization record allowlist (§56).
pub const MATERIALIZE_RECORD_ALLOWED: &[&str] = &[
    "kind",
    "proposal_id",
    "decision_digest",
    "packet_hash",
    "evidence_verdict",
    "evidence_items",
    "claim_laundering_suspect",
    "application_message",
    "prev_hash",
    "hash",
];

#[derive(Debug)]
pub enum MaterializeError {
    /// The Governor has sealed no decision for this proposal.
    NoDecision([u8; 32]),
    /// The Governor's decision is not `Accept` — materialization is
    /// not the seam that second-guesses selection.
    NotAccepted([u8; 32]),
    /// The evidence did not resolve `Proven` (K01/K10). Carries the
    /// full per-item resolution: what was missing, false, or refused,
    /// item by item.
    EvidenceNotProven(EvidenceResolution),
    /// The presented packet authorizes a different effect.
    WrongEffect(Effect),
    /// The presented packet's binding digest names a different
    /// operation — e.g. a packet minted for another proposal.
    PacketBindingMismatch,
    /// The presented packet does not verify under the host key.
    Packet(PacketError),
    /// The kernel promotion gate refused (or held) the claim.
    PromotionRefused(String),
    /// The proposal's claim could not be constructed under kernel law.
    Claim(ClaimError),
    /// The materialization receipt record failed §56 admission.
    Record(String),
}

impl std::fmt::Display for MaterializeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MaterializeError::NoDecision(id) => {
                write!(f, "no governor decision for proposal {}", hex32(id))
            }
            MaterializeError::NotAccepted(id) => {
                write!(f, "proposal {} was not accepted by the governor", hex32(id))
            }
            MaterializeError::EvidenceNotProven(r) => {
                write!(f, "evidence resolved {:?}, not Proven", r.verdict)
            }
            MaterializeError::WrongEffect(e) => {
                write!(f, "packet effect is {e:?}, not GraphMaterialize")
            }
            MaterializeError::PacketBindingMismatch => {
                write!(f, "packet op_digest does not bind this proposal")
            }
            MaterializeError::Packet(e) => write!(f, "packet refused: {e:?}"),
            MaterializeError::PromotionRefused(r) => write!(f, "promotion refused: {r}"),
            MaterializeError::Claim(e) => write!(f, "claim construction refused: {e:?}"),
            MaterializeError::Record(e) => write!(f, "materialization record refused: {e}"),
        }
    }
}

impl std::error::Error for MaterializeError {}

/// A materialization that took effect: the substrate message the
/// proposal applies as (where the substrate has one), the sealed
/// receipt record, and the evidence resolution the decision rested on.
#[derive(Debug)]
pub struct Materialized {
    pub message: Option<ScMsg>,
    pub record: Map<String, Value>,
    pub resolution: EvidenceResolution,
    pub decision_digest: String,
}

/// Gate a Governor `Accept` decision into materialization.
///
/// Order is deliberate: the decision is checked first (this seam never
/// applies what selection did not accept), then the evidence is
/// dereferenced and must resolve `Proven`, then the packet is verified
/// and its binding checked, then the kernel `PromotionGate` decides
/// the claim under the packet's derived authority — and only on
/// `Promote` does `mark_applied` run and `application_message` get
/// computed. Every refusal leaves the Governor untouched: the proposal
/// stays in-flight, decided but not applied.
pub fn materialize(
    run: &AssembledRun,
    governor: &mut Governor,
    proposal: &MergeProposal,
    proposer: &str,
    store: &EvidenceStore,
    journal_digests: &BTreeSet<[u8; 32]>,
    packet: &ControlPacket,
    tick: u64,
) -> Result<Materialized, MaterializeError> {
    // 1. The decision must exist and be Accept.
    let decision = governor
        .journal()
        .decision_for(&proposal.proposal_id)
        .cloned()
        .ok_or(MaterializeError::NoDecision(proposal.proposal_id))?;
    if decision.verdict != GovVerdict::Accept {
        return Err(MaterializeError::NotAccepted(proposal.proposal_id));
    }
    let decision_digest = hex32(&decision.digest);

    // 2. The claim, and its evidence, dereferenced.
    let policy_digest = governor.policy_digest();
    let claim = proposal_claim(proposal, &policy_digest).map_err(MaterializeError::Claim)?;
    let resolution = resolve_evidence(proposal, proposer, store, journal_digests);
    if !resolution.proven() {
        return Err(MaterializeError::EvidenceNotProven(resolution));
    }

    // 3. The packet: right effect, verifies under the host key PINNED to
    //    the host's current clause set (task 3.6 — a packet from before a
    //    policy rotation is refused with ClauseSetMismatch), and bound to
    //    THIS proposal's encode() digest.
    if packet.effect != Effect::GraphMaterialize {
        return Err(MaterializeError::WrongEffect(packet.effect));
    }
    packet
        .verify_pinned(&run.packet_key, run.now, Some(&run.clause_set))
        .map_err(MaterializeError::Packet)?;
    if packet.op_digest != proposal_binding_digest(proposal) {
        return Err(MaterializeError::PacketBindingMismatch);
    }

    // 4. The kernel promotion gate decides, with the trinary
    //    resolution behind its boolean resolver: an entry resolves
    //    exactly when its trinary verdict is Proven (the policy entry
    //    resolves against the governor's live policy digest).
    let policy_entry = policy_provenance_entry(&policy_digest);
    let item_verdicts: HashMap<String, Verdict> = resolution
        .items
        .iter()
        .map(|i| (evidence_provenance_entry(&i.reference), i.verdict))
        .collect();
    let gate = PromotionGate::new(vec![Component {
        name: MATERIALIZER_NAME.to_string(),
        class: MutationClass::Materializer,
        contract: MATERIALIZER_CONTRACT.to_string(),
    }]);
    let resolve = |entry: &str| -> bool {
        if entry == policy_entry {
            return true;
        }
        item_verdicts
            .get(entry)
            .map(|v| *v == Verdict::Proven)
            .unwrap_or(false)
    };
    match gate.decide_with(&claim, packet.authorized_by, MATERIALIZER_NAME, &resolve) {
        GateVerdict::Promote => {}
        GateVerdict::Refuse(r) => return Err(MaterializeError::PromotionRefused(r)),
        GateVerdict::HoldCandidate => {
            return Err(MaterializeError::PromotionRefused(
                "claim held as candidate — not promotable".to_string(),
            ))
        }
    }

    // 5. Materialize: the governor transition and the substrate
    //    message happen only here, behind every gate above.
    governor.mark_applied(tick, &proposal.proposal_id);
    let message = graphapp::merge::application_message(proposal);

    // 6. The receipt: a materialization record sealed onto the run's
    //    admission record under the kernel records law — the chain
    //    task 2.6 appends to Proof Ledger (see module docs).
    let mut record = Map::new();
    record.insert("kind".into(), json!(MATERIALIZE_RECORD_KIND));
    record.insert(
        "proposal_id".into(),
        json!(hex32(&proposal.proposal_id)),
    );
    record.insert("decision_digest".into(), json!(decision_digest));
    record.insert("packet_hash".into(), json!(packet.packet_hash));
    record.insert("evidence_verdict".into(), json!("Proven"));
    record.insert(
        "evidence_items".into(),
        json!(resolution.items.len() as u64),
    );
    record.insert(
        "claim_laundering_suspect".into(),
        json!(resolution.claim_laundering_suspect),
    );
    record.insert(
        "application_message".into(),
        match &message {
            Some(ScMsg::Correct { new_value }) => json!(format!("Correct({new_value})")),
            Some(ScMsg::Update {
                value,
                version,
                slot,
            }) => json!(format!("Update({value},{version},{slot})")),
            None => Value::Null,
        },
    );
    records::validate_record(
        MATERIALIZE_RECORD_KIND,
        &record,
        MATERIALIZE_RECORD_REQUIRED,
        MATERIALIZE_RECORD_ALLOWED,
    )
    .map_err(MaterializeError::Record)?;
    let head = run
        .admission_record
        .get("hash")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let record = records::seal(record, head.as_deref());

    Ok(Materialized {
        message,
        record,
        resolution,
        decision_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{admit_run_request, AssemblyOptions, Host, ResourcePolicy};
    use graphapp::merge::{
        GraphSnapshot, MergeKind, ProposalPayload, PropositionContext,
    };
    use graphapp::selfcorrect::ScGraph;
    use host_boundary::{CapabilityRef, PrincipalSpec, ResourcePolicyRef};
    use ref_guards::packet::AuthorityClass;
    use ref_guards::resource::Budgets;

    // -- fixtures ------------------------------------------------------

    fn spec(name: &str, caps: &[&str]) -> PrincipalSpec {
        PrincipalSpec {
            name: name.to_string(),
            display_name: format!("{name} (test)"),
            max_capabilities: caps.iter().map(|c| c.to_string()).collect(),
            audience: None,
        }
    }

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

    fn assembled_run(h: &Host) -> AssembledRun {
        let raw = serde_json::json!({
            "brief_markdown": "run the merge seam",
            "constraint_log": {"version": 1},
            "operation": {"kind": "ReceiptWrite", "path": "/data/out/report.json",
                          "content_sha256": "ab".repeat(32)},
            "claim_text": "the merge seam is gated"
        });
        let admitted = admit_run_request(&raw).unwrap();
        let worker = h.config().registry().principal("worker").unwrap();
        h.assemble(
            &admitted,
            &worker,
            &AssemblyOptions {
                max_class: AuthorityClass::Operator,
                grant_ttl_secs: 300,
                packet_ttl_secs: 300,
                max_attempts: 3,
                stall_limit: 3,
            },
        )
        .unwrap()
    }

    /// The hand-built 5-node graph of graphapp's own merge tests:
    /// evidence A=0, B=1; X=2 deps [0]; Y=3 deps [1]; Z=4 deps [2].
    fn small_graph() -> ScGraph {
        let mut g = ScGraph {
            n: 5,
            is_evidence: vec![true, true, false, false, false],
            evidence_value: vec![10, 20, 0, 0, 0],
            layer: vec![0, 0, 1, 1, 2],
            deps: vec![vec![], vec![], vec![0], vec![1], vec![2]],
            dependents: Vec::new(),
        };
        g.finalize();
        g
    }

    fn correct(
        proposer: u32,
        target: u32,
        value: i64,
        refs: Vec<EvidenceRef>,
    ) -> MergeProposal {
        MergeProposal::new(
            proposer,
            MergeKind::CorrectEvidence,
            target,
            PropositionContext::default(),
            ProposalPayload::SetValue { new_value: value },
            0,
            None,
            refs,
            Vec::new(),
        )
    }

    fn ext(digest: [u8; 32]) -> EvidenceRef {
        EvidenceRef {
            digest,
            class: EvidenceClass::External,
        }
    }

    /// A governor that has submitted and selected `proposals` against
    /// the small graph; every one of them must come back Accept (the
    /// seam under test is materialization, not selection).
    fn accepted_governor(
        proposals: &[MergeProposal],
        journal_digests: &BTreeSet<[u8; 32]>,
    ) -> Governor {
        let snap = GraphSnapshot::from_sc_graph(&small_graph());
        let mut gov = Governor::new(graphapp::merge::GovernorPolicy::default());
        for p in proposals {
            gov.submit(1, p.clone());
        }
        let decisions = gov.select(1, &snap, journal_digests);
        assert_eq!(decisions.len(), proposals.len());
        for d in &decisions {
            assert_eq!(d.verdict, GovVerdict::Accept, "fixture proposal must be accepted");
        }
        gov
    }

    fn no_digests() -> BTreeSet<[u8; 32]> {
        BTreeSet::new()
    }

    // -- the claim itself ----------------------------------------------

    #[test]
    fn proposal_claim_cites_evidence_and_policy_as_provenance() {
        let d = sha256(b"lab notebook page 4");
        let p = correct(7, 0, 111, vec![ext(d)]);
        let policy = graphapp::merge::GovernorPolicy::default().digest();
        let claim = proposal_claim(&p, &policy).unwrap();
        assert!(claim.promotable());
        assert_eq!(claim.provenance().len(), 2);
        assert_eq!(claim.provenance()[0], evidence_provenance_entry(&ext(d)));
        assert_eq!(claim.provenance()[1], policy_provenance_entry(&policy));
    }

    // -- (a) nonexistent evidence is not applied ------------------------

    #[test]
    fn nonexistent_evidence_is_not_applied() {
        let h = host();
        let run = assembled_run(&h);
        // The ref pins a digest; the store holds nothing under it.
        let p = correct(7, 0, 111, vec![ext(sha256(b"ghost artifact"))]);
        let mut gov = accepted_governor(&[p.clone()], &no_digests());
        let packet = materialization_packet(&run, &p, None).unwrap();
        let store = EvidenceStore::new();
        let err = materialize(&run, &mut gov, &p, "worker-7", &store, &no_digests(), &packet, 2)
            .err()
            .unwrap();
        match err {
            MaterializeError::EvidenceNotProven(r) => {
                assert_eq!(r.verdict, Verdict::Unknown);
                assert_eq!(r.items.len(), 1);
                assert_eq!(r.items[0].verdict, Verdict::Unknown);
            }
            other => panic!("expected EvidenceNotProven, got {other:?}"),
        }
        assert!(!gov.is_applied(&p.proposal_id));
    }

    // -- (b) self-attested evidence is not applied ----------------------

    #[test]
    fn self_attested_evidence_is_not_applied() {
        let h = host();
        let run = assembled_run(&h);
        let mut store = EvidenceStore::new();
        // The only evidence is issued by the proposer themselves.
        let digest = store.register("worker-7", b"trust me".to_vec());
        let p = correct(7, 0, 111, vec![ext(digest)]);
        let mut gov = accepted_governor(&[p.clone()], &no_digests());
        let packet = materialization_packet(&run, &p, None).unwrap();
        let err = materialize(&run, &mut gov, &p, "worker-7", &store, &no_digests(), &packet, 2)
            .err()
            .unwrap();
        match err {
            MaterializeError::EvidenceNotProven(r) => {
                assert_eq!(r.verdict, Verdict::Unknown);
                assert!(
                    r.items[0].note.contains("self-attested"),
                    "refusal must name self-attestation: {}",
                    r.items[0].note
                );
            }
            other => panic!("expected EvidenceNotProven, got {other:?}"),
        }
        assert!(!gov.is_applied(&p.proposal_id));
    }

    // -- (c) real independent evidence IS applied -----------------------

    #[test]
    fn independent_hash_matching_evidence_is_applied_and_receipted() {
        let h = host();
        let run = assembled_run(&h);
        let mut store = EvidenceStore::new();
        let digest = store.register("lab-notebook", b"observed value 111 at node 0".to_vec());
        let p = correct(7, 0, 111, vec![ext(digest)]);
        let mut gov = accepted_governor(&[p.clone()], &no_digests());
        let packet = materialization_packet(&run, &p, None).unwrap();
        let m = materialize(&run, &mut gov, &p, "worker-7", &store, &no_digests(), &packet, 2)
            .unwrap();
        assert!(gov.is_applied(&p.proposal_id));
        assert!(matches!(m.message, Some(ScMsg::Correct { new_value: 111 })));
        assert!(m.resolution.proven());

        // The DecisionRecord digest is in the run's receipt chain: the
        // materialization record names it, the chain back to the
        // admission record verifies, and the governor's own exported
        // decision chain carries the same digest.
        let decision = gov.journal().decision_for(&p.proposal_id).unwrap();
        assert_eq!(m.decision_digest, hex32(&decision.digest));
        assert_eq!(
            m.record.get("decision_digest").and_then(|v| v.as_str()),
            Some(m.decision_digest.as_str())
        );
        let chain = vec![run.admission_record.clone(), m.record.clone()];
        assert_eq!(records::verify_chain(&chain), Ok(2));
        let exported = graphapp::kernel_export::export_decision_chain(gov.journal()).unwrap();
        assert!(exported.iter().any(|r| {
            r.get("decision_digest").and_then(|v| v.as_str())
                == Some(m.decision_digest.as_str())
        }));
        assert_eq!(
            graphapp::kernel_export::verify_decision_chain(&exported),
            Ok(exported.len())
        );
    }

    // -- (3.6) a packet minted before a policy rotation is refused -------

    #[test]
    fn packet_from_a_superseded_clause_set_cannot_materialize() {
        // Host A mints the materialization packet under its clause set.
        let ha = host();
        let run_a = assembled_run(&ha);
        // Host B is the SAME host key and registry after a policy
        // rotation: its clause set has moved on.
        let mut hb = host();
        let next = packet::clause_set_digest(
            b"{\"base\":{\"constraints\":[]},\"log\":[[{\"op\":\"add\"}]]}\n",
            packet::EMPTY_PREDICATES_JSON,
        );
        hb.set_clause_set_digest(&next).unwrap();
        let run_b = assembled_run(&hb);

        let mut store = EvidenceStore::new();
        let digest = store.register("lab-notebook", b"observed value 111 at node 0".to_vec());
        let p = correct(7, 0, 111, vec![ext(digest)]);
        let mut gov = accepted_governor(&[p.clone()], &no_digests());
        // The packet is genuine (host A's key) and the evidence resolves
        // Proven — the ONLY thing wrong with it is its clause set.
        let packet = materialization_packet(&run_a, &p, None).unwrap();
        assert_eq!(packet.clause_set, packet::genesis_clause_set_digest());
        let err = materialize(&run_b, &mut gov, &p, "worker-7", &store, &no_digests(), &packet, 2)
            .err()
            .unwrap();
        assert!(
            matches!(err, MaterializeError::Packet(PacketError::ClauseSetMismatch)),
            "rotation must surface as the distinct mismatch error, got {err:?}"
        );
        assert!(!gov.is_applied(&p.proposal_id));
        // And the same packet still materializes under the un-rotated host.
        let mut gov2 = accepted_governor(&[p.clone()], &no_digests());
        let packet = materialization_packet(&run_a, &p, None).unwrap();
        assert!(materialize(&run_a, &mut gov2, &p, "worker-7", &store, &no_digests(), &packet, 2).is_ok());
        assert!(gov2.is_applied(&p.proposal_id));
    }

    // -- (d) a packet for proposal A cannot materialize proposal B ------

    #[test]
    fn packet_for_one_proposal_cannot_materialize_another() {
        let h = host();
        let run = assembled_run(&h);
        let mut store = EvidenceStore::new();
        let da = store.register("lab-notebook", b"evidence for A".to_vec());
        let db = store.register("lab-notebook", b"evidence for B".to_vec());
        let a = correct(7, 0, 111, vec![ext(da)]);
        let b = correct(7, 1, 222, vec![ext(db)]);
        let mut gov = accepted_governor(&[a.clone(), b.clone()], &no_digests());
        let packet_a = materialization_packet(&run, &a, None).unwrap();
        // A's packet presented for B: binding mismatch, B untouched.
        let err = materialize(&run, &mut gov, &b, "worker-7", &store, &no_digests(), &packet_a, 2)
            .err()
            .unwrap();
        assert!(
            matches!(err, MaterializeError::PacketBindingMismatch),
            "expected PacketBindingMismatch, got {err:?}"
        );
        assert!(!gov.is_applied(&b.proposal_id));
        // Control: B's own packet materializes B.
        let packet_b = materialization_packet(&run, &b, None).unwrap();
        assert_ne!(packet_a.op_digest, packet_b.op_digest);
        materialize(&run, &mut gov, &b, "worker-7", &store, &no_digests(), &packet_b, 2).unwrap();
        assert!(gov.is_applied(&b.proposal_id));
    }

    // -- the resolver's other teeth --------------------------------------

    #[test]
    fn hash_mismatched_evidence_disproves_and_blocks() {
        let h = host();
        let run = assembled_run(&h);
        let mut store = EvidenceStore::new();
        // Bytes planted under a digest they do not hash to.
        let claimed = sha256(b"the real observation");
        store.insert_claimed(claimed, "lab-notebook", b"a different observation".to_vec());
        let p = correct(7, 0, 111, vec![ext(claimed)]);
        let mut gov = accepted_governor(&[p.clone()], &no_digests());
        let packet = materialization_packet(&run, &p, None).unwrap();
        let err = materialize(&run, &mut gov, &p, "worker-7", &store, &no_digests(), &packet, 2)
            .err()
            .unwrap();
        match err {
            MaterializeError::EvidenceNotProven(r) => assert_eq!(r.verdict, Verdict::Disproven),
            other => panic!("expected EvidenceNotProven(Disproven), got {other:?}"),
        }
        assert!(!gov.is_applied(&p.proposal_id));
    }

    #[test]
    fn zero_evidence_is_unknown_and_a_laundering_suspect() {
        let h = host();
        let run = assembled_run(&h);
        let p = correct(7, 0, 111, vec![]);
        let mut gov = accepted_governor(&[p.clone()], &no_digests());
        let packet = materialization_packet(&run, &p, None).unwrap();
        let store = EvidenceStore::new();
        let err = materialize(&run, &mut gov, &p, "worker-7", &store, &no_digests(), &packet, 2)
            .err()
            .unwrap();
        match err {
            MaterializeError::EvidenceNotProven(r) => {
                assert_eq!(r.verdict, Verdict::Unknown);
                assert!(r.claim_laundering_suspect);
            }
            other => panic!("expected EvidenceNotProven, got {other:?}"),
        }
        assert!(!gov.is_applied(&p.proposal_id));
    }

    #[test]
    fn journal_internal_evidence_proves_against_the_trusted_journal() {
        let h = host();
        let run = assembled_run(&h);
        let digest = sha256(b"engine journal record 41");
        let p = correct(
            7,
            0,
            111,
            vec![EvidenceRef {
                digest,
                class: EvidenceClass::JournalInternal,
            }],
        );
        let mut digests = BTreeSet::new();
        digests.insert(digest);
        let mut gov = accepted_governor(&[p.clone()], &digests);
        let packet = materialization_packet(&run, &p, None).unwrap();
        let store = EvidenceStore::new();
        let m = materialize(&run, &mut gov, &p, "worker-7", &store, &digests, &packet, 2).unwrap();
        assert!(gov.is_applied(&p.proposal_id));
        assert_eq!(m.resolution.items[0].verdict, Verdict::Proven);
    }

    #[test]
    fn wrong_effect_and_foreign_key_packets_are_refused() {
        let h = host();
        let run = assembled_run(&h);
        let mut store = EvidenceStore::new();
        let digest = store.register("lab-notebook", b"evidence".to_vec());
        let p = correct(7, 0, 111, vec![ext(digest)]);
        let mut gov = accepted_governor(&[p.clone()], &no_digests());

        // A packet for the run's own file-write op: valid packet,
        // wrong effect for materialization.
        let write_packet = run
            .mint_packet(
                "graph",
                "write",
                Effect::ReceiptWrite,
                AuthorityClass::Operator,
                None,
            )
            .unwrap();
        let err = materialize(&run, &mut gov, &p, "worker-7", &store, &no_digests(), &write_packet, 2)
            .err()
            .unwrap();
        assert!(
            matches!(err, MaterializeError::WrongEffect(Effect::ReceiptWrite)),
            "got {err:?}"
        );

        // A materialization packet minted under a FOREIGN host's key:
        // right shape, right binding — unforgeability refuses it.
        let foreign = host_with_key([9u8; 32]);
        let foreign_run = assembled_run(&foreign);
        let foreign_packet = materialization_packet(&foreign_run, &p, None).unwrap();
        let err = materialize(&run, &mut gov, &p, "worker-7", &store, &no_digests(), &foreign_packet, 2)
            .err()
            .unwrap();
        assert!(
            matches!(err, MaterializeError::Packet(PacketError::BadHash)),
            "got {err:?}"
        );
        assert!(!gov.is_applied(&p.proposal_id));
    }

    fn host_with_key(key: [u8; 32]) -> Host {
        let mut h = Host::with_key(
            key,
            "foreign-key",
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
}
