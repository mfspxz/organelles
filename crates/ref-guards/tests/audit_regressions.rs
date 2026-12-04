//! Regression tests for the three external audit batches + the v3 critical review.
//! Every test names the finding it pins. If one of these fails, a closed hole reopened.
use ref_guards::{claims, clarify, packet, predicate, progress, records, replay, resource, taint, workflow};
use serde_json::{json, Map, Value};

fn key() -> packet::PacketKey { packet::PacketKey::from_secret(&[7u8; 32]) }
fn grant(who: &str, cap: packet::AuthorityClass) -> packet::MintGrant { key().issue_grant(who, cap, 3600, 0).unwrap() }

#[test]
fn filter_propagates_errors_so_negation_cannot_authorize() {
    // Audit: filter swallowed Err with unwrap_or(false); {"!": filter(bogus)} was true.
    let expr = json!({"!": {"filter": [[1], {"bogus_op": []}]}});
    assert!(predicate::eval(&expr, &json!({})).is_err());
    assert!(!predicate::completion_satisfied(&expr, &json!({})));
}

#[test]
fn max_min_are_integer_exact_beyond_f64() {
    // Audit: max/min compared through f64; 2^53 and 2^53+1 compared equal.
    let e = json!({"max": [9007199254740992u64, 9007199254740993u64]});
    assert_eq!(predicate::eval(&e, &json!({})).unwrap(), json!(9007199254740993u64));
    let e = json!({"min": [9007199254740993u64, 9007199254740992u64]});
    assert_eq!(predicate::eval(&e, &json!({})).unwrap(), json!(9007199254740992u64));
}

#[test]
fn integer_overflow_is_an_error_not_a_panic_or_wrap() {
    // Audit: i128 product of three large values overflowed.
    let e = json!({"*": [9000000000000000000i64, 9000000000000000000i64, 9000000000000000000i64]});
    assert!(predicate::eval(&e, &json!({})).is_err());
}

#[test]
fn deep_nesting_errors_instead_of_stack_overflow() {
    // Audit: unbounded recursion on nested expressions.
    let mut e = json!(true);
    for _ in 0..300 { e = json!({"!": e}); }
    assert!(predicate::eval(&e, &json!({})).is_err());
}

#[test]
fn substr_extreme_indices_do_not_panic() {
    // Audit: i64 overflow in substr index arithmetic.
    assert_eq!(predicate::eval(&json!({"substr": ["hello", 9223372036854775807i64]}), &json!({})).unwrap(), json!(""));
    assert!(predicate::eval(&json!({"substr": ["hello", 0, -9223372036854775808i64]}), &json!({})).is_ok());
}

#[test]
fn var_paths_must_be_strings_or_numbers() {
    // Audit: non-string var paths silently meant "whole object". Numbers index (upstream).
    assert_eq!(predicate::eval(&json!({"var": 1}), &json!(["a", "b"])).unwrap(), json!("b"));
    assert!(predicate::eval(&json!({"var": null}), &json!({})).is_err());
}

#[test]
fn chained_comparisons_check_every_link() {
    // Audit: {"<": [1,2,3,0]} ignored the final 0.
    assert_eq!(predicate::eval(&json!({"<": [1, 2, 3, 0]}), &json!({})).unwrap(), json!(false));
    assert_eq!(predicate::eval(&json!({"<": [1, 2, 3, 4]}), &json!({})).unwrap(), json!(true));
}

#[test]
fn diff_escapes_json_pointer_keys() {
    // Audit: keys containing ~ or / produced invalid pointers.
    let d = predicate::diff(&json!({"a/b": 1, "t~x": 2}), &json!({}));
    assert!(d.contains(&predicate::Diff::Missing("/a~1b".into())));
    assert!(d.contains(&predicate::Diff::Missing("/t~0x".into())));
}

#[test]
fn progress_guard_never_counts_past_its_budget() {
    // Audit: attempts += 1 could overflow/wrap at u32::MAX; begin() checks before incrementing.
    let mut g = progress::ProgressGuard::new(1, 1);
    assert_eq!(g.begin(), progress::Decision::Continue);
    assert_eq!(g.begin(), progress::Decision::Abort("attempt budget exhausted"));
    assert_eq!(g.attempts(), 1);
    // Audit: f64::MIN as a first progress reading is progress, not a stall (NEG_INFINITY sentinel).
    let mut g = progress::ProgressGuard::new(3, 1);
    assert_eq!(g.begin(), progress::Decision::Continue);
    assert_eq!(g.record(f64::MIN), progress::Decision::Continue);
}

#[test]
fn packet_hashes_are_keyed_length_prefixed_and_reject_empty_fields() {
    // Review: unkeyed hash (integrity, not authenticity) + '|' delimiter collisions.
    let op = resource::Op::Read { path: "/x".into() };
    let d1 = packet::op_digest("c", packet::Effect::Read, &op);
    let a = packet::ControlPacket::mint(&key(), &grant("z", packet::AuthorityClass::Operator), "a|b", "c", packet::Effect::Read, packet::AuthorityClass::Operator, &d1, None, Some(600), 0).unwrap();
    let b = packet::ControlPacket::mint(&key(), &grant("z", packet::AuthorityClass::Operator), "a", "b|c", packet::Effect::Read, packet::AuthorityClass::Operator, &d1, None, Some(600), 0).unwrap();
    assert_ne!(a.packet_hash, b.packet_hash); // delimiter collision is gone
    let foreign = packet::PacketKey::from_secret(&[9u8; 32]);
    assert_eq!(a.verify(&foreign, 0), Err(packet::PacketError::BadHash)); // wrong key cannot verify
    let mut empty = a.clone();
    empty.lane = String::new();
    assert_eq!(empty.verify(&key(), 0), Err(packet::PacketError::BadLane)); // verify re-checks empties
    // Saturating expiry: ttl near u64::MAX must not panic or wrap into the past.
    let p = packet::ControlPacket::mint(&key(), &key().issue_grant("z", packet::AuthorityClass::Operator, 600, u64::MAX - 1).unwrap(), "l", "act", packet::Effect::Read, packet::AuthorityClass::Operator, &d1, None, Some(u64::MAX), u64::MAX - 1).unwrap();
    assert!(p.verify(&key(), u64::MAX - 1).is_ok());
}

#[test]
fn workflow_transitions_respect_lease_expiry() {
    // Audit: transition() never checked lease_expires.
    let contracts = workflow::Contracts::new(vec![("q".into(), "k".into())]);
    let mut job = workflow::Job::enqueue(&contracts, "q", "k", "key1", 3).unwrap();
    job.lease("w1", 10, 0).unwrap();
    assert!(job.transition(workflow::JobStatus::Running, "w1", 11).is_err()); // expired
    assert!(job.transition(workflow::JobStatus::Running, "w1", 5).is_ok());
}

#[test]
fn idempotent_enqueue_validates_contract_and_kind_on_hit() {
    // Audit: the hit path skipped admits() and never compared kind.
    let contracts = workflow::Contracts::new(vec![("q".into(), "a".into()), ("q".into(), "b".into())]);
    let mut book = vec![];
    workflow::Job::enqueue_idempotent(&mut book, &contracts, "q", "a", "k1", 3).unwrap();
    assert!(workflow::Job::enqueue_idempotent(&mut book, &contracts, "q", "b", "k1", 3).is_err()); // same key, different kind
    let contracts2 = workflow::Contracts::new(vec![("q".into(), "b".into())]);
    assert!(workflow::Job::enqueue_idempotent(&mut book, &contracts2, "q", "a", "k1", 3).is_err()); // kind no longer admitted
}

#[test]
fn combine_keeps_the_worse_sources_tag_so_attestation_survives() {
    // Audit: Operator + VerifiedTool combined to tag=None and failed host attestation.
    let root = taint::RootMint::from_secret(&[7u8; 32]);
    let a = taint::Tainted::from_operator(1, "op", &root.operator());
    let b = taint::Tainted::from_tool(2, "tool", &root.tool());
    let c = a.combine(b, |x, y| x + y);
    assert_eq!(c.source(), taint::Source::VerifiedTool);
    assert!(root.attest(&c));
}

#[test]
fn resource_guard_construction_fails_closed_and_budgets_cannot_overflow() {
    // Audit: unresolvable protect paths were silently dropped by filter_map.
    assert!(resource::ResourceGuard::new(vec!["/data".into()], vec!["relative/secret".into()], resource::Budgets::default()).is_err());
    assert!(resource::ResourceGuard::new(vec!["/data".into()], vec!["/data/../../etc".into()], resource::Budgets::default()).is_err());
    // Audit: usage + bytes wrapped past u64::MAX.
    let mut g = resource::ResourceGuard::new(vec!["/data".into()], vec![], resource::Budgets { disk_bytes: u64::MAX, calls: 10 }).unwrap();
    let w = |bytes| resource::Op::Write { path: "/data/x".into(), bytes, digest: "d".into() };
    assert!(g.check(&w(u64::MAX)).is_ok());
    assert!(g.check(&w(1)).is_err());
}

#[test]
fn validate_record_rejects_null_required_fields() {
    // Audit: Some(Value::Null) fell through the `_ => {}` arm.
    let mut e = Map::new();
    e.insert("kind".into(), Value::String("note".into()));
    e.insert("evidence".into(), Value::Null);
    assert!(records::validate_record("note", &e, &["evidence"], &["kind", "evidence"]).is_err());
}

#[test]
fn patch_requires_values_and_valid_pointers() {
    // Audit: add/replace defaulted a missing "value" to Null; ptr() accepted non-pointers.
    let mut doc = json!({"a": 1});
    assert!(replay::apply_patch(&mut doc, &json!([{"op": "add", "path": "/b"}])).is_err());
    assert!(replay::apply_patch(&mut doc, &json!([{"op": "replace", "path": "/a"}])).is_err());
    assert!(replay::apply_patch(&mut doc, &json!([{"op": "test", "path": "a", "value": 1}])).is_err());
    assert_eq!(doc, json!({"a": 1}));
}

#[test]
fn canonical_hash_ignores_key_order() {
    // Audit: hashing Value::to_string() depended on serde_json's preserve_order feature.
    let a = json!({"x": 1, "y": {"b": 2, "a": 3}});
    let mut m = Map::new();
    m.insert("y".into(), json!({"a": 3, "b": 2}));
    m.insert("x".into(), json!(1));
    assert_eq!(replay::canonical_hash(&a), replay::canonical_hash(&Value::Object(m)));
}

#[test]
fn malformed_durations_fail_closed() {
    // Audit: "2..5 hours" parsed as 0.0 and passed as a short lane.
    let brief = "# Brief\n\n## Estimated duration\n\n2..5 hours\n";
    assert!(matches!(clarify::evaluate(brief, 30.0, 3), clarify::Verdict::Fail(clarify::FailReason::NoParsableDuration)));
}

#[test]
fn clarification_labels_beyond_q3_parse() {
    // Audit: labeled() hardcoded suffixes 1-3, so required_pairs > 3 could never pass.
    let brief = "# Brief\n\n## Estimated duration\n\n2 hours\n\n## Clarifying gate\n\n\
        Q1: a?\nA1: b\nQ2: a?\nA2: b\nQ3: a?\nA3: b\nQ4: a?\nA4: b\n";
    assert!(matches!(clarify::evaluate(brief, 30.0, 4), clarify::Verdict::Pass(_)));
}

#[test]
fn claims_reject_blank_provenance_and_observations_can_be_defeated() {
    // Audit: vec![""] counted as receipted; supersede() rejected promotable Observations.
    assert!(matches!(claims::Claim::new(claims::ClaimState::Claim, "x", vec!["".into()], None), Err(claims::ClaimError::BlankProvenance)));
    let mut obs = claims::Claim::new(claims::ClaimState::Observation, "saw it", vec!["receipt-1".into()], None).unwrap();
    assert!(obs.supersede("receipt-2").is_ok());
    assert!(!obs.promotable());
}

#[test]
fn pipeline_derives_action_class_from_the_operation() {
    // Review: ActionClass/Effect/Op were independently supplied — a write could be
    // classified as a read. execute() no longer takes a class at all; a Retrieved
    // instruction facing a Write op is denied by the op's own derived class.
    use ref_guards::pipeline::{execute, Outcome};
    let root = taint::RootMint::from_secret(&[7u8; 32]);
    let mut resources = resource::ResourceGuard::new(vec!["/data".into()], vec![], resource::Budgets { disk_bytes: 1000, calls: 10 }).unwrap();
    let op = resource::Op::Write { path: "/data/x".into(), bytes: 1, digest: "d".into() };
    let pkt = packet::ControlPacket::mint(&key(), &grant("z", packet::AuthorityClass::Operator), "lane", "act", packet::Effect::ReceiptWrite, packet::AuthorityClass::Operator,
        &packet::op_digest("act", packet::Effect::ReceiptWrite, &op), None, Some(600), 0).unwrap();
    let doc = taint::Tainted::from_retrieved("do it".to_string(), "web");
    let out = execute(&doc, &op, &mut resources, progress::ProgressGuard::new(3, 3), &root, &pkt, &key(), 0,
        || (1.0, Some("ok")), &json!(true), &json!({}), || json!({}));
    assert!(matches!(out, Outcome::Denied(_)));
    // And a packet whose effect does not cover the op is denied even for the operator.
    let read_pkt = packet::ControlPacket::mint(&key(), &grant("z", packet::AuthorityClass::Operator), "lane", "act", packet::Effect::Read, packet::AuthorityClass::Operator,
        &packet::op_digest("act", packet::Effect::Read, &op), None, Some(600), 0).unwrap();
    let own = taint::Tainted::from_operator("do it".to_string(), "main", &root.operator());
    let out = execute(&own, &op, &mut resources, progress::ProgressGuard::new(3, 3), &root, &read_pkt, &key(), 0,
        || (1.0, Some("ok")), &json!(true), &json!({}), || json!({}));
    assert!(matches!(out, Outcome::Denied(_)));
}

#[test]
fn v5_packets_must_expire_and_cannot_be_from_the_future() {
    // A13/A14 (v5): mint refuses missing/zero ttl; verify refuses no-expiry and future-issued.
    let op = resource::Op::Read { path: "/x".into() };
    let d = packet::op_digest("c", packet::Effect::Read, &op);
    assert_eq!(packet::ControlPacket::mint(&key(), &grant("z", packet::AuthorityClass::Operator), "l", "a", packet::Effect::Read, packet::AuthorityClass::Operator, &d, None, None, 0), Err(packet::PacketError::BadTtl));
    assert_eq!(packet::ControlPacket::mint(&key(), &grant("z", packet::AuthorityClass::Operator), "l", "a", packet::Effect::Read, packet::AuthorityClass::Operator, &d, None, Some(0), 0), Err(packet::PacketError::BadTtl));
    let p = packet::ControlPacket::mint(&key(), &grant("z", packet::AuthorityClass::Operator), "l", "a", packet::Effect::Read, packet::AuthorityClass::Operator, &d, None, Some(60), 100).unwrap();
    assert_eq!(p.verify(&key(), 50), Err(packet::PacketError::NotYetValid));
    let mut noexp = p.clone();
    noexp.expires_at = None;
    noexp.packet_hash = p.packet_hash.clone();
    assert!(matches!(noexp.verify(&key(), 100), Err(packet::PacketError::BadHash | packet::PacketError::BadTtl)));
}

#[test]
fn v5_zero_attempt_jobs_and_blank_claims_are_construction_errors() {
    // W17/K17 (v5).
    let contracts = workflow::Contracts::new(vec![("q".into(), "k".into())]);
    assert!(matches!(workflow::Job::enqueue(&contracts, "q", "k", "key", 0), Err(workflow::WorkflowError::ZeroAttempts)));
    assert!(matches!(claims::Claim::new(claims::ClaimState::Observation, "  ", vec![], None), Err(claims::ClaimError::BlankText)));
}

#[test]
fn v5_division_and_modulo_by_zero_are_errors() {
    // P08/P09 (v5): never null, never infinity.
    assert!(predicate::eval(&json!({"/": [1, 0]}), &json!({})).is_err());
    assert!(predicate::eval(&json!({"%": [5, 0]}), &json!({})).is_err());
    assert!(predicate::eval(&json!({"%": [5.5, 0.0]}), &json!({})).is_err());
}

#[test]
fn v5_nonfinite_progress_consumes_the_stall_budget() {
    // G03 (v5): NaN never resets the stall counter.
    let mut g = progress::ProgressGuard::new(5, 2);
    assert_eq!(g.begin(), progress::Decision::Continue);
    assert_eq!(g.record(f64::NAN), progress::Decision::Continue);
    assert_eq!(g.record(f64::INFINITY), progress::Decision::Abort("no measurable progress"));
}

#[test]
fn v6_cross_root_combination_loses_attestation() {
    // T04 (AUDIT_2 harvest, merged rule): same-root cross-class composition still
    // attests (v4 behavior); cross-root composition attests under NEITHER root.
    let a = taint::RootMint::from_secret(&[7u8; 32]);
    let b = taint::RootMint::from_secret(&[9u8; 32]);
    let x = taint::Tainted::from_operator(1, "op", &a.operator());
    let y = taint::Tainted::from_tool(2, "tool", &b.tool());
    let c = x.combine(y, |p, q| p + q);
    assert!(!a.attest(&c));
    assert!(!b.attest(&c));
}

#[test]
fn v6_missing_some_validates_count_keys_and_depth() {
    // P14/P19/P13 (v6): invalid count errors, non-array keys error, and key
    // expressions share the caller's depth budget instead of resetting it.
    assert!(predicate::eval(&json!({"missing_some": ["x", ["a"]]}), &json!({})).is_err());
    assert!(predicate::eval(&json!({"missing_some": [1, "a"]}), &json!({})).is_err());
    assert_eq!(predicate::eval(&json!({"missing_some": [1, ["a", "b"]]}), &json!({"a": 1})).unwrap(), json!([]));
    let mut e = json!({"missing_some": [1, ["a"]]});
    for _ in 0..200 { e = json!({"missing_some": [1, [e]]}); }
    assert!(predicate::eval(&e, &json!({"a": 1})).is_err()); // depth, not stack overflow
}

#[test]
fn v6_work_budget_bounds_wide_shallow_amplification() {
    // P17/P18 (v6): a map over a huge array amplifies work without depth; the
    // cumulative budget must cut it off with an error, not a hang.
    let big: Vec<serde_json::Value> = (0..200_000).map(|i| json!(i)).collect();
    let data = json!({"xs": big});
    let expr = json!({"map": [{"var": "xs"}, {"+": [{"var": ""}, 1]}]});
    assert!(predicate::eval(&expr, &data).is_err());
    // ...while ordinary predicates stay far inside the budget.
    assert_eq!(predicate::eval(&json!({"==": [{"var": "a"}, 1]}), &json!({"a": 1})).unwrap(), json!(true));
}

#[test]
fn v7_mint_requires_a_verified_grant_and_derives_authority_from_it() {
    // A06 (wave 2.3): there is no caller-supplied-authority mint. The packet's class
    // is derived from the grant's cap; the grant is keyed, expiring, and host-issued.
    let op = resource::Op::Read { path: "/x".into() };
    let d = packet::op_digest("c", packet::Effect::Read, &op);
    // (1) Grant capped below the effect minimum is refused, even requesting Operator.
    let policy = key().issue_grant("policy-bot", packet::AuthorityClass::Policy, 600, 0).unwrap();
    assert_eq!(packet::ControlPacket::mint(&key(), &policy, "l", "a", packet::Effect::GraphMaterialize,
        packet::AuthorityClass::Operator, &d, None, Some(60), 10), Err(packet::PacketError::InsufficientAuthority));
    // (2) The class is DERIVED from the grant: an Operator request under a Policy
    // grant mints a Policy packet, authored by the grant's grantee — not the caller.
    let p = packet::ControlPacket::mint(&key(), &policy, "l", "a", packet::Effect::Enqueue,
        packet::AuthorityClass::Operator, &d, None, Some(60), 10).unwrap();
    assert_eq!(p.authorized_by, packet::AuthorityClass::Policy);
    assert_eq!(p.authorized_by_id, "policy-bot");
    assert!(p.verify(&key(), 10).is_ok());
    // (3) An expired grant is refused at mint.
    let stale = key().issue_grant("z", packet::AuthorityClass::Operator, 60, 0).unwrap();
    assert_eq!(packet::ControlPacket::mint(&key(), &stale, "l", "a", packet::Effect::Read,
        packet::AuthorityClass::Operator, &d, None, Some(60), 100), Err(packet::PacketError::GrantExpired));
    // (4) A grant from a different key is refused at mint.
    let foreign = packet::PacketKey::from_secret(&[9u8; 32]).issue_grant("z", packet::AuthorityClass::Operator, 600, 0).unwrap();
    assert_eq!(packet::ControlPacket::mint(&key(), &foreign, "l", "a", packet::Effect::Read,
        packet::AuthorityClass::Operator, &d, None, Some(60), 10), Err(packet::PacketError::BadGrant));
    // And a grant is never issued without a lifetime or a grantee.
    assert_eq!(key().issue_grant("z", packet::AuthorityClass::Operator, 0, 0), Err(packet::PacketError::BadTtl));
    assert_eq!(key().issue_grant("", packet::AuthorityClass::Operator, 60, 0), Err(packet::PacketError::BadGrant));
}
