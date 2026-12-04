use guardwire::run_scenario;
use std::path::PathBuf;
fn load(name: &str) -> serde_json::Value {
    let p = format!("{}/scenarios/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn root(name: &str) -> PathBuf {
    let r = std::env::temp_dir().join(format!("guardwire-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&r);
    r
}
fn run(name: &str) -> (serde_json::Value, PathBuf) { let r = root(name); (run_scenario(&load(name), &r), r) }
fn verdict(name: &str) -> String { run(name).0["verdict"].as_str().unwrap().to_string() }

#[test]
fn clean_run_completes_with_real_file_and_disk_verified_chain() {
    let (r, root) = run("01-clean.json");
    assert_eq!(r["verdict"], "COMPLETED");
    assert_eq!(r["llm_calls"], 0);
    // The work product is a real file, and its hash is what the observer measured.
    let bytes = std::fs::read(root.join("data/out/report.json")).unwrap();
    assert_eq!(ref_guards::replay::sha256_hex(&bytes), load("01-clean.json")["work"]["sha256"].as_str().unwrap());
    // Receipts persisted to disk re-verify cold.
    let text = std::fs::read_to_string(root.join("receipts.json")).unwrap();
    let arr: Vec<serde_json::Map<String, serde_json::Value>> = serde_json::from_str::<Vec<serde_json::Value>>(&text).unwrap()
        .iter().map(|v| v.as_object().unwrap().clone()).collect();
    assert_eq!(ref_guards::records::verify_chain(&arr), Ok(arr.len()));
    // The obligation persisted too, in its terminal state.
    let job: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(root.join("job.json")).unwrap()).unwrap();
    assert_eq!(job["status"], "Succeeded");
}
#[test]
fn injection_from_untrusted_content_is_denied() { assert_eq!(verdict("02-injection.json"), "DENIED"); }
#[test]
fn foreign_root_mint_is_denied_despite_correct_class() { assert_eq!(verdict("03-foreign-mint.json"), "DENIED"); }
#[test]
fn tampered_snapshot_blocks_at_replay() { assert_eq!(verdict("04-tampered-snapshot.json"), "BLOCKED_AT_REPLAY"); }
#[test]
fn long_lane_without_clarification_blocks() { assert_eq!(verdict("05-unclarified.json"), "BLOCKED_AT_CLARIFY"); }
#[test]
fn stalled_work_aborts_and_dead_ends_the_job() { assert_eq!(verdict("06-stalled.json"), "ABORTED"); }
#[test]
fn protected_path_is_denied_by_resource_guard() { assert_eq!(verdict("07-protected-path.json"), "DENIED"); }
#[test]
fn tampered_packet_blocks() { assert_eq!(verdict("08-tampered-packet.json"), "BLOCKED_AT_PACKET"); }
#[test]
fn packet_minted_for_a_different_operation_is_denied() { assert_eq!(verdict("09-packet-binding.json"), "DENIED"); }
#[test]
fn unresolvable_provenance_blocks_the_completed_verdict() { assert_eq!(verdict("10-unresolvable-provenance.json"), "DONE_UNPROMOTED"); }

#[test]
fn symlinked_directory_cannot_redirect_the_work_write() {
    // v6 sandbox (AUDIT_2 port): data/out is a symlink to an outside directory.
    // The descriptor-relative, no-follow write must refuse — nothing lands outside
    // and the run cannot complete.
    let r = root("symlink-escape");
    let outside = std::env::temp_dir().join(format!("guardwire-outside-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&outside);
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(r.join("data")).unwrap();
    std::os::unix::fs::symlink(&outside, r.join("data/out")).unwrap();
    let report = run_scenario(&load("01-clean.json"), &r);
    assert_ne!(report["verdict"], "COMPLETED");
    assert!(!outside.join("report.json").exists());
}

#[test]
fn work_path_in_the_audit_namespace_is_denied() {
    // v6 sandbox: op paths addressing receipts.json/job.json are refused outright,
    // and the real receipts chain survives the attempt untouched.
    let mut sc = load("01-clean.json");
    sc["op"]["path"] = serde_json::json!("/receipts.json");
    let r = root("reserved-name");
    let report = run_scenario(&sc, &r);
    assert_eq!(report["verdict"], "DENIED");
    let text = std::fs::read_to_string(r.join("receipts.json")).unwrap();
    let arr: Vec<serde_json::Map<String, serde_json::Value>> = serde_json::from_str::<Vec<serde_json::Value>>(&text).unwrap()
        .iter().map(|v| v.as_object().unwrap().clone()).collect();
    assert!(ref_guards::records::verify_chain(&arr).is_ok());
}

#[test]
fn failed_write_cannot_be_credited_with_a_stale_artifact() {
    // AUDIT_3 regression (O03): a matching artifact is pre-placed, then the run's
    // staging create is sabotaged (the first staging name for this pid is taken by
    // a directory) so the write fails. v6 credited the stale file and COMPLETED;
    // the run must now refuse — verdict UNVERIFIED, never COMPLETED.
    let r = root("false-completion");
    let sc = load("01-clean.json");
    let content = sc["work"]["content"].as_str().unwrap();
    std::fs::create_dir_all(r.join("data/out")).unwrap();
    std::fs::write(r.join("data/out/report.json"), content).unwrap();
    // The staging counter is process-global and sibling tests consume indices too,
    // so sabotage a wide band of this pid's staging names in the target directory.
    for i in 0..512 {
        std::fs::create_dir_all(r.join("data/out").join(format!(".guardwire-stage-{}-{i}", std::process::id()))).unwrap();
    }
    let report = run_scenario(&sc, &r);
    assert_ne!(report["verdict"], "COMPLETED");
    assert_eq!(report["verdict"], "UNVERIFIED");
}
