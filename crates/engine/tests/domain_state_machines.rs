//! Core contract tests for Goal 1: unified fact ledger & domain state machines (L0 + L4).
//!
//! Covers all 6 required acceptance invariants plus Split APK lineage, recovery attribution,
//! runtime session lifecycle, knowledge store lifecycle, and clean-room boundaries.

use craft_anything_engine::knowledge::{KnowledgeConfidence, KnowledgeKind, KnowledgeSearchQuery, KnowledgeStatus, KnowledgeStore};
use craft_anything_engine::project::{Project, Purpose};
use craft_anything_engine::runtime_sessions::{
    DynamicEventInput, DynamicEventKind, DynamicEventSource, RegisterRuntimeSessionInput, RuntimeSessionKind, RuntimeSessionRegistry, RuntimeSessionStatus,
};
use craft_anything_engine::workflow::{
    AcceptanceCriterionStatus, RuntimeVerificationStatus, StepDecision, VerificationStatus, WorkflowStatus, WorkflowStepStatus,
    assert_criterion_subject_immutable, compute_package_set_sha256, load_workflow,
};
use craft_anything_engine::{CallOptions, Caller, Engine, clean_room};
use craft_anything_evidence::{AssuranceLevel, Confidence, Environment, ErrorCode, EvidenceBuilder, ExecutionBinding, Subject, sha256_hex};
use serde_json::{Value, json};
use std::path::Path;

fn open_test_engine() -> (tempfile::TempDir, Engine) {
    let dir = tempfile::tempdir().unwrap();
    let mut session = craft_anything_engine::Session::isolated(dir.path());
    session.settings.deep_mode = true;
    let project = Project::create(&dir.path().join("case.cany"), "Goal1Test", Purpose::Interoperability).unwrap();
    session.open_project(project).unwrap();
    (dir, Engine::new(session))
}

fn call(engine: &Engine, tool: &str, params: Value) -> Result<Value, craft_anything_evidence::ToolError> {
    engine.call(tool, params, CallOptions::new(Caller::Cli)).map(|o| o.to_json())
}

fn record_ev(
    engine: &Engine,
    op: &str,
    subject_key: &str,
    sha: Option<&str>,
    assurance: AssuranceLevel,
    confidence: Confidence,
    invalidates: Vec<String>,
) -> String {
    let mut builder =
        EvidenceBuilder::new(op, Subject { kind: "apk".into(), sha256: sha.map(str::to_string), name: Some(subject_key.into()) }, Environment::builtin(false))
            .observation_subject(subject_key)
            .assurance_level(assurance)
            .confidence(confidence)
            .result(json!({"subject": subject_key, "ok": true}));

    if let Some(h) = sha {
        builder = builder.execution_binding(ExecutionBinding {
            artifact_sha256: Some(h.to_string()),
            device_abi: Some("arm64-v8a".into()),
            os: Some("android".into()),
            pid: Some(1234),
            window: None,
        });
    }
    if !invalidates.is_empty() {
        builder = builder.invalidates_conclusions(invalidates);
    }
    let ev = builder.build().unwrap();
    let id = ev.id.clone();
    engine.session().record(ev).unwrap();
    id
}

#[test]
fn workflow_creation_rejects_initial_satisfied_waived_and_enforces_immutable_subject() {
    let (_dir, engine) = open_test_engine();

    // 1. Initial `satisfied` must be rejected.
    let err = call(
        &engine,
        "core_workflow_create",
        json!({
            "title": "Auth reverse",
            "steps": [{"id": "s1", "title": "Triage", "tool": "core_overview_show", "gate": "G0"}],
            "acceptance_criteria": [{
                "id": "ac1",
                "step_id": "s1",
                "title": "Verify auth signer",
                "subject": "libauth.so::sign",
                "status": "satisfied"
            }]
        }),
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::BadInput);
    assert!(err.message.contains("pending"));

    // 2. Initial `waived` must also be rejected.
    let err_waived = call(
        &engine,
        "core_workflow_create",
        json!({
            "title": "Auth reverse",
            "steps": [{"id": "s1", "title": "Triage", "tool": "core_overview_show", "gate": "G0"}],
            "acceptance_criteria": [{
                "id": "ac1",
                "step_id": "s1",
                "title": "Verify auth signer",
                "subject": "libauth.so::sign",
                "status": "waived"
            }]
        }),
    )
    .unwrap_err();
    assert_eq!(err_waived.code, ErrorCode::BadInput);

    // 3. Valid creation with pending status succeeds.
    call(
        &engine,
        "core_workflow_create",
        json!({
            "id": "wf_auth",
            "title": "Auth reverse",
            "steps": [{"id": "s1", "title": "Triage", "tool": "core_overview_show", "gate": "G0"}],
            "acceptance_criteria": [{
                "id": "ac1",
                "step_id": "s1",
                "title": "Verify auth signer",
                "subject": "libauth.so::sign"
            }]
        }),
    )
    .unwrap();

    // 4. Immutable subject check refuses mutating subject.
    let wf = load_workflow(&engine.session(), "wf_auth").unwrap();
    let crit = &wf.acceptance["s1"][0];
    assert_eq!(crit.status, AcceptanceCriterionStatus::Pending);
    assert!(assert_criterion_subject_immutable(crit, "different_subject").is_err());

    // 5. Waiving requires explicit approval (`approved_by_user: true`) + reason.
    let deny = call(
        &engine,
        "core_workflow_acceptance_waive",
        json!({
            "workflow_id": "wf_auth",
            "criterion_id": "ac1",
            "reason": "Out of scope for static audit",
            "approved_by_user": false
        }),
    )
    .unwrap_err();
    assert_eq!(deny.code, ErrorCode::ConsentRequired);

    call(
        &engine,
        "core_workflow_acceptance_waive",
        json!({
            "workflow_id": "wf_auth",
            "criterion_id": "ac1",
            "reason": "Out of scope for static audit",
            "approved_by_user": true
        }),
    )
    .unwrap();
    let wf_after = load_workflow(&engine.session(), "wf_auth").unwrap();
    assert_eq!(wf_after.acceptance["s1"][0].status, AcceptanceCriterionStatus::Waived);
}

#[test]
fn proxy_observation_never_closes_original_acceptance_criterion() {
    let (_dir, engine) = open_test_engine();

    call(
        &engine,
        "core_workflow_create",
        json!({
            "id": "wf_proxy",
            "title": "TEE signer verification",
            "steps": [{"id": "s_dyn", "title": "Capture live call", "tool": "frida_trace", "gate": "G3"}],
            "acceptance_criteria": [{
                "id": "ac_tee",
                "step_id": "s_dyn",
                "title": "Observe real device TEE signing",
                "subject": "device_tee::sign_token",
                "min_assurance": "dynamic_call_observation"
            }]
        }),
    )
    .unwrap();

    // Valid dynamic evidence, but collected from a local emulator proxy stub — NOT the target subject.
    let proxy_ev = record_ev(&engine, "frida_trace", "local_stub::sign_token", None, AssuranceLevel::DynamicCallObservation, Confidence::Observed, vec![]);

    // Attempting to complete the step with proxy evidence MUST fail and record `proxy_verified`.
    let err = call(
        &engine,
        "core_workflow_step_record",
        json!({
            "workflow_id": "wf_proxy",
            "step_id": "s_dyn",
            "status": "completed",
            "evidence_ids": [proxy_ev]
        }),
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::BadInput);
    assert!(err.message.contains("proxy_verified"));

    let wf = load_workflow(&engine.session(), "wf_proxy").unwrap();
    assert_eq!(wf.steps[0].status, WorkflowStepStatus::Pending);
    assert_eq!(wf.status, WorkflowStatus::Active);
    let crit = &wf.acceptance["s_dyn"][0];
    assert_eq!(crit.status, AcceptanceCriterionStatus::ProxyVerified);
    assert!(crit.is_proxy);
    assert_eq!(crit.proxy_for_criterion_id.as_deref(), Some("ac_tee"));
    assert_eq!(crit.proxy_evidence_ids, vec![proxy_ev]);

    // Real evidence observing the exact immutable subject satisfies the criterion and closes the step.
    let real_ev = record_ev(&engine, "frida_trace", "device_tee::sign_token", None, AssuranceLevel::DynamicCallObservation, Confidence::Observed, vec![]);
    call(
        &engine,
        "core_workflow_step_record",
        json!({
            "workflow_id": "wf_proxy",
            "step_id": "s_dyn",
            "status": "completed",
            "evidence_ids": [real_ev]
        }),
    )
    .unwrap();

    let wf_done = load_workflow(&engine.session(), "wf_proxy").unwrap();
    assert_eq!(wf_done.steps[0].status, WorkflowStepStatus::Completed);
    assert_eq!(wf_done.status, WorkflowStatus::Completed);
    assert_eq!(wf_done.acceptance["s_dyn"][0].status, AcceptanceCriterionStatus::Satisfied);
    assert!(!wf_done.acceptance["s_dyn"][0].is_proxy);
}

#[test]
fn evidence_refutation_cascades_reopening_steps_clearing_proofs_failing_lineage_and_reactivating() {
    let (_dir, engine) = open_test_engine();
    let out_sha = "cd".repeat(32);

    call(
        &engine,
        "core_workflow_create",
        json!({
            "id": "wf_cascade",
            "title": "Protocol recovery",
            "steps": [{"id": "s_alg", "title": "Recover signing", "tool": "native_function_pseudocode", "gate": "G2"}],
            "acceptance_criteria": [{
                "id": "ac_alg",
                "step_id": "s_alg",
                "title": "Recover HMAC key",
                "subject": "libcrypto.so::hmac_key",
                "min_assurance": "algorithm_recovery"
            }]
        }),
    )
    .unwrap();

    let initial_ev = record_ev(
        &engine,
        "native_function_pseudocode",
        "libcrypto.so::hmac_key",
        Some(&out_sha),
        AssuranceLevel::AlgorithmRecovery,
        Confidence::Derived,
        vec![],
    );

    // Complete step and register verified build lineage backed by `initial_ev`.
    call(
        &engine,
        "core_workflow_step_record",
        json!({
            "workflow_id": "wf_cascade",
            "step_id": "s_alg",
            "status": "completed",
            "evidence_ids": [initial_ev]
        }),
    )
    .unwrap();

    call(
        &engine,
        "core_workflow_lineage_register",
        json!({
            "workflow_id": "wf_cascade",
            "target_path": "build/patched.apk",
            "output_sha256": out_sha,
            "original_sha256": "aa".repeat(32),
            "parent_sha256": "aa".repeat(32),
            "scope": "experiment",
            "runtime_evidence_ids": [initial_ev]
        }),
    )
    .unwrap();

    let wf_before = load_workflow(&engine.session(), "wf_cascade").unwrap();
    assert_eq!(wf_before.status, WorkflowStatus::Completed);
    assert_eq!(wf_before.steps[0].status, WorkflowStepStatus::Completed);
    assert_eq!(wf_before.active_proof.get("s_alg"), Some(&vec![initial_ev.clone()]));
    assert_eq!(wf_before.build_lineage[0].verification_result.runtime_status, RuntimeVerificationStatus::Verified);

    // Record new evidence that explicitly refutes `initial_ev` — session.record() auto-cascades!
    let _refuter_ev = record_ev(
        &engine,
        "frida_trace",
        "libcrypto.so::hmac_key",
        Some(&out_sha),
        AssuranceLevel::IndependentReproduction,
        Confidence::Observed,
        vec![initial_ev],
    );

    let wf_after = load_workflow(&engine.session(), "wf_cascade").unwrap();
    assert_eq!(wf_after.status, WorkflowStatus::Active, "completed workflow must reactivate");
    assert_eq!(wf_after.steps[0].status, WorkflowStepStatus::Pending, "dependent step must reopen to pending");
    assert_eq!(wf_after.steps[0].decision, Some(StepDecision::InvalidatedByEvidence));
    assert!(!wf_after.active_proof.contains_key("s_alg"), "active_proof must be cleared");
    assert_eq!(wf_after.acceptance["s_alg"][0].status, AcceptanceCriterionStatus::Pending);
    assert!(wf_after.acceptance["s_alg"][0].satisfied_by_evidence_ids.is_empty());
    assert_eq!(wf_after.build_lineage[0].verification_result.runtime_status, RuntimeVerificationStatus::Failed);
    assert_eq!(wf_after.build_lineage[0].verification_result.status, VerificationStatus::Failed);
}

#[test]
fn experiment_dependencies_cannot_authorize_delivery_and_standalone_constraints_are_enforced() {
    let (_dir, engine) = open_test_engine();

    // 1. Pre-approving delivery at creation time is forbidden.
    let preapproved = call(
        &engine,
        "core_workflow_create",
        json!({
            "title": "Bad preapproval",
            "steps": [{"id": "g4", "title": "Deliver", "tool": "core_report_write", "gate": "G4", "is_delivery_step": true}],
            "dependencies": [{
                "id": "dep_frida",
                "name": "Frida gadget",
                "kind": "hook_agent",
                "scope": "experiment",
                "approved_for_experiment": true,
                "approved_for_delivery": true
            }]
        }),
    )
    .unwrap_err();
    assert_eq!(preapproved.code, ErrorCode::BadInput);

    // 2. Create workflow with an experiment-approved dependency and standalone constraint.
    call(
        &engine,
        "core_workflow_create",
        json!({
            "id": "wf_delivery",
            "title": "Standalone IVI delivery",
            "steps": [
                {"id": "g3", "title": "Lab experiment", "tool": "frida_trace", "gate": "G3", "delivery_scope": "experiment"},
                {"id": "g4", "title": "Ship package", "tool": "core_report_write", "gate": "G4", "is_delivery_step": true}
            ],
            "target_device_constraints": {
                "target_environment": "vehicle_ivi",
                "disallowed_dependencies": ["lsposed"],
                "allowed_delivery_modes": ["standalone_package"],
                "requires_standalone": true
            },
            "dependencies": [
                {
                    "id": "dep_helper",
                    "name": "Local shim lib",
                    "kind": "runtime_library",
                    "scope": "experiment",
                    "target_host": "vehicle_ivi",
                    "approved_for_experiment": true,
                    "approved_for_delivery": false
                }
            ]
        }),
    )
    .unwrap();

    // Lab step (G3 experiment) succeeds freely with the experiment dependency.
    call(&engine, "core_workflow_step_record", json!({"workflow_id": "wf_delivery", "step_id": "g3", "status": "completed"})).unwrap();

    // Delivery step (G4) MUST fail because experiment approval never authorizes delivery.
    let blocked = call(
        &engine,
        "core_workflow_step_record",
        json!({
            "workflow_id": "wf_delivery",
            "step_id": "g4",
            "status": "completed",
            "delivery_mode": "standalone_package"
        }),
    )
    .unwrap_err();
    assert_eq!(blocked.code, ErrorCode::ConsentRequired);
    assert!(blocked.message.contains("VIOLATION_EXPERIMENTAL_DEPENDENCY_IN_DELIVERY"));

    // Explicit delivery approval allows `dep_helper` (which runs on target_environment `vehicle_ivi`).
    call(
        &engine,
        "core_workflow_dependency_approve",
        json!({
            "workflow_id": "wf_delivery",
            "dependency_id": "dep_helper",
            "reason": "Bundled static library audited for standalone IVI deployment",
            "approved_by_user": true
        }),
    )
    .unwrap();

    // External phone oracle violates `requires_standalone` even if delivery-scoped.
    let non_standalone = call(
        &engine,
        "core_workflow_step_record",
        json!({
            "workflow_id": "wf_delivery",
            "step_id": "g4",
            "status": "completed",
            "delivery_mode": "standalone_package",
            "extra_dependencies": [{
                "id": "dep_phone_oracle",
                "name": "Phone oracle",
                "kind": "external_service",
                "scope": "delivery",
                "target_host": "external_phone",
                "approved_for_delivery": true
            }]
        }),
    )
    .unwrap_err();
    assert!(non_standalone.message.contains("VIOLATION_NON_STANDALONE_DEPENDENCY"));

    // Without external oracle, G4 delivery completes cleanly.
    call(
        &engine,
        "core_workflow_step_record",
        json!({
            "workflow_id": "wf_delivery",
            "step_id": "g4",
            "status": "completed",
            "delivery_mode": "standalone_package"
        }),
    )
    .unwrap();
    let wf = load_workflow(&engine.session(), "wf_delivery").unwrap();
    assert_eq!(wf.status, WorkflowStatus::Completed);
}

#[test]
fn unverified_hypotheses_cannot_promote_to_knowledge_while_verified_and_recovered_patterns_succeed() {
    let (_dir, engine) = open_test_engine();

    // Bundled seeds are searchable out of the box.
    let seed_hits = KnowledgeStore::search(&engine.session(), &KnowledgeSearchQuery { target_format: Some("APK".into()), ..Default::default() }).unwrap();
    assert!(!seed_hits.is_empty(), "bundled seeds should return APK patterns");

    // 1. Record an unverified hypothesis (status=testing) and try promoting it -> MUST FAIL.
    let hyp_out = call(&engine, "core_hypothesis_record", json!({"claim": "Key is hardcoded in assets/config.bin"})).unwrap();
    let hyp_id = hyp_out["result"]["hypothesis_id"].as_str().unwrap().to_string();

    let rejected_hyp = call(
        &engine,
        "core_knowledge_promote",
        json!({
            "kind": "verified_conclusion",
            "title": "Hardcoded key pattern",
            "target_format": "APK",
            "confidence": "high",
            "summary": "Unverified guess",
            "source_hypothesis_id": hyp_id
        }),
    )
    .unwrap_err();
    assert_eq!(rejected_hyp.code, ErrorCode::BadInput);
    assert!(rejected_hyp.message.contains("Unverified hypothesis"));

    // 2. Pure Inferred evidence also cannot promote a verified_conclusion.
    let inferred_ev = record_ev(&engine, "heuristic_guess", "assets/config.bin", None, AssuranceLevel::StaticCandidate, Confidence::Inferred, vec![]);
    let rejected_inferred = call(
        &engine,
        "core_knowledge_promote",
        json!({
            "kind": "verified_conclusion",
            "title": "Heuristic guess",
            "target_format": "APK",
            "confidence": "medium",
            "summary": "Only inferred",
            "source_evidence_ids": [inferred_ev]
        }),
    )
    .unwrap_err();
    assert_eq!(rejected_inferred.code, ErrorCode::BadInput);

    // 3. Verified conclusion backed by Observed evidence promotes cleanly.
    let verified_ev = record_ev(&engine, "apk_strings_read", "assets/config.bin", None, AssuranceLevel::AlgorithmRecovery, Confidence::Observed, vec![]);
    let rec1 = call(
        &engine,
        "core_knowledge_promote",
        json!({
            "scope": "project",
            "kind": "verified_conclusion",
            "title": "Config AES key extraction",
            "target_format": "APK",
            "tool": "android_package_inspect",
            "confidence": "medium",
            "summary": "Verified AES key location in assets/config.bin",
            "source_evidence_ids": [verified_ev]
        }),
    )
    .unwrap();
    let rec1_id = rec1["result"]["record"]["id"].as_str().unwrap().to_string();

    // 4. Recovery pattern promotion: fails before step recovers+completes, succeeds after.
    call(
        &engine,
        "core_workflow_create",
        json!({
            "id": "wf_rec",
            "title": "Recovery flow",
            "steps": [{"id": "s1", "title": "Decompile", "tool": "ghidra", "gate": "G2"}]
        }),
    )
    .unwrap();
    call(
        &engine,
        "core_workflow_step_record",
        json!({"workflow_id": "wf_rec", "step_id": "s1", "status": "failed", "error": "ghidra engine_missing: not installed"}),
    )
    .unwrap();

    // Cannot promote recovery pattern while step is still failed.
    assert!(
        call(
            &engine,
            "core_knowledge_promote",
            json!({
                "kind": "recovery_pattern",
                "title": "Ghidra fallback",
                "target_format": "ELF",
                "confidence": "high",
                "summary": "Fallback to builtin disasm",
                "source_workflow_id": "wf_rec",
                "source_step_id": "s1"
            })
        )
        .is_err()
    );

    // Apply recovery plan with StepResumeMetadata and complete the step.
    call(
        &engine,
        "core_workflow_step_recover",
        json!({
            "workflow_id": "wf_rec",
            "step_id": "s1",
            "apply": true,
            "resume": {
                "installed_tool": "native_disassemble",
                "verified": true,
                "strategy": "fallback",
                "resumed_at": "2026-01-01T00:00:00Z"
            }
        }),
    )
    .unwrap();
    call(&engine, "core_workflow_step_record", json!({"workflow_id": "wf_rec", "step_id": "s1", "status": "completed"})).unwrap();

    let rec2 = call(
        &engine,
        "core_knowledge_promote",
        json!({
            "scope": "user",
            "kind": "recovery_pattern",
            "title": "Ghidra missing fallback to native_disassemble",
            "target_format": "ELF",
            "tool": "native_disassemble",
            "confidence": "high",
            "summary": "When Ghidra is missing, native_disassemble recovers control flow.",
            "source_workflow_id": "wf_rec",
            "source_step_id": "s1"
        }),
    )
    .unwrap();
    let rec2_id = rec2["result"]["record"]["id"].as_str().unwrap().to_string();

    // 5. Merge rec2 into rec1, then mark stale -> hidden from default search.
    let merged =
        call(&engine, "core_knowledge_manage", json!({"action": "merge", "record_id": rec1_id, "source_ids": [rec2_id], "reason": "Consolidate"})).unwrap();
    assert_eq!(merged["result"]["record"]["confidence"], json!("high"));
    assert_eq!(merged["result"]["record"]["merged_from"], json!([rec2_id]));

    call(&engine, "core_knowledge_manage", json!({"action": "mark_stale", "record_id": rec1_id, "reason": "Superseded by newer binary"})).unwrap();
    let active_hits = KnowledgeStore::search(
        &engine.session(),
        &KnowledgeSearchQuery { query: Some("Config AES key".into()), include_bundled: Some(false), ..Default::default() },
    )
    .unwrap();
    assert!(active_hits.is_empty(), "stale record must be excluded from default search");

    let all_hits = KnowledgeStore::search(
        &engine.session(),
        &KnowledgeSearchQuery { query: Some("Config AES key".into()), include_bundled: Some(false), include_stale: true, ..Default::default() },
    )
    .unwrap();
    assert_eq!(all_hits.len(), 1);
    assert_eq!(all_hits[0].record.status, KnowledgeStatus::Active);
    assert!(all_hits[0].record.stale);
    assert_eq!(all_hits[0].record.kind, KnowledgeKind::VerifiedConclusion);
    assert_eq!(all_hits[0].record.confidence, KnowledgeConfidence::High);
}

#[test]
fn protected_workspace_artifacts_reject_unapproved_or_blanket_deletion_and_stay_inside_cany() {
    let (dir, engine) = open_test_engine();

    // Register one experimental artifact and two protected artifacts (baseline + evidence).
    call(
        &engine,
        "project_artifact_register",
        json!({
            "relative_path": "dumps/patch_attempt_1.bin",
            "classification": "experiment",
            "text_content": "temp-patch"
        }),
    )
    .unwrap();
    call(
        &engine,
        "project_artifact_register",
        json!({
            "relative_path": "baseline/app_base.apk",
            "classification": "baseline",
            "text_content": "baseline-bytes"
        }),
    )
    .unwrap();
    call(
        &engine,
        "project_artifact_register",
        json!({
            "relative_path": "evidence/trace.log",
            "classification": "evidence",
            "text_content": "evidence-bytes"
        }),
    )
    .unwrap();

    // Ensure NO `.reverse/` directory is ever created.
    assert!(!dir.path().join(".reverse").exists());
    assert!(dir.path().join("case.cany").join("artifacts").join("manifest.json").exists());

    // 1. Empty paths (blanket deletion attempt) is rejected.
    let empty_err = call(&engine, "project_artifact_clean", json!({"paths": []})).unwrap_err();
    assert_eq!(empty_err.code, ErrorCode::BadInput);

    // 2. Deleting a protected artifact without explicit approval is rejected atomically (even alongside an experiment file).
    let unapproved_err = call(&engine, "project_artifact_clean", json!({"paths": ["dumps/patch_attempt_1.bin", "baseline/app_base.apk"]})).unwrap_err();
    assert_eq!(unapproved_err.code, ErrorCode::ConsentRequired);
    // Atomic check: even the experiment file was NOT deleted when the batch failed validation.
    assert!(dir.path().join("case.cany/artifacts/dumps/patch_attempt_1.bin").exists());
    assert!(dir.path().join("case.cany/artifacts/baseline/app_base.apk").exists());

    // 3. Partial approval naming the wrong path is also rejected.
    let partial_err = call(
        &engine,
        "project_artifact_clean",
        json!({
            "paths": ["baseline/app_base.apk"],
            "approval": {
                "approved": true,
                "reason": "Cleanup",
                "approved_paths": ["evidence/trace.log"]
            }
        }),
    )
    .unwrap_err();
    assert_eq!(partial_err.code, ErrorCode::ConsentRequired);
    assert!(dir.path().join("case.cany/artifacts/baseline/app_base.apk").exists());

    // 4. Cleaning an experiment artifact by explicit named relative path succeeds without protected approval.
    call(&engine, "project_artifact_clean", json!({"paths": ["dumps/patch_attempt_1.bin"]})).unwrap();
    assert!(!dir.path().join("case.cany/artifacts/dumps/patch_attempt_1.bin").exists());

    // 5. Cleaning a protected artifact WITH explicit named approval + reason succeeds.
    call(
        &engine,
        "project_artifact_clean",
        json!({
            "paths": ["baseline/app_base.apk"],
            "approval": {
                "approved": true,
                "reason": "Replaced by verified newer baseline",
                "approved_paths": ["baseline/app_base.apk"]
            }
        }),
    )
    .unwrap();
    assert!(!dir.path().join("case.cany/artifacts/baseline/app_base.apk").exists());
    assert!(dir.path().join("case.cany/artifacts/evidence/trace.log").exists());
}

#[test]
fn split_apk_package_set_validation_and_runtime_session_registry_and_clean_room_boundaries() {
    let (dir, engine) = open_test_engine();

    // --- Split APK package-set.json verification ---
    let pkg_dir = dir.path().join("split_apk");
    std::fs::create_dir_all(&pkg_dir).unwrap();
    let base_bytes = b"PK_BASE_APK_CONTENT";
    let arm64_bytes = b"PK_SPLIT_ARM64_CONTENT";
    std::fs::write(pkg_dir.join("base.apk"), base_bytes).unwrap();
    std::fs::write(pkg_dir.join("split_config.arm64_v8a.apk"), arm64_bytes).unwrap();

    let members = vec![
        craft_anything_engine::workflow::PackageSetMemberInfo {
            name: "base".into(),
            filename: "base.apk".into(),
            size: base_bytes.len() as u64,
            sha256: sha256_hex(base_bytes),
            alignment_ok: Some(true),
            signed: Some(true),
        },
        craft_anything_engine::workflow::PackageSetMemberInfo {
            name: "config.arm64_v8a".into(),
            filename: "split_config.arm64_v8a.apk".into(),
            size: arm64_bytes.len() as u64,
            sha256: sha256_hex(arm64_bytes),
            alignment_ok: Some(true),
            signed: Some(true),
        },
    ];
    let set_sha = compute_package_set_sha256(&members);
    let manifest_path = pkg_dir.join("package-set.json");
    std::fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&json!({
            "format": "apk_package_set",
            "package": "com.example.split",
            "versionCode": 42,
            "set_sha256": set_sha,
            "members": members,
            "signed": true
        }))
        .unwrap(),
    )
    .unwrap();

    call(
        &engine,
        "core_workflow_create",
        json!({
            "id": "wf_split",
            "title": "Split APK lineage",
            "steps": [{"id": "s1", "title": "Inspect split", "tool": "android_package_inspect", "gate": "G0"}]
        }),
    )
    .unwrap();

    let reg = call(
        &engine,
        "core_workflow_lineage_register",
        json!({
            "workflow_id": "wf_split",
            "target_path": manifest_path.display().to_string(),
            "original_sha256": set_sha,
            "parent_sha256": set_sha,
            "scope": "experiment",
            "package_set_path": manifest_path.display().to_string()
        }),
    )
    .unwrap();
    assert_eq!(reg["result"]["build"]["output_sha256"], json!(set_sha));
    assert_eq!(reg["result"]["build"]["package_set"]["members"].as_array().unwrap().len(), 2);

    // Tampering a split member causes hash mismatch refusal.
    std::fs::write(pkg_dir.join("split_config.arm64_v8a.apk"), b"TAMPERED").unwrap();
    let tampered = call(
        &engine,
        "core_workflow_lineage_register",
        json!({
            "workflow_id": "wf_split",
            "target_path": manifest_path.display().to_string(),
            "original_sha256": set_sha,
            "parent_sha256": set_sha,
            "scope": "experiment",
            "package_set_path": manifest_path.display().to_string()
        }),
    )
    .unwrap_err();
    assert_eq!(tampered.code, ErrorCode::FileHashMismatch);

    // --- RuntimeSessionRegistry: Unidbg kind, sanitization, stale timeout, heartbeat revival, RestorePlan, bounded events ---
    {
        let mut s = engine.session();
        let rec = RuntimeSessionRegistry::register(
            &mut s,
            RegisterRuntimeSessionInput {
                id: Some("runt_unidbg_1".into()),
                name: Some("arm64-emu".into()),
                kind: RuntimeSessionKind::Unidbg,
                target_summary: "libsign.so arm64-v8a".into(),
                target_details: json!({"library": "libsign.so", "abi": "arm64-v8a"}),
                connection: json!({"api_key": "super-secret", "socket": {"fd": 9}, "mode": "offline"}),
                recovery_hints: None,
                stale_timeout_sec: Some(30),
                max_event_capacity: Some(3),
                workflow_id: Some("wf_split".into()),
                step_id: Some("s1".into()),
                metadata: None,
            },
            Some(1_000),
        )
        .unwrap();
        assert_eq!(rec.connection["api_key"], json!("(redacted)"));
        assert!(rec.connection.get("socket").is_none(), "live handles must be stripped");

        // Timeout past 30s transitions session to Stale.
        let stale = RuntimeSessionRegistry::get(&mut s, "runt_unidbg_1", Some(1_050)).unwrap();
        assert_eq!(stale.status, RuntimeSessionStatus::Stale);

        // Heartbeat revives Stale -> Active.
        let revived = RuntimeSessionRegistry::heartbeat(&mut s, "runt_unidbg_1", None, Some(1_060)).unwrap();
        assert_eq!(revived.status, RuntimeSessionStatus::Active);
        assert_eq!(revived.heartbeat_count, 1);

        // RestorePlan for Unidbg is restorable.
        let plan = RuntimeSessionRegistry::restore_plan(&mut s, "runt_unidbg_1", Some(1_060)).unwrap();
        assert!(plan.can_restore);
        assert_eq!(plan.restore_tool, "unidbg_worker");

        // Bounded event buffer (capacity 3) retains only the newest 3 of 5 events.
        let batch: Vec<DynamicEventInput> = (1..=5)
            .map(|i| DynamicEventInput {
                source: DynamicEventSource::Unidbg,
                kind: DynamicEventKind::Trace,
                channel: Some("jni".into()),
                target: Some("Java_sign".into()),
                payload: Some(json!({"idx": i})),
                raw: None,
                metadata: None,
            })
            .collect();
        let (after, _) = RuntimeSessionRegistry::push_events(&mut s, "runt_unidbg_1", batch, Some(1_065)).unwrap();
        assert_eq!(after.events.len(), 3);
        let seqs: Vec<u64> = after.events.iter().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![3, 4, 5]);
    }

    // --- Clean room boundary enforcement ---
    {
        let mut s = engine.session();
        s.settings.deep_mode = false;
    }
    // Clean-room allowed tools succeed.
    assert!(call(&engine, "core_workflow_show", json!({})).is_ok());
    assert!(call(&engine, "core_knowledge_search", json!({"target_format": "ELF"})).is_ok());
    assert!(call(&engine, "runtime_session_list", json!({})).is_ok());
    assert!(call(&engine, "project_artifact_list", json!({})).is_ok());

    // Deep-only tools are refused in Clean room.
    let lineage_refused = call(
        &engine,
        "core_workflow_lineage_register",
        json!({
            "workflow_id": "wf_split",
            "target_path": Path::new("x.apk").display().to_string(),
            "output_sha256": "aa".repeat(32),
            "original_sha256": "aa".repeat(32),
            "parent_sha256": "aa".repeat(32),
            "scope": "experiment"
        }),
    )
    .unwrap_err();
    assert!(clean_room::is_refusal(&lineage_refused));

    let rt_refused = call(&engine, "runtime_session_register", json!({"kind": "frida", "target_summary": "com.example"})).unwrap_err();
    assert!(clean_room::is_refusal(&rt_refused));

    // Confirm workflow & runtime session files live inside `.cany`, never `.reverse/`.
    assert!(dir.path().join("case.cany/investigation/workflows/wf_split.json").exists());
    assert!(dir.path().join("case.cany/runtime_sessions/runt_unidbg_1.json").exists());
    assert!(!dir.path().join(".reverse").exists());
}
