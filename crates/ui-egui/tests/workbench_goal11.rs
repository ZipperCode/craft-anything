//! Goal 11 GUI integration tests using `egui_kittest`:
//! - Workflow creation modal (`core_workflow_create`), G0-G4 horizontal stepper & blockers, Split APK lineage (`core_workflow_lineage_register`)
//! - Refute & cascade from Workflow & Evidence proof card + collapsible `InferenceChain` tree
//! - Subagent cancel bridge (`Conversation::cancel_subagent`) + expanded subagent task/skills/tool history/evidence jump
//! - Spilled tool output artifact paginated preview modal
//! - Reverse-Engineering Toolbox (40 tools across 4 groups, keyword search, schema form launch)
//! - Skill Manager (7 built-in + custom workspace/user skills, auto-match highlight, SKILL.md & reference preview)

use craft_anything_ai::{AgentEvent, Conversation};
use craft_anything_engine::evidence::{AssuranceLevel, Confidence, Coverage, Environment, EvidenceBuilder, Limitation, Subject, sha256_hex};
use craft_anything_engine::workflow::{
    AcceptanceCriterionInput, AcceptanceCriterionStatus, BuildArtifactRecord, BuildSignatureInfo, BuildSignatureStatus, BuildVerificationResult,
    CreateWorkflowInput, DependencyScope, Gate, PackageSetManifest, PackageSetMemberInfo, RuntimeVerificationStatus, VerificationStatus, WorkflowStepInput,
    WorkflowStepStatus, compute_package_set_sha256, create_workflow, save_workflow,
};
use craft_anything_engine::{Mode, TargetKind};
use craft_anything_platform::sync::Mutex;
use craft_anything_ui_egui::state::{BottomTab, CenterTab, ChatItem, Modal, RailKind, RightTab, Screen};
use craft_anything_ui_egui::{CraftApp, demo, evidence_ui, skills_ui, toolbox_ui, workflow_ui};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use serde_json::json;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn harness(make: impl FnOnce() -> CraftApp + 'static) -> Harness<'static, CraftApp> {
    Harness::builder().with_size(egui::vec2(1440.0, 960.0)).with_max_steps(32).build_eframe(move |cc| {
        CraftApp::setup_context(&cc.egui_ctx);
        make()
    })
}

fn wait(h: &mut Harness<'_, CraftApp>, ready: impl Fn(&CraftApp) -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready(h.state()) && Instant::now() < deadline {
        h.run_steps(2);
        std::thread::sleep(Duration::from_millis(15));
    }
    ready(h.state())
}

struct SubagentMockConversation {
    events: Mutex<Vec<AgentEvent>>,
    cancelled: Arc<Mutex<Vec<String>>>,
}

impl Conversation for SubagentMockConversation {
    fn send(&mut self, _text: &str) {}
    fn poll(&mut self) -> Vec<AgentEvent> {
        let mut guard = self.events.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *guard)
    }
    fn answer_consent(&mut self, _call_id: &str, _allow: bool) {}
    fn cancel_subagent(&self, subagent_id: &str) -> bool {
        self.cancelled.lock().unwrap_or_else(|e| e.into_inner()).push(subagent_id.to_string());
        true
    }
    fn stop(&mut self) {}
    fn is_busy(&self) -> bool {
        true
    }
}

#[test]
fn workflow_create_modal_stepper_lineage_and_refutation_cascade_work() {
    let temp = tempfile::tempdir().expect("tempdir");
    let engine = demo::engine(Mode::Experienced, true);
    let project_root = temp.path().to_path_buf();
    {
        let mut s = engine.session();
        s.settings.deep_mode = true;
        s.settings.projects_dir = Some(project_root.clone());
        let project =
            craft_anything_engine::project::Project::create(&project_root.join("goal11.cany"), "goal11", craft_anything_engine::project::Purpose::default())
                .expect("create project");
        s.project = Some(project);
    }

    let engine_for_app = engine.clone();
    let mut h = harness(move || {
        let mut app = demo::app(engine_for_app);
        app.state.screen = Screen::Workbench;
        app.state.right = RightTab::Workflow;
        app
    });
    h.run_steps(4);
    assert!(wait(&mut h, |a| a.workflow.loaded));

    // 1. Open "New workflow" modal and submit via core_workflow_create.
    h.get_all_by_label("New workflow").next().expect("New workflow button").click();
    h.run_steps(3);
    assert_eq!(h.state().state.modal, Some(Modal::WorkflowCreate));

    h.state_mut().workflow.create_draft = workflow_ui::WorkflowCreateDraft {
        title: "APK Signer Audit".into(),
        goal: "Verify native signer".into(),
        target_kind: "apk".into(),
        initial_criteria: "Confirm RegisterNatives target\nMatch HMAC output".into(),
    };
    h.run_steps(2);
    h.get_by_label("Create workflow").click();
    assert!(wait(&mut h, |a| !a.workflow.busy_action && a.workflow.workflows.iter().any(|w| w.title == "APK Signer Audit")));

    // 2. Verify G0-G4 stepper summarizes pending criteria as G0 blockers.
    let wf = h.state().workflow.active().expect("created workflow").clone();
    let summaries = workflow_ui::summarize_gates(&wf);
    assert_eq!(summaries[0].gate, Gate::G0);
    assert_eq!(summaries[0].step_count, 1);
    assert_eq!(summaries[0].blocker_count, 2);
    // 3. Register Split APK lineage via core_workflow_lineage_register & verify package_set renders.
    let base_bytes = b"PK\x03\x04base-apk-payload";
    let split_bytes = b"PK\x03\x04split-arm64-payload";
    let base_apk = project_root.join("base.apk");
    let split_apk = project_root.join("split_config.arm64_v8a.apk");
    std::fs::write(&base_apk, base_bytes).unwrap();
    std::fs::write(&split_apk, split_bytes).unwrap();
    let members = vec![
        PackageSetMemberInfo {
            name: "base".into(),
            filename: "base.apk".into(),
            size: base_bytes.len() as u64,
            sha256: sha256_hex(base_bytes),
            alignment_ok: Some(true),
            signed: Some(true),
        },
        PackageSetMemberInfo {
            name: "split_arm64".into(),
            filename: "split_config.arm64_v8a.apk".into(),
            size: split_bytes.len() as u64,
            sha256: sha256_hex(split_bytes),
            alignment_ok: Some(true),
            signed: Some(true),
        },
    ];
    let pkg_set_path = project_root.join("package-set.json");
    let pkg_set = PackageSetManifest {
        format: "apk_package_set".into(),
        package: "com.example.demo".into(),
        version_code: "42".into(),
        set_sha256: compute_package_set_sha256(&members),
        signed: Some(true),
        members,
    };
    std::fs::write(&pkg_set_path, serde_json::to_string_pretty(&pkg_set).unwrap()).unwrap();
    let sample_apk = base_apk;

    h.state_mut().register_workflow_lineage(
        wf.id.clone(),
        workflow_ui::WorkflowLineageDraft {
            target_path: sample_apk.display().to_string(),
            original_sha256: "1111111111111111111111111111111111111111111111111111111111111111".into(),
            parent_sha256: "1111111111111111111111111111111111111111111111111111111111111111".into(),
            output_sha256: String::new(),
            package_set_path: pkg_set_path.display().to_string(),
            abi: "arm64-v8a".into(),
            target_version: "1.0".into(),
            scope: DependencyScope::Experiment,
        },
    );
    assert!(
        wait(&mut h, |a| {
            !a.workflow.busy_action
                && a.workflow.active().is_some_and(|w| w.build_lineage.iter().any(|b| b.package_set.as_ref().is_some_and(|p| p.package == "com.example.demo")))
        }),
        "lineage registration did not appear; error={:?}, lineage={:?}",
        h.state().workflow.error,
        h.state().workflow.active().map(|w| &w.build_lineage)
    );
    h.run_steps(3);
    assert!(h.query_all_by_label_contains("com.example.demo").next().is_some());
    assert!(h.query_all_by_label_contains("split_arm64").next().is_some());

    // 4. Attach evidence + refutation cascade: create a step bound to ev_base and refute ev_base.
    let subject = Subject { kind: "apk".into(), sha256: None, name: Some("demo.apk".into()) };
    let ev_base = EvidenceBuilder::new("android_package_inspect", subject.clone(), Environment::builtin(false))
        .summary("Static JNI export candidate")
        .confidence(Confidence::Inferred)
        .assurance_level(AssuranceLevel::StaticCandidate)
        .coverage(Coverage::complete(1))
        .result(json!({"symbol": "Java_com_example_sign"}))
        .build()
        .expect("ev_base");
    let ev_base_id = ev_base.id.clone();

    let ev_derived = EvidenceBuilder::new("frida_jni_trace", subject, Environment::builtin(false))
        .summary("Derived signing conclusion")
        .confidence(Confidence::Observed)
        .assurance_level(AssuranceLevel::DynamicCallObservation)
        .coverage(Coverage::complete(1))
        .link(&ev_base_id)
        .limitation(Limitation::new("untested_input", "Verified only on empty nonce"))
        .result(json!({
            "inference_chain": [{
                "title": "Compare output against capture",
                "summary": "Matched 32-byte digest",
                "basis": ["frida_jni_trace"],
                "limitations": ["Single test vector"]
            }]
        }))
        .build()
        .expect("ev_derived");

    {
        let mut s = engine.session();
        s.record(ev_base.clone()).expect("record ev_base");
        s.record(ev_derived.clone()).expect("record ev_derived");
        let mut wf_refute = create_workflow(
            &mut s,
            CreateWorkflowInput {
                id: None,
                title: "Cascade Target".into(),
                target_format: Some("apk".into()),
                target_path: Some("demo.apk".into()),
                target_sha256: None,
                steps: vec![WorkflowStepInput {
                    id: "step_jni".into(),
                    title: "Bind JNI".into(),
                    tool: "frida_jni_register".into(),
                    gate: Gate::G2,
                    params_summary: json!({}),
                    max_attempts: 3,
                    is_delivery_step: false,
                    delivery_scope: None,
                }],
                acceptance_criteria: vec![AcceptanceCriterionInput {
                    id: "ac_jni".into(),
                    step_id: "step_jni".into(),
                    title: "JNI symbol confirmed".into(),
                    subject: "libsign.so".into(),
                    status: Some(AcceptanceCriterionStatus::Pending),
                    required_evidence_types: Vec::new(),
                    min_assurance: None,
                }],
                target_device_constraints: None,
                dependencies: Vec::new(),
            },
        )
        .unwrap();
        wf_refute.steps[0].status = WorkflowStepStatus::Completed;
        wf_refute.steps[0].evidence_ids.push(ev_base_id.clone());
        if let Some(list) = wf_refute.acceptance.get_mut("step_jni")
            && let Some(c) = list.first_mut()
        {
            c.status = AcceptanceCriterionStatus::Satisfied;
            c.satisfied_by_evidence_ids.push(ev_base_id.clone());
        }
        let wf_id_for_build = wf_refute.id.clone();
        wf_refute.build_lineage.push(BuildArtifactRecord {
            build_id: "bld_1".into(),
            workflow_id: wf_id_for_build,
            target_path: "demo.apk".into(),
            output_sha256: "dddd".into(),
            original_sha256: "1111".into(),
            parent_sha256: "1111".into(),
            parent_build_id: None,
            target_version: None,
            abi: Some("arm64-v8a".into()),
            architecture: None,
            cumulative_patches: Vec::new(),
            signature: BuildSignatureInfo { status: BuildSignatureStatus::Signed, scheme: None, fingerprint: None, details: None },
            verification_result: BuildVerificationResult {
                status: VerificationStatus::Verified,
                static_status: VerificationStatus::Verified,
                runtime_status: RuntimeVerificationStatus::Verified,
                ..Default::default()
            },
            target_device_constraints: None,
            scope: DependencyScope::Experiment,
            delivery_mode: None,
            dependencies: Vec::new(),
            evidence_ids: vec![ev_base_id.clone()],
            runtime_evidence_ids: vec![ev_base_id.clone()],
            package_set: None,
            manifest_sha256: None,
            updated_at: "2026-01-01T00:00:00Z".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
        });
        let saved = save_workflow(&mut s, wf_refute).unwrap();
        h.state_mut().workflow.selected_id = Some(saved.id);
    }

    // Verify InferenceChain tree resolves both explicit result["inference_chain"] and linked ledger evidence.
    let ledger = vec![ev_base, ev_derived.clone()];
    let chain = evidence_ui::build_inference_chain(&ev_derived, &ledger);
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0].title, "Compare output against capture");
    assert_eq!(chain[1].evidence_id.as_deref(), Some(ev_base_id.as_str()));

    // Trigger Refute & cascade from Evidence panel on ev_base_id.
    h.state_mut().cascade_evidence_refutation(ev_base_id);
    assert!(wait(&mut h, |a| !a.workflow.busy_action && a.workflow.last_cascade.is_some()));
    let report = h.state().workflow.last_cascade.as_ref().expect("cascade report");
    assert!(report.reopened_steps.iter().any(|s| s == "step_jni"));
    assert!(report.reopened_criteria.iter().any(|c| c == "ac_jni"));
    assert!(report.failed_build_ids.iter().any(|b| b == "bld_1"));
    h.run_steps(3);
    assert!(h.query_all_by_label_contains("Refutation cascade result").next().is_some());
    assert!(h.query_all_by_label_contains("step_jni").next().is_some());
    assert!(h.query_all_by_label_contains("ac_jni").next().is_some());
}

#[test]
fn subagent_cancel_bridge_and_artifact_preview_work() {
    let temp = tempfile::tempdir().expect("tempdir");
    let spill_file = temp.path().join("spill_output.txt");
    let mut lines = String::new();
    for i in 1..=250 {
        lines.push_str(&format!("line_{i:03}: reverse-engineering payload\n"));
    }
    std::fs::write(&spill_file, &lines).unwrap();

    let cancelled = Arc::new(Mutex::new(Vec::<String>::new()));
    let cancelled_clone = cancelled.clone();
    let spill_clone = spill_file.clone();

    let mut h = harness(move || {
        let mut app = demo::app(demo::engine(Mode::Experienced, true));
        app.state.screen = Screen::Workbench;
        app.state.bottom_open = true;
        app.state.bottom = BottomTab::Agent;
        app.conversation = Some(Box::new(SubagentMockConversation {
            events: Mutex::new(vec![
                AgentEvent::SubagentStarted {
                    id: "sub_apk_1".into(),
                    name: "APK analyst".into(),
                    skills: vec!["android-reverse".into()],
                    task: "Locate JNI_OnLoad and RegisterNatives table".into(),
                },
                AgentEvent::SubagentProgress {
                    id: "sub_apk_1".into(),
                    name: "APK analyst".into(),
                    tool: Some("android_package_inspect".into()),
                    status: "Inspecting manifest & exports".into(),
                },
            ]),
            cancelled: cancelled_clone,
        }));
        app.state.chat.push(ChatItem::Tool {
            call_id: "call_spill_1".into(),
            tool: "dex_search".into(),
            ok: Some(true),
            summary: "Output exceeded budget and was spilled".into(),
            evidence_id: None,
            evidence: None,
            artifact_path: Some(spill_clone),
        });
        app
    });

    h.run_steps(6);
    // Click "Subagent details" to expand task, skill, tool history, and Cancel button.
    h.get_by_label("Subagent details").click();
    h.run_steps(4);
    assert!(h.state().state.subagents[0].expanded, "Subagent details toggle should expand the track");
    assert!(h.query_all_by_label_contains("Locate JNI_OnLoad").next().is_some());
    assert!(h.query_all_by_label_contains("android-reverse").next().is_some());
    assert!(h.query_all_by_label_contains("android_package_inspect").next().is_some());

    // Click Cancel on the running subagent and assert Conversation::cancel_subagent received its ID.
    h.get_by_label("Cancel").click();
    h.run_steps(2);
    assert_eq!(*cancelled.lock().unwrap_or_else(|e| e.into_inner()), vec!["sub_apk_1".to_string()]);
    assert!(h.state().state.subagents[0].cancelling);

    // Click "Expand full artifact" on the spilled tool output card and verify paginated preview loads.
    h.get_by_label("Expand full artifact").click();
    assert!(wait(&mut h, |a| !a.artifact_preview.loading && a.artifact_preview.total_lines > 0));
    assert_eq!(h.state().artifact_preview.start_line, 1);
    assert_eq!(h.state().artifact_preview.total_lines, 250);
    assert!(h.state().artifact_preview.has_more);
    assert!(h.state().artifact_preview.content.contains("line_001:"));
    h.run_steps(2);
    assert_eq!(h.state().state.modal, Some(Modal::ArtifactPreview));
}

#[test]
fn toolbox_groups_and_skills_manager_work() {
    let temp = tempfile::tempdir().expect("tempdir");
    let ws_skill_dir = temp.path().join(".agents").join("skills").join("custom-demo");
    std::fs::create_dir_all(ws_skill_dir.join("references")).unwrap();
    std::fs::write(
        ws_skill_dir.join("SKILL.md"),
        "---\nname: custom-demo\ndescription: Custom workspace skill for Goal 11 test\n---\n# Custom Demo Skill\nWorkspace instructions here.\n",
    )
    .unwrap();
    std::fs::write(ws_skill_dir.join("references").join("notes.md"), "# Reference Notes\nDetailed reference content.\n").unwrap();

    let engine = demo::engine(Mode::Experienced, true);
    // Verify all 40 curated Toolbox tools exist in the registered engine registry.
    assert!(toolbox_ui::total_toolbox_tools() >= 40);
    for group in toolbox_ui::TOOLBOX_GROUPS {
        for entry in group.tools {
            assert!(engine.registry().get(entry.id).is_some(), "Toolbox tool `{}` must be registered", entry.id);
        }
    }

    {
        let mut s = engine.session();
        let mut tgt = craft_anything_engine::target::Target::from_bytes(PathBuf::from("/tmp/sample.apk"), "sample.apk".into(), b"PK\x03\x04apk".to_vec());
        tgt.kind = TargetKind::Apk;
        s.add_target(tgt);
    }
    let engine_for_app = engine.clone();
    let ws_root = temp.path().to_path_buf();
    let mut h = harness(move || {
        let mut app = demo::app(engine_for_app);
        app.state.screen = Screen::Workbench;
        app.state.rail = RailKind::Toolbox;
        app.state.right = RightTab::Skills;
        let roots = skills_ui::discovery_roots(Some(ws_root), None);
        let (catalog, summaries) = skills_ui::load_catalog_snapshot(&roots);
        app.skills.catalog = catalog;
        app.skills.summaries = summaries;
        app.skills.loaded = true;
        app
    });

    h.run_steps(4);

    // 1. Toolbox search filters down to dex_search and launching opens Modal::ToolForm.
    h.state_mut().toolbox.query = "dex_search".into();
    h.run_steps(2);
    let filtered = toolbox_ui::filter_toolbox_groups("dex_search", None, h.state().engine.registry());
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].1.len(), 1);
    assert_eq!(filtered[0].1[0].id, "dex_search");

    h.get_by_label("Configure").click();
    h.run_steps(2);
    assert_eq!(h.state().state.modal, Some(Modal::ToolForm { tool_id: "dex_search".into() }));
    h.state_mut().state.modal = None;
    h.state_mut().state.center = CenterTab::Result;
    h.run_steps(2);

    // 2. Skills panel shows all 7 built-in skills + custom workspace skill, auto-matches android-reverse, and previews references.
    assert!(h.state().skills.summaries.len() >= 8);
    let auto = skills_ui::auto_matched_skills(h.state());
    assert!(auto.skills.iter().any(|s| s.id == "android-reverse"));
    let (doc_name, body, _) = skills_ui::preview_body(&h.state().skills.catalog, "custom-demo", Some("notes")).expect("reference preview");
    assert_eq!(doc_name, "notes.md");
    assert!(body.contains("Detailed reference content."));
    h.state_mut().skills.selected_skill = Some("custom-demo".into());
    h.state_mut().skills.selected_reference = Some("notes".into());
    h.run_steps(3);
    assert!(h.query_all_by_label_contains("custom-demo/notes.md").next().is_some());
    assert!(h.query_all_by_label_contains("Detailed reference content.").next().is_some());
}
