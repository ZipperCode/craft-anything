//! Goal 8 Workbench UI behavior tests using `egui_kittest`:
//! - Default entry to Workbench with one-click Home/Rebuild switcher
//! - Workflow panel (G0-G4 gates, acceptance criteria badges, waive modal, dependency delivery approval, named-path artifact cleanup)
//! - Evidence panel (AssuranceLevel, ExecutionBinding, refutations, clickable locator jump)
//! - Knowledge panel (search + apply to chat)
//! - Agent panel (DeliveryReceipt card, InteractivePrompt response, Subagents progress bar, in-flight Steering)
//! - Sessions panel (RuntimeSessionRegistry, five-layer strip, event filters, RestorePlan)
//! - Center reverse-engineering quick actions (auto-inject address/symbol/target/SHA-256)
//! - Settings -> Engines Capabilities & Engines matrix + install plan preview

use craft_anything_ai::receipt::{AcceptanceAuditItem, AcceptanceAuditStatus, AcceptanceSummary, DeliveryReceipt};
use craft_anything_ai::{AgentEvent, Conversation, PromptKind, PromptResponse};
use craft_anything_engine::evidence::{AssuranceLevel, Confidence, Coverage, Environment, Evidence, EvidenceBuilder, ExecutionBinding, Location, Subject};
use craft_anything_engine::runtime_sessions::{
    DynamicEventKind, DynamicEventSource, RuntimeSessionKind, RuntimeSessionRecord, RuntimeSessionStatus, RuntimeSessionStatusSource, UniversalDynamicEvent,
};
use craft_anything_engine::workflow::{
    AcceptanceCriterion, AcceptanceCriterionStatus, DependencyScope, Gate, WorkflowDependencyRecord, WorkflowRecord, WorkflowStatus, WorkflowStepRecord,
    WorkflowStepStatus,
};
use craft_anything_engine::workspace_artifacts::{ArtifactClassification, WorkspaceArtifactRecord};
use craft_anything_engine::{CallOptions, Caller, Mode};
use craft_anything_engines::capabilities::{
    CapabilityAvailability, CapabilityCategory, CapabilityReport, FallbackKind, FallbackOption, FallbackResolution, InstallPlan, InstallPlanStep,
    InstallStepKind, LayerState, ObservableLayers, ReadinessStage, RiskLevel, ToolAvailability, ToolProbeReport,
};
use craft_anything_engines::table::{AccessKind, PlatformSupport};
use craft_anything_platform::sync::Mutex;
use craft_anything_ui_egui::state::{BottomTab, CenterTab, ChatItem, Modal, RightTab, Screen, SettingsTab};
use craft_anything_ui_egui::{CraftApp, demo};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn harness(make: impl FnOnce() -> CraftApp + 'static) -> Harness<'static, CraftApp> {
    Harness::builder().with_size(egui::vec2(1440.0, 920.0)).with_max_steps(32).build_eframe(move |cc| {
        CraftApp::setup_context(&cc.egui_ctx);
        make()
    })
}

fn wait(h: &mut Harness<'static, CraftApp>, done: impl Fn(&CraftApp) -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        h.run_steps(2);
        if done(h.state()) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    done(h.state())
}

struct MockConversation {
    busy: bool,
    events: Arc<Mutex<Vec<AgentEvent>>>,
    steered: Arc<Mutex<Vec<String>>>,
    prompt_answers: Arc<Mutex<Vec<(String, PromptResponse)>>>,
}

impl Conversation for MockConversation {
    fn send(&mut self, _user_text: &str) {
        self.busy = true;
    }

    fn answer_consent(&mut self, _call_id: &str, _allow: bool) {}

    fn answer_prompt(&mut self, request_id: &str, response: PromptResponse) {
        if let Ok(mut guard) = self.prompt_answers.lock() {
            guard.push((request_id.to_string(), response));
        }
    }

    fn steer(&mut self, text: &str) {
        if let Ok(mut guard) = self.steered.lock() {
            guard.push(text.to_string());
        }
    }

    fn stop(&mut self) {
        self.busy = false;
    }

    fn poll(&mut self) -> Vec<AgentEvent> {
        self.events.lock().map(|mut g| std::mem::take(&mut *g)).unwrap_or_default()
    }

    fn is_busy(&self) -> bool {
        self.busy
    }
}

#[test]
fn default_entry_is_workbench_with_home_rebuild_switcher() {
    let mut h = harness(|| demo::app(demo::engine(Mode::Beginner, true)));
    h.run_steps(3);
    assert_eq!(h.state().state.screen, Screen::Workbench);
    // Workbench exposes Home / Rebuild switcher in the title bar / rail.
    h.get_by_label("Home / Rebuild").click();
    h.run_steps(3);
    assert_eq!(h.state().state.screen, Screen::Home);
    // Sidebar always keeps Workbench one click away.
    h.get_by_label("Workbench").click();
    h.run_steps(3);
    assert_eq!(h.state().state.screen, Screen::Workbench);
}

#[test]
fn finish_first_run_lands_on_workbench() {
    let mut app = demo::app(demo::engine(Mode::Beginner, false));
    app.finish_first_run();
    assert!(app.settings.first_run_done);
    assert_eq!(app.state.screen, Screen::Workbench);
}

#[test]
fn workflow_panel_renders_gates_criteria_waive_dependency_and_artifact_modals() {
    let engine = demo::engine(Mode::Experienced, true);
    let mut app = demo::app(engine);
    app.state.screen = Screen::Workbench;
    app.state.right = RightTab::Workflow;
    app.workflow.loaded = true;
    let wf = WorkflowRecord {
        id: "wf_demo".into(),
        title: "Android Native Signer Recovery".into(),
        target_path: Some("/tmp/app.apk".into()),
        target_sha256: Some("abc1234567890".into()),
        target_format: Some("apk".into()),
        current_gate: Gate::G2,
        status: WorkflowStatus::Active,
        steps: vec![WorkflowStepRecord {
            id: "s1".into(),
            title: "Verify signature algorithm".into(),
            tool: "android_unidbg_run".into(),
            gate: Gate::G2,
            params_summary: json!({ "library": "libsign.so" }),
            status: WorkflowStepStatus::Failed,
            attempts: 1,
            max_attempts: 3,
            outputs: None,
            artifact_refs: Vec::new(),
            evidence_ids: Vec::new(),
            knowledge_refs: Vec::new(),
            runtime_session_ids: Vec::new(),
            error: Some("Unidbg runtime missing".into()),
            next_params: None,
            recovery_metadata: None,
            decision: None,
            decision_reason: None,
            progression_status: None,
            is_delivery_step: false,
            delivery_scope: None,
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
        }],
        acceptance: BTreeMap::from([(
            "s1".into(),
            vec![
                AcceptanceCriterion {
                    id: "c1".into(),
                    step_id: "s1".into(),
                    title: "Independent signer match".into(),
                    subject: "libsign.so::sign_v2".into(),
                    required_evidence_types: Vec::new(),
                    min_assurance: None,
                    status: AcceptanceCriterionStatus::ProxyVerified,
                    satisfied_by_evidence_ids: Vec::new(),
                    is_proxy: true,
                    proxy_for_criterion_id: None,
                    proxy_evidence_ids: Vec::new(),
                    waiver_reason: None,
                    waiver_timestamp: None,
                    waived_by_decision: None,
                    created_at: None,
                    updated_at: None,
                },
                AcceptanceCriterion {
                    id: "c2".into(),
                    step_id: "s1".into(),
                    title: "Static export located".into(),
                    subject: "Java_com_demo_Sign_sign".into(),
                    required_evidence_types: Vec::new(),
                    min_assurance: None,
                    status: AcceptanceCriterionStatus::Satisfied,
                    satisfied_by_evidence_ids: Vec::new(),
                    is_proxy: false,
                    proxy_for_criterion_id: None,
                    proxy_evidence_ids: Vec::new(),
                    waiver_reason: None,
                    waiver_timestamp: None,
                    waived_by_decision: None,
                    created_at: None,
                    updated_at: None,
                },
            ],
        )]),
        active_proof: BTreeMap::new(),
        target_device_constraints: None,
        dependencies: vec![WorkflowDependencyRecord {
            id: "dep_frida".into(),
            name: "frida-server".into(),
            kind: "runtime".into(),
            scope: DependencyScope::Experiment,
            target_host: Some("target_device".into()),
            approved_for_experiment: true,
            approved_for_delivery: false,
            approval_notes: Some("Experiment only".into()),
            approved_at: None,
            decision_id: None,
        }],
        build_lineage: Vec::new(),
        progression_audit: Vec::new(),
        revision: 1,
        created_at: "2026-01-01T00:00:00Z".into(),
        updated_at: "2026-01-01T00:00:00Z".into(),
    };
    app.workflow.selected_id = Some(wf.id.clone());
    app.workflow.workflows = vec![wf];
    app.workflow.artifacts = vec![WorkspaceArtifactRecord {
        relative_path: "dumps/classes_repaired.dex".into(),
        classification: ArtifactClassification::Baseline,
        protected: true,
        sha256: Some("abc123".into()),
        size_bytes: Some(1024),
        evidence_ids: Vec::new(),
        workflow_id: Some("wf_demo".into()),
        step_id: Some("s1".into()),
        notes: None,
        created_at: "2026-01-01T00:00:00Z".into(),
        updated_at: "2026-01-01T00:00:00Z".into(),
    }];

    let mut h = harness(move || app);
    h.run_steps(3);
    assert!(h.query_by_label_contains("Android Native Signer Recovery").is_some());
    assert!(h.query_by_label_contains("Proxy verified").is_some());
    assert!(h.query_by_label_contains("Satisfied").is_some());
    assert!(h.query_by_label_contains("Delivery not approved").is_some());

    // Clicking Waive opens the explicit reason modal (never one-click silent waive).
    h.get_by_label("Waive…").click();
    h.run_steps(3);
    assert!(matches!(h.state().state.modal, Some(Modal::WorkflowWaive { .. })));
    assert!(h.query_by_label_contains("Waive acceptance criterion").is_some());
    h.get_by_label("Cancel").click();
    // Clicking Approve for delivery opens the distinct delivery authorization modal.
    h.get_by_label("Approve for delivery…").scroll_to_me();
    h.run_steps(3);
    h.get_by_label("Approve for delivery…").click();
    h.run_steps(3);
    assert!(matches!(h.state().state.modal, Some(Modal::WorkflowDependencyApprove { .. })));
    h.get_by_label("Cancel").click();
    h.run_steps(2);

    // Opening protected artifact cleanup modal lists exact protected relative paths.
    h.state_mut().state.modal =
        Some(Modal::ProtectedArtifactClean { paths: vec!["dumps/classes_repaired.dex".into()], protected_paths: vec!["dumps/classes_repaired.dex".into()] });
    h.run_steps(3);
    assert!(h.query_all_by_label_contains("dumps/classes_repaired.dex").next().is_some());
    assert!(h.query_all_by_label_contains("Confirm artifact cleanup").next().is_some());
}

#[test]
fn evidence_panel_shows_assurance_binding_refutation_and_jumps_on_locator_click() {
    let engine = demo::engine(Mode::Experienced, true);
    let subject = Subject { kind: "native".into(), sha256: Some("deadbeef00112233".into()), name: Some("sample".into()) };
    let old_ev: Evidence = EvidenceBuilder::new("native_disassemble", subject.clone(), Environment::builtin(false))
        .confidence(Confidence::Inferred)
        .assurance_level(AssuranceLevel::StaticCandidate)
        .summary("Initial static candidate at 0x401234")
        .location(Location::new("address", "libnative.so+0x1234 -> static:0x401234"))
        .location(Location::new("file_offset", "offset:0x80"))
        .coverage(Coverage::complete(1))
        .build()
        .expect("old evidence");
    let old_id = old_ev.id.clone();

    let refuting_ev: Evidence = EvidenceBuilder::new("android_frida_trace", subject, Environment::builtin(false))
        .confidence(Confidence::Observed)
        .assurance_level(AssuranceLevel::DynamicCallObservation)
        .execution_binding(ExecutionBinding {
            artifact_sha256: Some("deadbeef00112233".into()),
            device_abi: Some("arm64-v8a".into()),
            os: Some("android".into()),
            pid: Some(4242),
            window: None,
        })
        .invalidates_conclusion(old_id)
        .summary("Dynamic call refuted static hypothesis")
        .location(Location::new("address", "libnative.so+0x1234 -> static:0x401234"))
        .location(Location::new("file_offset", "offset:0x80"))
        .coverage(Coverage::complete(1))
        .build()
        .expect("refuting evidence");
    let refuting_id = refuting_ev.id.clone();

    {
        let mut s = engine.session();
        s.record(old_ev).expect("record old evidence");
        s.record(refuting_ev).expect("record refuting evidence");
    }

    let mut app = demo::app(engine);
    app.state.screen = Screen::Workbench;
    app.state.right = RightTab::Evidence;
    app.state.selected_evidence = Some(refuting_id);
    app.state.center = CenterTab::Result;

    let mut h = harness(move || app);
    h.run_steps(4);
    assert!(h.query_all_by_label_contains("Dynamic call observation").next().is_some());
    assert!(h.query_all_by_label_contains("arm64-v8a").next().is_some());
    assert!(h.query_all_by_label_contains("Invalidated").next().is_some());
    // Clicking the parsed locator jumps the center view to Disassembly with address selected.
    h.get_by_label("libnative.so+0x1234 -> static:0x401234").click();
    h.run_steps(3);
    assert_eq!(h.state().state.center, CenterTab::Disassembly);
    assert_eq!(h.state().state.selection.as_ref().and_then(|v| v.get("address")).and_then(|v| v.as_str()), Some("0x401234"));
}

#[test]
fn agent_panel_renders_receipt_prompt_subagents_and_inflight_steering() {
    let steered = Arc::new(Mutex::new(Vec::new()));
    let prompt_answers = Arc::new(Mutex::new(Vec::new()));
    let events = Arc::new(Mutex::new(vec![
        AgentEvent::SubagentStarted {
            id: "sub_1".into(),
            name: "AndroidJNI".into(),
            task: "Trace RegisterNatives".into(),
            skills: vec!["android-reverse".into()],
        },
        AgentEvent::SubagentProgress {
            id: "sub_1".into(),
            name: "AndroidJNI".into(),
            status: "Inspecting libsign.so".into(),
            tool: Some("android_jni_map".into()),
        },
        AgentEvent::InteractivePrompt {
            request_id: "req_42".into(),
            kind: PromptKind::Approval,
            title: "Run dynamic hook".into(),
            message: "Attach Frida to com.example.demo?".into(),
            options: Vec::new(),
            default_option: None,
            subagent_id: Some("sub_1".into()),
        },
    ]));

    let mut app = demo::app(demo::engine(Mode::Experienced, true));
    app.state.screen = Screen::Workbench;
    app.state.bottom = BottomTab::Agent;
    app.state.bottom_open = true;
    app.conversation =
        Some(Box::new(MockConversation { busy: true, events: events.clone(), steered: steered.clone(), prompt_answers: prompt_answers.clone() }));

    let mut h = harness(move || app);
    h.run_steps(4);

    // Subagent progress bar, bubbled subagent source badge, and InteractivePrompt visible.
    assert!(h.query_all_by_label_contains("AndroidJNI").next().is_some());
    assert!(h.query_all_by_label_contains("android-reverse").next().is_some());
    assert!(h.query_all_by_label_contains("Subagent: sub_1").next().is_some());

    // Clicking Approve routes PromptResponse::approve() to Conversation::answer_prompt.
    h.get_by_label("Approve").click();
    h.run_steps(2);
    assert_eq!(prompt_answers.lock().map(|g| g.clone()).unwrap_or_default(), vec![("req_42".to_string(), PromptResponse::approve())]);

    // In-flight Steering bar sends guidance via Conversation::steer without stopping.
    h.state_mut().state.steering_input = "Focus on JNI_OnLoad first".into();
    h.run_steps(2);
    h.get_by_label("Steer").click();
    h.run_steps(2);
    assert_eq!(steered.lock().map(|g| g.clone()).unwrap_or_default(), vec!["Focus on JNI_OnLoad first".to_string()]);
    assert!(h.state().state.chat.iter().any(|i| matches!(i, ChatItem::Steering(s) if s == "Focus on JNI_OnLoad first")));

    // End-of-turn DeliveryReceipt renders structured workflow & acceptance reconciliation.
    if let Ok(mut guard) = events.lock() {
        guard.push(AgentEvent::DeliveryReceipt {
            receipt: DeliveryReceipt {
                workflow_bound: true,
                touched_workflow_ids: vec!["wf_1".into()],
                completed: vec!["s1".into()],
                pending: vec!["s2".into()],
                blocked: Vec::new(),
                abandoned: Vec::new(),
                acceptance: AcceptanceSummary {
                    satisfied: 1,
                    missing: 1,
                    drifted: 0,
                    proxy_verified: 0,
                    waived: 0,
                    unbound: 0,
                    items: vec![AcceptanceAuditItem {
                        workflow_id: Some("wf_1".into()),
                        step_id: Some("s1".into()),
                        criterion_id: "c1".into(),
                        title: "Verify signature".into(),
                        subject: "sign_v2".into(),
                        status: AcceptanceAuditStatus::Satisfied,
                        evidence_ids: vec!["ev_1".into()],
                        reason: "Matched independent output".into(),
                    }],
                },
                workflows: Vec::new(),
                summary: "1 satisfied, 1 pending".into(),
                receipt_path: None,
            },
        });
    }
    h.run_steps(4);
    assert!(h.query_all_by_label_contains("Delivery receipt").next().is_some());
    assert!(h.query_all_by_label_contains("wf_1").next().is_some());
}

#[test]
fn sessions_panel_and_re_quick_actions_and_capabilities_matrix_work() {
    let engine = demo::engine(Mode::Experienced, true);
    let mut app = demo::app(engine.clone());
    app.state.screen = Screen::Workbench;
    app.state.bottom = BottomTab::Sessions;
    app.state.bottom_open = true;
    app.sessions.loaded = true;
    app.sessions.sessions = vec![RuntimeSessionRecord {
        id: "sess_frida_99".into(),
        kind: RuntimeSessionKind::Frida,
        name: Some("frida-demo".into()),
        target_summary: "com.example.demo (PID 1234)".into(),
        status: RuntimeSessionStatus::Active,
        target_details: json!({}),
        connection: json!({}),
        recovery_hints: None,
        workflow_id: None,
        step_id: None,
        metadata: None,
        max_event_capacity: 64,
        next_event_seq: 2,
        events: vec![UniversalDynamicEvent {
            id: "evt_sess_frida_99_1".into(),
            session_id: "sess_frida_99".into(),
            seq: 1,
            timestamp: "2026-01-01T00:00:01Z".into(),
            source: DynamicEventSource::Frida,
            kind: DynamicEventKind::Crypto,
            channel: Some("AES-GCM".into()),
            target: Some("libcrypto.so".into()),
            payload: None,
            raw: Some("EVP_EncryptInit_ex keylen=32".into()),
            metadata: None,
        }],
        stale_timeout_sec: 300,
        created_at: "2026-01-01T00:00:00Z".into(),
        updated_at: "2026-01-01T00:00:01Z".into(),
        last_heartbeat_at: "2026-01-01T00:00:01Z".into(),
        last_heartbeat_epoch_secs: 1_767_225_601,
        heartbeat_count: 3,
        status_source: RuntimeSessionStatusSource::Heartbeat,
    }];
    app.sessions.selected_id = Some("sess_frida_99".into());

    // Populate center selection & test reverse-engineering quick action auto-injection.
    app.state.center = CenterTab::Hex;
    app.state.selection = Some(json!({ "name": "percent_key_pressed", "address": "0x402108" }));

    let mut h = harness(move || app);
    h.run_steps(3);
    assert!(h.query_all_by_label_contains("frida-demo").next().is_some());
    assert!(h.query_all_by_label_contains("EVP_EncryptInit_ex").next().is_some());

    // Trigger center quick action -> automatically injects symbol, address, target name, and SHA-256.
    h.get_by_label("Frida / JNI trace").click();
    h.run_steps(3);
    assert_eq!(h.state().state.bottom, BottomTab::Agent);
    assert!(h.state().state.input.contains("percent_key_pressed"));
    assert!(h.state().state.input.contains("0x402108"));
    assert!(h.state().state.input.contains("calc"));

    // RightTab Knowledge searches via registered core_knowledge_search tool.
    h.state_mut().state.right = RightTab::Knowledge;
    assert!(wait(&mut h, |a| a.knowledge.loaded && !a.knowledge.loading));

    // Settings -> Engines renders Capabilities & Engines matrix and install plan preview.
    h.state_mut().state.settings_open = true;
    h.state_mut().state.settings_tab = SettingsTab::Engines;
    h.state_mut().capabilities.loaded = true;
    h.state_mut().capabilities.reports = vec![CapabilityReport {
        id: "android_native_emulation".into(),
        name: "Android Native Emulation (Unidbg)".into(),
        category: CapabilityCategory::Android,
        scenario: "android_native_emulation".into(),
        description: "Run JNI routines offline with isolated JDK8.".into(),
        availability: CapabilityAvailability::Missing,
        stage: ReadinessStage::Missing,
        layers: ObservableLayers {
            installed: false,
            configured: false,
            transport_connected: LayerState::Unknown,
            target_matched: LayerState::Unknown,
            executed_verified: LayerState::Unknown,
        },
        recommended_native_tool: None,
        external_tools: vec![ToolProbeReport {
            id: "unidbg".into(),
            name: "Unidbg".into(),
            needed_for: "Android JNI offline emulation".into(),
            availability: ToolAvailability::Missing,
            stage: ReadinessStage::Missing,
            platform_support: PlatformSupport::Any,
            platform_supported: true,
            platform_reason: None,
            access: AccessKind::OpenSource,
            found_path: None,
            install_kind: "pinned_download".into(),
            pinned_sha256: Some("0123456789abcdef".into()),
            installable_here: true,
            prerequisites: vec!["jdk8".into()],
            missing_prerequisites: vec!["jdk8".into()],
            env_vars: vec!["UNIDBG_HOME".into()],
            notes: String::new(),
        }],
        missing_prerequisites: vec!["jdk8".into()],
        fallback_resolution: FallbackResolution {
            selected_tool: None,
            selected_kind: None,
            chain: vec![FallbackOption { id: "android_frida_trace".into(), kind: FallbackKind::FallbackExternal, ready: false, reason: None }],
            unavailable_on_platform: Vec::new(),
        },
        runtime_session_id: None,
    }];
    h.state_mut().capabilities.selected_missing.insert("unidbg".into());
    h.state_mut().capabilities.plan = Some(InstallPlan {
        plan_digest: "0123456789abcdef0123456789abcdef".into(),
        host_os: "macos".into(),
        host_arch: "aarch64".into(),
        requested_capabilities: Vec::new(),
        requested_tools: vec!["unidbg".into()],
        steps: vec![InstallPlanStep {
            id: "unidbg".into(),
            name: "Unidbg".into(),
            kind: InstallStepKind::PinnedDownload,
            is_dependency: false,
            prerequisites: vec!["jdk8".into()],
            platform_supported: true,
            sha256: Some("0123456789abcdef".into()),
            download_url: Some("https://example.invalid/unidbg.jar".into()),
            risk_level: RiskLevel::Low,
            risk_notes: Vec::new(),
            manual_instructions: None,
            found_path: None,
        }],
        executable_step_count: 1,
        manual_step_count: 0,
        blocked_platform_count: 0,
        already_installed_count: 0,
        requires_approval: true,
        will_mutate_global_path: false,
        will_mutate_shell_rc: false,
    });
    h.run_steps(3);
    assert!(h.query_by_label_contains("Capabilities & Engines").is_some());
    assert!(h.query_by_label_contains("Android Native Emulation (Unidbg)").is_some());
    assert!(h.query_by_label_contains("Confirm and install").is_some());

    // Sanity check real engine call for setup_capabilities_show returns cleanly.
    let opts = CallOptions::new(Caller::Ui);
    assert!(engine.call("setup_capabilities_show", json!({}), opts).is_ok());
}
