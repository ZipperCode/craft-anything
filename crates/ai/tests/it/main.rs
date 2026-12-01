//! Focused deterministic integration tests for Goal 3:
//! - Target-aware Skill & Toolset routing (APK/Native/Web, negative invariant on windows-reverse)
//! - Structured auto-advance, bounded blocker recovery, high-risk approval hard-blocking
//! - Protocol leak detection (`executed: false`) & bounded recovery
//! - Zero-progress / repeat-failure circuit breakers & side-effect-safe transient retry
//! - Artifact Spill & bounded paginated `read_tool_artifact` readback
//! - Mid-run Steering injection
//! - End-of-turn reconciled `DeliveryReceipt` (satisfied / missing / drifted / proxy_verified / waived / unbound)

use craft_anything_ai::agent::{ApiConversation, EngineHost, LoopConfig, ModelSlot, RESULT_BUDGET, ToolHost};
use craft_anything_ai::model::{Block, ChatModel, Delta, Msg, Stop, StopReason, ToolDef, TurnRequest, TurnResult, Usage};
use craft_anything_ai::receipt::{DeliveryReceipt, WorkflowProgressSnapshot, WorkflowStepCandidate};
use craft_anything_ai::skills::{self, SkillSelectionContext};
use craft_anything_ai::{AgentEvent, Conversation, PromptKind, PromptResponse};
use craft_anything_engine::workflow::{
    AcceptanceCriterionInput, CreateWorkflowInput, Gate, RecordStepOutcomeInput, WorkflowStepInput, WorkflowStepStatus, create_workflow, record_step_outcome,
    waive_acceptance,
};
use craft_anything_engine::{CancelToken, Effects, Engine, TargetKind, ToolOutput, Toolset};
use craft_anything_evidence::{AssuranceLevel, Environment, ErrorCode, EvidenceBuilder, Subject, ToolError, sha256_hex};
use craft_anything_platform::sync::Mutex;
use serde_json::{Value, json};
use std::collections::{BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

struct RecordedRequest {
    system: String,
    messages: Vec<Msg>,
    tools: Vec<String>,
}

struct ScriptedModel {
    turns: Mutex<VecDeque<Result<TurnResult, ToolError>>>,
    seen: Arc<Mutex<Vec<RecordedRequest>>>,
}

impl ScriptedModel {
    fn new(turns: Vec<Result<TurnResult, ToolError>>) -> (Self, Arc<Mutex<Vec<RecordedRequest>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        (Self { turns: Mutex::new(VecDeque::from(turns)), seen: seen.clone() }, seen)
    }
}

impl ChatModel for ScriptedModel {
    fn model(&self) -> String {
        "mock-model".into()
    }

    fn turn(&mut self, req: &TurnRequest<'_>, on_delta: &mut dyn FnMut(Delta), _stop: &Stop) -> Result<TurnResult, ToolError> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner).push(RecordedRequest {
            system: req.system.to_string(),
            messages: req.messages.to_vec(),
            tools: req.tools.iter().map(|t| t.name.clone()).collect(),
        });
        let next = self.turns.lock().unwrap_or_else(PoisonError::into_inner).pop_front().unwrap_or_else(|| Ok(text_turn("script exhausted")));
        if let Ok(res) = &next {
            for b in &res.message.blocks {
                if let Block::Text { text } = b {
                    on_delta(Delta::Text(text.clone()));
                }
            }
        }
        next
    }
}

fn text_turn(text: &str) -> TurnResult {
    TurnResult {
        message: Msg { role: craft_anything_ai::model::Speaker::Assistant, blocks: vec![Block::Text { text: text.to_string() }] },
        stop: StopReason::EndTurn,
        usage: Usage { input_tokens: 10, output_tokens: 5, cache_read_tokens: 0, cache_write_tokens: 0 },
        model: "mock-model".into(),
        follow_up: None,
    }
}

fn tool_turn(calls: Vec<(&str, &str, Value)>) -> TurnResult {
    TurnResult {
        message: Msg {
            role: craft_anything_ai::model::Speaker::Assistant,
            blocks: calls.into_iter().map(|(id, name, input)| Block::ToolUse { id: id.to_string(), name: name.to_string(), input }).collect(),
        },
        stop: StopReason::ToolUse,
        usage: Usage { input_tokens: 10, output_tokens: 5, cache_read_tokens: 0, cache_write_tokens: 0 },
        model: "mock-model".into(),
        follow_up: None,
    }
}

fn mock_slot(model: ScriptedModel) -> ModelSlot {
    ModelSlot { name: "Mock".into(), model: Box::new(model), local: false, effort: None, max_turns: 20, context_tokens: 0, tools: Default::default() }
}

fn drain_until_done(c: &mut ApiConversation, mut on: impl FnMut(&AgentEvent, &mut ApiConversation)) -> Vec<AgentEvent> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut all = Vec::new();
    while Instant::now() < deadline {
        for ev in c.poll() {
            let done = matches!(ev, AgentEvent::TurnDone { .. });
            on(&ev, c);
            all.push(ev);
            if done {
                return all;
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("timed out waiting for TurnDone; collected events: {all:?}");
}

type ToolHandler = Box<dyn Fn(&str, Value, bool) -> Result<ToolOutput, ToolError> + Send + Sync>;

struct MockHost {
    tool_catalog: Vec<(String, Toolset, Effects)>,
    skill_ctx: SkillSelectionContext,
    spill_dir: Option<PathBuf>,
    calls: Mutex<Vec<(String, Value, bool)>>,
    progress: Mutex<VecDeque<WorkflowProgressSnapshot>>,
    handler: ToolHandler,
}

impl MockHost {
    fn new(tool_catalog: Vec<(&str, Toolset, Effects)>, handler: impl Fn(&str, Value, bool) -> Result<ToolOutput, ToolError> + Send + Sync + 'static) -> Self {
        Self {
            tool_catalog: tool_catalog.into_iter().map(|(n, ts, ef)| (n.to_string(), ts, ef)).collect(),
            skill_ctx: SkillSelectionContext::default(),
            spill_dir: None,
            calls: Mutex::new(Vec::new()),
            progress: Mutex::new(VecDeque::new()),
            handler: Box::new(handler),
        }
    }

    fn with_skill_ctx(mut self, ctx: SkillSelectionContext) -> Self {
        self.skill_ctx = ctx;
        self
    }

    fn with_spill_dir(mut self, dir: PathBuf) -> Self {
        self.spill_dir = Some(dir);
        self
    }

    fn with_progress(mut self, snaps: Vec<WorkflowProgressSnapshot>) -> Self {
        self.progress = Mutex::new(VecDeque::from(snaps));
        self
    }
}

impl ToolHost for MockHost {
    fn tools(&self, enabled: &BTreeSet<Toolset>) -> Vec<ToolDef> {
        self.tool_catalog
            .iter()
            .filter(|(_, ts, _)| enabled.contains(ts))
            .map(|(name, _, _)| ToolDef { name: name.clone(), description: name.clone(), schema: json!({"type": "object", "properties": {}}) })
            .collect()
    }

    fn toolset_of(&self, id: &str) -> Option<Toolset> {
        self.tool_catalog.iter().find(|(n, _, _)| n == id).map(|(_, ts, _)| *ts)
    }

    fn call(&self, id: &str, input: Value, consent: bool, _cancel: CancelToken) -> Result<ToolOutput, ToolError> {
        self.calls.lock().unwrap_or_else(PoisonError::into_inner).push((id.to_string(), input.clone(), consent));
        (self.handler)(id, input, consent)
    }

    fn journal(&self, _kind: &str, _entry: Value) {}

    fn investigation(&self) -> String {
        "{}".into()
    }

    fn clean_room(&self) -> bool {
        false
    }

    fn title(&self, id: &str) -> String {
        id.to_string()
    }

    fn effects(&self, id: &str) -> Effects {
        self.tool_catalog.iter().find(|(n, _, _)| n == id).map(|(_, _, ef)| *ef).unwrap_or(Effects::READ_ONLY)
    }

    fn skill_context(&self, user_intent: &str) -> SkillSelectionContext {
        let mut ctx = self.skill_ctx.clone();
        ctx.user_intent = user_intent.to_string();
        ctx
    }

    fn spill_dir(&self) -> Option<PathBuf> {
        self.spill_dir.clone()
    }

    fn workflow_progress(&self, _touched: &BTreeSet<String>) -> WorkflowProgressSnapshot {
        let mut q = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        if q.len() > 1 { q.pop_front().unwrap_or_default() } else { q.front().cloned().unwrap_or_default() }
    }
}

#[test]
fn target_aware_skill_and_toolset_routing_for_apk_native_web_never_loads_windows_without_pe() {
    let catalog = vec![
        ("android_package_show", Toolset::Android, Effects::READ_ONLY),
        ("native_summary", Toolset::Native, Effects::READ_ONLY),
        ("web_recording_show", Toolset::Browser, Effects::READ_ONLY),
        ("js_app_map", Toolset::Javascript, Effects::READ_ONLY),
    ];

    // 1. APK with JNI clue -> reverse-lab + android-reverse + native-binary-reverse; NO windows-reverse.
    let apk_host = Arc::new(MockHost::new(catalog.clone(), |id, _, _| Ok(ToolOutput::Value(json!({"tool": id})))).with_skill_ctx(SkillSelectionContext {
        target_kinds: vec![TargetKind::Apk],
        target_names: vec!["target.apk".into()],
        evidence_hints: vec!["JNI_OnLoad in lib/arm64-v8a/libsign.so".into()],
        ..Default::default()
    }));
    let (model, seen) = ScriptedModel::new(vec![Ok(text_turn("apk routed"))]);
    let mut conv = ApiConversation::start(apk_host, vec![mock_slot(model)], LoopConfig::default()).unwrap();
    conv.send("Reverse the native signature in this APK");
    let _ = drain_until_done(&mut conv, |_, _| {});
    let req = &seen.lock().unwrap()[0];
    assert!(req.system.contains("### Skill: reverse-lab"));
    assert!(req.system.contains("### Skill: android-reverse"));
    assert!(req.system.contains("### Skill: native-binary-reverse"));
    assert!(!req.system.contains("### Skill: windows-reverse"), "APK must never load windows-reverse");
    assert!(req.tools.contains(&"android_package_show".to_string()));
    assert!(req.tools.contains(&"native_summary".to_string()));

    // 2. Native ELF -> reverse-lab + native-binary-reverse; NO windows-reverse.
    let elf_host = Arc::new(MockHost::new(catalog.clone(), |id, _, _| Ok(ToolOutput::Value(json!({"tool": id})))).with_skill_ctx(SkillSelectionContext {
        target_kinds: vec![TargetKind::Elf],
        target_names: vec!["server.elf".into()],
        ..Default::default()
    }));
    let (model, seen) = ScriptedModel::new(vec![Ok(text_turn("elf routed"))]);
    let mut conv = ApiConversation::start(elf_host, vec![mock_slot(model)], LoopConfig::default()).unwrap();
    conv.send("Analyze auth function");
    let _ = drain_until_done(&mut conv, |_, _| {});
    let req = &seen.lock().unwrap()[0];
    assert!(req.system.contains("### Skill: native-binary-reverse"));
    assert!(!req.system.contains("### Skill: windows-reverse"));
    assert!(req.tools.contains(&"native_summary".to_string()));

    // 3. Web HAR -> reverse-lab + web-protocol-reverse; Browser + Javascript enabled; NO windows-reverse.
    let web_host = Arc::new(MockHost::new(catalog, |id, _, _| Ok(ToolOutput::Value(json!({"tool": id})))).with_skill_ctx(SkillSelectionContext {
        target_kinds: vec![TargetKind::NetworkCapture],
        target_names: vec!["capture.har".into()],
        ..Default::default()
    }));
    let (model, seen) = ScriptedModel::new(vec![Ok(text_turn("web routed"))]);
    let mut conv = ApiConversation::start(web_host, vec![mock_slot(model)], LoopConfig::default()).unwrap();
    conv.send("Trace token header in API calls");
    let _ = drain_until_done(&mut conv, |_, _| {});
    let req = &seen.lock().unwrap()[0];
    assert!(req.system.contains("### Skill: web-protocol-reverse"));
    assert!(!req.system.contains("### Skill: windows-reverse"));
    assert!(req.tools.contains(&"web_recording_show".to_string()));
    assert!(req.tools.contains(&"js_app_map".to_string()));

    // Verify all 7 builtin skills are embedded and cleanly aligned.
    assert_eq!(skills::builtin_skills().len(), 7);
}

#[test]
fn low_risk_auto_advance_continues_past_trailing_question_and_blocks_high_risk_and_bounds_blocked_recovery() {
    // Part A: Low-risk remaining step auto-advances even when assistant ends with "是否继续？".
    let host_a = Arc::new(
        MockHost::new(
            vec![("core_workflow_show", Toolset::Core, Effects::READ_ONLY), ("native_strings_list", Toolset::Core, Effects::READ_ONLY)],
            |id, _, _| {
                if id == "core_workflow_show" {
                    Ok(ToolOutput::Value(json!({"workflow": {"id": "wf_low"}})))
                } else {
                    Ok(ToolOutput::Value(json!({"strings": ["ok"]})))
                }
            },
        )
        .with_progress(vec![
            WorkflowProgressSnapshot {
                touched_workflow_ids: vec!["wf_low".into()],
                actionable_steps: vec![WorkflowStepCandidate {
                    workflow_id: "wf_low".into(),
                    step_id: "s2".into(),
                    title: "List strings".into(),
                    tool: "native_strings_list".into(),
                    gate: Gate::G1,
                    is_delivery: false,
                    blocker_reason: None,
                }],
                blocked_steps: vec![],
                completed_steps: 1,
            },
            WorkflowProgressSnapshot { touched_workflow_ids: vec!["wf_low".into()], actionable_steps: vec![], blocked_steps: vec![], completed_steps: 2 },
        ]),
    );
    let (model_a, seen_a) = ScriptedModel::new(vec![
        Ok(tool_turn(vec![("c1", "core_workflow_show", json!({"workflow_id": "wf_low"}))])),
        Ok(text_turn("已完成第一步，是否继续？")),
        Ok(tool_turn(vec![("c2", "native_strings_list", json!({}))])),
        Ok(text_turn("全部低风险步骤已完成。")),
    ]);
    let mut conv_a = ApiConversation::start(host_a.clone(), vec![mock_slot(model_a)], LoopConfig::default()).unwrap();
    conv_a.send("Run workflow wf_low");
    let _ = drain_until_done(&mut conv_a, |_, _| {});
    let ran_a: Vec<String> = host_a.calls.lock().unwrap().iter().map(|(n, _, _)| n.clone()).collect();
    assert_eq!(ran_a, vec!["core_workflow_show", "native_strings_list"]);
    assert_eq!(seen_a.lock().unwrap().len(), 4, "assistant trailing question triggered auto-advance");

    // Part B: All remaining items blocked -> nudges at most ONCE, never spins indefinitely.
    let host_b = Arc::new(
        MockHost::new(vec![("core_workflow_show", Toolset::Core, Effects::READ_ONLY)], |_, _, _| Ok(ToolOutput::Value(json!({"workflow": {"id": "wf_blk"}}))))
            .with_progress(vec![WorkflowProgressSnapshot {
                touched_workflow_ids: vec!["wf_blk".into()],
                actionable_steps: vec![],
                blocked_steps: vec![WorkflowStepCandidate {
                    workflow_id: "wf_blk".into(),
                    step_id: "s2".into(),
                    title: "Decompile".into(),
                    tool: "native_decompile".into(),
                    gate: Gate::G2,
                    is_delivery: false,
                    blocker_reason: Some("ghidra missing".into()),
                }],
                completed_steps: 1,
            }]),
    );
    let (model_b, seen_b) = ScriptedModel::new(vec![
        Ok(tool_turn(vec![("c1", "core_workflow_show", json!({"workflow_id": "wf_blk"}))])),
        Ok(text_turn("Step s2 is blocked on missing Ghidra.")),
        Ok(text_turn("Still blocked; Ghidra is not installed.")),
        Ok(text_turn("MUST NOT BE REACHED")),
    ]);
    let mut conv_b = ApiConversation::start(host_b, vec![mock_slot(model_b)], LoopConfig::default()).unwrap();
    conv_b.send("Check wf_blk");
    let _ = drain_until_done(&mut conv_b, |_, _| {});
    assert_eq!(seen_b.lock().unwrap().len(), 3, "1 tool turn + 1 initial text + at most 1 blocked recovery nudge");

    // Part C: High-risk remaining step hard-blocks silent auto-advance and suspends on InteractivePrompt.
    let host_c = Arc::new(
        MockHost::new(
            vec![
                ("core_workflow_show", Toolset::Core, Effects::READ_ONLY),
                ("adb_app_patch", Toolset::Core, Effects::MUTATES_DEVICE.union(Effects::WRITES_FILESYSTEM)),
            ],
            |id, _, _| Ok(ToolOutput::Value(json!({"workflow": {"id": "wf_risky"}, "tool": id}))),
        )
        .with_progress(vec![WorkflowProgressSnapshot {
            touched_workflow_ids: vec!["wf_risky".into()],
            actionable_steps: vec![WorkflowStepCandidate {
                workflow_id: "wf_risky".into(),
                step_id: "s_patch".into(),
                title: "Patch device app".into(),
                tool: "adb_app_patch".into(),
                gate: Gate::G3,
                is_delivery: false,
                blocker_reason: None,
            }],
            blocked_steps: vec![],
            completed_steps: 1,
        }]),
    );
    let (model_c, _seen_c) = ScriptedModel::new(vec![
        Ok(tool_turn(vec![("c1", "core_workflow_show", json!({"workflow_id": "wf_risky"}))])),
        Ok(text_turn("Ready to patch device app.")),
        Ok(tool_turn(vec![("c2", "adb_app_patch", json!({}))])),
    ]);
    let mut conv_c = ApiConversation::start(host_c.clone(), vec![mock_slot(model_c)], LoopConfig::default()).unwrap();
    conv_c.send("Continue wf_risky");
    let mut prompted = false;
    let _ = drain_until_done(&mut conv_c, |ev, conv| {
        if let AgentEvent::InteractivePrompt { request_id, kind, .. } = ev {
            assert_eq!(*kind, PromptKind::Approval);
            prompted = true;
            conv.answer_prompt(request_id, PromptResponse::deny("user declined high-risk patch"));
        }
    });
    assert!(prompted, "high-risk step must suspend via InteractivePrompt");
    let ran_c: Vec<String> = host_c.calls.lock().unwrap().iter().map(|(n, _, _)| n.clone()).collect();
    assert_eq!(ran_c, vec!["core_workflow_show"], "high-risk tool must NOT execute silently when declined");
}

#[test]
fn protocol_leak_marks_executed_false_recovers_boundedly_and_never_executes_leaked_text() {
    let host = Arc::new(MockHost::new(vec![("native_strings_list", Toolset::Core, Effects::READ_ONLY)], |_, _, _| Ok(ToolOutput::Value(json!({"ok": true})))));

    // Case 1: Leaks once, recovers cleanly on retry without executing leaked markup.
    let (model, seen) = ScriptedModel::new(vec![
        Ok(text_turn("Inspecting:\n[tool_use id=call_1 name=native_strings_list input={}]")),
        Ok(text_turn("Recovered cleanly without raw tool markup.")),
    ]);
    let mut conv = ApiConversation::start(host.clone(), vec![mock_slot(model)], LoopConfig { protocol_leak_max: 2, ..LoopConfig::default() }).unwrap();
    conv.send("Inspect target");
    let events = drain_until_done(&mut conv, |_, _| {});
    assert!(host.calls.lock().unwrap().is_empty(), "leaked plain text must NEVER execute any tool");
    assert_eq!(seen.lock().unwrap().len(), 2, "must trigger one bounded corrective retry");
    assert!(
        events.iter().any(|e| matches!(e, AgentEvent::Raw { text, .. } if text.contains("\"executed\":false") && text.contains("\"protocol_leak\":true"))),
        "must emit executed:false diagnostic: {events:?}"
    );
    assert!(!events.iter().any(|e| matches!(e, AgentEvent::Error { .. })));

    // Case 2: Persistent leaks exhaust recovery budget and fail explicitly (no infinite loop).
    let (model2, seen2) = ScriptedModel::new(vec![
        Ok(text_turn("<tool_call>{\"name\":\"native_strings_list\"}</tool_call>")),
        Ok(text_turn("<tool_call>{\"name\":\"native_strings_list\"}</tool_call>")),
        Ok(text_turn("<tool_call>{\"name\":\"native_strings_list\"}</tool_call>")),
        Ok(text_turn("SHOULD NOT RUN")),
    ]);
    let mut conv2 = ApiConversation::start(host.clone(), vec![mock_slot(model2)], LoopConfig { protocol_leak_max: 2, ..LoopConfig::default() }).unwrap();
    conv2.send("Inspect target");
    let events2 = drain_until_done(&mut conv2, |_, _| {});
    assert!(host.calls.lock().unwrap().is_empty());
    assert_eq!(seen2.lock().unwrap().len(), 3, "initial + 2 recovery retries max");
    assert!(
        events2.iter().any(|e| matches!(e, AgentEvent::Error { message, .. } if message.contains("executed: false"))),
        "persistent leak must terminate with explicit error: {events2:?}"
    );
}

#[test]
fn zero_progress_circuit_breaker_and_side_effect_safe_transient_retry() {
    // Case A: Consecutive identical failures trip circuit breaker before max_turns.
    let host_fail =
        Arc::new(MockHost::new(vec![("flaky_read", Toolset::Core, Effects::READ_ONLY)], |_, _, _| Err(ToolError::invalid("same deterministic failure"))));
    let turns: Vec<_> = (0..10).map(|i| Ok(tool_turn(vec![(&format!("t{i}") as &str, "flaky_read", json!({"x": 1}))]))).collect();
    let (model_fail, seen_fail) = ScriptedModel::new(turns);
    let mut conv_fail =
        ApiConversation::start(host_fail, vec![mock_slot(model_fail)], LoopConfig { repeat_failure_limit: 3, zero_progress_limit: 4, ..LoopConfig::default() })
            .unwrap();
    conv_fail.send("run flaky_read");
    let events_fail = drain_until_done(&mut conv_fail, |_, _| {});
    assert_eq!(seen_fail.lock().unwrap().len(), 3, "circuit breaker trips on 3rd identical failure");
    assert!(events_fail.iter().any(|e| matches!(e, AgentEvent::Error { message, .. } if message.contains("Circuit breaker"))));

    // Case B: Transient error BEFORE any side effects retries automatically and succeeds.
    let host_clean = Arc::new(MockHost::new(vec![("read_only_tool", Toolset::Core, Effects::READ_ONLY)], |_, _, _| Ok(ToolOutput::Value(json!({"ok": true})))));
    let transient = ToolError::new(ErrorCode::TimedOut, "503 upstream timeout").with_details(json!({"status": 503}));
    let (model_retry, seen_retry) = ScriptedModel::new(vec![Err(transient.clone()), Ok(text_turn("recovered after transient error"))]);
    let mut conv_retry =
        ApiConversation::start(host_clean, vec![mock_slot(model_retry)], LoopConfig { transient_retry_max: 2, ..LoopConfig::default() }).unwrap();
    conv_retry.send("check status");
    let events_retry = drain_until_done(&mut conv_retry, |_, _| {});
    assert_eq!(seen_retry.lock().unwrap().len(), 2, "read-only transient error retried once");
    assert!(!events_retry.iter().any(|e| matches!(e, AgentEvent::Error { .. })));

    // Case C: Transient error AFTER a mutating tool ran MUST NOT retry blindly.
    let host_mut =
        Arc::new(MockHost::new(vec![("write_patch", Toolset::Core, Effects::WRITES_FILESYSTEM)], |_, _, _| Ok(ToolOutput::Value(json!({"written": true})))));
    let (model_no_retry, seen_no_retry) = ScriptedModel::new(vec![
        Ok(tool_turn(vec![("m1", "write_patch", json!({"file": "a.bin"}))])),
        Err(transient),
        Ok(text_turn("MUST NOT RETRY AFTER SIDE EFFECT")),
    ]);
    let mut conv_mut =
        ApiConversation::start(host_mut, vec![mock_slot(model_no_retry)], LoopConfig { transient_retry_max: 2, ..LoopConfig::default() }).unwrap();
    conv_mut.send("apply patch");
    let events_mut = drain_until_done(&mut conv_mut, |_, _| {});
    assert_eq!(seen_no_retry.lock().unwrap().len(), 2, "must not retry model call after side-effecting tool ran");
    assert!(
        events_mut.iter().any(|e| matches!(e, AgentEvent::Error { message, .. } if message.contains("side-effecting"))),
        "must explain retry suppression: {events_mut:?}"
    );
}

#[test]
fn oversized_tool_output_spills_to_disk_and_paginates_via_read_tool_artifact() {
    let spill_tmp = tempfile::tempdir().unwrap();
    let lines: Vec<String> = (1..=400).map(|i| format!("ROW_{i:04}: {}", "A".repeat(60))).collect();
    let huge_payload = lines.join("\n");
    assert!(huge_payload.len() > RESULT_BUDGET);

    let payload_clone = huge_payload.clone();
    let host = Arc::new(
        MockHost::new(vec![("big_dump", Toolset::Core, Effects::READ_ONLY)], move |_, _, _| Ok(ToolOutput::Value(json!({"dump": payload_clone}))))
            .with_spill_dir(spill_tmp.path().join("spills")),
    );

    // Custom dynamic scripted model that reads artifact_path from tool result 1 and calls read_tool_artifact on turn 2.
    struct SpillFollowupModel {
        step: usize,
        read_page_content: Arc<Mutex<Option<String>>>,
    }
    impl ChatModel for SpillFollowupModel {
        fn model(&self) -> String {
            "mock-spill-model".into()
        }

        fn turn(&mut self, req: &TurnRequest<'_>, on_delta: &mut dyn FnMut(Delta), _stop: &Stop) -> Result<TurnResult, ToolError> {
            self.step += 1;
            match self.step {
                1 => Ok(tool_turn(vec![("t1", "big_dump", json!({}))])),
                2 => {
                    let result_str = req
                        .messages
                        .iter()
                        .flat_map(|m| m.blocks.iter())
                        .find_map(|b| match b {
                            Block::ToolResult { tool_use_id, content, .. } if tool_use_id == "t1" => Some(content.clone()),
                            _ => None,
                        })
                        .unwrap();
                    let env: Value = serde_json::from_str(&result_str).unwrap();
                    assert_eq!(env.get("spilled"), Some(&json!(true)));
                    assert!(env.get("total_bytes").and_then(Value::as_u64).unwrap() > RESULT_BUDGET as u64);
                    let path = env.get("artifact_path").and_then(Value::as_str).unwrap().to_string();
                    Ok(tool_turn(vec![("t2", "read_tool_artifact", json!({"artifact_path": path, "start_line": 1, "limit_lines": 5}))]))
                }
                _ => {
                    let page_str = req
                        .messages
                        .iter()
                        .flat_map(|m| m.blocks.iter())
                        .find_map(|b| match b {
                            Block::ToolResult { tool_use_id, content, .. } if tool_use_id == "t2" => Some(content.clone()),
                            _ => None,
                        })
                        .unwrap();
                    *self.read_page_content.lock().unwrap() = Some(page_str);
                    let r = text_turn("spilled and paginated");
                    on_delta(Delta::Text("spilled and paginated".into()));
                    Ok(r)
                }
            }
        }
    }

    let read_back = Arc::new(Mutex::new(None));
    let slot = ModelSlot {
        name: "SpillMock".into(),
        model: Box::new(SpillFollowupModel { step: 0, read_page_content: read_back.clone() }),
        local: false,
        effort: None,
        max_turns: 10,
        context_tokens: 0,
        tools: Default::default(),
    };
    let mut conv = ApiConversation::start(host, vec![slot], LoopConfig::default()).unwrap();
    conv.send("dump strings");
    let events = drain_until_done(&mut conv, |_, _| {});
    assert!(!events.iter().any(|e| matches!(e, AgentEvent::Error { .. })), "{events:?}");
    let page_json = read_back.lock().unwrap().clone().expect("read_tool_artifact returned page");
    assert!(page_json.contains("ROW_0001"), "paginated readback must contain raw spilled lines: {page_json}");
}

#[test]
fn mid_run_steering_injects_guidance_and_skips_unstarted_batch_tools() {
    let host = Arc::new(MockHost::new(vec![("step_one", Toolset::Core, Effects::READ_ONLY), ("step_two", Toolset::Core, Effects::READ_ONLY)], |id, _, _| {
        if id == "step_one" {
            std::thread::sleep(Duration::from_millis(80));
        }
        Ok(ToolOutput::Value(json!({"ran": id})))
    }));
    let (model, seen) = ScriptedModel::new(vec![
        Ok(tool_turn(vec![("t1", "step_one", json!({})), ("t2", "step_two", json!({}))])),
        Ok(text_turn("Pivoted to libauth.so per steering.")),
    ]);
    let mut conv = ApiConversation::start(host.clone(), vec![mock_slot(model)], LoopConfig::default()).unwrap();
    conv.send("Start broad scan");

    let mut steered = false;
    let _events = drain_until_done(&mut conv, |ev, c| {
        if !steered && matches!(ev, AgentEvent::ToolStarted { tool, .. } if tool == "step_one") {
            steered = true;
            c.steer("Pivot immediately to libauth.so");
        }
    });
    assert!(steered);
    let ran: Vec<String> = host.calls.lock().unwrap().iter().map(|(n, _, _)| n.clone()).collect();
    assert_eq!(ran, vec!["step_one"], "steering mid-batch must skip unstarted step_two");

    let reqs = seen.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    let second_user_texts: String = reqs[1]
        .messages
        .iter()
        .flat_map(|m| m.blocks.iter())
        .filter_map(|b| match b {
            Block::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(second_user_texts.contains("Pivot immediately to libauth.so"), "steering guidance must reach the very next model turn: {second_user_texts}");
}

#[test]
fn normal_termination_emits_accurately_reconciled_delivery_receipt_without_extra_model_turn() {
    // Part 1: Unbound turn (no domain workflow touched).
    let host_unbound = Arc::new(MockHost::new(vec![], |_, _, _| Ok(ToolOutput::Value(json!({})))));
    let (model_u, seen_u) = ScriptedModel::new(vec![Ok(text_turn("General answer without workflow"))]);
    let mut conv_u = ApiConversation::start(host_unbound, vec![mock_slot(model_u)], LoopConfig::default()).unwrap();
    conv_u.send("What is ELF?");
    let events_u = drain_until_done(&mut conv_u, |_, _| {});
    assert_eq!(seen_u.lock().unwrap().len(), 1, "receipt reconciliation must NOT start an extra model turn");
    let receipt_u = events_u.iter().find_map(|e| match e {
        AgentEvent::DeliveryReceipt { receipt } => Some(receipt.clone()),
        _ => None,
    });
    let receipt_u = receipt_u.expect("normal termination must emit DeliveryReceipt");
    assert!(!receipt_u.workflow_bound);
    assert_eq!(receipt_u.acceptance.unbound, 1);
    assert_eq!(receipt_u.acceptance.satisfied, 0);

    // Part 2: Bound turn against real EngineHost with satisfied, missing, drifted, proxy_verified, waived + untouched historical workflow.
    let dir = tempfile::tempdir().unwrap();
    let proj =
        craft_anything_engine::project::Project::create(&dir.path().join("demo.cany"), "Demo", craft_anything_engine::project::Purpose::Education).unwrap();
    let target_ok = dir.path().join("ok.bin");
    std::fs::write(&target_ok, b"ok-bytes").unwrap();
    let target_drift = dir.path().join("drift.bin");
    std::fs::write(&target_drift, b"before-drift").unwrap();

    let mut session = craft_anything_engine::testing::session();
    session.open_project(proj).unwrap();

    let add_ev = |s: &mut craft_anything_engine::Session, op: &str, subject: &str| -> String {
        let mut ev = EvidenceBuilder::new(op, Subject::default(), Environment::builtin(true)).result(json!({"subject": subject})).build().unwrap();
        ev.assurance_level = Some(AssuranceLevel::StaticCandidate);
        ev.observation_subject = Some(subject.to_string());
        let id = ev.id.clone();
        s.record(ev).unwrap();
        id
    };

    let ev_sat = add_ev(&mut session, "native_summary", "ok.bin");
    let ev_proxy = add_ev(&mut session, "native_summary", "proxy.bin");
    let ev_drift = add_ev(&mut session, "native_summary", "drift.bin");

    // Untouched historical workflow.
    create_workflow(
        &mut session,
        CreateWorkflowInput {
            id: Some("wf_old".into()),
            title: "Historical".into(),
            target_path: None,
            target_sha256: None,
            target_format: None,
            steps: vec![WorkflowStepInput {
                id: "s0".into(),
                title: "Old".into(),
                tool: "core_target_list".into(),
                gate: Gate::G0,
                params_summary: json!({}),
                max_attempts: 3,
                is_delivery_step: false,
                delivery_scope: None,
            }],
            acceptance_criteria: vec![],
            target_device_constraints: None,
            dependencies: vec![],
        },
    )
    .unwrap();

    // Touched workflow 1: satisfied, missing, proxy_verified, waived + completed/pending/blocked/abandoned steps.
    create_workflow(
        &mut session,
        CreateWorkflowInput {
            id: Some("wf_one".into()),
            title: "Main".into(),
            target_path: Some(target_ok.display().to_string()),
            target_sha256: Some(sha256_hex(b"ok-bytes")),
            target_format: Some("elf".into()),
            steps: vec![
                WorkflowStepInput {
                    id: "s_done".into(),
                    title: "Done".into(),
                    tool: "native_summary".into(),
                    gate: Gate::G0,
                    params_summary: json!({}),
                    max_attempts: 3,
                    is_delivery_step: false,
                    delivery_scope: None,
                },
                WorkflowStepInput {
                    id: "s_blk".into(),
                    title: "Blocked".into(),
                    tool: "native_decompile".into(),
                    gate: Gate::G2,
                    params_summary: json!({}),
                    max_attempts: 3,
                    is_delivery_step: false,
                    delivery_scope: None,
                },
                WorkflowStepInput {
                    id: "s_skip".into(),
                    title: "Skipped".into(),
                    tool: "native_imports_list".into(),
                    gate: Gate::G2,
                    params_summary: json!({}),
                    max_attempts: 3,
                    is_delivery_step: false,
                    delivery_scope: None,
                },
            ],
            acceptance_criteria: vec![
                AcceptanceCriterionInput {
                    id: "c_sat".into(),
                    step_id: "s_done".into(),
                    title: "Direct".into(),
                    subject: "ok.bin".into(),
                    required_evidence_types: vec!["native_summary".into()],
                    min_assurance: None,
                    status: None,
                },
                AcceptanceCriterionInput {
                    id: "c_miss".into(),
                    step_id: "s_blk".into(),
                    title: "Missing".into(),
                    subject: "ok.bin".into(),
                    required_evidence_types: vec!["native_decompile".into()],
                    min_assurance: None,
                    status: None,
                },
                AcceptanceCriterionInput {
                    id: "c_proxy".into(),
                    step_id: "s_skip".into(),
                    title: "Proxy".into(),
                    subject: "real_target.bin".into(),
                    required_evidence_types: vec!["native_summary".into()],
                    min_assurance: None,
                    status: None,
                },
                AcceptanceCriterionInput {
                    id: "c_waive".into(),
                    step_id: "s_skip".into(),
                    title: "Waived".into(),
                    subject: "ok.bin".into(),
                    required_evidence_types: vec!["native_imports_list".into()],
                    min_assurance: None,
                    status: None,
                },
            ],
            target_device_constraints: None,
            dependencies: vec![],
        },
    )
    .unwrap();
    record_step_outcome(
        &mut session,
        RecordStepOutcomeInput {
            workflow_id: "wf_one".into(),
            step_id: "s_done".into(),
            status: WorkflowStepStatus::Completed,
            outputs: None,
            artifact_refs: vec![],
            evidence_ids: vec![ev_sat],
            knowledge_refs: vec![],
            runtime_session_ids: vec![],
            error: None,
            delivery_mode: None,
            extra_dependencies: vec![],
        },
    )
    .unwrap();
    record_step_outcome(
        &mut session,
        RecordStepOutcomeInput {
            workflow_id: "wf_one".into(),
            step_id: "s_blk".into(),
            status: WorkflowStepStatus::Failed,
            outputs: None,
            artifact_refs: vec![],
            evidence_ids: vec![],
            knowledge_refs: vec![],
            runtime_session_ids: vec![],
            error: Some("blocked".into()),
            delivery_mode: None,
            extra_dependencies: vec![],
        },
    )
    .unwrap();
    record_step_outcome(
        &mut session,
        RecordStepOutcomeInput {
            workflow_id: "wf_one".into(),
            step_id: "s_skip".into(),
            status: WorkflowStepStatus::Skipped,
            outputs: None,
            artifact_refs: vec![],
            evidence_ids: vec![ev_proxy],
            knowledge_refs: vec![],
            runtime_session_ids: vec![],
            error: None,
            delivery_mode: None,
            extra_dependencies: vec![],
        },
    )
    .unwrap();
    let mut wf_one = craft_anything_engine::workflow::load_workflow(&session, "wf_one").unwrap();
    waive_acceptance(&mut wf_one, "c_waive", "Waived for static analysis", true, "dec_ok").unwrap();
    craft_anything_engine::workflow::save_workflow(&mut session, wf_one).unwrap();
    // Touched workflow 2: target drifts on disk.
    create_workflow(
        &mut session,
        CreateWorkflowInput {
            id: Some("wf_two".into()),
            title: "Drifted".into(),
            target_path: Some(target_drift.display().to_string()),
            target_sha256: Some(sha256_hex(b"before-drift")),
            target_format: Some("elf".into()),
            steps: vec![WorkflowStepInput {
                id: "s1".into(),
                title: "Check".into(),
                tool: "native_summary".into(),
                gate: Gate::G0,
                params_summary: json!({}),
                max_attempts: 3,
                is_delivery_step: false,
                delivery_scope: None,
            }],
            acceptance_criteria: vec![AcceptanceCriterionInput {
                id: "c_drift".into(),
                step_id: "s1".into(),
                title: "Disk match".into(),
                subject: "drift.bin".into(),
                required_evidence_types: vec!["native_summary".into()],
                min_assurance: None,
                status: None,
            }],
            target_device_constraints: None,
            dependencies: vec![],
        },
    )
    .unwrap();
    record_step_outcome(
        &mut session,
        RecordStepOutcomeInput {
            workflow_id: "wf_two".into(),
            step_id: "s1".into(),
            status: WorkflowStepStatus::Completed,
            outputs: None,
            artifact_refs: vec![],
            evidence_ids: vec![ev_drift],
            knowledge_refs: vec![],
            runtime_session_ids: vec![],
            error: None,
            delivery_mode: None,
            extra_dependencies: vec![],
        },
    )
    .unwrap();
    std::fs::write(&target_drift, b"after-drift").unwrap();

    let engine = Engine::shared(session, craft_anything_ai::tools());
    let host = Arc::new(EngineHost(engine));
    let (model, seen) = ScriptedModel::new(vec![
        Ok(tool_turn(vec![("w1", "core_workflow_show", json!({"workflow_id": "wf_one"})), ("w2", "core_workflow_show", json!({"workflow_id": "wf_two"}))])),
        Ok(text_turn("Reconciliation check done.")),
        Ok(text_turn("Blocked step acknowledged.")),
    ]);
    let mut conv = ApiConversation::start(host, vec![mock_slot(model)], LoopConfig { auto_advance_max: 0, ..LoopConfig::default() }).unwrap();
    conv.send("Show wf_one and wf_two");
    let events = drain_until_done(&mut conv, |_, _| {});
    // Note: wf_one has 1 blocked step and 0 actionable steps, so 1 bounded blocker nudge runs before normal stop -> total 3 turns, and 0 extra turns for receipt!
    assert_eq!(seen.lock().unwrap().len(), 3);

    let receipt: DeliveryReceipt = events
        .iter()
        .find_map(|e| match e {
            AgentEvent::DeliveryReceipt { receipt } => Some(receipt.clone()),
            _ => None,
        })
        .expect("DeliveryReceipt must be emitted on normal termination");

    assert!(receipt.workflow_bound);
    assert_eq!(receipt.touched_workflow_ids, vec!["wf_one", "wf_two"]);
    assert!(!receipt.touched_workflow_ids.contains(&"wf_old".to_string()), "untouched historical workflow must not be scanned");
    assert_eq!(receipt.completed.len(), 2);
    assert_eq!(receipt.blocked.len(), 1);
    assert_eq!(receipt.abandoned.len(), 1);
    assert_eq!(receipt.acceptance.satisfied, 1);
    assert_eq!(receipt.acceptance.missing, 1);
    assert_eq!(receipt.acceptance.drifted, 1);
    assert_eq!(receipt.acceptance.proxy_verified, 1);
    assert_eq!(receipt.acceptance.waived, 1);
    assert_eq!(receipt.acceptance.unbound, 0);
    let saved = receipt.receipt_path.expect("receipt must persist into project .cany/investigation/receipts/");
    assert!(saved.is_file(), "persisted receipt file must exist at {}", saved.display());
    assert!(saved.starts_with(dir.path().join("demo.cany/investigation/receipts")));
}
