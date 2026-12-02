//! The built-in agent loop: a model, the engine's tools, consent, memory and the journal.
//!
//! Everything here runs on a background worker thread owned by [`ApiConversation`]; the UI only
//! ever calls the non-blocking [`Conversation`] methods.

use crate::anthropic::INVALID_INPUT_KEY;
use crate::config::ToolList;
use crate::context;
use crate::model::{Block, ChatModel, Delta, Effort, Msg, Speaker, Stop, StopReason, ToolDef, TurnRequest, Usage};
use crate::price::{self, Meter};
use crate::prompt;
use crate::protocol_leak;
use crate::receipt::{self, DeliveryReceipt, WorkflowProgressSnapshot};
use crate::skills::{self, SkillDoc, SkillSelectionContext};
use crate::subagent::{
    self, SubagentLaunchEnv, SubagentManager, SubagentManagerConfig, SubagentRuntimeContext, TASK_CANCEL_TOOL, TASK_SPAWN_TOOL, TASK_WAIT_TOOL,
};
use crate::{AgentEvent, Conversation, PromptKind, PromptResponse, TurnFailure};
use craft_anything_engine::{CallOptions, Caller, CancelToken, Consent, Effects, Engine, Registry, ToolOutput, Toolset};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::sync::Mutex;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, PoisonError};
use std::time::Duration;
/// Byte budget for one tool result sent to the model.
pub const RESULT_BUDGET: usize = 16 * 1024;
/// Default most model turns per user message.
pub const DEFAULT_MAX_TURNS: u32 = 40;
/// Steps one builder message may take (writing, building and fixing a project takes many).
pub const BUILDER_MAX_TURNS: u32 = 400;

/// The build tool whose result says whether the command succeeded (`succeeded`, typed).
const BUILD_COMMAND_TOOL: &str = "build_command_run";

/// Build commands that fail one after another, with none succeeding in between, before a step
/// stops (#399: a model wrote code against APIs that don't exist, never got it to compile, and
/// spent 9.4M tokens in one stage). Each failed build sends the whole conversation again.
pub const MAX_FAILED_BUILDS: u32 = 25;
/// Default maximum bounded auto-advance continuations for unfinished low-risk workflow steps.
pub const DEFAULT_AUTO_ADVANCE_MAX: u32 = 3;
/// Default maximum bounded recovery turns for un-decoded tool protocol leaks.
pub const DEFAULT_PROTOCOL_LEAK_MAX: u32 = 2;
/// Default maximum automatic retries for retryable transient/rate-limited model errors when no
/// side effects have occurred in the current turn.
pub const DEFAULT_TRANSIENT_RETRY_MAX: u32 = 2;
/// Default consecutive zero-progress tool turns before tripping the circuit breaker.
pub const DEFAULT_ZERO_PROGRESS_LIMIT: u32 = 4;
/// Default consecutive identical tool failures before tripping the circuit breaker.
pub const DEFAULT_REPEAT_FAILURE_LIMIT: u32 = 3;
/// Restricted read-only meta-tool for paginating spilled tool outputs.
pub const READ_TOOL_ARTIFACT_NAME: &str = "read_tool_artifact";
/// On-demand paginated reader for built-in and custom `SKILL.md` and `references/*.md` docs.
pub const SKILL_REFERENCE_READ_TOOL: &str = "skill_reference_read";
/// Model-initiated structured interactive prompt tool (`choice` / `confirm` / `text`).
pub const ASK_USER_TOOL: &str = "ask_user";

/// Returns true when a tool carries high-risk effects or performs a core approval / protected
/// artifact deletion that MUST hard-block silent auto-advance and require explicit user approval.
pub fn is_high_risk_tool(id: &str, effects: Effects) -> bool {
    let high_risk = Effects::WRITES_FILESYSTEM.union(Effects::EXECUTES_FOREIGN_CODE).union(Effects::MUTATES_DEVICE).union(Effects::MAY_DISCARD_DATA);
    effects.intersects(high_risk) || matches!(id, "core_workflow_acceptance_waive" | "core_workflow_dependency_approve" | "project_artifact_clean")
}

/// Returns true when running a tool may have produced external/persistent side effects, meaning
/// subsequent transient model errors MUST NOT be blindly retried.
fn tool_may_have_side_effects(id: &str, effects: Effects) -> bool {
    if matches!(id, "list_toolsets" | "enable_toolset" | READ_TOOL_ARTIFACT_NAME | SKILL_REFERENCE_READ_TOOL | TASK_WAIT_TOOL | TASK_CANCEL_TOOL) {
        return false;
    }
    let mutating = Effects::MUTATES_TARGET
        .union(Effects::WRITES_FILESYSTEM)
        .union(Effects::LAUNCHES_PROCESS)
        .union(Effects::ACCESSES_NETWORK)
        .union(Effects::EXECUTES_FOREIGN_CODE)
        .union(Effects::MUTATES_DEVICE)
        .union(Effects::MAY_DISCARD_DATA);
    effects.intersects(mutating) || matches!(id, "core_workflow_acceptance_waive" | "core_workflow_dependency_approve" | "project_artifact_clean")
}

pub trait ToolHost: Send + Sync {
    /// Tool definitions for the enabled toolsets (without the meta-tools).
    fn tools(&self, enabled: &BTreeSet<Toolset>) -> Vec<ToolDef>;
    /// The toolset a tool belongs to, if it exists.
    fn toolset_of(&self, id: &str) -> Option<Toolset>;
    fn call(&self, id: &str, input: Value, consent: bool, cancel: CancelToken) -> Result<ToolOutput, ToolError>;
    fn journal(&self, kind: &str, entry: Value);
    /// `core_investigation_show` as compact JSON text.
    fn investigation(&self) -> String;
    fn clean_room(&self) -> bool;
    /// A tool's title (for consent prompts).
    fn title(&self, id: &str) -> String;
    /// Every toolset in use (built-in and added at run time).
    fn toolsets(&self) -> Vec<Toolset> {
        Toolset::ALL.to_vec()
    }
    /// Detach a build workspace's `investigation.cany` from the engine session before a non-build
    /// chat reads or writes investigation state (#2341).
    fn detach_workspace_investigation(&self) {}
    /// Declared side effects for a tool ID (used for high-risk blocking and retry safety).
    fn effects(&self, _id: &str) -> Effects {
        Effects::READ_ONLY
    }
    /// Target/workflow/evidence context for target-aware skill and toolset routing.
    fn skill_context(&self, user_intent: &str) -> SkillSelectionContext {
        SkillSelectionContext { user_intent: user_intent.to_string(), ..Default::default() }
    }
    /// Configuration directory containing optional user custom skills (`<config_dir>/skills/`).
    fn config_dir(&self) -> Option<PathBuf> {
        None
    }
    /// Current workspace root directory (for `.agents/skills/*/SKILL.md` discovery).
    fn workspace_dir(&self) -> Option<PathBuf> {
        None
    }
    /// Directory where oversized tool outputs are spilled for paginated readback.
    fn spill_dir(&self) -> Option<PathBuf> {
        None
    }
    /// Compact summary of active domain workflows for the dynamic system prompt tail.
    fn workflow_summary(&self) -> Option<String> {
        None
    }
    /// Compact summary of the current evidence ledger for the dynamic system prompt tail.
    fn evidence_summary(&self) -> Option<String> {
        None
    }
    /// Progress snapshot for workflows touched in the current turn.
    fn workflow_progress(&self, _touched: &BTreeSet<String>) -> WorkflowProgressSnapshot {
        WorkflowProgressSnapshot::default()
    }
    /// Reconcile (and persist, when backed by a project) a [`DeliveryReceipt`] for the workflows
    /// touched in this turn.
    fn reconcile_delivery_receipt(&self, touched: &BTreeSet<String>) -> DeliveryReceipt {
        let mut r = DeliveryReceipt { workflow_bound: !touched.is_empty(), touched_workflow_ids: touched.iter().cloned().collect(), ..Default::default() };
        if touched.is_empty() {
            r.acceptance.unbound = 1;
            r.acceptance.items.push(receipt::AcceptanceAuditItem {
                workflow_id: None,
                step_id: None,
                criterion_id: "unbound".into(),
                title: "No domain workflow bound".into(),
                subject: "session".into(),
                status: receipt::AcceptanceAuditStatus::Unbound,
                evidence_ids: Vec::new(),
                reason: "No domain workflow was touched in this turn; acceptance is unbound and not assumed satisfied.".into(),
            });
            r.summary = "Delivery receipt: unbound (no domain workflow touched in this turn; goal acceptance not assumed satisfied).".into();
        } else {
            r.summary = format!("Delivery receipt [{}]: reconciled without engine session.", r.touched_workflow_ids.join(", "));
        }
        r
    }
}

/// The real host: the engine.
pub struct EngineHost(pub Arc<Engine>);

/// Remove keys model APIs dislike at the schema root, and write boolean sub-schemas as objects.
fn clean_schema(mut s: Value) -> Value {
    if let Some(o) = s.as_object_mut() {
        o.remove("$schema");
        o.remove("title");
        if !o.contains_key("type") {
            o.insert("type".into(), json!("object"));
        }
        if !o.contains_key("properties") && o.get("type") == Some(&json!("object")) {
            o.insert("properties".into(), json!({}));
        }
    }
    object_subschemas(&mut s, 0);
    s
}

/// Deepest schema nesting rewritten (run-time tools bring their own schemas).
const MAX_SCHEMA_DEPTH: usize = 64;

/// `true` and `false` as sub-schemas (schemars writes `"items": true` for a list of any JSON) become
/// `{}` and `{"not": {}}`: local servers such as LM Studio refuse anything but an object there.
/// `additionalProperties` stays as it is: a boolean is what every API expects in it.
fn object_subschemas(schema: &mut Value, depth: usize) {
    let Some(o) = schema.as_object_mut().filter(|_| depth < MAX_SCHEMA_DEPTH) else { return };
    for (key, sub) in o.iter_mut() {
        let subs: Vec<&mut Value> = match (key.as_str(), sub) {
            ("items" | "additionalItems" | "contains" | "not" | "if" | "then" | "else", s) => vec![s],
            ("properties" | "patternProperties" | "$defs" | "definitions", Value::Object(m)) => m.values_mut().collect(),
            ("anyOf" | "oneOf" | "allOf" | "prefixItems", Value::Array(a)) => a.iter_mut().collect(),
            _ => Vec::new(),
        };
        for s in subs {
            match s {
                Value::Bool(true) => *s = json!({}),
                Value::Bool(false) => *s = json!({"not": {}}),
                _ => object_subschemas(s, depth + 1),
            }
        }
    }
}

pub fn registry_tools(reg: &Registry, enabled: &BTreeSet<Toolset>) -> Vec<ToolDef> {
    reg.all()
        .iter()
        .filter(|s| enabled.contains(&s.toolset))
        .map(|s| ToolDef { name: s.id.to_string(), description: s.summary.to_string(), schema: clean_schema(reg.input_schema(s)) })
        .collect()
}

impl ToolHost for EngineHost {
    fn tools(&self, enabled: &BTreeSet<Toolset>) -> Vec<ToolDef> {
        // Clean room offers only the tools it runs.
        let clean = self.clean_room();
        registry_tools(self.0.registry(), enabled).into_iter().filter(|t| !clean || craft_anything_engine::clean_room::allows(&t.name)).collect()
    }

    fn toolset_of(&self, id: &str) -> Option<Toolset> {
        self.0.registry().get(id).map(|s| s.toolset)
    }

    fn toolsets(&self) -> Vec<Toolset> {
        self.0.registry().toolsets()
    }

    fn call(&self, id: &str, input: Value, consent: bool, cancel: CancelToken) -> Result<ToolOutput, ToolError> {
        let opts = CallOptions::new(Caller::Agent).with_cancel(cancel).with_consent(if consent { Consent::Granted } else { Consent::NotAsked });
        self.0.call(id, input, opts)
    }

    fn journal(&self, kind: &str, entry: Value) {
        self.0.journal(kind, entry);
    }

    fn investigation(&self) -> String {
        match self.0.call("core_investigation_show", json!({}), CallOptions::new(Caller::Agent)) {
            Ok(o) => {
                let v = o.to_json();
                let inner = v.get("result").cloned().unwrap_or(v);
                truncate_json(&inner, 24 * 1024)
            }
            Err(e) => format!("(couldn't load: {})", e.message),
        }
    }

    fn detach_workspace_investigation(&self) {
        self.0.session().detach_workspace_investigation();
    }

    fn clean_room(&self) -> bool {
        self.0.try_session().map(|s| s.clean_room()).unwrap_or(true)
    }

    fn title(&self, id: &str) -> String {
        self.0.registry().get(id).map(|s| s.title.to_string()).unwrap_or_else(|| id.to_string())
    }

    fn effects(&self, id: &str) -> Effects {
        self.0.registry().get(id).map(|s| s.effects).unwrap_or(Effects::READ_ONLY)
    }

    fn skill_context(&self, user_intent: &str) -> SkillSelectionContext {
        let mut ctx = SkillSelectionContext { user_intent: user_intent.to_string(), ..Default::default() };
        let Some(s) = self.0.try_session() else {
            return ctx;
        };
        for open in s.targets() {
            ctx.target_kinds.push(open.target.kind);
            ctx.target_names.push(open.target.name.clone());
        }
        if let Ok(workflows) = craft_anything_engine::workflow::list_workflows(&s) {
            for wf in workflows {
                if let Some(fmt) = wf.target_format {
                    ctx.workflow_formats.push(fmt);
                }
            }
        }
        for ev in s.ledger().take(20) {
            ctx.evidence_hints.push(ev.operation.clone());
            if !ev.summary.is_empty() {
                ctx.evidence_hints.push(ev.summary.clone());
            }
            if let Some(sub) = &ev.observation_subject {
                ctx.evidence_hints.push(sub.clone());
            }
        }
        ctx
    }

    fn config_dir(&self) -> Option<PathBuf> {
        self.0.try_session().map(|s| s.config_dir())
    }
    fn workspace_dir(&self) -> Option<PathBuf> {
        self.0.try_session().and_then(|s| s.project.as_ref().map(|p| p.root.clone())).or_else(|| std::env::current_dir().ok())
    }

    fn spill_dir(&self) -> Option<PathBuf> {
        self.0
            .try_session()
            .map(|s| if let Some(project) = &s.project { project.root.join("investigation").join("tool_spills") } else { s.config_dir().join("tool_spills") })
    }

    fn workflow_summary(&self) -> Option<String> {
        let s = self.0.try_session()?;
        let Ok(workflows) = craft_anything_engine::workflow::list_workflows(&s) else { return None };
        if workflows.is_empty() {
            return None;
        }
        let lines: Vec<String> = workflows
            .into_iter()
            .take(8)
            .map(|wf| {
                let done = wf.steps.iter().filter(|st| st.status == craft_anything_engine::workflow::WorkflowStepStatus::Completed).count();
                format!("- {} ({}): gate {}, {}/{} steps completed", wf.id, wf.title, wf.current_gate.as_str(), done, wf.steps.len())
            })
            .collect();
        Some(lines.join("\n"))
    }

    fn evidence_summary(&self) -> Option<String> {
        let s = self.0.try_session()?;
        let total = s.ledger_len();
        if total == 0 {
            return None;
        }
        let latest: Vec<String> = s
            .ledger()
            .take(6)
            .map(|ev| {
                let sum = if ev.summary.is_empty() { ev.operation.as_str() } else { ev.summary.as_str() };
                format!("- {}: {} ({})", ev.id, ev.operation, sum.chars().take(100).collect::<String>())
            })
            .collect();
        Some(format!("Total in-memory evidence records: {total}\n{}", latest.join("\n")))
    }

    fn workflow_progress(&self, touched: &BTreeSet<String>) -> WorkflowProgressSnapshot {
        if touched.is_empty() {
            return WorkflowProgressSnapshot::default();
        }
        let Some(s) = self.0.try_session() else {
            return WorkflowProgressSnapshot::default();
        };
        receipt::snapshot_workflow_progress(&s, touched)
    }

    fn reconcile_delivery_receipt(&self, touched: &BTreeSet<String>) -> DeliveryReceipt {
        let (mut rec, receipts_dir) = {
            let Some(s) = self.0.try_session() else {
                return DeliveryReceipt { workflow_bound: false, summary: "Delivery receipt unavailable: session locked.".into(), ..Default::default() };
            };
            let rec = receipt::reconcile_delivery_receipt(&s, touched);
            let dir = s.project.as_ref().map(|p| p.root.join("investigation").join("receipts"));
            (rec, dir)
        };
        if let Some(dir) = receipts_dir
            && let Err(e) = receipt::persist_delivery_receipt(&dir, &mut rec)
        {
            log::warn!("couldn't persist delivery receipt in {}: {}", dir.display(), e.message);
        }
        rec
    }
}

/// The engine with only the tools that change nothing: no files written, nothing started, no
/// network, nobody asked (recording evidence in the session is fine). For questions about a build.
pub struct ReadOnlyHost(pub EngineHost);

impl ReadOnlyHost {
    fn changes_nothing(&self, id: &str) -> bool {
        use craft_anything_engine::Effects;
        let harmless = Effects::IDEMPOTENT.union(Effects::MUTATES_SESSION).union(Effects::CARRIES_TARGET_CONTENT);
        self.0.0.registry().get(id).is_some_and(|s| harmless.contains(s.effects))
    }
}

impl ToolHost for ReadOnlyHost {
    fn tools(&self, enabled: &BTreeSet<Toolset>) -> Vec<ToolDef> {
        self.0.tools(enabled).into_iter().filter(|t| self.changes_nothing(&t.name)).collect()
    }
    fn toolset_of(&self, id: &str) -> Option<Toolset> {
        self.0.toolset_of(id)
    }
    fn toolsets(&self) -> Vec<Toolset> {
        self.0.toolsets()
    }
    fn call(&self, id: &str, input: Value, _consent: bool, cancel: CancelToken) -> Result<ToolOutput, ToolError> {
        if !self.changes_nothing(id) {
            return Err(ToolError::new(ErrorCode::NoPermission, format!("{id} changes something, and this is only a question."))
                .with_remediation("Answer from what you can read."));
        }
        // Nothing that needs consent is offered, so none is given.
        self.0.call(id, input, false, cancel)
    }
    fn journal(&self, kind: &str, entry: Value) {
        self.0.journal(kind, entry);
    }
    fn investigation(&self) -> String {
        self.0.investigation()
    }
    fn clean_room(&self) -> bool {
        self.0.clean_room()
    }
    fn title(&self, id: &str) -> String {
        self.0.title(id)
    }
    fn effects(&self, id: &str) -> Effects {
        self.0.effects(id)
    }
    fn skill_context(&self, user_intent: &str) -> SkillSelectionContext {
        self.0.skill_context(user_intent)
    }
    fn config_dir(&self) -> Option<PathBuf> {
        self.0.config_dir()
    }
    fn spill_dir(&self) -> Option<PathBuf> {
        self.0.spill_dir()
    }
    fn workflow_summary(&self) -> Option<String> {
        self.0.workflow_summary()
    }
    fn evidence_summary(&self) -> Option<String> {
        self.0.evidence_summary()
    }
    fn workflow_progress(&self, touched: &BTreeSet<String>) -> WorkflowProgressSnapshot {
        self.0.workflow_progress(touched)
    }
    fn reconcile_delivery_receipt(&self, touched: &BTreeSet<String>) -> DeliveryReceipt {
        self.0.reconcile_delivery_receipt(touched)
    }
}

/// JSON text no longer than `budget` bytes (cut on a char boundary with a note).
pub fn truncate_json(v: &Value, budget: usize) -> String {
    let s = v.to_string();
    if s.len() <= budget {
        return s;
    }
    let mut cut = budget.saturating_sub(120);
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}… [truncated: {} of {} bytes shown; page with offset/limit or fetch the evidence by id]", s.get(..cut).unwrap_or_default(), cut, s.len())
}

/// What the model sees for a tool's output: evidence summary + id + (bounded) result.
pub fn compact(out: &ToolOutput) -> (String, String, Option<String>) {
    match out {
        ToolOutput::Evidence(ev) => {
            let mut v = ev.summary_view();
            let result_text = ev.result.to_string();
            let summary_len = v.to_string().len();
            if let Some(o) = v.as_object_mut() {
                if result_text.len() + summary_len <= RESULT_BUDGET {
                    o.insert("result".into(), ev.result.clone());
                } else {
                    o.insert("result_preview".into(), json!(truncate_json(&ev.result, RESULT_BUDGET.saturating_sub(summary_len).max(512))));
                    o.insert(
                        "note".into(),
                        json!("Result is large: this is a preview. Page with offset/limit, or get the full record with core_evidence_show {evidence_id}."),
                    );
                }
            }
            let summary = if ev.summary.is_empty() { ev.operation.clone() } else { ev.summary.clone() };
            (truncate_json(&v, RESULT_BUDGET + 1024), summary, Some(ev.id.clone()))
        }
        ToolOutput::Value(v) => {
            let text = truncate_json(&out.to_json(), RESULT_BUDGET);
            let summary: String = v.to_string().chars().take(160).collect();
            (text, summary, None)
        }
    }
}

/// Compact a tool output, spilling raw outputs larger than [`RESULT_BUDGET`] to disk instead of
/// silently dropping bytes, so full output and evidence references remain paginated and auditable.
fn compact_with_spill(tool: &str, out: &ToolOutput, spills: &context::SpillStore) -> (String, String, Option<String>, bool) {
    match out {
        ToolOutput::Evidence(ev) => {
            let mut v = ev.summary_view();
            let result_text = ev.result.to_string();
            let summary_len = v.to_string().len();
            let mut did_spill = false;
            if let Some(o) = v.as_object_mut() {
                if result_text.len() + summary_len <= RESULT_BUDGET {
                    o.insert("result".into(), ev.result.clone());
                } else if let Ok(spilled) = spills.spill(tool, &result_text) {
                    did_spill = true;
                    o.insert("spilled".into(), json!(true));
                    o.insert("artifact_id".into(), json!(spilled.artifact_id));
                    o.insert("artifact_path".into(), json!(spilled.artifact_path));
                    o.insert("total_bytes".into(), json!(spilled.total_bytes));
                    o.insert("total_lines".into(), json!(spilled.total_lines));
                    o.insert("result_preview".into(), json!(spilled.preview));
                    o.insert(
                        "note".into(),
                        json!("Result exceeded budget and was spilled in full to artifact_path. Page with read_tool_artifact {artifact_path, start_line, limit_lines} or core_evidence_show {evidence_id}."),
                    );
                } else {
                    o.insert("result_preview".into(), json!(truncate_json(&ev.result, RESULT_BUDGET.saturating_sub(summary_len).max(512))));
                    o.insert(
                        "note".into(),
                        json!("Result is large: this is a preview. Page with offset/limit, or get the full record with core_evidence_show {evidence_id}."),
                    );
                }
            }
            let summary = if ev.summary.is_empty() { ev.operation.clone() } else { ev.summary.clone() };
            (truncate_json(&v, RESULT_BUDGET + 1024), summary, Some(ev.id.clone()), did_spill)
        }
        ToolOutput::Value(v) => {
            let raw = out.to_json().to_string();
            let summary: String = v.to_string().chars().take(160).collect();
            if raw.len() <= RESULT_BUDGET {
                (raw, summary, None, false)
            } else if let Ok(spilled) = spills.spill(tool, &raw) {
                let env = json!({
                    "spilled": true,
                    "artifact_id": spilled.artifact_id,
                    "artifact_path": spilled.artifact_path,
                    "total_bytes": spilled.total_bytes,
                    "total_lines": spilled.total_lines,
                    "preview_bytes": spilled.preview_bytes,
                    "preview": spilled.preview,
                    "note": "Output exceeded budget and was spilled in full to artifact_path. Use read_tool_artifact {artifact_path, start_line, limit_lines} to read further pages."
                });
                (truncate_json(&env, RESULT_BUDGET), summary, None, true)
            } else {
                (truncate_json(&out.to_json(), RESULT_BUDGET), summary, None, false)
            }
        }
    }
}

fn error_text(e: &ToolError) -> String {
    serde_json::to_string(&json!({"error": e})).unwrap_or_else(|_| e.message.clone())
}

/// Consent waiters shared between the worker and the UI-facing handle.
pub(crate) type Waiters = Arc<Mutex<HashMap<String, Sender<Answer>>>>;
/// Structured interactive prompt waiters shared between the worker and the caller handle.
pub(crate) type PromptWaiters = Arc<Mutex<HashMap<String, Sender<PromptResponse>>>>;
/// Mid-run steering queue shared between the caller handle and the running worker loop.
type SteeringQueue = Arc<Mutex<VecDeque<String>>>;

/// A consent answer: allowed, or refused, with why when nobody was asked (`None`: the person said no).
pub(crate) type Answer = Result<(), Option<String>>;
/// One model with its display name (a link in a fallback chain).
pub struct ModelSlot {
    pub name: String,
    pub model: Box<dyn ChatModel>,
    /// Local models cost nothing.
    pub local: bool,
    pub effort: Option<Effort>,
    pub max_turns: u32,
    /// The backend's conversation budget; zero uses the local/cloud default.
    pub context_tokens: u64,
    /// Which tools a builder on it is offered (see [`offers_lean`]).
    pub tools: ToolList,
}

impl ModelSlot {
    /// Fork an independent slot backed by a cloned model handle for a concurrent subagent.
    pub(crate) fn fork_for_subagent(&self, max_turns: u32, context_tokens: u64) -> Option<ModelSlot> {
        let model = self.model.fork()?;
        Some(ModelSlot {
            name: self.name.clone(),
            model,
            local: self.local,
            effort: self.effort,
            max_turns: max_turns.max(1),
            context_tokens: if context_tokens == 0 { self.context_tokens } else { context_tokens },
            tools: self.tools,
        })
    }
}

/// Terminal outcome produced by running an isolated child [`AgentLoop`].
pub(crate) struct SubagentRunOutcome {
    pub final_text: String,
    pub error: Option<String>,
    pub cancelled: bool,
    pub turns_used: u32,
    pub tool_calls: u32,
    pub evidence_ids: Vec<String>,
}

/// Settings for one conversation.
pub struct LoopConfig {
    pub beginner: bool,
    pub prices: BTreeMap<String, crate::config::Price>,
    /// Keep the conversation in this file after every step, and continue it when it's there in
    /// this same mode.
    pub transcript: Option<std::path::PathBuf>,
    /// The mode the conversation runs in (`true`: Deep). A kept transcript from the other mode
    /// isn't loaded, since it may carry what a Deep run read. Must be set whenever `transcript`
    /// is `Some`; `Default` is Deep, the safe direction.
    pub deep: bool,
    /// Override the input tokens the conversation may grow to before it's trimmed. Zero uses
    /// the active backend's budget, or its local/cloud default (see [`crate::context`]).
    pub context_tokens: u64,
    /// A builder conversation: it may be offered the tools for building rather than the whole Core
    /// set, as each backend's tool list says (see [`offers_lean`] and [`lean_for_local`]).
    pub lean_for_local: bool,
    /// Where a model turn that failed writes a failure log (`logs/` in the config folder), as an
    /// agent CLI's failure does. `None`: no log (a test, or a fork's loop).
    pub logs: Option<std::path::PathBuf>,
    /// A build's notes folder ([`crate::rebuild::notes`]): after each tool step the notes waiting
    /// there are claimed and added after the results, so the builder reads them at its next step,
    /// as a coding agent's hook hands them over. `None`: notes wait for the turn to end.
    pub notes: Option<std::path::PathBuf>,
    /// Detach any build workspace `investigation.cany` attached to the engine session before
    /// reading or writing investigation state in this chat (#2341).
    pub detach_workspace_investigation: bool,
    /// Maximum bounded auto-advance continuations for unfinished low-risk workflow steps.
    pub auto_advance_max: u32,
    /// Maximum bounded recovery attempts for un-decoded tool protocol leaks.
    pub protocol_leak_max: u32,
    /// Maximum retries for retryable transient/rate-limited model errors when no side effects ran.
    pub transient_retry_max: u32,
    /// Consecutive zero-progress turns before the circuit breaker stops the loop.
    pub zero_progress_limit: u32,
    /// Consecutive identical tool failures before the circuit breaker stops the loop.
    pub repeat_failure_limit: u32,
    /// Optional override for the artifact spill directory (falls back to host or a temp directory).
    pub spill_dir: Option<PathBuf>,
    /// Optional override for the custom skill config directory (falls back to host config dir).
    pub skill_config_dir: Option<PathBuf>,
    /// Optional override for the workspace root used to discover `.agents/skills/*/SKILL.md`.
    pub skill_workspace_dir: Option<PathBuf>,
    /// Upper bound on concurrently executing subagents spawned from this conversation.
    pub subagent_max_concurrency: usize,
    /// Duplicate-dispatch circuit breaker threshold for equivalent normalized subtasks.
    pub subagent_duplicate_limit: usize,
}

impl Default for LoopConfig {
    /// Deep, so a conversation started without an explicit mode keeps the old, safe behavior.
    fn default() -> Self {
        Self {
            beginner: false,
            prices: BTreeMap::new(),
            transcript: None,
            deep: true,
            context_tokens: 0,
            lean_for_local: false,
            logs: None,
            notes: None,
            detach_workspace_investigation: false,
            auto_advance_max: DEFAULT_AUTO_ADVANCE_MAX,
            protocol_leak_max: DEFAULT_PROTOCOL_LEAK_MAX,
            transient_retry_max: DEFAULT_TRANSIENT_RETRY_MAX,
            zero_progress_limit: DEFAULT_ZERO_PROGRESS_LIMIT,
            repeat_failure_limit: DEFAULT_REPEAT_FAILURE_LIMIT,
            spill_dir: None,
            skill_config_dir: None,
            skill_workspace_dir: None,
            subagent_max_concurrency: subagent::DEFAULT_MAX_CONCURRENCY,
            subagent_duplicate_limit: subagent::DEFAULT_DUPLICATE_DISPATCH_LIMIT,
        }
    }
}

/// A log of a model turn that stopped, beside the agent CLIs' failure logs: the backend, what
/// [`logged_error`] keeps of the error and what to do about it. `None` when nothing could be
/// written; the error itself is still shown.
fn write_failure_log(dir: &std::path::Path, backend: &str, e: &ToolError) -> Option<std::path::PathBuf> {
    let report = crate::failure_log::Report {
        what: format!("{backend}: a model turn stopped"),
        command: "the model request: no program ran".into(),
        check: format!("craft-anything-cli ai test {backend:?}"),
        diagnosis: e.remediation.clone(),
        error: Some(logged_error(e)),
        ..Default::default()
    };
    match crate::failure_log::write(dir, &report) {
        Ok(path) => Some(path),
        Err(write) => {
            log::warn!("couldn't write the failure log for {backend}: {}", write.message);
            None
        }
    }
}

/// What a failure log keeps of an API error: Craft Anything's code for it, the HTTP status, the
/// service's error code when it is a known one ([`crate::failure::KNOWN_PROVIDER_ERRORS`], written
/// from that list), and the context window and request size the service gave. The service's
/// message is left out, and so is a code that isn't known: a service, or a proxy in front of it,
/// can repeat the key or words from the request in either. The person saw the message with the
/// error.
fn logged_error(e: &ToolError) -> String {
    let field = |k: &str| e.details.as_ref().and_then(|d| d.get(k));
    let number = |k: &str| field(k).and_then(Value::as_u64);
    let mut s = format!("{:?} (the service's message is left out)", e.code);
    if let Some(status) = number("status") {
        s.push_str(&format!("\nHTTP status: {status}"));
    }
    if let Some(sent) = field("provider_error").and_then(Value::as_str) {
        match crate::failure::KNOWN_PROVIDER_ERRORS.iter().find(|known| **known == sent) {
            Some(known) => s.push_str(&format!("\nThe service's error code: {known}")),
            None => s.push_str("\nThe service's error code: not a known one, so it is left out"),
        }
    }
    if let Some(window) = number("context_window") {
        s.push_str(&format!("\nContext window: {window} tokens"));
    }
    if let Some(tokens) = number("prompt_tokens") {
        s.push_str(&format!("\nThe request: {tokens} tokens"));
    }
    s
}

/// The Core tools a builder on a local model keeps. The Core set is 25-odd tools for studying a
/// target (evidence, unknowns, hypotheses, reports…) that make a building model explore instead
/// of writing; their descriptions alone take about 5,000 tokens, more than Ollama's default
/// context holds (#417). Kept are the Build tools, every other enabled toolset, and the Core tools
/// the builder's brief names: asking the person, the check, the generated assets and the unknowns.
const LOCAL_BUILDER_CORE: &[&str] = &[
    "core_person_ask",
    "rebuild_check",
    "rebuild_words",
    "assets_image_generate",
    "assets_model_generate",
    "assets_spent",
    "assets_note",
    "core_unknowns_show",
    "core_unknown_add",
    "core_unknown_edit",
];

/// The smallest conversation budget Auto offers every tool at: a 64k window less the quarter kept
/// for the answer. The whole Core and Build list is about 6,000-8,000 tokens of descriptions; below
/// this it would take a large share of what the conversation may hold (#417).
pub const FULL_TOOLS_BUDGET: u64 = 49_152;

/// Whether a builder on a backend gets the lean list: `setting` is the backend's choice, `local`
/// whether it runs on the person's own server, `budget` the conversation's budget (see
/// [`context_budget_from`]). Auto keeps every tool on a paid service, whose windows are large.
pub fn offers_lean(setting: ToolList, local: bool, budget: u64) -> bool {
    match setting {
        ToolList::Lean => true,
        ToolList::Full => false,
        ToolList::Auto => local && budget < FULL_TOOLS_BUDGET,
    }
}

/// Drop the Core tools a lean builder doesn't need (see [`offers_lean`]).
fn lean_for_local(tools: Vec<ToolDef>, host: &dyn ToolHost) -> Vec<ToolDef> {
    tools.into_iter().filter(|t| host.toolset_of(&t.name) != Some(Toolset::Core) || LOCAL_BUILDER_CORE.contains(&t.name.as_str())).collect()
}

/// The state the worker keeps between user messages.
pub struct AgentLoop {
    host: Arc<dyn ToolHost>,
    chain: Vec<ModelSlot>,
    current: usize,
    history: Vec<Msg>,
    system: Option<String>,
    /// Whether `system` was written for the lean tool list (no memory steps).
    system_lean: bool,
    /// Currently selected target-aware skills embedded in `system`.
    selected_skills: Vec<SkillDoc>,
    selected_skill_ids: Vec<String>,
    /// Full merged skill catalog (Builtin + User + Workspace) available to `skill_reference_read`.
    skill_catalog: Vec<SkillDoc>,
    last_user_intent: String,
    enabled: BTreeSet<Toolset>,
    cfg: LoopConfig,
    events: Sender<AgentEvent>,
    waiters: Waiters,
    prompt_waiters: PromptWaiters,
    steering: SteeringQueue,
    stop: Stop,
    cancel: Arc<Mutex<CancelToken>>,
    pub meter: Meter,
    /// The last turn's real input size (tokens), 0 before the first or after making room.
    last_input: u64,
    /// Estimated history size sent with that turn, before its reply and tool results were added.
    last_history_estimate: u64,
    failure: Arc<Mutex<Option<TurnFailure>>>,
    /// Build commands that failed in a row in this step (see [`MAX_FAILED_BUILDS`]).
    failed_builds: u32,
    /// Session-scoped spill store for oversized tool results.
    spills: context::SpillStore,
    spills_created: usize,
    /// Domain workflow IDs touched during the current user turn (only these are reconciled).
    touched_workflows: BTreeSet<String>,
    /// True once any tool with potential side effects has executed in the current turn.
    turn_had_side_effects: bool,
    /// True while inside an automatic low-risk continuation step.
    auto_advancing: bool,
    prompt_seq: AtomicU64,
    /// Context windows servers said they have, by chain position: a request that didn't fit
    /// tells us the real size (#962), which may be smaller than the budget we assumed.
    server_windows: BTreeMap<usize, u64>,
    /// What each backend's server said its window is when asked ahead of time, by chain position:
    /// how many times it was asked and the window it named (see [`AgentLoop::ask_window`]).
    read_windows: BTreeMap<usize, (u8, Option<u64>)>,
    /// In-process parallel subagent orchestrator (shared with [`ApiConversation`] for stop propagation).
    subagents: Arc<SubagentManager>,
    /// Present only inside a child subagent loop; bridges progress and consent to the parent.
    subagent_ctx: Option<SubagentRuntimeContext>,
}

/// How many times a server is asked for its window: before the backend's first turn, and once
/// after it, since Ollama and LM Studio say it only once the model is loaded.
const WINDOW_ASKS: u8 = 2;

/// The input tokens a conversation may take before room is made. `configured` is the budget the
/// person set (zero: none); `refused` the window a server named when it refused a request (#962);
/// `read` the window it named when asked ahead of time. Each window keeps a quarter free for the
/// answer. A refusal is the truth; a window read ahead may raise a local model's budget, but only
/// lowers a paid service's default, where a bigger window costs more on every request. A budget
/// the person set is kept up to the window, on any backend.
pub(crate) fn context_budget_from(configured: u64, refused: Option<u64>, read: Option<u64>, local: bool) -> u64 {
    let room = |window: u64| window - window / 4;
    let known = refused.map(room).or_else(|| read.map(room));
    match (configured, known) {
        (0, Some(room)) if refused.is_none() && !local => room.min(context::CLOUD_CONTEXT_TOKENS),
        (0, Some(room)) => room,
        (n, Some(room)) => n.min(room),
        (0, None) if local => context::LOCAL_CONTEXT_TOKENS,
        (0, None) => context::CLOUD_CONTEXT_TOKENS,
        (n, None) => n,
    }
}

impl AgentLoop {
    fn emit(&self, e: AgentEvent) {
        if let Some(ctx) = &self.subagent_ctx {
            match e {
                AgentEvent::TextDelta { text } => {
                    ctx.final_text.lock().unwrap_or_else(PoisonError::into_inner).push_str(&text);
                }
                AgentEvent::Status { text } => {
                    ctx.record_progress(text, None);
                }
                AgentEvent::ToolStarted { tool, .. } => {
                    ctx.record_progress(format!("Running {tool}"), Some(tool));
                }
                AgentEvent::ToolFinished { tool, ok, summary, evidence_id, .. } => {
                    ctx.tool_calls.fetch_add(1, Ordering::Relaxed);
                    if let Some(ev) = &evidence_id {
                        ctx.record_evidence(ev);
                    }
                    ctx.record_text_evidence(&summary);
                    ctx.record_progress(format!("{} {tool}: {summary}", if ok { "Finished" } else { "Failed" }), Some(tool));
                }
                AgentEvent::ConsentNeeded { .. } | AgentEvent::InteractivePrompt { .. } => {
                    let _ = ctx.parent_events.send(e);
                }
                AgentEvent::Error { message, .. } => {
                    *ctx.last_error.lock().unwrap_or_else(PoisonError::into_inner) = Some(message.clone());
                    ctx.record_progress(format!("Error: {message}"), None);
                }
                AgentEvent::Output { .. }
                | AgentEvent::Raw { .. }
                | AgentEvent::DeliveryReceipt { .. }
                | AgentEvent::TurnDone { .. }
                | AgentEvent::SubagentStarted { .. }
                | AgentEvent::SubagentProgress { .. }
                | AgentEvent::SubagentFinished { .. } => {}
            }
            return;
        }
        let _ = self.events.send(e);
    }

    /// Whether this conversation offers the lean tool list now: only a builder does, as its
    /// backend's tool list and the budget known so far say.
    fn lean(&self) -> bool {
        self.cfg.lean_for_local && self.chain.get(self.current).is_some_and(|s| offers_lean(s.tools, s.local, self.context_budget()))
    }

    /// Whether the parent conversation can spawn parallel subagents (non-lean root agent on a
    /// forkable backend).
    fn can_spawn_subagents(&self) -> bool {
        self.subagent_ctx.is_none() && !self.lean() && self.chain.iter().any(|s| s.model.fork().is_some())
    }

    /// Build the full skill catalog using explicit config/workspace overrides when provided, or
    /// standard user (`~/.craft-anything/skills`) + workspace (`.agents/skills`) roots at runtime.
    fn load_active_skill_catalog(&self) -> Vec<SkillDoc> {
        let roots = if self.cfg.skill_config_dir.is_some() || self.cfg.skill_workspace_dir.is_some() {
            skills::SkillDiscoveryRoots {
                user_skills_dir: None,
                config_skills_dir: self.cfg.skill_config_dir.as_ref().map(|d| d.join("skills")),
                workspace_root: self.cfg.skill_workspace_dir.clone(),
            }
        } else {
            skills::SkillDiscoveryRoots {
                user_skills_dir: skills::default_user_skills_dir(),
                config_skills_dir: self.host.config_dir().map(|d| d.join("skills")),
                workspace_root: self.host.workspace_dir(),
            }
        };
        skills::load_skill_catalog_with_roots(&roots)
    }

    /// Ensure `self.skill_catalog` is populated for on-demand `skill_reference_read` calls.
    fn ensure_skill_catalog(&mut self) {
        if self.skill_catalog.is_empty() {
            self.skill_catalog = self.load_active_skill_catalog();
        }
    }

    /// Select target-aware skills and auto-enable their domain toolsets from current session
    /// targets, workflows, evidence, and user intent.
    fn apply_target_aware_skills(&mut self, user_intent: &str) {
        if self.subagent_ctx.is_some() {
            // Subagents keep the exact routed skills and toolsets assigned at spawn time.
            self.ensure_skill_catalog();
            return;
        }
        let lean = self.lean();
        let catalog = self.load_active_skill_catalog();
        let mut ctx = self.host.skill_context(user_intent);
        ctx.lean_builder = lean;
        let selection = skills::select_skills(&catalog, &ctx);
        self.skill_catalog = catalog;
        let available: BTreeSet<Toolset> = self.host.toolsets().into_iter().collect();
        let mut newly_enabled = Vec::new();
        for ts in &selection.toolsets {
            if available.contains(ts) && self.enabled.insert(*ts) {
                newly_enabled.push(ts.id());
            }
        }
        let new_ids: Vec<String> = selection.skills.iter().map(|s| s.id.clone()).collect();
        if new_ids != self.selected_skill_ids {
            self.selected_skills = selection.skills;
            self.selected_skill_ids = new_ids.clone();
            self.system = None;
            if !new_ids.is_empty() || !newly_enabled.is_empty() {
                self.host.journal(
                    "skills",
                    json!({
                        "selected": new_ids,
                        "enabled_toolsets": newly_enabled,
                        "reasons": selection.reasons,
                    }),
                );
            }
        }
    }

    /// Write the system prompt, or write it again when the tool list or selected skills changed:
    /// its memory steps follow the list, and Auto's choice can change once the server says how
    /// large its window is (Ollama and LM Studio say so only after the first turn).
    fn fit_system(&mut self) {
        let lean = self.lean();
        if self.system.is_some() && self.system_lean == lean {
            return;
        }
        if self.system.is_none() {
            self.emit(AgentEvent::Status { text: "Reading the investigation so far…".into() });
        }
        if self.system.is_some() {
            // The last turn was measured with the other prompt and tool list: count afresh.
            self.last_input = 0;
            self.last_history_estimate = 0;
        }
        let inv = self.host.investigation();
        let wf_summary = if lean { None } else { self.host.workflow_summary() };
        let ev_summary = if lean { None } else { self.host.evidence_summary() };
        let skills_slice: &[SkillDoc] = if lean { &[] } else { &self.selected_skills };
        let sub_note = self.subagent_ctx.as_ref().map(|c| prompt::SubagentPromptNote { id: &c.id, name: &c.name, policy: c.policy.as_str() });
        let subagents = self.can_spawn_subagents();
        self.system = Some(prompt::build_system_prompt(&prompt::PromptContext {
            beginner: self.cfg.beginner,
            clean_room: self.host.clean_room(),
            memory: !lean,
            rebuild: self.cfg.lean_for_local,
            skills: skills_slice,
            investigation: &inv,
            workflow_summary: wf_summary.as_deref(),
            evidence_summary: ev_summary.as_deref(),
            subagents,
            subagent: sub_note,
        }));
        self.system_lean = lean;
        if self.cfg.lean_for_local
            && let Some(slot) = self.chain.get(self.current)
        {
            let list = if lean { "lean" } else { "full" };
            self.host.journal("tools", json!({"backend": slot.name, "setting": slot.tools.as_str(), "list": list, "budget": self.context_budget()}));
        }
    }

    fn tool_defs(&self) -> Vec<ToolDef> {
        let mut tools = self.host.tools(&self.enabled);
        if self.lean() {
            tools = lean_for_local(tools, self.host.as_ref());
        }
        tools.push(ToolDef {
            name: "list_toolsets".into(),
            description: "List the groups of tools (toolsets), which are enabled, and what each covers.".into(),
            schema: json!({"type": "object", "properties": {}}),
        });
        tools.push(ToolDef {
            name: "enable_toolset".into(),
            description: "Enable a toolset so its tools become available from the next step on. Use list_toolsets to see the ids.".into(),
            schema: json!({"type": "object", "properties": {"toolset": {"type": "string", "enum": self.host.toolsets().iter().map(|t| t.id()).collect::<Vec<_>>()}}, "required": ["toolset"]}),
        });
        if !self.lean() || self.spills_created > 0 {
            tools.push(ToolDef {
                name: READ_TOOL_ARTIFACT_NAME.into(),
                description: "Read a paginated line slice of an oversized tool output spilled to disk during this session.".into(),
                schema: json!({
                    "type": "object",
                    "properties": {
                        "artifact_path": {"type": "string", "description": "Path returned in a spilled tool output envelope."},
                        "start_line": {"type": "integer", "minimum": 1, "description": "1-based starting line number (default 1)."},
                        "limit_lines": {"type": "integer", "minimum": 1, "maximum": context::SPILL_MAX_LIMIT_LINES, "description": "Number of lines to read (default 80)."}
                    },
                    "required": ["artifact_path"]
                }),
            });
        }
        if !self.lean() {
            tools.push(ToolDef {
                name: SKILL_REFERENCE_READ_TOOL.into(),
                description: "List available reverse-engineering skills (builtin, user, workspace) or read a paginated slice of a skill's full SKILL.md or one of its references/*.md guides.".into(),
                schema: json!({
                    "type": "object",
                    "properties": {
                        "list": {"type": "boolean", "description": "When true (or when skill is omitted), list all discovered skills with their source and available references."},
                        "skill": {"type": "string", "description": "Skill id (e.g. 'reverse-lab', 'vmp-reverse', 'android-reverse')."},
                        "reference": {"type": "string", "description": "Optional reference name inside references/ (e.g. 'target-routing', 'vmp-trace-format'). Omit to read the full SKILL.md."},
                        "start_line": {"type": "integer", "minimum": 1, "description": "1-based starting line number (default 1)."},
                        "limit_lines": {"type": "integer", "minimum": 1, "maximum": skills::SKILL_READ_MAX_LIMIT_LINES, "description": "Number of lines to read (default 120)."}
                    }
                }),
            });
            tools.push(ToolDef {
                name: ASK_USER_TOOL.into(),
                description: "Ask the user a structured question (choice, confirm, or text) when facing ambiguous branches, target selection, missing credentials, or preferences instead of guessing.".into(),
                schema: json!({
                    "type": "object",
                    "properties": {
                        "title": {"type": "string", "description": "Short heading for the prompt dialog."},
                        "question": {"type": "string", "description": "Detailed question and context for the user."},
                        "kind": {"type": "string", "enum": ["choice", "confirm", "text"], "description": "Interaction kind: 'choice' (pick an option), 'confirm' (approve/decline), or 'text' (free text input)."},
                        "options": {"type": "array", "items": {"type": "string"}, "description": "Selectable choices (required when kind is 'choice')."},
                        "default_option": {"type": "string", "description": "Optional recommended/default choice."}
                    },
                    "required": ["title", "question", "kind"]
                }),
            });
        }
        if self.can_spawn_subagents() {
            tools.extend(subagent::meta_tool_defs());
        }
        crate::anthropic::sorted(tools)
    }

    fn drain_steering(&self) -> Vec<String> {
        let mut q = self.steering.lock().unwrap_or_else(PoisonError::into_inner);
        q.drain(..).collect()
    }

    fn has_pending_steering(&self) -> bool {
        !self.steering.lock().unwrap_or_else(PoisonError::into_inner).is_empty()
    }

    fn format_steering_message(items: &[String]) -> String {
        let body = items.join("\n");
        format!("[Steering guidance from user during active run]\n{body}")
    }
    /// Handle one user message to completion.
    pub fn handle(&mut self, text: &str) {
        self.handle_turn(Some(text));
    }

    /// A retry has no new user message: keep completed tool calls and their results, then
    /// continue the failed model request using the same history.
    fn handle_turn(&mut self, text: Option<&str>) {
        let _ = self.handle_turn_inner(text, true);
    }

    fn handle_turn_inner(&mut self, text: Option<&str>, reset_stop: bool) -> (u32, bool) {
        if reset_stop {
            self.stop.reset();
            let cancel = CancelToken::default();
            *self.cancel.lock().unwrap_or_else(PoisonError::into_inner) = cancel;
        }
        if self.cfg.detach_workspace_investigation {
            self.host.detach_workspace_investigation();
        }
        if let Some(text) = text {
            self.last_user_intent = text.to_string();
            self.host.journal("user_message", json!({"text": crate::journal_text(text)}));
            context::push_user_text(&mut self.history, text);
        }
        let intent = self.last_user_intent.clone();
        self.apply_target_aware_skills(&intent);

        let max_turns = self.chain.get(self.current).map(|s| s.max_turns).unwrap_or(DEFAULT_MAX_TURNS).max(1);
        let mut msg_usage = Usage::default();
        let mut msg_cost: Option<f64> = Some(0.0);
        let mut turns = 0u32;
        self.failed_builds = 0;
        self.touched_workflows.clear();
        self.turn_had_side_effects = false;
        self.auto_advancing = false;

        let mut auto_advance_count = 0u32;
        let mut blocked_nudge_count = 0u32;
        let mut protocol_leak_count = 0u32;
        let mut consecutive_zero_progress = 0u32;
        let mut last_failure_sig: Option<String> = None;
        let mut consecutive_same_failure = 0u32;
        let mut seen_tool_outcomes: HashSet<String> = HashSet::new();
        let mut aborted_or_failed = false;

        loop {
            if self.stop.is_stopped() {
                self.emit(AgentEvent::Status { text: "Stopped.".into() });
                aborted_or_failed = true;
                break;
            }
            // Drain any mid-run steering guidance before the next model turn.
            let pending_steer = self.drain_steering();
            if !pending_steer.is_empty() {
                let formatted = Self::format_steering_message(&pending_steer);
                self.host.journal("steering", json!({"messages": pending_steer}));
                self.emit(AgentEvent::Status { text: "Applied mid-run steering guidance.".into() });
                context::push_user_text(&mut self.history, &formatted);
                self.auto_advancing = false;
            }
            if turns >= max_turns && self.cfg.lean_for_local {
                // A builder still at work isn't failing: the build's checks say what is left (#2251).
                self.emit(AgentEvent::Status { text: format!("The builder used its {max_turns} steps for this turn. Checking what it has built so far…") });
                break;
            }
            if turns >= max_turns {
                self.emit(AgentEvent::Error {
                    message: format!("Stopped after {max_turns} steps without a final answer."),
                    remediation: Some("Ask it to continue, or narrow the question.".into()),
                    log: None,
                });
                aborted_or_failed = true;
                break;
            }
            turns += 1;
            // Ask the server for its window before choosing the tools, so Auto chooses from it.
            self.ask_window();
            let Some(result) = self.one_turn(&mut msg_usage, &mut msg_cost) else {
                aborted_or_failed = true;
                break;
            };
            self.last_input = result.usage.input_tokens + result.usage.cache_read_tokens + result.usage.cache_write_tokens;
            self.last_history_estimate = context::estimate_tokens(&self.history).max(1);
            let (slot_name, local, model_id) = match self.chain.get(self.current) {
                Some(s) => (s.name.clone(), s.local, result.model.clone()),
                None => {
                    aborted_or_failed = true;
                    break;
                }
            };
            let cost = price::cost(&model_id, &result.usage, &self.cfg.prices, local);
            self.meter.add(result.usage, cost);
            msg_usage.add(result.usage);
            msg_cost = match (msg_cost, cost) {
                (Some(a), Some(b)) => Some(a + b),
                _ => None,
            };
            self.host.journal(
                "model_turn",
                json!({
                    "backend": slot_name, "model": model_id, "input_tokens": result.usage.input_tokens,
                    "output_tokens": result.usage.output_tokens, "cache_read_tokens": result.usage.cache_read_tokens,
                    "cache_write_tokens": result.usage.cache_write_tokens, "cost_usd": cost, "stop_reason": result.stop.as_str(),
                    "effort": self.effort().as_str(),
                }),
            );
            let uses = result.message.tool_uses();
            match result.stop {
                StopReason::Refusal => {
                    self.emit(AgentEvent::Error {
                        message: "The model declined to answer this request.".into(),
                        remediation: Some("Rephrase the question, say why you're examining the software, or try another backend.".into()),
                        log: None,
                    });
                    self.host.journal("error", json!({"kind": "refusal", "backend": slot_name}));
                    aborted_or_failed = true;
                    break;
                }
                StopReason::PauseTurn => {
                    self.history.push(result.message);
                    self.record_unrun_tools(&uses);
                    if let Some(follow_up) = result.follow_up {
                        self.history.push(Msg::user_text(follow_up));
                    }
                    continue;
                }
                StopReason::ToolUse if !uses.is_empty() => {
                    self.history.push(result.message);
                    let batch = self.run_tools(&uses, &mut seen_tool_outcomes);
                    let mut results = batch.blocks;
                    // Notes the person added meanwhile go with the results, after them (every call
                    // keeps its result first); the build relays them to the feed as read.
                    if let Some(text) = self.cfg.notes.as_deref().and_then(|dir| crate::rebuild::notes::context(&crate::rebuild::notes::claim(dir))) {
                        results.push(Block::Text { text });
                    }
                    // Steering injected mid-batch goes directly after tool results so tool pairing stays valid.
                    let mid_steer = self.drain_steering();
                    if !mid_steer.is_empty() {
                        let formatted = Self::format_steering_message(&mid_steer);
                        self.host.journal("steering", json!({"messages": mid_steer}));
                        self.emit(AgentEvent::Status { text: "Applied mid-run steering guidance.".into() });
                        results.push(Block::Text { text: formatted });
                        self.auto_advancing = false;
                    }
                    self.history.push(Msg { role: Speaker::User, blocks: results });
                    self.save_transcript();
                    if self.failed_builds >= MAX_FAILED_BUILDS {
                        self.emit(AgentEvent::Error {
                            message: format!("The build command failed {} times in a row, so this step stopped before spending more.", self.failed_builds),
                            remediation: Some(
                                "Ask for a fix (say what to change), or try a stronger model. Try again carries on from the project as it is.".into(),
                            ),
                            log: None,
                        });
                        aborted_or_failed = true;
                        break;
                    }
                    if batch.had_malformed_tool_name {
                        protocol_leak_count = protocol_leak_count.saturating_add(1);
                        if protocol_leak_count > self.cfg.protocol_leak_max {
                            self.emit(AgentEvent::Error {
                                message: format!("Stopped after {} malformed tool-protocol calls (executed: false).", protocol_leak_count),
                                remediation: Some("Retry with a different model or simplify the prompt.".into()),
                                log: None,
                            });
                            aborted_or_failed = true;
                            break;
                        }
                    }
                    // Circuit breaker for repeated identical failures and consecutive zero-progress turns.
                    // Build commands use their own MAX_FAILED_BUILDS bound above.
                    if !batch.build_command_only {
                        if let Some(sig) = batch.uniform_failure_sig {
                            if last_failure_sig.as_deref() == Some(sig.as_str()) {
                                consecutive_same_failure = consecutive_same_failure.saturating_add(1);
                            } else {
                                last_failure_sig = Some(sig);
                                consecutive_same_failure = 1;
                            }
                        } else {
                            last_failure_sig = None;
                            consecutive_same_failure = 0;
                        }

                        if batch.made_progress {
                            consecutive_zero_progress = 0;
                        } else {
                            consecutive_zero_progress = consecutive_zero_progress.saturating_add(1);
                        }

                        if self.cfg.repeat_failure_limit > 0 && consecutive_same_failure >= self.cfg.repeat_failure_limit {
                            self.emit(AgentEvent::Error {
                                message: format!(
                                    "Circuit breaker tripped: identical tool failure repeated {} times in a row without recovery.",
                                    consecutive_same_failure
                                ),
                                remediation: Some("Inspect the failing tool input or check setup capabilities before retrying.".into()),
                                log: None,
                            });
                            self.host.journal("circuit_breaker", json!({"reason": "repeat_failure", "count": consecutive_same_failure}));
                            aborted_or_failed = true;
                            break;
                        }
                        if self.cfg.zero_progress_limit > 0 && consecutive_zero_progress >= self.cfg.zero_progress_limit {
                            self.emit(AgentEvent::Error {
                                message: format!("Circuit breaker tripped: {} consecutive turns made zero new progress.", consecutive_zero_progress),
                                remediation: Some("Provide steering guidance or change strategy before retrying.".into()),
                                log: None,
                            });
                            self.host.journal("circuit_breaker", json!({"reason": "zero_progress", "count": consecutive_zero_progress}));
                            aborted_or_failed = true;
                            break;
                        }
                    }
                }
                StopReason::MaxTokens if !uses.is_empty() => {
                    // Tool input may be cut off: don't run anything, tell the model.
                    self.history.push(result.message);
                    let blocks = uses
                        .iter()
                        .map(|(id, _, _)| Block::ToolResult {
                            tool_use_id: id.clone(),
                            content: "Not run: the reply hit the output limit, so this call may be incomplete. Retry it with smaller input.".into(),
                            is_error: true,
                        })
                        .collect();
                    self.history.push(Msg { role: Speaker::User, blocks });
                }
                StopReason::MaxTokens => {
                    self.history.push(result.message);
                    self.emit(AgentEvent::Status { text: "The answer hit the length limit and was cut off.".into() });
                    break;
                }
                _ => {
                    let assistant_text = result.message.text();
                    self.history.push(result.message);
                    self.record_unrun_tools(&uses);

                    // 1. Mid-run steering arriving before final stop keeps the loop going.
                    let late_steer = self.drain_steering();
                    if !late_steer.is_empty() {
                        let formatted = Self::format_steering_message(&late_steer);
                        self.host.journal("steering", json!({"messages": late_steer}));
                        self.emit(AgentEvent::Status { text: "Applied mid-run steering guidance.".into() });
                        context::push_user_text(&mut self.history, &formatted);
                        self.auto_advancing = false;
                        continue;
                    }

                    // 2. Protocol leak detection & bounded recovery (NEVER executes leaked text).
                    if let Some(leak) = protocol_leak::detect_protocol_leak(&assistant_text) {
                        protocol_leak_count = protocol_leak_count.saturating_add(1);
                        let diag = protocol_leak::diagnostic_payload(&leak, protocol_leak_count as usize, self.cfg.protocol_leak_max as usize);
                        self.host.journal("protocol_leak", diag.clone());
                        self.emit(AgentEvent::Raw { kind: crate::raw::RawKind::Note, call_id: None, text: diag.to_string() });
                        if protocol_leak_count <= self.cfg.protocol_leak_max {
                            self.emit(AgentEvent::Status {
                                text: format!(
                                    "Detected unexecuted tool-protocol markup (executed: false); requesting structured retry ({}/{})…",
                                    protocol_leak_count, self.cfg.protocol_leak_max
                                ),
                            });
                            let nudge = protocol_leak::format_recovery_prompt(&leak, protocol_leak_count as usize, self.cfg.protocol_leak_max as usize);
                            context::push_user_text(&mut self.history, &nudge);
                            continue;
                        }
                        self.emit(AgentEvent::Error {
                            message: format!(
                                "Model emitted unexecuted tool-protocol markup ({}) after {} recovery attempts (executed: false).",
                                leak.raw_snippet, self.cfg.protocol_leak_max
                            ),
                            remediation: Some("No leaked tool call was executed. Retry or switch to a model with reliable tool calling.".into()),
                            log: None,
                        });
                        aborted_or_failed = true;
                        break;
                    }

                    // 3. Controlled workflow auto-advance with high-risk hard blocking and bounded blocker recovery.
                    if self.subagent_ctx.is_none() && !self.touched_workflows.is_empty() && !self.stop.is_stopped() {
                        let progress = self.host.workflow_progress(&self.touched_workflows);
                        if progress.has_remaining() {
                            // Hard-block any actionable step whose tool has high-risk effects or delivery gate.
                            if let Some(risky) =
                                progress.actionable_steps.iter().find(|st| is_high_risk_tool(&st.tool, self.host.effects(&st.tool)) || st.is_delivery)
                            {
                                let title = format!("Approval required before {}: {}", risky.step_id, risky.title);
                                let message = format!(
                                    "Step `{}` in workflow `{}` invokes high-risk or delivery tool `{}` (gate {}). Silent auto-advance is blocked; approve to continue.",
                                    risky.step_id,
                                    risky.workflow_id,
                                    risky.tool,
                                    risky.gate.as_str()
                                );
                                let resp = self.ask_interactive_prompt(
                                    PromptKind::Approval,
                                    &title,
                                    &message,
                                    vec!["Approve".into(), "Deny".into()],
                                    Some("Deny".into()),
                                );
                                if let Some(ans) = resp
                                    && ans.approved
                                {
                                    self.auto_advancing = false;
                                    context::push_user_text(
                                        &mut self.history,
                                        &format!("User explicitly approved proceeding with step `{}` (`{}`). Continue.", risky.step_id, risky.tool),
                                    );
                                    continue;
                                }
                                self.emit(AgentEvent::Status {
                                    text: format!("Paused before high-risk step `{}` ({}): approval not granted.", risky.step_id, risky.tool),
                                });
                                break;
                            }

                            // All remaining items are blocked: allow at most ONE recovery nudge, never spin.
                            if progress.all_remaining_blocked() {
                                if blocked_nudge_count < 1 {
                                    blocked_nudge_count += 1;
                                    let list: Vec<String> = progress
                                        .blocked_steps
                                        .iter()
                                        .map(|s| {
                                            let why = s.blocker_reason.as_deref().unwrap_or("blocked");
                                            format!("- {}:{} {} ({why})", s.workflow_id, s.step_id, s.title)
                                        })
                                        .collect();
                                    self.emit(AgentEvent::Status {
                                        text: "All remaining workflow steps are blocked; attempting one bounded recovery check…".into(),
                                    });
                                    context::push_user_text(
                                        &mut self.history,
                                        &format!(
                                            "All remaining workflow steps are currently blocked:\n{}\nAttempt at most one concrete recovery (for example via setup_capabilities_show or core_workflow_step_recover) or report the exact blockers and stop.",
                                            list.join("\n")
                                        ),
                                    );
                                    continue;
                                }
                                break;
                            }

                            // Unfinished low-risk steps remain: auto-advance within quota even if
                            // assistant ended with '?' or '是否继续'.
                            if !progress.actionable_steps.is_empty() && auto_advance_count < self.cfg.auto_advance_max {
                                auto_advance_count += 1;
                                self.auto_advancing = true;
                                let pending_lines: Vec<String> = progress
                                    .actionable_steps
                                    .iter()
                                    .map(|s| format!("- {}:{} {} (tool: {})", s.workflow_id, s.step_id, s.title, s.tool))
                                    .collect();
                                self.emit(AgentEvent::Status {
                                    text: format!(
                                        "Continuing {} unfinished low-risk workflow step(s) ({}/{})…",
                                        progress.actionable_steps.len(),
                                        auto_advance_count,
                                        self.cfg.auto_advance_max
                                    ),
                                });
                                context::push_user_text(
                                    &mut self.history,
                                    &format!(
                                        "Unfinished low-risk workflow steps remain:\n{}\nContinue executing these remaining low-risk steps now (auto-advance {}/{}) without asking permission; record outcomes with core_workflow_step_record when finished.",
                                        pending_lines.join("\n"),
                                        auto_advance_count,
                                        self.cfg.auto_advance_max
                                    ),
                                );
                                continue;
                            }
                        }
                    }

                    break;
                }
            }
        }
        if self.subagent_ctx.is_none() {
            // Ensure no background subagent thread leaks past turn completion or cancellation.
            self.subagents.cancel_and_join_all();
            self.save_transcript();
            if !aborted_or_failed && !self.stop.is_stopped() {
                let receipt = self.host.reconcile_delivery_receipt(&self.touched_workflows);
                self.host.journal("delivery_receipt", serde_json::to_value(&receipt).unwrap_or_else(|_| json!({"summary": receipt.summary})));
                self.emit(AgentEvent::DeliveryReceipt { receipt });
            }
            let backend = self.chain.get(self.current).map(|s| s.name.clone()).unwrap_or_default();
            self.emit(AgentEvent::TurnDone {
                backend,
                input_tokens: msg_usage.input_tokens.saturating_add(msg_usage.cache_read_tokens).saturating_add(msg_usage.cache_write_tokens),
                output_tokens: msg_usage.output_tokens,
                tokens_unknown: false,
                cost_usd: msg_cost,
                cost_is_estimate: false,
            });
        }
        (turns, aborted_or_failed)
    }
    /// Pair retained calls left unexecuted by a stop reason before reusing the history.
    fn record_unrun_tools(&mut self, uses: &[(String, String, Value)]) {
        if uses.is_empty() {
            return;
        }
        let blocks = uses
            .iter()
            .map(|(id, _, _)| Block::ToolResult {
                tool_use_id: id.clone(),
                content: "Not run: the reply stopped without requesting tool execution.".into(),
                is_error: true,
            })
            .collect();
        self.history.push(Msg { role: Speaker::User, blocks });
    }

    /// Keep the conversation in its transcript file, when it has one.
    fn save_transcript(&self) {
        if let Some(p) = &self.cfg.transcript
            && let Err(e) = context::save(p, &self.history, self.cfg.deep)
        {
            log::warn!("couldn't keep the conversation in {}: {}", p.display(), e.message);
        }
    }

    /// Input tokens the conversation may take before room is made.
    fn context_budget(&self) -> u64 {
        let slot = self.chain.get(self.current);
        let configured = if self.cfg.context_tokens == 0 { slot.map(|s| s.context_tokens).unwrap_or(0) } else { self.cfg.context_tokens };
        let refused = self.server_windows.get(&self.current).copied();
        let read = self.read_windows.get(&self.current).and_then(|(_, window)| *window);
        context_budget_from(configured, refused, read, slot.is_some_and(|s| s.local))
    }

    /// Ask the current backend's server how large its context window is, so the budget fits the
    /// model instead of a guess: up to [`WINDOW_ASKS`] times, until it names one.
    fn ask_window(&mut self) {
        let (asked, window) = self.read_windows.get(&self.current).copied().unwrap_or((0, None));
        if window.is_some() || asked >= WINDOW_ASKS {
            return;
        }
        let Some(slot) = self.chain.get(self.current) else { return };
        let read = slot.model.context_window();
        if let Some(w) = read {
            self.host.journal("context", json!({"action": "window", "backend": slot.name, "window": w.tokens, "source": w.source}));
        }
        self.read_windows.insert(self.current, (asked.saturating_add(1), read.map(|w| w.tokens)));
    }

    /// Make room when the conversation has outgrown its budget: trim old tool results first; when
    /// that isn't enough, replace the oldest part with a summary the model writes. Return the
    /// successful summary call's usage so the message and build account for it too.
    fn fit_context(&mut self, system: &str, tools: &[ToolDef]) -> Option<(Usage, Option<f64>)> {
        let budget = self.context_budget();
        let estimate = context::estimate_tokens(&self.history).max(1);
        // Without a reported count (a local server often sends none), the system prompt and tool
        // schemas are added from their text; with one, it already includes them.
        let unreported = (self.last_input == 0).then(|| context::estimate_overhead(system, tools));
        // Reported input includes prompt/tool overhead. Add the history accumulated since it
        // was measured; comparing only with the current estimate can miss that growth.
        let size = match unreported {
            None => self.last_input.saturating_add(estimate.saturating_sub(self.last_history_estimate)),
            Some(overhead) => estimate.saturating_add(overhead),
        };
        if size <= budget {
            return None;
        }
        // Use the same approximate scale to judge the trimmed history before the next turn.
        let scale = size as f64 / estimate as f64;
        let trimmed = context::trim_old(&mut self.history);
        let after = match unreported {
            None => (context::estimate_tokens(&self.history) as f64 * scale) as u64,
            Some(overhead) => context::estimate_tokens(&self.history).saturating_add(overhead),
        };
        self.last_input = 0;
        self.last_history_estimate = 0;
        self.host.journal("context", json!({"action": "trim", "blocks": trimmed, "tokens_before": size, "tokens_after": after, "budget": budget}));
        // floor(3 * budget / 4), without overflowing for a large configured budget.
        if trimmed > 0 && after <= budget - budget.div_ceil(4) {
            return None;
        }
        let cut = context::cut_point(&self.history)?;
        self.emit(AgentEvent::Status { text: "Making room: summarising the earlier work…".into() });
        let messages = context::with_summary_request(&self.history[..cut]);
        let req = TurnRequest { system, messages: &messages, tools: &[], effort: Effort::Low, max_tokens: crate::anthropic::MAX_TOKENS };
        let (stop, events) = (self.stop.clone(), self.events.clone());
        let say = &mut |d| {
            if let Delta::Status(text) = d {
                let _ = events.send(AgentEvent::Status { text });
            }
        };
        let summary = self.chain.get_mut(self.current).map(|slot| slot.model.turn(&req, say, &stop));
        let mut accounted = None;
        let text = match summary {
            Some(Ok(r)) => {
                let local = self.chain.get(self.current).is_some_and(|s| s.local);
                let backend = self.chain.get(self.current).map(|s| s.name.as_str()).unwrap_or_default();
                let cost = price::cost(&r.model, &r.usage, &self.cfg.prices, local);
                self.meter.add(r.usage, cost);
                accounted = Some((r.usage, cost));
                self.host.journal(
                    "model_turn",
                    json!({
                        "backend": backend, "model": r.model, "input_tokens": r.usage.input_tokens,
                        "output_tokens": r.usage.output_tokens, "cache_read_tokens": r.usage.cache_read_tokens,
                        "cache_write_tokens": r.usage.cache_write_tokens, "cost_usd": cost, "stop_reason": r.stop.as_str(),
                        "effort": Effort::Low.as_str(), "purpose": "context_summary",
                    }),
                );
                r.message.text()
            }
            Some(Err(e)) => {
                self.host.journal("error", json!({"kind": "summary", "message": e.message}));
                String::new()
            }
            None => String::new(),
        };
        let text = if text.trim().is_empty() {
            "A summary of the earlier work couldn't be made. Look at the project's files (build_files_list) to see what's done.".to_string()
        } else {
            text
        };
        self.emit(AgentEvent::Raw { kind: crate::raw::RawKind::Summary, call_id: None, text: crate::raw::scrub(&text) });
        let before = self.history.len();
        self.history = context::summarised(&self.history, cut, &text);
        self.host.journal("context", json!({"action": "summary", "messages_before": before, "messages_after": self.history.len()}));
        self.save_transcript();
        accounted
    }

    /// The system prompt and tools for the backend now in use, its tool list chosen afresh.
    fn offer(&mut self) -> (String, Vec<ToolDef>) {
        self.fit_system();
        (self.system.clone().unwrap_or_default(), self.tool_defs())
    }

    /// The effort the chain position in use was set to: a fallback is sent its own, not the
    /// failed backend's (an OpenAI-style API would refuse Claude's `max`, #1813).
    fn effort(&self) -> Effort {
        prompt::choose_effort(self.chain.get(self.current).and_then(|s| s.effort))
    }

    /// One model call, retrying safe transient failures (only when no side effects ran) and
    /// falling back along the chain when a backend fails before producing output.
    fn one_turn(&mut self, msg_usage: &mut Usage, msg_cost: &mut Option<f64>) -> Option<crate::model::TurnResult> {
        // Chain positions already fitted to a window their server reported: each is asked once more.
        let mut refitted = BTreeSet::new();
        let mut transient_retries = 0u32;
        loop {
            // setting, and a window a server names can change what Auto chooses.
            let (system, tools) = self.offer();
            let (system, tools) = (system.as_str(), tools.as_slice());
            // A fallback can have a smaller window than the backend that just failed (its server
            // is asked when it takes over).
            if let Some((usage, cost)) = self.fit_context(system, tools) {
                msg_usage.add(usage);
                *msg_cost = match (*msg_cost, cost) {
                    (Some(a), Some(b)) => Some(a + b),
                    _ => None,
                };
            }
            let events = self.events.clone();
            let mut produced = false;
            let stop = self.stop.clone();
            let req = TurnRequest { system, messages: &self.history, tools, effort: self.effort(), max_tokens: crate::anthropic::MAX_TOKENS };
            let slot = self.chain.get_mut(self.current)?;
            let r = slot.model.turn(
                &req,
                &mut |d| match d {
                    Delta::Text(t) => {
                        produced = true;
                        let _ = events.send(AgentEvent::TextDelta { text: t });
                    }
                    Delta::Status(text) => {
                        let _ = events.send(AgentEvent::Status { text });
                    }
                    Delta::Thinking(_) => {}
                },
                &stop,
            );
            match r {
                Ok(r) => return Some(r),
                Err(e) if e.code == ErrorCode::Cancelled => {
                    self.emit(AgentEvent::Status { text: "Stopped.".into() });
                    return None;
                }
                Err(e) => {
                    let name = slot.name.clone();
                    self.host.journal("error", json!({"backend": name, "code": e.code, "message": e.message}));
                    // The request didn't fit the server's context window, and it said how large that
                    // is: make room to fit it, measured with the server's own count, and ask once more.
                    let detail = |k: &str| e.details.as_ref().and_then(|d| d.get(k)).and_then(Value::as_u64);
                    if !produced
                        && let Some(window) = detail("context_window")
                        && refitted.insert(self.current)
                    {
                        self.server_windows.insert(self.current, window);
                        // The window can move Auto to the lean list: the next request is then smaller
                        // anyway, and is counted afresh.
                        let lean = self.system_lean;
                        let (system, tools) = self.offer();
                        let switched = self.system_lean != lean;
                        let before = context::estimate_tokens(&self.history);
                        if !switched {
                            // The refused request was larger than the window, whatever else is known.
                            self.last_input = detail("prompt_tokens").unwrap_or(0).max(window.saturating_add(1));
                            self.last_history_estimate = before;
                        }
                        self.emit(AgentEvent::Status { text: format!("{name} has room for {window} tokens; making room…") });
                        if let Some((usage, cost)) = self.fit_context(&system, &tools) {
                            msg_usage.add(usage);
                            *msg_cost = match (*msg_cost, cost) {
                                (Some(a), Some(b)) => Some(a + b),
                                _ => None,
                            };
                        }
                        // The same request would be refused the same way: ask again only when it changed.
                        if switched || context::estimate_tokens(&self.history) < before {
                            continue;
                        }
                    }
                    let classified = TurnFailure::from_api(&e);
                    // If a fallback backend is configured and no output or side effects occurred yet,
                    // fail over directly to the next backend in the chain.
                    if !produced && !self.turn_had_side_effects && self.current + 1 < self.chain.len() {
                        self.current += 1;
                        transient_retries = 0;
                        self.ask_window();
                        let next = self.chain.get(self.current).map(|s| s.name.clone()).unwrap_or_default();
                        self.emit(AgentEvent::Status { text: format!("{name} failed ({}). Trying {next}…", e.message) });
                        continue;
                    }
                    // Retry transient transport/timeout errors inline ONLY when nothing was streamed yet
                    // and no side-effecting tools have executed in this turn. Rate limits (OverLimit/429)
                    // are left to the caller's retry_after backoff loop.
                    let inline_transient = !matches!(e.code, ErrorCode::Cancelled | ErrorCode::OverLimit) && (e.retryable || e.code == ErrorCode::TimedOut);
                    if !produced && inline_transient {
                        if self.turn_had_side_effects {
                            self.host.journal("retry_suppressed", json!({"backend": name, "reason": "side_effects_already_executed", "code": e.code}));
                            *self.failure.lock().unwrap_or_else(PoisonError::into_inner) = Some(classified);
                            let log = self.cfg.logs.clone().and_then(|dir| write_failure_log(&dir, &name, &e));
                            self.emit(AgentEvent::Error {
                                message: format!("{name}: {} (automatic retry suppressed because side-effecting tools already ran in this turn)", e.message),
                                remediation: e.remediation.or_else(|| Some("Inspect current workspace/device state before retrying manually.".into())),
                                log,
                            });
                            return None;
                        }
                        if transient_retries < self.cfg.transient_retry_max {
                            transient_retries += 1;
                            self.emit(AgentEvent::Status {
                                text: format!(
                                    "{name} hit a transient error ({}); retrying ({}/{})…",
                                    e.message, transient_retries, self.cfg.transient_retry_max
                                ),
                            });
                            self.host.journal("transient_retry", json!({"backend": name, "attempt": transient_retries, "max": self.cfg.transient_retry_max}));
                            let delay_ms = classified.retry_after_secs.map(|s| s.min(2) * 100).unwrap_or(5);
                            std::thread::sleep(Duration::from_millis(delay_ms));
                            continue;
                        }
                    }
                    *self.failure.lock().unwrap_or_else(PoisonError::into_inner) = Some(classified);
                    // The agent CLIs write a log of a failed run; an API backend does the same, with
                    // what `logged_error` keeps of the error.
                    let log = self.cfg.logs.clone().and_then(|dir| write_failure_log(&dir, &name, &e));
                    self.emit(AgentEvent::Error { message: format!("{name}: {}", e.message), remediation: e.remediation, log });
                    return None;
                }
            }
        }
    }

    /// Run every tool call of one assistant message; all results go back in one user message.
    fn run_tools(&mut self, uses: &[(String, String, Value)], seen_outcomes: &mut HashSet<String>) -> ToolBatchOutcome {
        let mut out = Vec::with_capacity(uses.len());
        let mut made_progress = false;
        let mut had_malformed_tool_name = false;
        let mut failure_sigs: Vec<String> = Vec::new();
        let mut any_ok = false;
        let mut build_command_only = !uses.is_empty();

        for (idx, (id, name, input)) in uses.iter().enumerate() {
            if name != BUILD_COMMAND_TOOL {
                build_command_only = false;
            }
            if self.stop.is_stopped() {
                out.push(Block::ToolResult { tool_use_id: id.clone(), content: "Not run: the user pressed stop.".into(), is_error: true });
                continue;
            }
            if idx > 0 && self.has_pending_steering() {
                out.push(Block::ToolResult { tool_use_id: id.clone(), content: "Not run: interrupted by new user steering guidance.".into(), is_error: false });
                made_progress = true;
                continue;
            }
            if let Err(leak) = protocol_leak::validate_tool_call_name(name) {
                had_malformed_tool_name = true;
                let diag = protocol_leak::diagnostic_payload(&leak, 1, self.cfg.protocol_leak_max as usize);
                let content = diag.to_string();
                self.host.journal("protocol_leak", diag);
                self.emit(AgentEvent::ToolStarted { call_id: id.clone(), tool: name.clone(), input: input.clone() });
                self.emit(AgentEvent::Raw { kind: crate::raw::RawKind::ToolResult, call_id: Some(id.clone()), text: crate::raw::scrub(&content) });
                self.emit(AgentEvent::ToolFinished { call_id: id.clone(), tool: name.clone(), ok: false, summary: leak.reason.clone(), evidence_id: None });
                out.push(Block::ToolResult { tool_use_id: id.clone(), content, is_error: true });
                failure_sigs.push(format!("malformed:{name}"));
                continue;
            }
            self.emit(AgentEvent::ToolStarted { call_id: id.clone(), tool: name.clone(), input: input.clone() });
            let (content, ok, summary, evidence_id) = self.run_one(id, name, input.clone());
            self.emit(AgentEvent::Raw { kind: crate::raw::RawKind::ToolResult, call_id: Some(id.clone()), text: crate::raw::scrub(&content) });
            self.emit(AgentEvent::ToolFinished { call_id: id.clone(), tool: name.clone(), ok, summary: summary.clone(), evidence_id: evidence_id.clone() });

            for wf_id in receipt::extract_touched_workflow_ids(name, input, &content) {
                self.touched_workflows.insert(wf_id);
            }

            if ok {
                any_ok = true;
                let sig = format!("ok:{name}:{}:{}", input, craft_anything_evidence::sha256_hex(content.as_bytes()));
                if evidence_id.is_some() || seen_outcomes.insert(sig) || name == "enable_toolset" {
                    made_progress = true;
                }
            } else {
                failure_sigs.push(format!("err:{name}:{}:{summary}", input));
            }
            out.push(Block::ToolResult { tool_use_id: id.clone(), content, is_error: !ok });
        }

        let uniform_failure_sig =
            if !any_ok && !failure_sigs.is_empty() && failure_sigs.iter().all(|s| s == &failure_sigs[0]) { Some(failure_sigs[0].clone()) } else { None };

        ToolBatchOutcome { blocks: out, made_progress, uniform_failure_sig, had_malformed_tool_name, build_command_only }
    }

    fn run_one(&mut self, call_id: &str, name: &str, input: Value) -> (String, bool, String, Option<String>) {
        if input.get(INVALID_INPUT_KEY).is_some() {
            let e = ToolError::invalid("INVALID_JSON: the tool input wasn't valid JSON (it may have been cut off). Send the call again with complete input.");
            return (error_text(&e), false, e.message, None);
        }
        if let Some(sub) = &self.subagent_ctx
            && subagent::is_forbidden_for_subagent(name)
        {
            let e = ToolError::new(
                ErrorCode::NoPermission,
                format!(
                    "Subagent `{}` is forbidden from calling `{name}`: terminal workflow sign-off, waivers, delivery approval, protected artifact cleanup, and recursive task spawning (depth > 0) are reserved for the parent agent.",
                    sub.id
                ),
            )
            .with_remediation("Report findings, evidence IDs, and remaining acceptance criteria in your final structured handoff instead.");
            return (error_text(&e), false, e.message, None);
        }
        match name {
            "list_toolsets" => {
                let list: Vec<Value> = self
                    .host
                    .toolsets()
                    .iter()
                    .map(|t| json!({"id": t.id(), "title": t.title(), "enabled": self.enabled.contains(t), "tools": self.host.tools(&BTreeSet::from([*t])).len()}))
                    .collect();
                let text = json!({"toolsets": list}).to_string();
                return (text, true, "Listed toolsets".into(), None);
            }
            "enable_toolset" => {
                let id = input.get("toolset").and_then(Value::as_str).unwrap_or_default();
                return match self.host.toolsets().into_iter().find(|t| t.id() == id) {
                    Some(t) => {
                        self.enabled.insert(t);
                        let n = self.host.tools(&BTreeSet::from([t])).len();
                        (json!({"enabled": id, "tools_added": n}).to_string(), true, format!("Enabled {}", t.title()), None)
                    }
                    None => {
                        let e = ToolError::invalid(format!("No toolset {id:?}")).with_remediation("Call list_toolsets for the ids.");
                        (error_text(&e), false, e.message, None)
                    }
                };
            }
            READ_TOOL_ARTIFACT_NAME => {
                let path = input.get("artifact_path").and_then(Value::as_str).unwrap_or_default();
                let start_line = input.get("start_line").and_then(Value::as_u64).unwrap_or(1) as usize;
                let limit_lines = input.get("limit_lines").and_then(Value::as_u64).unwrap_or(context::SPILL_DEFAULT_LIMIT_LINES as u64) as usize;
                return match self.spills.read_page(path, start_line, limit_lines) {
                    Ok(page) => {
                        let summary = format!("Read lines {}-{} of {} ({})", page.start_line, page.end_line, page.total_lines, page.artifact_path.display());
                        let text = serde_json::to_string(&page).unwrap_or(page.content);
                        (text, true, summary, None)
                    }
                    Err(e) => (error_text(&e), false, e.message.clone(), None),
                };
            }
            SKILL_REFERENCE_READ_TOOL => {
                self.ensure_skill_catalog();
                let list_only = input.get("list").and_then(Value::as_bool).unwrap_or(false);
                let skill_id = input.get("skill").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
                if list_only || skill_id.is_none() {
                    let summaries = skills::summarize_catalog(&self.skill_catalog);
                    let count = summaries.len();
                    let text = json!({ "count": count, "skills": summaries }).to_string();
                    return (text, true, format!("Listed {count} skill(s)"), None);
                }
                let skill_id = skill_id.unwrap_or_default();
                let reference = input.get("reference").and_then(Value::as_str);
                let start_line = input.get("start_line").and_then(Value::as_u64).unwrap_or(1) as usize;
                let limit_lines = input.get("limit_lines").and_then(Value::as_u64).unwrap_or(skills::SKILL_READ_DEFAULT_LIMIT_LINES as u64) as usize;
                return match skills::read_skill_document(&self.skill_catalog, skill_id, reference, start_line, limit_lines) {
                    Ok(page) => {
                        let summary = format!("Read {} lines {}-{} of {}", page.document, page.start_line, page.end_line, page.total_lines);
                        let text = serde_json::to_string(&page).unwrap_or(page.content);
                        (text, true, summary, None)
                    }
                    Err(e) => (error_text(&e), false, e.message.clone(), None),
                };
            }
            ASK_USER_TOOL => {
                let title = input.get("title").and_then(Value::as_str).map(str::trim).unwrap_or_default();
                let question = input.get("question").and_then(Value::as_str).map(str::trim).unwrap_or_default();
                if title.is_empty() || question.is_empty() {
                    let e = ToolError::invalid("ask_user requires non-empty `title` and `question`.");
                    return (error_text(&e), false, e.message, None);
                }
                let kind_raw = input.get("kind").and_then(Value::as_str).map(str::trim).unwrap_or("text");
                let prompt_kind = match kind_raw.to_ascii_lowercase().as_str() {
                    "choice" => PromptKind::Choice,
                    "confirm" | "approval" => PromptKind::Approval,
                    "text" | "input" => PromptKind::Input,
                    other => {
                        let e = ToolError::invalid(format!("Invalid ask_user kind {other:?}; expected 'choice', 'confirm', or 'text'."));
                        return (error_text(&e), false, e.message, None);
                    }
                };
                let options: Vec<String> = input
                    .get("options")
                    .and_then(Value::as_array)
                    .map(|arr| arr.iter().filter_map(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect())
                    .unwrap_or_default();
                if prompt_kind == PromptKind::Choice && options.is_empty() {
                    let e = ToolError::invalid("ask_user with kind='choice' requires a non-empty `options` array.");
                    return (error_text(&e), false, e.message, None);
                }
                let default_option = input.get("default_option").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(String::from);
                return match self.ask_interactive_prompt(prompt_kind, title, question, options, default_option) {
                    Some(resp) => {
                        let cancelled = !resp.approved && resp.selected.is_none() && matches!(prompt_kind, PromptKind::Choice | PromptKind::Input);
                        let payload = json!({
                            "approved": resp.approved,
                            "selected_option": resp.selected,
                            "free_text": resp.text,
                            "cancelled": cancelled,
                        });
                        let summary = if cancelled {
                            format!("User cancelled prompt: {title}")
                        } else if let Some(sel) = payload["selected_option"].as_str() {
                            format!("User selected: {sel}")
                        } else if payload["free_text"].as_str().is_some_and(|s| !s.is_empty()) {
                            format!("User answered: {title}")
                        } else if resp.approved {
                            format!("User confirmed: {title}")
                        } else {
                            format!("User declined: {title}")
                        };
                        (payload.to_string(), true, summary, None)
                    }
                    None => {
                        let payload = json!({
                            "approved": false,
                            "selected_option": null,
                            "free_text": null,
                            "cancelled": true,
                            "reason": "stopped_or_cancelled",
                        });
                        (payload.to_string(), false, format!("Prompt cancelled or stopped: {title}"), None)
                    }
                };
            }
            TASK_SPAWN_TOOL => {
                let specs = match subagent::parse_spawn_input(&input) {
                    Ok(s) => s,
                    Err(e) => return (error_text(&e), false, e.message, None),
                };
                let parent_cancel = self.cancel.lock().unwrap_or_else(PoisonError::into_inner).clone();
                let env = SubagentLaunchEnv {
                    host: self.host.clone(),
                    chain: &self.chain,
                    base_cfg: &self.cfg,
                    parent_events: self.events.clone(),
                    waiters: self.waiters.clone(),
                    prompt_waiters: self.prompt_waiters.clone(),
                    parent_stop: self.stop.clone(),
                    parent_cancel,
                };
                return match self.subagents.spawn_batch(specs, env) {
                    Ok(report) => {
                        self.host.journal("subagent_spawn", serde_json::to_value(&report).unwrap_or_else(|_| json!({})));
                        let text = serde_json::to_string(&report).unwrap_or_default();
                        if report.spawned.is_empty() {
                            let reason = report.rejected.iter().map(|r| format!("{} ({}): {}", r.name, r.code, r.reason)).collect::<Vec<_>>().join("; ");
                            let e = ToolError::new(ErrorCode::OverLimit, format!("All subagent spawns rejected: {reason}"))
                                .with_details(serde_json::to_value(&report).unwrap_or_else(|_| json!({})));
                            (error_text(&e), false, e.message, None)
                        } else {
                            let ids: Vec<&str> = report.spawned.iter().map(|s| s.id.as_str()).collect();
                            let summary = if report.rejected.is_empty() {
                                format!("Spawned {} subagent(s): {}", report.spawned.len(), ids.join(", "))
                            } else {
                                format!("Spawned {} subagent(s) ({}), rejected {}", report.spawned.len(), ids.join(", "), report.rejected.len())
                            };
                            (text, true, summary, None)
                        }
                    }
                    Err(e) => (error_text(&e), false, e.message, None),
                };
            }
            TASK_WAIT_TOOL => {
                let task_ids: Vec<String> = input
                    .get("task_ids")
                    .and_then(Value::as_array)
                    .map(|arr| arr.iter().filter_map(Value::as_str).map(String::from).collect())
                    .unwrap_or_default();
                let timeout = input.get("timeout_ms").and_then(Value::as_u64).filter(|ms| *ms > 0).map(Duration::from_millis);
                let parent_cancel = self.cancel.lock().unwrap_or_else(PoisonError::into_inner).clone();
                return match self.subagents.wait(&task_ids, timeout, &self.stop, &parent_cancel) {
                    Ok(report) => {
                        self.host.journal(
                            "subagent_wait",
                            json!({
                                "completed": report.handoffs.len(),
                                "pending": report.pending_ids.len(),
                                "evidence_ids": report.evidence_ids,
                                "timed_out": report.timed_out,
                            }),
                        );
                        let text = serde_json::to_string(&report).unwrap_or_default();
                        let summary = if report.timed_out {
                            format!("Collected {} handoff(s); {} still pending", report.handoffs.len(), report.pending_ids.len())
                        } else {
                            format!("Collected {} handoff(s) ({} evidence id(s))", report.handoffs.len(), report.evidence_ids.len())
                        };
                        (text, true, summary, None)
                    }
                    Err(e) => (error_text(&e), false, e.message, None),
                };
            }
            TASK_CANCEL_TOOL => {
                let task_ids: Vec<String> = input
                    .get("task_ids")
                    .and_then(Value::as_array)
                    .map(|arr| arr.iter().filter_map(Value::as_str).map(String::from).collect())
                    .unwrap_or_default();
                let all = input.get("all").and_then(Value::as_bool).unwrap_or(false);
                let report = self.subagents.cancel_tasks(&task_ids, all);
                self.host.journal("subagent_cancel", serde_json::to_value(&report).unwrap_or_else(|_| json!({})));
                let text = serde_json::to_string(&report).unwrap_or_default();
                let summary = format!("Cancelled {} subagent(s)", report.cancelled.len());
                return (text, true, summary, None);
            }
            _ => {}
        }
        match self.host.toolset_of(name) {
            None => {
                let e = ToolError::invalid(format!("No tool named {name}"));
                return (error_text(&e), false, e.message, None);
            }
            Some(t) if !self.enabled.contains(&t) => {
                let e = ToolError::invalid(format!("{name} is in the {} toolset, which isn't enabled.", t.id()))
                    .with_remediation(format!("Call enable_toolset with toolset={} first.", t.id()));
                return (error_text(&e), false, e.message, None);
            }
            Some(_) => {}
        }

        let effects = self.host.effects(name);
        let cancel = self.cancel.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let mut consent_granted = false;

        // Hard-block high-risk tools during silent auto-advance: require explicit ConsentNeeded first.
        if self.auto_advancing && is_high_risk_tool(name, effects) {
            let why = format!("Tool `{name}` is high-risk and cannot execute silently during auto-advance.");
            match self.ask_consent(call_id, name, &why) {
                Some(Ok(())) => {
                    consent_granted = true;
                    self.auto_advancing = false;
                }
                Some(Err(None)) => {
                    let e = ToolError::new(ErrorCode::ConsentRequired, "The user said no to running this high-risk tool.")
                        .with_remediation("Do not retry silently; choose a read-only alternative or wait for user approval.");
                    return (error_text(&e), false, e.message.clone(), None);
                }
                Some(Err(Some(reason))) => {
                    let e = ToolError::new(ErrorCode::ConsentRequired, reason);
                    return (error_text(&e), false, e.message.clone(), None);
                }
                None => {
                    let e = ToolError::cancelled();
                    return (error_text(&e), false, e.message.clone(), None);
                }
            }
        }

        let mut r = self.host.call(name, input.clone(), consent_granted, cancel.clone());
        if let Err(e) = &r
            && e.code == ErrorCode::ConsentRequired
            && !consent_granted
        {
            r = match self.ask_consent(call_id, name, &e.message) {
                Some(Ok(())) => self.host.call(name, input, true, cancel),
                Some(Err(None)) => Err(ToolError::new(ErrorCode::ConsentRequired, "The user said no to running this tool.")
                    .with_remediation("Find another way that doesn't run code or change a device, or explain why it's needed.")),
                Some(Err(Some(why))) => Err(ToolError::new(ErrorCode::ConsentRequired, why)
                    .with_remediation("Find another way, or tell the person what this tool would have done and why it's needed.")),
                None => Err(ToolError::cancelled()),
            };
        }
        match r {
            Ok(out) => {
                if tool_may_have_side_effects(name, effects) {
                    self.turn_had_side_effects = true;
                }
                // A build that ran and failed is still an Ok result: `succeeded` says which.
                if name == BUILD_COMMAND_TOOL
                    && let ToolOutput::Value(v) = &out
                {
                    match v.get("succeeded").and_then(Value::as_bool) {
                        Some(true) => self.failed_builds = 0,
                        Some(false) => self.failed_builds = self.failed_builds.saturating_add(1),
                        None => {}
                    }
                }
                let (text, summary, ev, spilled) = compact_with_spill(name, &out, &self.spills);
                if spilled {
                    self.spills_created = self.spills_created.saturating_add(1);
                }
                if let Some(sub) = &self.subagent_ctx {
                    if let Some(id) = &ev {
                        sub.record_evidence(id);
                    }
                    sub.record_text_evidence(&text);
                }
                (text, true, summary, ev)
            }
            Err(e) => {
                if e.code != ErrorCode::ConsentRequired && e.code != ErrorCode::BadInput && tool_may_have_side_effects(name, effects) {
                    // A mutating tool that actually ran and errored mid-flight may still have side effects.
                    self.turn_had_side_effects = true;
                }
                (error_text(&e), false, e.message.clone(), None)
            }
        }
    }

    /// Ask the UI and wait (this worker thread only) for the answer; `None` when stopped.
    fn ask_consent(&mut self, call_id: &str, tool: &str, explanation: &str) -> Option<Answer> {
        let (wait_key, subagent_id, title, body) = match &self.subagent_ctx {
            Some(sub) => (
                sub.namespace_id(call_id),
                Some(sub.id.clone()),
                format!("[subagent:{}] {}", sub.name, self.host.title(tool)),
                format!("[subagent:{}] {explanation}", sub.id),
            ),
            None => (call_id.to_string(), None, self.host.title(tool), explanation.to_string()),
        };
        let (tx, rx) = std::sync::mpsc::channel();
        self.waiters.lock().unwrap_or_else(PoisonError::into_inner).insert(wait_key.clone(), tx);
        self.emit(AgentEvent::ConsentNeeded { call_id: wait_key.clone(), tool: tool.to_string(), title, explanation: body, subagent_id: subagent_id.clone() });
        self.host.journal("consent", json!({"tool": tool, "call_id": wait_key, "subagent_id": subagent_id, "state": "asked"}));
        let answer = wait_answer(&rx, &self.stop);
        self.waiters.lock().unwrap_or_else(PoisonError::into_inner).remove(&wait_key);
        self.host.journal(
            "consent",
            json!({"tool": tool, "call_id": wait_key, "subagent_id": subagent_id, "state": match answer { Some(Ok(())) => "allowed", Some(Err(None)) => "declined", Some(Err(Some(_))) => "refused", None => "stopped" }}),
        );
        answer
    }

    /// Emit a structured [`AgentEvent::InteractivePrompt`] and block this worker thread until answered,
    /// cancelled, or stopped. Returns `None` immediately when already stopped/cancelled or when no
    /// event receiver is connected (preventing deadlocks in headless runs).
    fn ask_interactive_prompt(
        &mut self,
        kind: PromptKind,
        title: &str,
        message: &str,
        options: Vec<String>,
        default_option: Option<String>,
    ) -> Option<PromptResponse> {
        let cancel = self.cancel.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if self.stop.is_stopped() || cancel.is_cancelled() {
            return None;
        }
        let seq = self.prompt_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let local_id = format!("prompt_{seq}");
        let (request_id, subagent_id, full_title, full_msg) = match &self.subagent_ctx {
            Some(sub) => {
                (sub.namespace_id(&local_id), Some(sub.id.clone()), format!("[subagent:{}] {title}", sub.name), format!("[subagent:{}] {message}", sub.id))
            }
            None => (local_id, None, title.to_string(), message.to_string()),
        };
        let (tx, rx) = std::sync::mpsc::channel();
        self.prompt_waiters.lock().unwrap_or_else(PoisonError::into_inner).insert(request_id.clone(), tx);
        let event = AgentEvent::InteractivePrompt {
            request_id: request_id.clone(),
            kind,
            title: full_title.clone(),
            message: full_msg,
            options,
            default_option,
            subagent_id: subagent_id.clone(),
        };
        let delivered = match &self.subagent_ctx {
            Some(sub) => sub.parent_events.send(event).is_ok(),
            None => self.events.send(event).is_ok(),
        };
        if !delivered {
            self.prompt_waiters.lock().unwrap_or_else(PoisonError::into_inner).remove(&request_id);
            return None;
        }
        self.host
            .journal("interactive_prompt", json!({"request_id": request_id, "subagent_id": subagent_id, "kind": kind, "title": full_title, "state": "asked"}));
        let answer = wait_prompt_response(&rx, &self.stop, &cancel);
        self.prompt_waiters.lock().unwrap_or_else(PoisonError::into_inner).remove(&request_id);
        self.host.journal("interactive_prompt", json!({"request_id": request_id, "subagent_id": subagent_id, "approved": answer.as_ref().map(|a| a.approved)}));
        answer
    }
}

/// Execute an isolated child [`AgentLoop`] to completion on a subagent worker thread.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_subagent_loop(
    host: Arc<dyn ToolHost>,
    chain: Vec<ModelSlot>,
    cfg: LoopConfig,
    enabled: BTreeSet<Toolset>,
    selected_skills: Vec<SkillDoc>,
    runtime_ctx: SubagentRuntimeContext,
    waiters: Waiters,
    prompt_waiters: PromptWaiters,
    stop: Stop,
    cancel: CancelToken,
    prompt_text: &str,
) -> SubagentRunOutcome {
    let (dummy_tx, _dummy_rx) = std::sync::mpsc::channel();
    let spill_root = cfg.spill_dir.clone().or_else(|| host.spill_dir()).unwrap_or_else(default_spill_root);
    let selected_skill_ids = selected_skills.iter().map(|s| s.id.clone()).collect();
    let observed_evidence = runtime_ctx.observed_evidence.clone();
    let tool_calls = runtime_ctx.tool_calls.clone();
    let last_error = runtime_ctx.last_error.clone();
    let final_text = runtime_ctx.final_text.clone();

    let mut child = AgentLoop {
        host,
        chain,
        current: 0,
        history: Vec::new(),
        system: None,
        system_lean: false,
        selected_skills,
        selected_skill_ids,
        skill_catalog: Vec::new(),
        last_user_intent: String::new(),
        enabled,
        cfg,
        events: dummy_tx,
        waiters,
        prompt_waiters,
        steering: Arc::default(),
        stop: stop.clone(),
        cancel: Arc::new(Mutex::new(cancel.clone())),
        meter: Meter::default(),
        last_input: 0,
        last_history_estimate: 0,
        failure: Arc::default(),
        failed_builds: 0,
        spills: context::SpillStore::new(spill_root),
        spills_created: 0,
        touched_workflows: BTreeSet::new(),
        turn_had_side_effects: false,
        auto_advancing: false,
        prompt_seq: AtomicU64::new(0),
        server_windows: BTreeMap::new(),
        read_windows: BTreeMap::new(),
        subagents: Arc::new(SubagentManager::default()),
        subagent_ctx: Some(runtime_ctx),
    };

    let (turns_used, _aborted) = child.handle_turn_inner(Some(prompt_text), false);
    let mut text = final_text.lock().unwrap_or_else(PoisonError::into_inner).clone();
    if text.trim().is_empty()
        && let Some(last_assistant) = child.history.iter().rev().find(|m| m.role == Speaker::Assistant)
    {
        text = last_assistant.text();
    }
    let err = last_error.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let cancelled = stop.is_stopped() || cancel.is_cancelled();
    let evidence_ids = observed_evidence.lock().unwrap_or_else(PoisonError::into_inner).clone();
    SubagentRunOutcome { final_text: text, error: err, cancelled, turns_used, tool_calls: tool_calls.load(Ordering::Relaxed), evidence_ids }
}

struct ToolBatchOutcome {
    blocks: Vec<Block>,
    made_progress: bool,
    uniform_failure_sig: Option<String>,
    had_malformed_tool_name: bool,
    build_command_only: bool,
}

fn wait_prompt_response(rx: &Receiver<PromptResponse>, stop: &Stop, cancel: &CancelToken) -> Option<PromptResponse> {
    loop {
        if stop.is_stopped() || cancel.is_cancelled() {
            return None;
        }
        match rx.recv_timeout(Duration::from_millis(25)) {
            Ok(a) => return Some(a),
            Err(RecvTimeoutError::Timeout) if !stop.is_stopped() && !cancel.is_cancelled() => {}
            _ => return None,
        }
    }
}

fn default_spill_root() -> PathBuf {
    static SPILL_SESSION_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SPILL_SESSION_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
    let pid = std::process::id();
    std::env::temp_dir().join(format!("craft-anything-spills-{pid}-{seq}"))
}

fn wait_answer(rx: &Receiver<Answer>, stop: &Stop) -> Option<Answer> {
    loop {
        match rx.recv_timeout(Duration::from_millis(25)) {
            Ok(a) => return Some(a),
            Err(RecvTimeoutError::Timeout) if !stop.is_stopped() => {}
            _ => return None,
        }
    }
}

/// A conversation with an API backend: a worker thread runs [`AgentLoop`].
pub struct ApiConversation {
    to_worker: Sender<Option<String>>,
    events: Receiver<AgentEvent>,
    busy: Arc<AtomicBool>,
    stop: Stop,
    cancel: Arc<Mutex<CancelToken>>,
    waiters: Waiters,
    prompt_waiters: PromptWaiters,
    steering: SteeringQueue,
    queued: Vec<AgentEvent>,
    resumed: bool,
    failure: Arc<Mutex<Option<TurnFailure>>>,
    subagents: Arc<SubagentManager>,
}

impl ApiConversation {
    pub fn start(host: Arc<dyn ToolHost>, chain: Vec<ModelSlot>, cfg: LoopConfig) -> Result<ApiConversation, ToolError> {
        ApiConversation::start_with(host, chain, cfg, BTreeSet::from([Toolset::Core]))
    }

    /// [`ApiConversation::start`] with these toolsets enabled from the start.
    pub fn start_with(host: Arc<dyn ToolHost>, chain: Vec<ModelSlot>, cfg: LoopConfig, enabled: BTreeSet<Toolset>) -> Result<ApiConversation, ToolError> {
        if chain.is_empty() {
            return Err(ToolError::unavailable("No AI backend could be started.").with_remediation("Add one in Settings → AI."));
        }
        let (etx, erx) = std::sync::mpsc::channel();
        let (wtx, wrx) = std::sync::mpsc::channel::<Option<String>>();
        let busy = Arc::new(AtomicBool::new(false));
        let stop = Stop::default();
        let cancel = Arc::new(Mutex::new(CancelToken::default()));
        let waiters: Waiters = Arc::default();
        let prompt_waiters: PromptWaiters = Arc::default();
        let steering: SteeringQueue = Arc::default();
        let failure: Arc<Mutex<Option<TurnFailure>>> = Arc::default();
        let subagents = Arc::new(SubagentManager::new(SubagentManagerConfig {
            max_concurrency: cfg.subagent_max_concurrency,
            duplicate_dispatch_limit: cfg.subagent_duplicate_limit,
            ..Default::default()
        }));
        // A kept conversation continues where it stopped, in the mode it ran in.
        let history = cfg.transcript.as_deref().and_then(|p| context::load(p, cfg.deep)).unwrap_or_default();
        let resumed = !history.is_empty();
        let spill_root = cfg.spill_dir.clone().or_else(|| host.spill_dir()).unwrap_or_else(default_spill_root);
        let mut agent = AgentLoop {
            host,
            chain,
            current: 0,
            history,
            system: None,
            system_lean: false,
            selected_skills: Vec::new(),
            selected_skill_ids: Vec::new(),
            skill_catalog: Vec::new(),
            last_user_intent: String::new(),
            enabled,
            cfg,
            events: etx.clone(),
            waiters: waiters.clone(),
            prompt_waiters: prompt_waiters.clone(),
            steering: steering.clone(),
            stop: stop.clone(),
            cancel: cancel.clone(),
            meter: Meter::default(),
            last_input: 0,
            last_history_estimate: 0,
            failure: failure.clone(),
            failed_builds: 0,
            spills: context::SpillStore::new(spill_root),
            spills_created: 0,
            touched_workflows: BTreeSet::new(),
            turn_had_side_effects: false,
            auto_advancing: false,
            prompt_seq: AtomicU64::new(0),
            server_windows: BTreeMap::new(),
            read_windows: BTreeMap::new(),
            subagents: subagents.clone(),
            subagent_ctx: None,
        };
        let busy2 = busy.clone();
        std::thread::Builder::new()
            .name("ai-agent".into())
            .spawn(move || {
                while let Ok(text) = wrx.recv() {
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| agent.handle_turn(text.as_deref())));
                    if r.is_err() {
                        agent.subagents.cancel_and_join_all();
                        let _ = etx.send(AgentEvent::Error {
                            message: "The assistant hit a bug and stopped safely.".into(),
                            remediation: Some("Start a new chat.".into()),
                            log: None,
                        });
                    }
                    busy2.store(false, Ordering::SeqCst);
                }
                agent.subagents.cancel_and_join_all();
            })
            .map_err(|e| ToolError::internal(format!("couldn't start the AI worker: {e}")))?;
        Ok(ApiConversation {
            to_worker: wtx,
            events: erx,
            busy,
            stop,
            cancel,
            waiters,
            prompt_waiters,
            steering,
            queued: Vec::new(),
            resumed,
            failure,
            subagents,
        })
    }

    /// It continues a conversation kept in its transcript file.
    pub fn resumed(&self) -> bool {
        self.resumed
    }

    fn submit(&mut self, text: Option<String>) {
        *self.failure.lock().unwrap_or_else(PoisonError::into_inner) = None;
        self.busy.store(true, Ordering::SeqCst);
        if self.to_worker.send(text).is_err() {
            self.busy.store(false, Ordering::SeqCst);
            self.queued.push(AgentEvent::Error {
                message: "The assistant isn't running any more.".into(),
                remediation: Some("Start a new chat.".into()),
                log: None,
            });
        }
    }
}

impl Conversation for ApiConversation {
    fn send(&mut self, text: &str) {
        self.submit(Some(text.to_string()));
    }

    fn retry(&mut self, _text: &str) {
        self.submit(None);
    }

    fn last_failure(&self) -> Option<TurnFailure> {
        *self.failure.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn poll(&mut self) -> Vec<AgentEvent> {
        let mut v = std::mem::take(&mut self.queued);
        v.extend(self.events.try_iter());
        v
    }

    fn answer_consent(&mut self, call_id: &str, allow: bool) {
        if let Some(tx) = self.waiters.lock().unwrap_or_else(PoisonError::into_inner).remove(call_id) {
            let _ = tx.send(if allow { Ok(()) } else { Err(None) });
        } else if let Some(tx) = self.prompt_waiters.lock().unwrap_or_else(PoisonError::into_inner).remove(call_id) {
            let _ = tx.send(PromptResponse { approved: allow, selected: None, text: None });
        }
    }

    fn refuse_consent(&mut self, call_id: &str, why: &str) {
        if let Some(tx) = self.waiters.lock().unwrap_or_else(PoisonError::into_inner).remove(call_id) {
            let _ = tx.send(Err(Some(why.to_string())));
        } else if let Some(tx) = self.prompt_waiters.lock().unwrap_or_else(PoisonError::into_inner).remove(call_id) {
            let _ = tx.send(PromptResponse::deny(why));
        }
    }

    fn answer_prompt(&mut self, request_id: &str, response: PromptResponse) {
        if let Some(tx) = self.prompt_waiters.lock().unwrap_or_else(PoisonError::into_inner).remove(request_id) {
            let _ = tx.send(response);
        } else if let Some(tx) = self.waiters.lock().unwrap_or_else(PoisonError::into_inner).remove(request_id) {
            let _ = tx.send(if response.approved { Ok(()) } else { Err(response.text) });
        }
    }

    fn steer(&mut self, guidance: &str) {
        let trimmed = guidance.trim();
        if !trimmed.is_empty() {
            self.steering.lock().unwrap_or_else(PoisonError::into_inner).push_back(trimmed.to_string());
        }
    }
    fn cancel_subagent(&self, subagent_id: &str) -> bool {
        self.subagents.cancel_one(subagent_id)
    }
    fn stop(&mut self) {
        self.stop.stop();
        self.cancel.lock().unwrap_or_else(PoisonError::into_inner).cancel();
        self.subagents.cancel_all();
    }

    fn is_busy(&self) -> bool {
        self.busy.load(Ordering::SeqCst)
    }
}

impl Drop for ApiConversation {
    fn drop(&mut self) {
        self.stop.stop();
        self.cancel.lock().unwrap_or_else(PoisonError::into_inner).cancel();
        self.subagents.cancel_all();
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::model::TurnResult;
    use std::collections::VecDeque;

    /// Paths of boolean sub-schemas in `v`.
    fn boolean_subschemas(v: &Value, path: &str, out: &mut Vec<String>) {
        let Value::Object(o) = v else { return };
        for (k, sub) in o {
            let subs: Vec<(String, &Value)> = match (k.as_str(), sub) {
                ("properties" | "$defs" | "definitions", Value::Object(m)) => m.iter().map(|(n, s)| (format!("{path}/{k}/{n}"), s)).collect(),
                ("anyOf" | "oneOf" | "allOf" | "prefixItems", Value::Array(a)) => a.iter().enumerate().map(|(i, s)| (format!("{path}/{k}/{i}"), s)).collect(),
                ("items" | "not", s) => vec![(format!("{path}/{k}"), s)],
                _ => Vec::new(),
            };
            for (p, s) in subs {
                if s.is_boolean() {
                    out.push(p);
                } else {
                    boolean_subschemas(s, &p, out);
                }
            }
        }
    }

    /// Every place a schema can sit holds an object, as LM Studio requires (#17).
    #[test]
    fn tool_schemas_have_only_object_subschemas() {
        let reg = Registry::with_all_tools();
        let all: BTreeSet<Toolset> = reg.toolsets().into_iter().collect();
        let raw = reg.get("app_call_path_find").map(|s| reg.input_schema(s)).unwrap_or_default();
        assert!(raw.to_string().contains("\"items\":true"), "the case from #17 is still covered");
        let mut bad = Vec::new();
        for t in registry_tools(&reg, &all) {
            boolean_subschemas(&t.schema, &t.name, &mut bad);
        }
        assert!(bad.is_empty(), "boolean sub-schemas left: {bad:?}");
    }

    #[test]
    fn boolean_subschemas_become_objects() {
        let s = clean_schema(json!({
            "type": "object", "additionalProperties": false,
            "properties": {"functions": {"type": "array", "items": true}, "never": false, "pick": {"anyOf": [true, {"items": false}]}}
        }));
        assert_eq!(s["properties"]["functions"]["items"], json!({}));
        assert_eq!(s["properties"]["never"], json!({"not": {}}));
        assert_eq!(s["properties"]["pick"]["anyOf"], json!([{}, {"items": {"not": {}}}]));
        assert_eq!(s["additionalProperties"], json!(false), "left as APIs expect");
        // Deeper than the limit: the rest is left as it is.
        let mut deep = json!(true);
        for _ in 0..(MAX_SCHEMA_DEPTH + 10) {
            deep = json!({"items": deep});
        }
        let mut bad = Vec::new();
        boolean_subschemas(&clean_schema(deep), "", &mut bad);
        assert_eq!(bad.len(), 1);
    }

    /// #417: a builder on a local model gets the Build tools and the question tool, not the whole
    /// Core set; other toolsets stay.
    #[test]
    fn a_local_builder_is_not_offered_the_study_tools() {
        let host = FakeHost { calls: Mutex::default(), journal: Mutex::default() };
        let all = host.tools(&BTreeSet::from([Toolset::Core, Toolset::Runtime]));
        let names = |v: &[ToolDef]| v.iter().map(|t| t.name.clone()).collect::<Vec<_>>();
        assert_eq!(names(&all), ["look", "danger"]);
        // `look` is a Core tool that isn't kept; `danger` belongs to another toolset.
        assert_eq!(names(&lean_for_local(all, &host)), ["danger"]);
        let ask = vec![ToolDef { name: "core_person_ask".into(), description: "d".into(), schema: json!({"type":"object"}) }];
        struct CoreHost;
        impl ToolHost for CoreHost {
            fn tools(&self, _: &BTreeSet<Toolset>) -> Vec<ToolDef> {
                Vec::new()
            }
            fn toolset_of(&self, _: &str) -> Option<Toolset> {
                Some(Toolset::Core)
            }
            fn call(&self, _: &str, _: Value, _: bool, _: CancelToken) -> Result<ToolOutput, ToolError> {
                Err(ToolError::internal("unused"))
            }
            fn journal(&self, _: &str, _: Value) {}
            fn investigation(&self) -> String {
                "{}".into()
            }
            fn clean_room(&self) -> bool {
                true
            }
            fn title(&self, id: &str) -> String {
                id.into()
            }
        }
        assert_eq!(names(&lean_for_local(ask, &CoreHost)), ["core_person_ask"], "the question tool stays");
    }

    /// #417, with the real tools: the tool descriptions a local builder is sent in Clean room fell
    /// from 33-41 tools (23,000-30,000 characters) to 13 (about 10,000).
    #[test]
    fn the_real_local_builder_tool_list_is_small_and_can_write_files() {
        let engine = craft_anything_engine::Engine::shared(craft_anything_engine::testing::session(), crate::tools());
        let host = EngineHost(engine);
        let enabled = BTreeSet::from([Toolset::Core, Toolset::Build]);
        let all = host.tools(&enabled);
        let lean = lean_for_local(all.clone(), &host);
        let names: Vec<&str> = lean.iter().map(|t| t.name.as_str()).collect();
        let size = |v: &[ToolDef]| v.iter().map(|t| t.description.len() + t.schema.to_string().len()).sum::<usize>();
        for needed in ["build_file_write", "build_file_edit", "build_file_read", "build_files_list", "build_command_run", "core_person_ask", "rebuild_check"] {
            assert!(names.contains(&needed), "{needed} in {names:?}");
        }
        assert!(!names.contains(&"core_journal_read") && !names.contains(&"core_session_show"), "{names:?}");
        assert!(lean.len() <= 20 && size(&lean) * 2 < size(&all), "{} tools, {} of {} characters", lean.len(), size(&lean), size(&all));
    }

    /// A scripted model: returns canned turns and records requests.
    pub struct Scripted {
        pub turns: VecDeque<Result<TurnResult, ToolError>>,
        pub seen: Arc<Mutex<Vec<Vec<Msg>>>>,
    }

    impl ChatModel for Scripted {
        fn turn(&mut self, req: &TurnRequest<'_>, on_delta: &mut dyn FnMut(Delta), _stop: &Stop) -> Result<TurnResult, ToolError> {
            self.seen.lock().unwrap().push(req.messages.to_vec());
            let r = self.turns.pop_front().unwrap_or_else(|| Err(ToolError::internal("script ended")));
            if let Ok(t) = &r {
                let text = t.message.text();
                if !text.is_empty() {
                    on_delta(Delta::Text(text));
                }
            }
            r
        }
        fn model(&self) -> String {
            "scripted".into()
        }
    }

    pub fn turn(blocks: Vec<Block>, stop: StopReason) -> Result<TurnResult, ToolError> {
        Ok(TurnResult {
            message: Msg { role: Speaker::Assistant, blocks },
            stop,
            usage: Usage { input_tokens: 10, output_tokens: 5, ..Default::default() },
            model: "claude-opus-5-5".into(),
            follow_up: None,
        })
    }

    /// A host whose `danger` tool needs consent.
    struct FakeHost {
        calls: Mutex<Vec<(String, bool)>>,
        journal: Mutex<Vec<(String, Value)>>,
    }

    impl ToolHost for FakeHost {
        fn tools(&self, enabled: &BTreeSet<Toolset>) -> Vec<ToolDef> {
            let mut v = Vec::new();
            if enabled.contains(&Toolset::Core) {
                v.push(ToolDef { name: "look".into(), description: "d".into(), schema: json!({"type":"object"}) });
            }
            if enabled.contains(&Toolset::Runtime) {
                v.push(ToolDef { name: "danger".into(), description: "d".into(), schema: json!({"type":"object"}) });
            }
            v
        }
        fn toolset_of(&self, id: &str) -> Option<Toolset> {
            match id {
                "look" => Some(Toolset::Core),
                "build_command_run" => Some(Toolset::Core),
                "danger" => Some(Toolset::Runtime),
                _ => None,
            }
        }
        fn call(&self, id: &str, input: Value, consent: bool, _c: CancelToken) -> Result<ToolOutput, ToolError> {
            self.calls.lock().unwrap().push((id.to_string(), consent));
            if id == "danger" && !consent {
                return Err(ToolError::new(ErrorCode::ConsentRequired, "needs your OK"));
            }
            if id == "build_command_run" {
                return Ok(ToolOutput::Value(
                    json!({"command": "cargo build", "exit_code": 0, "succeeded": input.get("ok").and_then(Value::as_bool) == Some(true)}),
                ));
            }
            if id == "look" && input.get("large").and_then(Value::as_bool) == Some(true) {
                return Ok(ToolOutput::Value(json!({"content": "n".repeat(8000)})));
            }
            if id == "look" && input.get("leak").and_then(Value::as_bool) == Some(true) {
                return Ok(ToolOutput::Value(json!({"a": "y".repeat(300), "note": "password: hunter2"})));
            }
            Ok(ToolOutput::Value(json!({"ran": id})))
        }
        fn journal(&self, kind: &str, entry: Value) {
            self.journal.lock().unwrap().push((kind.to_string(), entry));
        }
        fn investigation(&self) -> String {
            "{}".into()
        }
        fn clean_room(&self) -> bool {
            true
        }
        fn title(&self, id: &str) -> String {
            id.into()
        }
    }

    fn drain_until_done(c: &mut ApiConversation, mut on: impl FnMut(&AgentEvent, &mut ApiConversation)) -> Vec<AgentEvent> {
        let mut all = Vec::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            for e in c.poll() {
                on(&e, c);
                let done = matches!(e, AgentEvent::TurnDone { .. });
                all.push(e);
                if done {
                    return all;
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("timed out: {all:?}");
    }

    #[test]
    fn consent_toolsets_and_one_result_message() {
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let seen = Arc::new(Mutex::new(Vec::new()));
        let script = Scripted {
            turns: VecDeque::from([
                turn(vec![Block::ToolUse { id: "a".into(), name: "danger".into(), input: json!({}) }], StopReason::ToolUse),
                turn(
                    vec![
                        Block::ToolUse { id: "b".into(), name: "enable_toolset".into(), input: json!({"toolset": "runtime"}) },
                        Block::ToolUse { id: "c".into(), name: "look".into(), input: json!({}) },
                        Block::ToolUse { id: "d".into(), name: "look".into(), input: json!({"__invalid_json_input": "{"}) },
                    ],
                    StopReason::ToolUse,
                ),
                turn(vec![Block::ToolUse { id: "e".into(), name: "danger".into(), input: json!({}) }], StopReason::ToolUse),
                turn(vec![Block::ToolUse { id: "f".into(), name: "danger".into(), input: json!({}) }], StopReason::ToolUse),
                turn(vec![Block::ToolUse { id: "g".into(), name: "danger".into(), input: json!({}) }], StopReason::ToolUse),
                turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn),
            ]),
            seen: seen.clone(),
        };
        let slot =
            ModelSlot { name: "Fake".into(), model: Box::new(script), local: false, effort: None, max_turns: 10, context_tokens: 0, tools: Default::default() };
        let mut c = ApiConversation::start(host.clone(), vec![slot], LoopConfig { beginner: true, ..LoopConfig::default() }).unwrap();
        c.send("How does it work?");
        assert!(c.is_busy());
        let mut asked = 0;
        let events = drain_until_done(&mut c, |e, c| {
            if let AgentEvent::ConsentNeeded { call_id, .. } = e {
                asked += 1;
                if call_id == "g" {
                    c.refuse_consent(call_id, "Nobody was asked: this run doesn't ask");
                } else {
                    c.answer_consent(call_id, call_id == "e");
                }
            }
        });
        assert_eq!(asked, 3);
        let seen = seen.lock().unwrap();
        // turn 1: danger not enabled → error, no consent asked
        let r1 = seen[1].last().unwrap();
        assert!(matches!(&r1.blocks[0], Block::ToolResult { is_error: true, content, .. } if content.contains("enable_toolset")));
        // turn 2: three results in ONE user message
        let r2 = seen[2].last().unwrap();
        assert_eq!(r2.role, Speaker::User);
        assert_eq!(r2.blocks.len(), 3);
        assert!(matches!(&r2.blocks[2], Block::ToolResult { is_error: true, content, .. } if content.contains("INVALID_JSON")));
        // turn 3 allowed, turn 4 declined
        assert!(matches!(&seen[3].last().unwrap().blocks[0], Block::ToolResult { is_error: false, .. }));
        assert!(matches!(&seen[4].last().unwrap().blocks[0], Block::ToolResult { is_error: true, content, .. } if content.contains("said no")));
        // turn 5 refused without asking (#1938): the model gets the reason, not "said no"
        assert!(
            matches!(&seen[5].last().unwrap().blocks[0], Block::ToolResult { is_error: true, content, .. } if content.contains("Nobody was asked") && !content.contains("said no"))
        );
        let calls = host.calls.lock().unwrap().clone();
        assert!(calls.contains(&("danger".into(), true)));
        assert!(events.iter().any(|e| matches!(e, AgentEvent::TextDelta { text } if text == "done")));
        let j = host.journal.lock().unwrap().clone();
        for kind in ["user_message", "model_turn", "consent"] {
            assert!(j.iter().any(|(k, _)| k == kind));
        }
        assert!(matches!(events.last(), Some(AgentEvent::TurnDone { input_tokens: 60, .. })));
        // cost known for the priced model id
        assert!(matches!(events.last(), Some(AgentEvent::TurnDone { cost_usd: Some(_), .. })));
    }

    /// #547: the raw stream gets each tool's result as the model was given it, in full (not the
    /// one-line summary the chat shows) and with secrets hidden, before the tool is marked done.
    #[test]
    fn a_tool_result_reaches_the_raw_stream_in_full_and_redacted() {
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let turns = VecDeque::from([
            turn(vec![Block::ToolUse { id: "t1".into(), name: "look".into(), input: json!({"leak": true}) }], StopReason::ToolUse),
            turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn),
        ]);
        let slot = ModelSlot {
            name: "Fake".into(),
            model: Box::new(Scripted { turns, seen: Arc::default() }),
            local: false,
            effort: None,
            max_turns: 10,
            context_tokens: 0,
            tools: Default::default(),
        };
        let mut c = ApiConversation::start(host, vec![slot], LoopConfig { beginner: true, ..LoopConfig::default() }).unwrap();
        c.send("look");
        let events = drain_until_done(&mut c, |_, _| {});
        let raw = events.iter().position(|e| matches!(e, AgentEvent::Raw { kind: crate::raw::RawKind::ToolResult, call_id: Some(id), .. } if id == "t1"));
        let finished = events.iter().position(|e| matches!(e, AgentEvent::ToolFinished { call_id, .. } if call_id == "t1"));
        assert!(raw.is_some() && raw < finished, "{events:?}");
        let text = raw.and_then(|i| events.get(i)).map(|e| match e {
            AgentEvent::Raw { text, .. } => text.clone(),
            _ => String::new(),
        });
        let text = text.unwrap_or_default();
        assert!(text.contains(&"y".repeat(300)), "{text}");
        assert!(!text.contains("hunter2"), "{text}");
    }

    /// #2251: a builder that uses all its steps ends its turn, so the build goes on to its checks;
    /// a chat that does the same still says it stopped without an answer.
    #[test]
    fn a_builder_out_of_steps_ends_its_turn_and_a_chat_fails() {
        for builder in [true, false] {
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let looks = (0..3).map(|i| turn(vec![Block::ToolUse { id: format!("{i}"), name: "look".into(), input: json!({}) }], StopReason::ToolUse));
            let script = Scripted { turns: looks.collect(), seen: Arc::default() };
            let slot = ModelSlot {
                name: "Fake".into(),
                model: Box::new(script),
                local: false,
                effort: None,
                max_turns: 2,
                context_tokens: 0,
                tools: Default::default(),
            };
            let mut c = ApiConversation::start(host, vec![slot], LoopConfig { lean_for_local: builder, ..Default::default() }).unwrap();
            c.send("Build it");
            let events = drain_until_done(&mut c, |_, _| {});
            assert!(matches!(events.last(), Some(AgentEvent::TurnDone { .. })), "{events:?}");
            assert_eq!(events.iter().any(|e| matches!(e, AgentEvent::Error { .. })), !builder, "{events:?}");
        }
    }

    /// #399: a model that never gets its code to compile kept going for 400 steps and 9.4M tokens.
    /// A step stops after [`MAX_FAILED_BUILDS`] failed build commands in a row, says why, and keeps
    /// what was done; a build that succeeds starts the count again.
    #[test]
    fn a_step_stops_after_many_failed_builds_in_a_row() {
        let build = |ok: bool, n: usize| {
            turn(vec![Block::ToolUse { id: format!("b{n}"), name: BUILD_COMMAND_TOOL.into(), input: json!({"ok": ok}) }], StopReason::ToolUse)
        };
        let run = |turns: Vec<Result<TurnResult, ToolError>>| {
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let script = Scripted { turns: VecDeque::from(turns), seen: Arc::default() };
            let slot = ModelSlot {
                name: "Fake".into(),
                model: Box::new(script),
                local: false,
                effort: None,
                max_turns: 400,
                context_tokens: 0,
                tools: Default::default(),
            };
            let mut c = ApiConversation::start(host, vec![slot], LoopConfig { beginner: true, ..LoopConfig::default() }).unwrap();
            c.send("build it");
            drain_until_done(&mut c, |_, _| {})
        };
        let n = MAX_FAILED_BUILDS as usize;
        // All failing: stopped at the limit with a reason, not by running out of script.
        let events = run((0..n + 5).map(|i| build(false, i)).collect());
        let stopped = events.iter().find_map(|e| match e {
            AgentEvent::Error { message, .. } => Some(message.clone()),
            _ => None,
        });
        assert!(stopped.as_deref().is_some_and(|m| m.contains(&format!("failed {n} times in a row"))), "{stopped:?}");
        assert_eq!(events.iter().filter(|e| matches!(e, AgentEvent::ToolFinished { .. })).count(), n, "no more builds after the limit");
        // A success in between starts the count again: the same number of failures, split, goes on.
        let mut turns: Vec<_> = (0..n - 1).map(|i| build(false, i)).collect();
        turns.push(build(true, 99));
        turns.extend((0..n - 1).map(|i| build(false, 100 + i)));
        turns.push(turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn));
        let events = run(turns);
        assert!(!events.iter().any(|e| matches!(e, AgentEvent::Error { .. })), "{events:?}");
        assert!(events.iter().any(|e| matches!(e, AgentEvent::TextDelta { text } if text == "done")));
    }

    /// A note the person adds while an API-backend builder works reaches it at its next step,
    /// after that step's tool results, and is claimed so the build doesn't send it again after
    /// the turn. Without a notes folder the note waits.
    #[test]
    fn a_note_reaches_an_api_builder_between_tool_calls() {
        use crate::rebuild::notes;
        let run = |dir: Option<std::path::PathBuf>| {
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let seen: Arc<Mutex<Vec<Vec<Msg>>>> = Arc::default();
            let turns = VecDeque::from([
                turn(vec![Block::ToolUse { id: "b1".into(), name: BUILD_COMMAND_TOOL.into(), input: json!({"ok": true}) }], StopReason::ToolUse),
                turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn),
            ]);
            let slot = ModelSlot {
                name: "Fake".into(),
                model: Box::new(Scripted { turns, seen: seen.clone() }),
                local: false,
                effort: None,
                max_turns: 10,
                context_tokens: 0,
                tools: Default::default(),
            };
            let mut c = ApiConversation::start(host, vec![slot], LoopConfig { notes: dir, ..LoopConfig::default() }).unwrap();
            c.send("build it");
            drain_until_done(&mut c, |_, _| {});
            let last = seen.lock().unwrap().get(1).and_then(|m| m.last().cloned()).expect("a second request");
            last.blocks
        };
        let d = tempfile::tempdir().unwrap();
        let dir = notes::notes_dir(d.path());
        notes::hand_over(&dir, 7, "make it blue", None).unwrap();
        let blocks = run(Some(dir.clone()));
        assert!(matches!(&blocks[0], Block::ToolResult { tool_use_id, .. } if tool_use_id == "b1"), "the result comes first: {blocks:?}");
        assert!(matches!(&blocks[1], Block::Text { text } if text.contains("- make it blue") && text.contains("while you were working")), "{blocks:?}");
        assert!(notes::was_read(&dir, 7), "claimed, so it goes to the feed and not into the next message");
        // Nothing waiting: the results alone.
        assert_eq!(run(Some(dir.clone())).len(), 1);
        // No folder (a chat, the extractor): a waiting note stays for after the turn.
        notes::hand_over(&dir, 8, "add a footer", None).unwrap();
        assert_eq!(run(None).len(), 1);
        assert!(!notes::was_read(&dir, 8));
    }

    #[test]
    fn the_build_tool_the_limit_counts_exists() {
        let e = craft_anything_engine::Engine::new(craft_anything_engine::testing::session());
        assert!(e.registry().get(BUILD_COMMAND_TOOL).is_some_and(|s| !s.effects.is_empty()));
    }

    /// A long conversation is summarised, saved after every message, and resumed in its mode.
    #[test]
    fn a_long_conversation_is_summarised_kept_and_resumed() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("transcript.json");
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let seen = Arc::new(Mutex::new(Vec::new()));
        let look = |id: &str| turn(vec![Block::ToolUse { id: id.into(), name: "look".into(), input: json!({}) }], StopReason::ToolUse);
        let mut summary = turn(vec![Block::Text { text: "Made index.html; the menu is left.".into() }], StopReason::EndTurn).unwrap();
        summary.usage = Usage { input_tokens: 30, output_tokens: 4, cache_read_tokens: 7, cache_write_tokens: 3 };
        let script = Scripted {
            turns: VecDeque::from([look("a"), look("b"), Ok(summary), turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn)]),
            seen: seen.clone(),
        };
        let slot =
            ModelSlot { name: "Fake".into(), model: Box::new(script), local: false, effort: None, max_turns: 10, context_tokens: 0, tools: Default::default() };
        // Ordinary turns report 10 input tokens, over this budget, so room is made before the third.
        let cfg = || LoopConfig {
            transcript: Some(path.clone()),
            context_tokens: 5,
            prices: BTreeMap::from([(
                "claude-opus-5-5".into(),
                crate::config::Price { input_per_mtok: 1.0, output_per_mtok: 2.0, cache_read_per_mtok: Some(0.25), cache_write_per_mtok: Some(0.5) },
            )]),
            ..LoopConfig::default()
        };
        let mut c = ApiConversation::start(host.clone(), vec![slot], cfg()).unwrap();
        assert!(!c.resumed());
        c.send("Build it");
        let events = drain_until_done(&mut c, |_, _| {});
        assert!(events.iter().any(|e| matches!(e, AgentEvent::TextDelta { text } if text == "done")));
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 4, "two steps, the summary, the last step");
            assert!(seen[2].last().unwrap().text().contains("summary of the work so far"), "the summary request");
            assert!(seen[3][0].text().contains("Made index.html"), "the summary replaced the oldest part");
            assert!(seen[3].len() < seen[1].len() + 2);
        }
        assert!(
            // Cached tokens count as input (R5.4: Ollama 0.40 reports them, and usage.json left them out).
            matches!(events.last(), Some(AgentEvent::TurnDone { input_tokens: 70, output_tokens: 19, cost_usd: Some(cost), .. }) if (cost - 0.00010125).abs() < 1e-12),
            "{events:?}"
        );
        {
            let journal = host.journal.lock().unwrap();
            assert!(journal.iter().any(|(kind, _)| kind == "context"));
            let turns: Vec<_> = journal.iter().filter(|(kind, _)| kind == "model_turn").map(|(_, entry)| entry).collect();
            assert_eq!(turns.len(), 4, "all model calls, including the summary, are journaled");
            let summary = turns.iter().find(|entry| entry["purpose"] == "context_summary").unwrap();
            assert_eq!(summary["input_tokens"], 30);
            assert_eq!(summary["output_tokens"], 4);
            assert_eq!(summary["cache_read_tokens"], 7);
            assert_eq!(summary["cache_write_tokens"], 3);
            assert_eq!(summary["effort"], "low");
            assert!((turns.iter().map(|entry| entry["cost_usd"].as_f64().unwrap()).sum::<f64>() - 0.00010125).abs() < 1e-12);
        }
        // A new conversation with the same file continues it.
        let seen2 = Arc::new(Mutex::new(Vec::new()));
        let script = Scripted { turns: VecDeque::from([turn(vec![Block::Text { text: "blue now".into() }], StopReason::EndTurn)]), seen: seen2.clone() };
        let slot =
            ModelSlot { name: "Fake".into(), model: Box::new(script), local: false, effort: None, max_turns: 10, context_tokens: 0, tools: Default::default() };
        let mut c = ApiConversation::start(host, vec![slot], LoopConfig { transcript: Some(path.clone()), deep: true, ..LoopConfig::default() }).unwrap();
        assert!(c.resumed());
        c.send("Make it blue");
        drain_until_done(&mut c, |_, _| {});
        let seen2 = seen2.lock().unwrap();
        assert!(seen2[0][0].text().contains("Made index.html") && seen2[0].last().unwrap().text().contains("Make it blue"));
        assert!(crate::context::load(&path, true).unwrap().last().unwrap().text().contains("blue now"), "kept after every message");
    }

    #[test]
    fn summary_accounting_keeps_unknown_prices_and_failed_calls_distinct() {
        for (local, failed) in [(false, false), (true, false), (false, true)] {
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let seen = Arc::new(Mutex::new(Vec::new()));
            let look = |id: &str| turn(vec![Block::ToolUse { id: id.into(), name: "look".into(), input: json!({}) }], StopReason::ToolUse);
            let summary = if failed {
                Err(ToolError::internal("summary unavailable"))
            } else {
                let mut result = turn(vec![Block::Text { text: String::new() }], StopReason::EndTurn).unwrap();
                result.model = "unpriced-fixture-model".into();
                Ok(result)
            };
            let script = Scripted {
                turns: VecDeque::from([look("a"), look("b"), summary, turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn)]),
                seen: seen.clone(),
            };
            let slot =
                ModelSlot { name: "Fake".into(), model: Box::new(script), local, effort: None, max_turns: 10, context_tokens: 0, tools: Default::default() };
            let mut c = ApiConversation::start(host.clone(), vec![slot], LoopConfig { context_tokens: 5, ..LoopConfig::default() }).unwrap();
            c.send("Build it");
            let events = drain_until_done(&mut c, |_, _| {});
            assert_eq!(seen.lock().unwrap().len(), 4, "the summary was attempted");
            let Some(AgentEvent::TurnDone { input_tokens, output_tokens, cost_usd, .. }) = events.last() else { panic!("{events:?}") };
            assert_eq!((*input_tokens, *output_tokens), if failed { (30, 15) } else { (40, 20) });
            if local {
                assert_eq!(*cost_usd, Some(0.0));
            } else if failed {
                assert!(cost_usd.is_some(), "a failed call supplies no usage or unknown price");
            } else {
                assert_eq!(*cost_usd, None, "the successful summary's unknown price makes the total unknown");
            }
            let journal = host.journal.lock().unwrap();
            assert_eq!(journal.iter().filter(|(kind, _)| kind == "model_turn").count(), if failed { 3 } else { 4 });
        }
    }

    /// A huge backend budget can trim a kept conversation without overflow.
    #[test]
    fn a_large_backend_budget_can_trim_without_overflow() {
        let budget = i64::MAX as u64;
        let dir = tempfile::tempdir().unwrap();
        let transcript = dir.path().join("transcript.json");
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut history = vec![
            Msg::user_text("Build it"),
            Msg { role: Speaker::Assistant, blocks: vec![Block::ToolUse { id: "old".into(), name: "look".into(), input: json!({}) }] },
            Msg { role: Speaker::User, blocks: vec![Block::ToolResult { tool_use_id: "old".into(), content: "x".repeat(1000), is_error: false }] },
        ];
        for _ in 0..context::KEEP_RECENT / 2 {
            history.push(Msg { role: Speaker::Assistant, blocks: vec![Block::Text { text: "checked".into() }] });
            history.push(Msg::user_text("continue"));
        }
        context::save(&transcript, &history, true).unwrap();
        let mut first = turn(vec![Block::ToolUse { id: "new".into(), name: "look".into(), input: json!({}) }], StopReason::ToolUse).unwrap();
        first.usage.input_tokens = budget + 1;
        let script = Scripted { turns: VecDeque::from([Ok(first), turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn)]), seen: seen.clone() };
        let slot = ModelSlot {
            name: "Large".into(),
            model: Box::new(script),
            local: false,
            effort: None,
            max_turns: 5,
            context_tokens: budget,
            tools: Default::default(),
        };
        let mut conversation =
            ApiConversation::start(host.clone(), vec![slot], LoopConfig { transcript: Some(transcript), deep: true, ..Default::default() }).unwrap();
        assert!(conversation.resumed());
        conversation.send("continue");
        let events = drain_until_done(&mut conversation, |event, _| {
            assert!(!matches!(event, AgentEvent::Error { .. }), "{event:?}");
        });
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "trimming made enough room without a summary call");
        assert!(matches!(&seen[1][2].blocks[0], Block::ToolResult { tool_use_id, content, .. } if tool_use_id == "old" && content.len() < 1000));
        assert!(events.iter().any(|event| matches!(event, AgentEvent::TextDelta { text } if text == "done")), "{events:?}");
        let journal = host.journal.lock().unwrap();
        assert!(journal.iter().any(|(kind, entry)| kind == "context" && entry["budget"] == budget && entry["blocks"] == 1));
    }

    /// #731: a local server that reports no usage left the system prompt and tool schemas out of the
    /// count, so a conversation past its budget was never trimmed. They are counted from their text
    /// now; with nothing large in them, nothing is trimmed.
    #[test]
    fn an_unreported_turn_counts_the_system_prompt_and_tools() {
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let script = Scripted { turns: VecDeque::new(), seen: Arc::new(Mutex::new(Vec::new())) };
        let (events, _) = std::sync::mpsc::channel();
        let mut agent = AgentLoop {
            host: host.clone(),
            chain: vec![ModelSlot {
                name: "Local".into(),
                model: Box::new(script),
                local: true,
                effort: None,
                max_turns: 5,
                context_tokens: 1000,
                tools: Default::default(),
            }],
            current: 0,
            history: vec![Msg::user_text("Build it")],
            system: None,
            system_lean: false,
            selected_skills: Vec::new(),
            selected_skill_ids: Vec::new(),
            skill_catalog: Vec::new(),
            last_user_intent: String::new(),
            enabled: BTreeSet::from([Toolset::Core]),
            cfg: LoopConfig::default(),
            events,
            waiters: Arc::default(),
            prompt_waiters: Arc::default(),
            steering: Arc::default(),
            stop: Stop::default(),
            cancel: Arc::new(Mutex::new(CancelToken::default())),
            meter: Meter::default(),
            last_input: 0,
            last_history_estimate: 0,
            failure: Arc::default(),
            failed_builds: 0,
            spills: context::SpillStore::new(std::env::temp_dir().join("craft-anything-test-spills")),
            spills_created: 0,
            touched_workflows: BTreeSet::new(),
            turn_had_side_effects: false,
            auto_advancing: false,
            prompt_seq: AtomicU64::new(0),
            server_windows: BTreeMap::new(),
            read_windows: BTreeMap::new(),
            subagents: Arc::new(SubagentManager::default()),
            subagent_ctx: None,
        };
        let tools = [ToolDef { name: "look".into(), description: "x".repeat(4000), schema: json!({"type": "object"}) }];

        // A window the server reported (#962) replaces the local guess but not a smaller set budget.
        agent.server_windows.insert(0, 65_536);
        assert_eq!(agent.context_budget(), 1000, "a budget that was set stays the most");
        agent.chain[0].context_tokens = 0;
        assert_eq!(agent.context_budget(), 49_152, "three quarters of the reported window");
        agent.server_windows.clear();
        assert_eq!(agent.context_budget(), context::LOCAL_CONTEXT_TOKENS);
        agent.chain[0].context_tokens = 1000;

        assert!(agent.fit_context("A short system prompt.", &[]).is_none());
        assert!(host.journal.lock().unwrap().is_empty(), "a small prompt is not judged");

        agent.fit_context(&"s".repeat(4000), &tools);
        let journal = host.journal.lock().unwrap();
        let (kind, entry) = journal.first().expect("the oversized prompt is judged");
        assert_eq!(kind, "context");
        assert_eq!(entry["budget"], 1000);
        assert!(entry["tokens_before"].as_u64().is_some_and(|n| n > 2000), "{entry}");
    }

    /// The last turn's measured input counts the prompt and tools it was sent with. When Auto
    /// switches lists (here, once the server names a small window), that count is forgotten, so
    /// history isn't trimmed for the full list's overhead after the lean one replaced it.
    #[test]
    fn switching_tool_lists_forgets_the_last_measured_input() {
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let script = Scripted { turns: VecDeque::new(), seen: Arc::new(Mutex::new(Vec::new())) };
        let (events, _) = std::sync::mpsc::channel();
        let mut agent = AgentLoop {
            host,
            chain: vec![ModelSlot {
                name: "Local".into(),
                model: Box::new(script),
                local: true,
                effort: None,
                max_turns: 5,
                context_tokens: 100_000,
                tools: ToolList::Auto,
            }],
            current: 0,
            history: vec![Msg::user_text("Build it")],
            system: None,
            system_lean: false,
            selected_skills: Vec::new(),
            selected_skill_ids: Vec::new(),
            skill_catalog: Vec::new(),
            last_user_intent: String::new(),
            enabled: BTreeSet::from([Toolset::Core]),
            cfg: LoopConfig { lean_for_local: true, ..Default::default() },
            events,
            waiters: Arc::default(),
            prompt_waiters: Arc::default(),
            steering: Arc::default(),
            stop: Stop::default(),
            cancel: Arc::new(Mutex::new(CancelToken::default())),
            meter: Meter::default(),
            last_input: 0,
            last_history_estimate: 0,
            failure: Arc::default(),
            failed_builds: 0,
            spills: context::SpillStore::new(std::env::temp_dir().join("craft-anything-test-spills")),
            spills_created: 0,
            touched_workflows: BTreeSet::new(),
            turn_had_side_effects: false,
            auto_advancing: false,
            prompt_seq: AtomicU64::new(0),
            server_windows: BTreeMap::new(),
            read_windows: BTreeMap::new(),
            subagents: Arc::new(SubagentManager::default()),
            subagent_ctx: None,
        };
        agent.fit_system();
        assert!(!agent.system_lean, "a 100k budget gets every tool");
        (agent.last_input, agent.last_history_estimate) = (60_000, 1000);

        agent.fit_system();
        assert_eq!((agent.last_input, agent.last_history_estimate), (60_000, 1000), "same list: the measurement holds");

        agent.server_windows.insert(0, 32_768);
        agent.fit_system();
        assert!(agent.system_lean, "a 24k budget gets the lean list");
        assert_eq!((agent.last_input, agent.last_history_estimate), (0, 0), "the full list's count is forgotten");
    }

    #[test]
    fn a_window_read_from_the_server_sizes_the_budget() {
        let cloud = context::CLOUD_CONTEXT_TOKENS;
        for (configured, refused, read, local, budget) in [
            (0, None, None, true, context::LOCAL_CONTEXT_TOKENS),
            (0, None, Some(524_288), true, 393_216),
            (0, None, Some(8192), true, 6144),
            (1000, None, Some(524_288), true, 1000),
            (0, Some(65_536), Some(524_288), true, 49_152),
            (0, None, Some(1_000_000), false, cloud),
            (0, None, Some(32_768), false, 24_576),
            (0, None, None, false, cloud),
            // A budget set on a paid service isn't cut to the default, only to the window.
            (390_000, None, Some(1_000_000), false, 390_000),
            (390_000, None, Some(200_000), false, 150_000),
            (390_000, Some(1_000_000), None, false, 390_000),
            (0, Some(1_000_000), None, false, 750_000),
        ] {
            assert_eq!(context_budget_from(configured, refused, read, local), budget, "{configured} {refused:?} {read:?} local {local}");
        }
    }

    /// Says nothing the first time it's asked (the model isn't loaded yet), then `window`.
    struct Windowed {
        inner: Scripted,
        asks: Arc<std::sync::atomic::AtomicUsize>,
        window: Option<u64>,
    }

    impl ChatModel for Windowed {
        fn turn(&mut self, req: &TurnRequest<'_>, on_delta: &mut dyn FnMut(Delta), stop: &Stop) -> Result<TurnResult, ToolError> {
            self.inner.turn(req, on_delta, stop)
        }
        fn model(&self) -> String {
            "windowed".into()
        }
        fn context_window(&self) -> Option<crate::window::Window> {
            let n = self.asks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.window.filter(|_| n > 0).map(|tokens| crate::window::Window { tokens, source: "test" })
        }
    }

    /// A failing backend says where its log is, and the log holds the HTTP status without the
    /// server's words.
    #[test]
    fn a_failing_backend_writes_a_log_and_says_where_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let failure = Err(crate::http::status_error("Local", 503, "the server is busy"));
        let slot = ModelSlot {
            name: "Local".into(),
            model: Box::new(Scripted { turns: VecDeque::from([failure]), seen: Arc::default() }),
            local: true,
            effort: None,
            max_turns: 3,
            context_tokens: 0,
            tools: Default::default(),
        };
        let mut conversation = ApiConversation::start(host, vec![slot], LoopConfig { logs: Some(logs.clone()), ..Default::default() }).unwrap();
        conversation.send("Build it");
        let events = drain_until_done(&mut conversation, |_, _| {});
        let log = events
            .iter()
            .find_map(|e| match e {
                AgentEvent::Error { log, .. } => log.clone(),
                _ => None,
            })
            .expect("the error names its log");
        assert!(log.starts_with(&logs), "{log:?}");
        let text = std::fs::read_to_string(&log).unwrap();
        assert!(text.contains("Local: a model turn stopped") && text.contains("HTTP status: 503"), "{text}");
        assert!(!text.contains("busy"), "{text}");
    }

    /// The agent CLIs write a log of a failed run; a model turn that stopped on an API backend
    /// does the same, with the error's code and the fix, and without the server's words.
    #[test]
    fn a_stopped_model_turn_writes_a_failure_log() {
        let dir = tempfile::tempdir().unwrap();
        let e = ToolError::new(ErrorCode::ProgramFailed, "the server said 503").with_remediation("Try again later.");
        let path = write_failure_log(dir.path(), "Local", &e).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        for part in ["Local: a model turn stopped", "ProgramFailed", "Try again later.", "ai test"] {
            assert!(text.contains(part), "{part}: {text}");
        }
        assert!(!text.contains("the server said"), "{text}");
        // Nothing set: no log, and the error still reaches the person.
        assert!(LoopConfig::default().logs.is_none());
    }

    #[test]
    fn a_server_is_asked_for_its_window_until_it_names_one() {
        for (window, asks) in [(Some(65_536), 2), (None, WINDOW_ASKS as usize)] {
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let look = |id: &str| turn(vec![Block::ToolUse { id: id.into(), name: "look".into(), input: json!({}) }], StopReason::ToolUse);
            let turns = VecDeque::from([look("a"), look("b"), look("c"), turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn)]);
            let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let model = Windowed { inner: Scripted { turns, seen: Arc::default() }, asks: counter.clone(), window };
            let slot = ModelSlot {
                name: "Local".into(),
                model: Box::new(model),
                local: true,
                effort: None,
                max_turns: 10,
                context_tokens: 0,
                tools: Default::default(),
            };
            let mut conversation = ApiConversation::start(host.clone(), vec![slot], LoopConfig::default()).unwrap();
            conversation.send("Build it");
            drain_until_done(&mut conversation, |_, _| {});
            assert_eq!(counter.load(std::sync::atomic::Ordering::SeqCst), asks, "four turns, {window:?}");
            let journal = host.journal.lock().unwrap();
            let named = journal.iter().find(|(kind, entry)| kind == "context" && entry["action"] == "window");
            assert_eq!(named.map(|(_, entry)| entry["window"].as_u64()), window.map(Some), "{journal:?}");
        }
    }

    #[test]
    fn auto_offers_every_tool_from_a_64k_window_on_a_local_model() {
        let room = |window: u64| context_budget_from(0, None, Some(window), true);
        assert_eq!(room(65_536), FULL_TOOLS_BUDGET, "64k less a quarter");
        assert!(offers_lean(ToolList::Auto, true, FULL_TOOLS_BUDGET - 1) && !offers_lean(ToolList::Auto, true, FULL_TOOLS_BUDGET));
        assert!(offers_lean(ToolList::Auto, true, room(32_768)) && !offers_lean(ToolList::Auto, true, room(524_288)));
        assert!(offers_lean(ToolList::Auto, true, context::LOCAL_CONTEXT_TOKENS), "the usual local budget stays lean");
        assert!(!offers_lean(ToolList::Auto, false, 1), "a paid service keeps every tool");
        for (local, budget) in [(true, 1), (true, u64::MAX), (false, 1), (false, u64::MAX)] {
            assert!(offers_lean(ToolList::Lean, local, budget) && !offers_lean(ToolList::Full, local, budget));
        }
    }

    #[test]
    fn a_builders_tool_list_follows_its_setting_and_the_servers_window() {
        // (setting, local, configured budget, window named on the second ask, builder, [lean on turn 1, turn 2])
        let cases = [
            (ToolList::Auto, true, 0, Some(524_288), true, [true, false]),
            (ToolList::Auto, true, 0, Some(32_768), true, [true, true]),
            (ToolList::Auto, true, 0, None, true, [true, true]),
            (ToolList::Auto, true, 120_000, None, true, [false, false]),
            (ToolList::Auto, false, 0, None, true, [false, false]),
            (ToolList::Lean, true, 0, Some(524_288), true, [true, true]),
            (ToolList::Lean, false, 0, None, true, [true, true]),
            (ToolList::Full, true, 0, None, true, [false, false]),
            (ToolList::Lean, true, 0, None, false, [false, false]),
        ];
        for (setting, local, configured, window, builder, expected) in cases {
            let case = format!("{setting:?} local={local} configured={configured} window={window:?} builder={builder}");
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let call = turn(vec![Block::ToolUse { id: "a".into(), name: "list_toolsets".into(), input: json!({}) }], StopReason::ToolUse);
            let done = turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn);
            let seen = Arc::new(Mutex::new(Vec::new()));
            let model = Windowed { inner: Scripted { turns: VecDeque::new(), seen: Arc::default() }, asks: Arc::default(), window };
            let recorder = Recorded { windowed: model, turns: VecDeque::from([call, done]), seen: seen.clone() };
            let slot =
                ModelSlot { name: "Local".into(), model: Box::new(recorder), local, effort: None, max_turns: 5, context_tokens: configured, tools: setting };
            let cfg = LoopConfig { lean_for_local: builder, ..Default::default() };
            let mut conversation = ApiConversation::start(host.clone(), vec![slot], cfg).unwrap();
            conversation.send("Build it");
            drain_until_done(&mut conversation, |e, _| assert!(!matches!(e, AgentEvent::Error { .. }), "{case}: {e:?}"));
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 2, "{case}");
            for ((tools, memory), lean) in seen.iter().zip(expected) {
                assert_eq!(tools.contains(&"look".to_string()), !lean, "{case}: {tools:?}");
                assert_eq!(*memory, !lean, "{case}: the memory steps follow the tool list");
            }
            let journal = host.journal.lock().unwrap();
            let lists: Vec<&str> = journal.iter().filter(|(kind, _)| kind == "tools").filter_map(|(_, e)| e["list"].as_str()).collect();
            let mut want: Vec<&str> = expected.iter().map(|lean| if *lean { "lean" } else { "full" }).collect();
            want.dedup();
            assert_eq!(lists, if builder { want } else { Vec::new() }, "{case}: one entry per choice");
        }
    }

    /// A [`Windowed`] server that records what each request offered: its tools, and whether the
    /// system prompt has the memory steps.
    struct Recorded {
        windowed: Windowed,
        turns: VecDeque<Result<TurnResult, ToolError>>,
        seen: Arc<Mutex<Vec<Offer>>>,
    }

    /// What one request offered: its tools, and whether the system prompt has the memory steps.
    type Offer = (Vec<String>, bool);

    impl ChatModel for Recorded {
        fn turn(&mut self, req: &TurnRequest<'_>, _: &mut dyn FnMut(Delta), _: &Stop) -> Result<TurnResult, ToolError> {
            let tools = req.tools.iter().map(|t| t.name.clone()).filter(|n| n != "list_toolsets" && n != "enable_toolset").collect();
            self.seen.lock().unwrap().push((tools, req.system.contains("core_brief_write")));
            self.turns.pop_front().unwrap_or_else(|| Err(ToolError::internal("script ended")))
        }
        fn model(&self) -> String {
            "recorded".into()
        }
        fn context_window(&self) -> Option<crate::window::Window> {
            self.windowed.context_window()
        }
    }

    #[test]
    fn backend_context_budgets_and_conversation_overrides() {
        for (backend_budget, override_budget, local, summarises) in [
            (5, 0, false, true),
            (5, 0, true, true),
            (0, 5, false, true),
            (100, 5, false, true),
            (5, 100, false, false),
            (0, 0, false, false),
            (0, 0, true, false),
        ] {
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let seen = Arc::new(Mutex::new(Vec::new()));
            let look = |id: &str| turn(vec![Block::ToolUse { id: id.into(), name: "look".into(), input: json!({}) }], StopReason::ToolUse);
            let mut turns = VecDeque::from([look("a"), look("b")]);
            if summarises {
                turns.push_back(turn(vec![Block::Text { text: "Earlier work kept.".into() }], StopReason::EndTurn));
            }
            turns.push_back(turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn));
            let slot = ModelSlot {
                name: "Configured".into(),
                model: Box::new(Scripted { turns, seen: seen.clone() }),
                local,
                effort: None,
                max_turns: 5,
                context_tokens: backend_budget,
                tools: Default::default(),
            };
            let mut conversation = ApiConversation::start(host, vec![slot], LoopConfig { context_tokens: override_budget, ..Default::default() }).unwrap();
            conversation.send("Build it");
            let events = drain_until_done(&mut conversation, |_, _| {});
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), if summarises { 4 } else { 3 }, "backend {backend_budget}, override {override_budget}, local {local}");
            if summarises {
                assert!(seen[2].last().unwrap().text().contains("summary of the work so far"));
                assert!(seen[3][0].text().contains("Earlier work kept."));
            }
            assert!(events.iter().any(|event| matches!(event, AgentEvent::TextDelta { text } if text == "done")), "{events:?}");
            assert!(matches!(events.last(), Some(AgentEvent::TurnDone { input_tokens, .. }) if *input_tokens == if summarises { 40 } else { 30 }));
        }
    }

    /// A retry is offered the tool list of the backend it goes to, chosen with what the failure
    /// said: a Lean fallback after a Full backend, and the lean list once a refusal names a window
    /// too small for every tool (the refused request had them all).
    #[test]
    fn a_retry_offers_the_tool_list_chosen_for_it() {
        /// What a scripted backend answers, request by request.
        type Script = Vec<Result<TurnResult, ToolError>>;
        let done = || turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn);
        let refused = || {
            Err(crate::http::status_error("Server", 400, &json!({"error": {"message": "This model's maximum context length is 32768 tokens."}}).to_string()))
        };
        let unavailable = || Err(ToolError::new(ErrorCode::EngineMissing, "temporarily unavailable"));
        let recorder = |turns: Script, seen: &Arc<Mutex<Vec<Offer>>>| {
            let windowed = Windowed { inner: Scripted { turns: VecDeque::new(), seen: Arc::default() }, asks: Arc::default(), window: None };
            Box::new(Recorded { windowed, turns: VecDeque::from(turns), seen: seen.clone() })
        };
        let slot = |name: &str, model: Box<Recorded>, tools: ToolList| ModelSlot {
            name: name.into(),
            model,
            local: true,
            effort: None,
            max_turns: 5,
            context_tokens: 120_000,
            tools,
        };
        // (case, the first backend's script, whether a Lean fallback follows, lean on each request offered)
        let cases: [(&str, Script, bool, [bool; 2]); 2] = [
            ("a Full backend fails over to a Lean one", vec![unavailable()], true, [false, true]),
            ("Auto refused for a 32k window", vec![refused(), done()], false, [false, true]),
        ];
        for (case, script, fallback, expected) in cases {
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let seen = Arc::new(Mutex::new(Vec::new()));
            let first = if fallback { ToolList::Full } else { ToolList::Auto };
            let mut chain = vec![slot("A", recorder(script, &seen), first)];
            if fallback {
                chain.push(slot("B", recorder(vec![done()], &seen), ToolList::Lean));
            }
            let mut conversation = ApiConversation::start(host, chain, LoopConfig { lean_for_local: true, ..Default::default() }).unwrap();
            conversation.send("Build it");
            drain_until_done(&mut conversation, |e, _| assert!(!matches!(e, AgentEvent::Error { .. }), "{case}: {e:?}"));
            let seen = seen.lock().unwrap();
            let lean: Vec<bool> = seen
                .iter()
                .map(|(tools, memory)| {
                    assert_eq!(tools.contains(&"look".to_string()), *memory, "{case}: the memory steps follow the tool list");
                    !tools.contains(&"look".to_string())
                })
                .collect();
            assert_eq!(lean, expected, "{case}");
        }
    }

    #[test]
    fn fallback_refits_context_to_its_own_budget_and_accounts_for_the_summary() {
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let seen = Arc::new(Mutex::new(Vec::new()));
        let look = |id: &str| turn(vec![Block::ToolUse { id: id.into(), name: "look".into(), input: json!({}) }], StopReason::ToolUse);
        let first = Scripted {
            turns: VecDeque::from([look("a"), look("b"), Err(ToolError::new(ErrorCode::EngineMissing, "temporarily unavailable"))]),
            seen: Arc::default(),
        };
        let fallback = Scripted {
            turns: VecDeque::from([
                turn(vec![Block::Text { text: "Earlier work kept.".into() }], StopReason::EndTurn),
                turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn),
            ]),
            seen: seen.clone(),
        };
        let chain = vec![
            ModelSlot {
                name: "Large".into(),
                model: Box::new(first),
                local: false,
                effort: None,
                max_turns: 5,
                context_tokens: 100,
                tools: Default::default(),
            },
            ModelSlot {
                name: "Small".into(),
                model: Box::new(fallback),
                local: false,
                effort: None,
                max_turns: 5,
                context_tokens: 5,
                tools: Default::default(),
            },
        ];
        let mut conversation = ApiConversation::start(host.clone(), chain, LoopConfig::default()).unwrap();
        conversation.send("Build it");
        let events = drain_until_done(&mut conversation, |_, _| {});
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "the fallback summarises before answering");
        assert!(seen[0].last().unwrap().text().contains("summary of the work so far"));
        assert!(seen[1][0].text().contains("Earlier work kept."));
        assert!(events.iter().any(|event| matches!(event, AgentEvent::TextDelta { text } if text == "done")), "{events:?}");
        assert!(matches!(events.last(), Some(AgentEvent::TurnDone { input_tokens: 40, output_tokens: 20, backend, .. }) if backend == "Small"));
        let journal = host.journal.lock().unwrap();
        assert!(journal.iter().any(|(kind, entry)| kind == "context" && entry["budget"] == 5));
        assert!(journal.iter().any(|(kind, entry)| kind == "model_turn" && entry["purpose"] == "context_summary" && entry["backend"] == "Small"));
    }

    /// A fallback fits its own budget, counting new tool results since the last request.
    #[test]
    fn fallback_budget_counts_new_results_since_the_last_request() {
        let last_input = 10_000;
        let budget = 11_000;
        let dir = tempfile::tempdir().unwrap();
        let transcript = dir.path().join("transcript.json");
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let mut history = vec![
            Msg::user_text("Build it"),
            Msg { role: Speaker::Assistant, blocks: vec![Block::ToolUse { id: "old".into(), name: "look".into(), input: json!({}) }] },
            Msg { role: Speaker::User, blocks: vec![Block::ToolResult { tool_use_id: "old".into(), content: "x".repeat(8000), is_error: false }] },
        ];
        for _ in 0..context::KEEP_RECENT / 2 {
            history.push(Msg { role: Speaker::Assistant, blocks: vec![Block::Text { text: "checked".into() }] });
            history.push(Msg::user_text("continue"));
        }
        context::save(&transcript, &history, true).unwrap();
        let mut first = turn(vec![Block::ToolUse { id: "new".into(), name: "look".into(), input: json!({"large": true}) }], StopReason::ToolUse).unwrap();
        first.usage.input_tokens = last_input;
        let primary_seen = Arc::new(Mutex::new(Vec::new()));
        let primary = Scripted {
            turns: VecDeque::from([Ok(first), Err(ToolError::new(ErrorCode::EngineMissing, "temporarily unavailable"))]),
            seen: primary_seen.clone(),
        };
        let answer = |text: &str| {
            let mut result = turn(vec![Block::Text { text: text.into() }], StopReason::EndTurn).unwrap();
            result.usage.input_tokens = last_input;
            Ok(result)
        };
        let fallback_seen = Arc::new(Mutex::new(Vec::new()));
        let fallback = Scripted { turns: VecDeque::from([answer("done"), answer("next done")]), seen: fallback_seen.clone() };
        let chain = vec![
            ModelSlot {
                name: "Large".into(),
                model: Box::new(primary),
                local: false,
                effort: None,
                max_turns: 5,
                context_tokens: 30_000,
                tools: Default::default(),
            },
            ModelSlot {
                name: "Small".into(),
                model: Box::new(fallback),
                local: false,
                effort: None,
                max_turns: 5,
                context_tokens: budget,
                tools: Default::default(),
            },
        ];
        let mut conversation =
            ApiConversation::start(host.clone(), chain, LoopConfig { transcript: Some(transcript), deep: true, ..Default::default() }).unwrap();
        conversation.send("continue");
        let events = drain_until_done(&mut conversation, |event, _| assert!(!matches!(event, AgentEvent::Error { .. }), "{event:?}"));
        assert!(events.iter().any(|event| matches!(event, AgentEvent::TextDelta { text } if text == "done")));
        {
            let seen = primary_seen.lock().unwrap();
            assert_eq!(seen.len(), 2);
            let before = context::estimate_tokens(&seen[0]);
            let grown = context::estimate_tokens(&seen[1]);
            assert!(grown < last_input && last_input < budget, "max(last_input, estimate) would still miss the growth");
            assert!(grown - before > budget - last_input, "the new result crosses the remaining budget");
        }
        let result_len = |history: &[Msg], id: &str| {
            history
                .iter()
                .flat_map(|message| &message.blocks)
                .find_map(|block| match block {
                    Block::ToolResult { tool_use_id, content, .. } if tool_use_id == id => Some(content.len()),
                    _ => None,
                })
                .unwrap()
        };
        {
            let seen = fallback_seen.lock().unwrap();
            assert_eq!(seen.len(), 1, "trimming makes room without a summary request");
            assert!(result_len(&seen[0], "old") < 8000, "the fallback must trim after new tool output grows the history");
            assert!(result_len(&seen[0], "new") >= 8000, "the latest tool result stays complete");
        }
        // The successful fallback records the history it actually received. A short follow-up
        // must not count the already-sent tool result as new growth and summarise it again.
        conversation.send("again");
        let events = drain_until_done(&mut conversation, |event, _| assert!(!matches!(event, AgentEvent::Error { .. }), "{event:?}"));
        assert!(events.iter().any(|event| matches!(event, AgentEvent::TextDelta { text } if text == "next done")));
        assert_eq!(fallback_seen.lock().unwrap().len(), 2);
        let journal = host.journal.lock().unwrap();
        let trims: Vec<_> = journal.iter().filter(|(kind, entry)| kind == "context" && entry["action"] == "trim").collect();
        assert_eq!(trims.len(), 1, "the short follow-up does not compact the same growth twice");
        assert_eq!(trims[0].1["budget"], budget);
        assert!(trims[0].1["tokens_before"].as_u64().unwrap() > budget);
    }

    /// A request refused for the server's window is fitted and asked once more; a second refusal
    /// stops with the way to raise the window.
    #[test]
    fn a_request_too_long_for_the_servers_window_is_fitted_and_asked_once_more() {
        // #962: Ollama on its 64k default refused a 70k request; our 24k-local guess counts
        // characters, so the server's own count is what the next fit is measured with.
        let overflow = || {
            let body = json!({"error": {"message": "request (69944 tokens) exceeds the available context size (65536 tokens), try increasing it"}});
            Err(crate::http::status_error("Ollama (local)", 400, &body.to_string()))
        };
        let answer = || turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn);
        for (turns, fits) in [(vec![overflow(), answer()], true), (vec![overflow(), overflow(), answer()], false)] {
            let dir = tempfile::tempdir().unwrap();
            let transcript = dir.path().join("transcript.json");
            let mut history = vec![
                Msg::user_text("Build it"),
                Msg { role: Speaker::Assistant, blocks: vec![Block::ToolUse { id: "old".into(), name: "look".into(), input: json!({}) }] },
                Msg { role: Speaker::User, blocks: vec![Block::ToolResult { tool_use_id: "old".into(), content: "x".repeat(8000), is_error: false }] },
            ];
            for _ in 0..context::KEEP_RECENT / 2 {
                history.push(Msg { role: Speaker::Assistant, blocks: vec![Block::Text { text: "checked".into() }] });
                history.push(Msg::user_text("continue"));
            }
            context::save(&transcript, &history, true).unwrap();
            let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
            let seen = Arc::new(Mutex::new(Vec::new()));
            let model = Scripted { turns: VecDeque::from(turns), seen: seen.clone() };
            let chain = vec![ModelSlot {
                name: "Ollama (local)".into(),
                model: Box::new(model),
                local: true,
                effort: None,
                max_turns: 5,
                context_tokens: 0,
                tools: Default::default(),
            }];
            let mut conversation =
                ApiConversation::start(host.clone(), chain, LoopConfig { transcript: Some(transcript), deep: true, ..Default::default() }).unwrap();
            conversation.send("continue");
            let events = drain_until_done(&mut conversation, |_, _| {});
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 2, "asked once more, never again (fits={fits})");
            let old = |h: &[Msg]| {
                h.iter()
                    .flat_map(|m| &m.blocks)
                    .find_map(|b| match b {
                        Block::ToolResult { tool_use_id, content, .. } if tool_use_id == "old" => Some(content.len()),
                        _ => None,
                    })
                    .unwrap()
            };
            assert_eq!(old(&seen[0]), 8000);
            assert!(old(&seen[1]) < 8000, "room was made before asking again");
            assert!(events.iter().any(|e| matches!(e, AgentEvent::Status { text } if text.contains("65536"))), "{events:?}");
            let journal = host.journal.lock().unwrap();
            assert!(journal.iter().any(|(kind, entry)| kind == "context" && entry["budget"] == 65536 - 65536 / 4 && entry["tokens_before"] == 69944));
            let error = events.iter().find_map(|e| match e {
                AgentEvent::Error { remediation, .. } => Some(remediation.clone().unwrap_or_default()),
                _ => None,
            });
            if fits {
                assert!(error.is_none(), "{events:?}");
                assert!(events.iter().any(|e| matches!(e, AgentEvent::TextDelta { text } if text == "done")));
            } else {
                assert!(error.is_some_and(|r| r.contains("OLLAMA_CONTEXT_LENGTH")), "{events:?}");
            }
        }
    }

    /// A conversation kept in `dir` whose old tool result (8000 characters) can be trimmed, or
    /// just one message when `long` is false.
    fn refit_conversation(dir: &std::path::Path, long: bool, chain: Vec<ModelSlot>) -> (ApiConversation, Arc<FakeHost>) {
        let transcript = dir.join("transcript.json");
        let mut history = vec![Msg::user_text("Build it")];
        if long {
            history.push(Msg { role: Speaker::Assistant, blocks: vec![Block::ToolUse { id: "old".into(), name: "look".into(), input: json!({}) }] });
            history
                .push(Msg { role: Speaker::User, blocks: vec![Block::ToolResult { tool_use_id: "old".into(), content: "x".repeat(8000), is_error: false }] });
            for _ in 0..context::KEEP_RECENT / 2 {
                history.push(Msg { role: Speaker::Assistant, blocks: vec![Block::Text { text: "checked".into() }] });
                history.push(Msg::user_text("continue"));
            }
        }
        context::save(&transcript, &history, true).unwrap();
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let conversation = ApiConversation::start(host.clone(), chain, LoopConfig { transcript: Some(transcript), deep: true, ..Default::default() }).unwrap();
        (conversation, host)
    }

    fn old_result_len(history: &[Msg]) -> Option<usize> {
        history.iter().flat_map(|m| &m.blocks).find_map(|b| match b {
            Block::ToolResult { tool_use_id, content, .. } if tool_use_id == "old" => Some(content.len()),
            _ => None,
        })
    }

    #[test]
    fn a_refit_makes_room_first_and_each_backend_gets_its_own() {
        let refused = |message: &str| Err(crate::http::status_error("Server", 400, &json!({"error": {"message": message}}).to_string()));
        let window_only = "This model's maximum context length is 2048 tokens.";
        let answer = || turn(vec![Block::Text { text: "done".into() }], StopReason::EndTurn);
        let slot = |name: &str, model: Scripted| ModelSlot {
            name: name.into(),
            model: Box::new(model),
            local: true,
            effort: None,
            max_turns: 5,
            context_tokens: 0,
            tools: Default::default(),
        };

        // No count of the refused request: it was larger than the window, so room is made all the same.
        let dir = tempfile::tempdir().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let model = Scripted { turns: VecDeque::from([refused(window_only), answer()]), seen: seen.clone() };
        let (mut conversation, _) = refit_conversation(dir.path(), true, vec![slot("A", model)]);
        conversation.send("continue");
        let events = drain_until_done(&mut conversation, |_, _| {});
        assert!(events.iter().any(|e| matches!(e, AgentEvent::TextDelta { text } if text == "done")), "{events:?}");
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert!(old_result_len(&seen[1]).unwrap() < 8000, "trimmed before asking again");

        // Nothing to trim: the same request isn't sent again.
        let dir = tempfile::tempdir().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let model = Scripted { turns: VecDeque::from([refused(window_only), answer()]), seen: seen.clone() };
        let (mut conversation, _) = refit_conversation(dir.path(), false, vec![slot("A", model)]);
        conversation.send("continue");
        let events = drain_until_done(&mut conversation, |_, _| {});
        assert_eq!(seen.lock().unwrap().len(), 1, "an unchanged request isn't asked again");
        assert!(events.iter().any(|e| matches!(e, AgentEvent::Error { .. })), "{events:?}");

        // A fallback refused for its own window is fitted and asked once more too.
        let dir = tempfile::tempdir().unwrap();
        let (first_seen, second_seen) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
        let ollama = "request (69944 tokens) exceeds the available context size (65536 tokens)";
        let first = Scripted { turns: VecDeque::from([refused(ollama), refused(ollama)]), seen: first_seen.clone() };
        // B's 2048-token window is small enough that it summarises before asking again.
        let second = Scripted { turns: VecDeque::from([refused(window_only), answer(), answer()]), seen: second_seen.clone() };
        let (mut conversation, _) = refit_conversation(dir.path(), true, vec![slot("A", first), slot("B", second)]);
        conversation.send("continue");
        let events = drain_until_done(&mut conversation, |_, _| {});
        assert!(events.iter().any(|e| matches!(e, AgentEvent::TextDelta { text } if text == "done")), "{events:?}");
        assert_eq!((first_seen.lock().unwrap().len(), second_seen.lock().unwrap().len()), (2, 3), "A asked twice; B refused, summarised, answered");
        assert!(!events.iter().any(|e| matches!(e, AgentEvent::Error { .. })), "{events:?}");
    }

    #[test]
    fn fallback_chain_and_refusal() {
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let failing = Scripted { turns: VecDeque::from([Err(ToolError::new(ErrorCode::EngineMissing, "down"))]), seen: Arc::default() };
        let refusing = Scripted {
            turns: VecDeque::from([turn(vec![], StopReason::Refusal), turn(vec![Block::Text { text: "ok".into() }], StopReason::EndTurn)]),
            seen: Arc::default(),
        };
        let chain = vec![
            ModelSlot { name: "A".into(), model: Box::new(failing), local: false, effort: None, max_turns: 5, context_tokens: 0, tools: Default::default() },
            ModelSlot { name: "B".into(), model: Box::new(refusing), local: true, effort: None, max_turns: 5, context_tokens: 0, tools: Default::default() },
        ];
        let mut c = ApiConversation::start(host, chain, LoopConfig::default()).unwrap();
        c.send("q");
        let ev = drain_until_done(&mut c, |_, _| {});
        assert!(ev.iter().any(|e| matches!(e, AgentEvent::Status { text } if text.contains("Trying B"))));
        assert!(ev.iter().any(|e| matches!(e, AgentEvent::Error { message, .. } if message.contains("declined"))));
        assert!(matches!(ev.last(), Some(AgentEvent::TurnDone { backend, .. }) if backend == "B"));
        c.send("again");
        let ev = drain_until_done(&mut c, |_, _| {});
        assert!(ev.iter().any(|e| matches!(e, AgentEvent::TextDelta { text } if text == "ok")));
        assert!(!c.is_busy() || c.poll().is_empty());
    }

    /// A fallback is sent the effort it was set to, not the failed backend's (#1813: Claude's
    /// `max` would reach an OpenAI-style API that refuses it).
    #[test]
    fn a_fallback_is_sent_its_own_effort() {
        struct Efforts {
            reply: Result<TurnResult, ToolError>,
            seen: Arc<Mutex<Vec<Effort>>>,
        }
        impl ChatModel for Efforts {
            fn turn(&mut self, req: &TurnRequest<'_>, _: &mut dyn FnMut(Delta), _: &Stop) -> Result<TurnResult, ToolError> {
                self.seen.lock().unwrap().push(req.effort);
                self.reply.clone()
            }
            fn model(&self) -> String {
                "efforts".into()
            }
        }
        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let (first, second) = (Arc::default(), Arc::default());
        let failing = Efforts { reply: Err(ToolError::new(ErrorCode::EngineMissing, "down")), seen: Arc::clone(&first) };
        let answering = Efforts { reply: turn(vec![Block::Text { text: "ok".into() }], StopReason::EndTurn), seen: Arc::clone(&second) };
        let chain = vec![
            ModelSlot {
                name: "A".into(),
                model: Box::new(failing),
                local: false,
                effort: Some(Effort::Max),
                max_turns: 5,
                context_tokens: 0,
                tools: Default::default(),
            },
            ModelSlot {
                name: "B".into(),
                model: Box::new(answering),
                local: false,
                effort: Some(Effort::Minimal),
                max_turns: 5,
                context_tokens: 0,
                tools: Default::default(),
            },
        ];
        let mut c = ApiConversation::start(host, chain, LoopConfig::default()).unwrap();
        c.send("q");
        let ev = drain_until_done(&mut c, |_, _| {});
        assert!(matches!(ev.last(), Some(AgentEvent::TurnDone { backend, .. }) if backend == "B"));
        assert_eq!(*first.lock().unwrap(), [Effort::Max]);
        assert_eq!(*second.lock().unwrap(), [Effort::Minimal]);
    }

    #[test]
    fn compaction_keeps_small_results_and_previews_large_ones() {
        use craft_anything_evidence::{Environment, EvidenceBuilder, Subject};
        let small = EvidenceBuilder::new("op", Subject::default(), Environment::builtin(true)).result(json!({"a": 1})).summary("small").build().unwrap();
        let (text, summary, id) = compact(&ToolOutput::evidence(small.clone()));
        assert!(text.contains("\"result\":{\"a\":1}"));
        assert_eq!(summary, "small");
        assert_eq!(id, Some(small.id));
        let big = EvidenceBuilder::new("op", Subject::default(), Environment::builtin(true)).result(json!({"s": "x".repeat(100_000)})).build().unwrap();
        let (text, _, _) = compact(&ToolOutput::evidence(big));
        assert!(text.len() < RESULT_BUDGET + 2048);
        assert!(text.contains("result_preview"));
        let (text, _, id) = compact(&ToolOutput::Value(json!({"k": "v"})));
        assert!(text.contains("\"k\""));
        assert!(id.is_none());
        assert!(truncate_json(&json!("é".repeat(50_000)), 1000).len() < 1100);
    }

    #[test]
    fn skill_reference_read_tool_lists_and_pages_builtin_and_workspace_skills() {
        let ws = tempfile::tempdir().unwrap();
        let custom_dir = ws.path().join(".agents/skills/custom-protocol");
        std::fs::create_dir_all(custom_dir.join("references")).unwrap();
        std::fs::write(
            custom_dir.join("SKILL.md"),
            "---\nname: custom-protocol\ndescription: Custom binary wire protocol\n---\n# Custom Protocol\nHeader magic is 0xCAFE.\n",
        )
        .unwrap();
        std::fs::write(custom_dir.join("references/frames.md"), "# Frame Layout\nOffset 0: magic\nOffset 4: length\n").unwrap();

        let seen_results: Arc<Mutex<Vec<String>>> = Arc::default();
        struct SkillReaderModel {
            step: usize,
            seen_results: Arc<Mutex<Vec<String>>>,
        }
        impl ChatModel for SkillReaderModel {
            fn turn(&mut self, req: &TurnRequest<'_>, _: &mut dyn FnMut(Delta), _: &Stop) -> Result<TurnResult, ToolError> {
                if let Some(last) = req.messages.last() {
                    for b in &last.blocks {
                        if let Block::ToolResult { content, .. } = b {
                            self.seen_results.lock().unwrap().push(content.clone());
                        }
                    }
                }
                self.step += 1;
                match self.step {
                    1 => turn(
                        vec![Block::ToolUse { id: "s1".into(), name: SKILL_REFERENCE_READ_TOOL.into(), input: json!({"list": true}) }],
                        StopReason::ToolUse,
                    ),
                    2 => turn(
                        vec![Block::ToolUse {
                            id: "s2".into(),
                            name: SKILL_REFERENCE_READ_TOOL.into(),
                            input: json!({"skill": "vmp-reverse", "reference": "vmp-trace-format", "start_line": 1, "limit_lines": 20}),
                        }],
                        StopReason::ToolUse,
                    ),
                    3 => turn(
                        vec![Block::ToolUse {
                            id: "s3".into(),
                            name: SKILL_REFERENCE_READ_TOOL.into(),
                            input: json!({"skill": "custom-protocol", "reference": "frames", "start_line": 1, "limit_lines": 10}),
                        }],
                        StopReason::ToolUse,
                    ),
                    _ => turn(vec![Block::Text { text: "Loaded skill references.".into() }], StopReason::EndTurn),
                }
            }
            fn model(&self) -> String {
                "skill-reader-mock".into()
            }
        }

        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let model = SkillReaderModel { step: 0, seen_results: Arc::clone(&seen_results) };
        let cfg = LoopConfig { skill_workspace_dir: Some(ws.path().to_path_buf()), ..LoopConfig::default() };
        let model_slot =
            ModelSlot { name: "test".into(), model: Box::new(model), local: false, effort: None, max_turns: 8, context_tokens: 0, tools: Default::default() };
        let mut conv = ApiConversation::start(host, vec![model_slot], cfg).unwrap();
        conv.send("Inspect skill catalog");
        let events = drain_until_done(&mut conv, |_, _| {});
        assert!(matches!(events.last(), Some(AgentEvent::TurnDone { .. })));

        let results = seen_results.lock().unwrap();
        assert_eq!(results.len(), 3);
        let list_json: Value = serde_json::from_str(&results[0]).expect("list output should be JSON");
        assert!(list_json["count"].as_u64().unwrap_or(0) >= 8);
        assert!(results[0].contains("custom-protocol"));
        assert!(results[0].contains("vmp-trace-format"));

        let vmp_page: Value = serde_json::from_str(&results[1]).expect("vmp reference output should be JSON");
        assert_eq!(vmp_page["skill"], "vmp-reverse");
        assert_eq!(vmp_page["reference"], "vmp-trace-format");
        assert!(vmp_page["content"].as_str().unwrap_or_default().contains("Salwan"));

        let custom_page: Value = serde_json::from_str(&results[2]).expect("custom reference output should be JSON");
        assert_eq!(custom_page["skill"], "custom-protocol");
        assert!(custom_page["content"].as_str().unwrap_or_default().contains("Offset 0: magic"));
    }

    #[test]
    fn ask_user_tool_emits_interactive_prompt_and_returns_structured_answer() {
        let seen_results: Arc<Mutex<Vec<String>>> = Arc::default();
        struct AskUserModel {
            step: usize,
            seen_results: Arc<Mutex<Vec<String>>>,
        }
        impl ChatModel for AskUserModel {
            fn turn(&mut self, req: &TurnRequest<'_>, _: &mut dyn FnMut(Delta), _: &Stop) -> Result<TurnResult, ToolError> {
                if let Some(last) = req.messages.last() {
                    for b in &last.blocks {
                        if let Block::ToolResult { content, .. } = b {
                            self.seen_results.lock().unwrap().push(content.clone());
                        }
                    }
                }
                self.step += 1;
                if self.step == 1 {
                    turn(
                        vec![Block::ToolUse {
                            id: "ask_1".into(),
                            name: ASK_USER_TOOL.into(),
                            input: json!({
                                "title": "Select Target ABI",
                                "question": "Which native ABI should be analyzed first?",
                                "kind": "choice",
                                "options": ["arm64-v8a", "armeabi-v7a"],
                                "default_option": "arm64-v8a"
                            }),
                        }],
                        StopReason::ToolUse,
                    )
                } else {
                    turn(vec![Block::Text { text: "Proceeding with chosen ABI.".into() }], StopReason::EndTurn)
                }
            }
            fn model(&self) -> String {
                "ask-user-mock".into()
            }
        }

        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let model = AskUserModel { step: 0, seen_results: Arc::clone(&seen_results) };
        let model_slot =
            ModelSlot { name: "test".into(), model: Box::new(model), local: false, effort: None, max_turns: 5, context_tokens: 0, tools: Default::default() };
        let mut conv = ApiConversation::start(host, vec![model_slot], LoopConfig::default()).unwrap();
        conv.send("Analyze APK");

        let mut saw_prompt = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut finished = false;
        while std::time::Instant::now() < deadline && !finished {
            for ev in conv.poll() {
                match ev {
                    AgentEvent::InteractivePrompt { request_id, kind, title, options, default_option, .. } => {
                        saw_prompt = true;
                        assert_eq!(kind, PromptKind::Choice);
                        assert_eq!(title, "Select Target ABI");
                        assert_eq!(options, vec!["arm64-v8a", "armeabi-v7a"]);
                        assert_eq!(default_option.as_deref(), Some("arm64-v8a"));
                        conv.answer_prompt(&request_id, PromptResponse::choose("armeabi-v7a"));
                    }
                    AgentEvent::TurnDone { .. } => {
                        finished = true;
                    }
                    _ => {}
                }
            }
            if !finished {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert!(saw_prompt, "ask_user must emit AgentEvent::InteractivePrompt");
        assert!(finished, "conversation must finish after answer_prompt");

        let results = seen_results.lock().unwrap();
        assert_eq!(results.len(), 1);
        let parsed: Value = serde_json::from_str(&results[0]).expect("ask_user result should be structured JSON");
        assert_eq!(parsed["approved"], true);
        assert_eq!(parsed["selected_option"], "armeabi-v7a");
        assert_eq!(parsed["cancelled"], false);
    }

    #[test]
    fn ask_user_tool_exits_safely_without_deadlock_on_stop() {
        struct HangingAskModel;
        impl ChatModel for HangingAskModel {
            fn turn(&mut self, _: &TurnRequest<'_>, _: &mut dyn FnMut(Delta), _: &Stop) -> Result<TurnResult, ToolError> {
                turn(
                    vec![Block::ToolUse {
                        id: "ask_stop".into(),
                        name: ASK_USER_TOOL.into(),
                        input: json!({
                            "title": "Confirm Action",
                            "question": "Proceed with live capture?",
                            "kind": "confirm"
                        }),
                    }],
                    StopReason::ToolUse,
                )
            }
            fn model(&self) -> String {
                "ask-stop-mock".into()
            }
        }

        let host = Arc::new(FakeHost { calls: Mutex::default(), journal: Mutex::default() });
        let model_slot = ModelSlot {
            name: "test".into(),
            model: Box::new(HangingAskModel),
            local: false,
            effort: None,
            max_turns: 5,
            context_tokens: 0,
            tools: Default::default(),
        };
        let mut conv = ApiConversation::start(host, vec![model_slot], LoopConfig::default()).unwrap();
        conv.send("Start");

        let mut stopped = false;
        let mut finished = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline && !finished {
            for ev in conv.poll() {
                match ev {
                    AgentEvent::InteractivePrompt { .. } if !stopped => {
                        conv.stop();
                        stopped = true;
                    }
                    AgentEvent::TurnDone { .. } => {
                        finished = true;
                    }
                    _ => {}
                }
            }
            if !finished {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert!(stopped, "InteractivePrompt should have been emitted before stop");
        assert!(finished, "conversation must exit cleanly after stop() without deadlocking");
    }
}
