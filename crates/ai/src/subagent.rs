//! Native in-process parallel subagent task orchestrator (L5).
//!
//! Allows the main [`crate::agent::AgentLoop`] to dispatch isolated reverse-engineering subtasks
//! concurrently on bounded Rust threads, automatically routing domain skills and restricted
//! toolsets per task, bubbling consent / interactive prompts back to the parent conversation,
//! merging observed evidence IDs (`ev_*`) into structured [`SubagentHandoff`] payloads, and
//! enforcing duplicate-dispatch circuit breaking, zero recursion depth, and cascading cancellation.

use crate::AgentEvent;
use crate::agent::{LoopConfig, ModelSlot, PromptWaiters, SubagentRunOutcome, ToolHost, Waiters, run_subagent_loop};
use crate::model::{Stop, ToolDef};
use crate::skills::{self, SkillDoc, SkillSelectionContext};
use craft_anything_engine::{CancelToken, Effects, TargetKind, ToolOutput, Toolset};
use craft_anything_evidence::{ErrorCode, ToolError, sha256_hex};
use craft_anything_platform::sync::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Meta-tool name for spawning one or more isolated subagents in parallel.
pub const TASK_SPAWN_TOOL: &str = "task_spawn";
/// Meta-tool name for waiting on running subagents and collecting structured handoffs.
pub const TASK_WAIT_TOOL: &str = "task_wait";
/// Meta-tool name for cancelling running subagents.
pub const TASK_CANCEL_TOOL: &str = "task_cancel";
/// All subagent orchestration meta-tools (exposed only to the root parent agent).
pub const SUBAGENT_META_TOOLS: &[&str] = &[TASK_SPAWN_TOOL, TASK_WAIT_TOOL, TASK_CANCEL_TOOL];

/// Default upper bound on concurrently executing subagents inside one parent session.
pub const DEFAULT_MAX_CONCURRENCY: usize = 4;
/// Default per-subagent model turn budget when unspecified.
pub const DEFAULT_SUBAGENT_MAX_TURNS: u32 = 16;
/// Default per-subagent context token budget when unspecified (0 falls back to backend default).
pub const DEFAULT_SUBAGENT_CONTEXT_TOKENS: u64 = 32_768;
/// Default maximum dispatches of an equivalent normalized subtask before the duplicate-dispatch
/// circuit breaker refuses further spawns.
pub const DEFAULT_DUPLICATE_DISPATCH_LIMIT: usize = 2;

/// Tools that subagents are strictly forbidden from invoking:
/// - Terminal workflow sign-off, acceptance waivers, delivery approvals, refutation cascades,
///   knowledge promotion, and protected artifact deletion (must be verified by the parent agent);
/// - Recursive subagent orchestration (recursion depth is strictly 0).
pub const SUBAGENT_FORBIDDEN_TOOLS: &[&str] = &[
    "core_workflow_acceptance_waive",
    "core_workflow_dependency_approve",
    "core_workflow_step_record",
    "core_workflow_refutation_cascade",
    "core_knowledge_promote",
    "project_artifact_clean",
    TASK_SPAWN_TOOL,
    TASK_WAIT_TOOL,
    TASK_CANCEL_TOOL,
];

/// Returns `true` when `tool_id` is forbidden inside any subagent regardless of toolset or policy.
pub fn is_forbidden_for_subagent(tool_id: &str) -> bool {
    SUBAGENT_FORBIDDEN_TOOLS.contains(&tool_id)
}

/// Returns `true` when tool effects are strictly non-mutating (safe for [`SubagentPolicy::ReadOnly`]).
pub fn is_read_only_effects(effects: Effects) -> bool {
    let harmless = Effects::IDEMPOTENT.union(Effects::MUTATES_SESSION).union(Effects::CARRIES_TARGET_CONTENT);
    harmless.contains(effects)
}

/// Permission policy for an isolated subagent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubagentPolicy {
    /// Non-mutating analysis tools only (no filesystem writes, foreign execution, device mutation,
    /// or destructive operations).
    #[default]
    ReadOnly,
    /// Restricted domain tools, including consent-gated tools whose approval requests bubble up
    /// to the parent conversation. Still forbids all [`SUBAGENT_FORBIDDEN_TOOLS`].
    Restricted,
}

impl SubagentPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::Restricted => "restricted",
        }
    }
}

/// Specification for one isolated reverse-engineering subagent task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentSpec {
    /// Optional caller-provided task ID; auto-generated when empty.
    #[serde(default)]
    pub id: String,
    /// Short display label (e.g. `apk-dex`, `native-so`, `pcap-http`).
    pub name: String,
    /// Concrete self-contained task description.
    pub task: String,
    /// Optional target scope / file / symbol focus (e.g. `classes.dex`, `libcrypto.so`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_scope: Option<String>,
    /// Optional format hints (e.g. `["apk", "dex"]`, `["elf", "so"]`) guiding skill routing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub format_hints: Vec<String>,
    /// Optional explicit skill IDs to autoload; when empty, inferred via `skills::select_skills`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub autoload_skills: Vec<String>,
    /// Optional explicit toolset whitelist (by toolset ID, e.g. `["core", "android"]`).
    /// When empty, derived from the selected skills (always retaining `core`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_toolsets: Vec<String>,
    /// Permission policy (`read_only` or `restricted`).
    #[serde(default)]
    pub policy: SubagentPolicy,
    /// Independent model turn budget (0 uses [`DEFAULT_SUBAGENT_MAX_TURNS`]).
    #[serde(default)]
    pub max_turns: u32,
    /// Independent context token budget (0 uses [`DEFAULT_SUBAGENT_CONTEXT_TOKENS`]).
    #[serde(default)]
    pub context_tokens: u64,
}

/// Terminal execution state of a subagent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubagentStatus {
    Completed,
    Failed,
    Cancelled,
    TimedOut,
}

impl SubagentStatus {
    pub fn is_ok(self) -> bool {
        matches!(self, Self::Completed)
    }
}

/// Structured handoff returned from a finished subagent to the parent orchestrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentHandoff {
    pub id: String,
    pub name: String,
    pub status: SubagentStatus,
    #[serde(default)]
    pub skills: Vec<String>,
    #[serde(default)]
    pub allowed_toolsets: Vec<String>,
    /// Observed sample / target summary.
    #[serde(default)]
    pub sample_summary: String,
    /// Concrete locations (offsets, addresses, classes, methods, files, endpoints).
    #[serde(default)]
    pub target_locations: Vec<String>,
    /// Deduplicated evidence IDs (`ev_*`) observed or produced during execution.
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    /// Testable hypotheses formed or refined by the subagent.
    #[serde(default)]
    pub hypotheses: Vec<String>,
    /// Static or dynamic checks / experiments executed.
    #[serde(default)]
    pub experiments: Vec<String>,
    /// Remaining acceptance criteria or open unknowns for the parent to verify.
    #[serde(default)]
    pub remaining_acceptance: Vec<String>,
    /// Concise final summary of findings or failure reason.
    #[serde(default)]
    pub final_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub turns_used: u32,
    #[serde(default)]
    pub tool_calls: u32,
}

/// Metadata returned for each successfully spawned subagent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentSpawnRecord {
    pub id: String,
    pub name: String,
    pub skills: Vec<String>,
    pub allowed_toolsets: Vec<String>,
    pub policy: SubagentPolicy,
    pub max_turns: u32,
}

/// Diagnostic entry returned when one item in a spawn batch is rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentSpawnRejected {
    pub name: String,
    pub code: String,
    pub reason: String,
}

/// Aggregate result of a `task_spawn` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentSpawnReport {
    pub spawned: Vec<SubagentSpawnRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected: Vec<SubagentSpawnRejected>,
    pub running_count: usize,
}

/// Aggregate result of a `task_wait` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentWaitReport {
    pub handoffs: Vec<SubagentHandoff>,
    pub evidence_ids: Vec<String>,
    pub timed_out: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_ids: Vec<String>,
}

/// Aggregate result of a `task_cancel` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentCancelReport {
    pub cancelled: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub already_finished: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_found: Vec<String>,
}

/// Resolved skill set and toolset whitelist for a single subagent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentRouting {
    pub skills: Vec<SkillDoc>,
    pub skill_ids: Vec<String>,
    pub allowed_toolsets: BTreeSet<Toolset>,
    pub skill_context: SkillSelectionContext,
    pub reasons: Vec<String>,
}

/// Configuration for [`SubagentManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubagentManagerConfig {
    pub max_concurrency: usize,
    pub duplicate_dispatch_limit: usize,
    pub default_max_turns: u32,
    pub default_context_tokens: u64,
}

impl Default for SubagentManagerConfig {
    fn default() -> Self {
        Self {
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            duplicate_dispatch_limit: DEFAULT_DUPLICATE_DISPATCH_LIMIT,
            default_max_turns: DEFAULT_SUBAGENT_MAX_TURNS,
            default_context_tokens: DEFAULT_SUBAGENT_CONTEXT_TOKENS,
        }
    }
}

/// Runtime context attached to a child [`crate::agent::AgentLoop`] so events and approvals bridge
/// cleanly back to the parent conversation.
pub(crate) struct SubagentRuntimeContext {
    pub id: String,
    pub name: String,
    pub policy: SubagentPolicy,
    pub parent_events: Sender<AgentEvent>,
    pub observed_evidence: Arc<Mutex<Vec<String>>>,
    pub tool_calls: Arc<AtomicU32>,
    pub last_error: Arc<Mutex<Option<String>>>,
    pub final_text: Arc<Mutex<String>>,
}

impl SubagentRuntimeContext {
    pub(crate) fn record_evidence(&self, ev_id: &str) {
        let trimmed = ev_id.trim();
        if trimmed.is_empty() {
            return;
        }
        let mut guard = self.observed_evidence.lock().unwrap_or_else(PoisonError::into_inner);
        if !guard.iter().any(|x| x == trimmed) {
            guard.push(trimmed.to_string());
        }
    }

    pub(crate) fn record_text_evidence(&self, text: &str) {
        for ev in extract_evidence_ids(text) {
            self.record_evidence(&ev);
        }
    }

    pub(crate) fn record_progress(&self, status: impl Into<String>, tool: Option<String>) {
        let _ = self.parent_events.send(AgentEvent::SubagentProgress { id: self.id.clone(), name: self.name.clone(), status: status.into(), tool });
    }

    pub(crate) fn namespace_id(&self, local_id: &str) -> String {
        format!("{}:{local_id}", self.id)
    }
}

/// Environment passed by the parent [`crate::agent::AgentLoop`] when spawning subagents.
pub(crate) struct SubagentLaunchEnv<'a> {
    pub host: Arc<dyn ToolHost>,
    pub chain: &'a [ModelSlot],
    pub base_cfg: &'a LoopConfig,
    pub parent_events: Sender<AgentEvent>,
    pub waiters: Waiters,
    pub prompt_waiters: PromptWaiters,
    pub parent_stop: Stop,
    pub parent_cancel: CancelToken,
}

/// Normalize a [`SubagentSpec`] into a deterministic SHA-256 fingerprint for duplicate-dispatch
/// detection. Intentionally ignores `id` and `name` so renaming the exact same task cannot bypass
/// the circuit breaker.
pub fn normalize_task_fingerprint(spec: &SubagentSpec) -> String {
    let norm_text = |s: &str| -> String {
        let collapsed = s.split_whitespace().collect::<Vec<_>>().join(" ");
        collapsed.trim_matches(|c: char| matches!(c, '.' | ',' | ';' | ':' | '!' | '?' | '。' | '，' | '；' | '：')).to_ascii_lowercase()
    };
    let mut formats: Vec<String> = spec.format_hints.iter().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect();
    formats.sort();
    formats.dedup();
    let mut skills: Vec<String> = spec.autoload_skills.iter().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect();
    skills.sort();
    skills.dedup();
    let mut toolsets: Vec<String> = spec.allowed_toolsets.iter().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect();
    toolsets.sort();
    toolsets.dedup();

    let scope = spec.target_scope.as_deref().map(norm_text).unwrap_or_default();
    let canonical = format!(
        "task={}\nscope={}\nformats={}\nskills={}\ntoolsets={}\npolicy={}",
        norm_text(&spec.task),
        scope,
        formats.join(","),
        skills.join(","),
        toolsets.join(","),
        spec.policy.as_str(),
    );
    sha256_hex(canonical.as_bytes())
}

/// Infer [`TargetKind`] hints from explicit `format_hints` strings.
fn infer_target_kinds(format_hints: &[String]) -> Vec<TargetKind> {
    let mut kinds = Vec::new();
    let mut push = |k: TargetKind| {
        if !kinds.contains(&k) {
            kinds.push(k);
        }
    };
    for hint in format_hints {
        match hint.trim().to_ascii_lowercase().as_str() {
            "apk" | "aab" | "apks" | "android" => push(TargetKind::Apk),
            "dex" | "smali" => push(TargetKind::Dex),
            "elf" | "so" | "native" => push(TargetKind::Elf),
            "pe" | "pe32" | "pe64" | "pe32+" | "exe" | "dll" | "sys" | "windows" | "windows_pe" => push(TargetKind::Pe),
            "dotnet" | "managed" | "clr" => push(TargetKind::Managed),
            "macho" | "mach-o" | "mach_o" | "dylib" => push(TargetKind::MachO),
            "har" | "pcap" | "pcapng" | "http" | "protocol" | "network" => push(TargetKind::NetworkCapture),
            "js" | "javascript" | "mjs" | "cjs" | "web" => push(TargetKind::Script),
            "wasm" => push(TargetKind::Wasm),
            "asar" | "electron" => push(TargetKind::Asar),
            "sqlite" | "db" | "sqlite3" => push(TargetKind::Sqlite),
            "jar" | "war" => push(TargetKind::Jar),
            "class" | "java" => push(TargetKind::JavaClass),
            "raw" | "bin" | "firmware" => push(TargetKind::RawBinary),
            _ => {}
        }
    }
    kinds
}

/// Resolve domain skills and restricted [`Toolset`] whitelist for a [`SubagentSpec`].
pub fn resolve_subagent_routing(spec: &SubagentSpec, available_toolsets: &[Toolset], config_dir: Option<&Path>) -> Result<SubagentRouting, ToolError> {
    let catalog = skills::load_skill_catalog(config_dir);
    let available: BTreeSet<Toolset> = available_toolsets.iter().copied().collect();

    let mut target_names = Vec::new();
    if let Some(scope) = &spec.target_scope {
        let trimmed = scope.trim();
        if !trimmed.is_empty() {
            target_names.push(trimmed.to_string());
        }
    }
    let user_intent = match &spec.target_scope {
        Some(scope) if !scope.trim().is_empty() => format!("{} ({})", spec.task.trim(), scope.trim()),
        _ => spec.task.trim().to_string(),
    };
    let skill_context = SkillSelectionContext {
        target_kinds: infer_target_kinds(&spec.format_hints),
        target_names,
        workflow_formats: spec.format_hints.clone(),
        evidence_hints: Vec::new(),
        user_intent,
        lean_builder: false,
    };

    let (skills_vec, inferred_toolsets, reasons) = if !spec.autoload_skills.is_empty() {
        let by_id: HashMap<&str, &SkillDoc> = catalog.iter().map(|d| (d.id.as_str(), d)).collect();
        let mut chosen = Vec::new();
        let mut tsets = BTreeSet::from([Toolset::Core]);
        let mut why = Vec::new();
        for raw_id in &spec.autoload_skills {
            let key = raw_id.trim().to_ascii_lowercase();
            if key.is_empty() {
                continue;
            }
            if let Some(doc) = by_id.get(key.as_str()) {
                if !chosen.iter().any(|d: &SkillDoc| d.id == doc.id) {
                    for ts in &doc.toolsets {
                        tsets.insert(*ts);
                    }
                    why.push(format!("{}: explicitly autoloaded", doc.id));
                    chosen.push((*doc).clone());
                }
            } else {
                return Err(ToolError::invalid(format!("Unknown autoload skill {raw_id:?}."))
                    .with_remediation("Use built-in skill IDs such as reverse-lab, android-reverse, native-binary-reverse, windows-reverse, vmp-reverse, web-protocol-reverse, or reverse-tool-guide."));
            }
        }
        (chosen, tsets, why)
    } else {
        let sel = skills::select_skills(&catalog, &skill_context);
        (sel.skills, sel.toolsets, sel.reasons)
    };

    let mut allowed_toolsets = BTreeSet::new();
    if available.contains(&Toolset::Core) {
        allowed_toolsets.insert(Toolset::Core);
    }
    if !spec.allowed_toolsets.is_empty() {
        for raw in &spec.allowed_toolsets {
            let low = raw.trim().to_ascii_lowercase();
            let Some(ts) = Toolset::from_id(&low) else {
                return Err(ToolError::invalid(format!("Unknown toolset {raw:?} in allowed_toolsets."))
                    .with_remediation("Call list_toolsets to inspect valid toolset IDs."));
            };
            if available.contains(&ts) {
                allowed_toolsets.insert(ts);
            }
        }
    } else {
        for ts in inferred_toolsets {
            if available.contains(&ts) {
                allowed_toolsets.insert(ts);
            }
        }
    }

    let skill_ids = skills_vec.iter().map(|s| s.id.clone()).collect();
    Ok(SubagentRouting { skills: skills_vec, skill_ids, allowed_toolsets, skill_context, reasons })
}

/// Extract deduplicated `ev_*` evidence IDs from arbitrary text in first-seen order.
pub fn extract_evidence_ids(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 3 < bytes.len() {
        if bytes.get(i..i + 3) == Some(b"ev_") {
            let prev_ok = i == 0 || !bytes.get(i - 1).is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
            if prev_ok {
                let mut end = i + 3;
                while end < bytes.len() && bytes.get(end).is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-') {
                    end += 1;
                }
                if end > i + 3
                    && let Some(candidate) = text.get(i..end)
                {
                    let trimmed = candidate.trim_end_matches(['-', '_']);
                    if trimmed.len() > 3 && !out.iter().any(|x| x == trimmed) {
                        out.push(trimmed.to_string());
                    }
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Extract a JSON object from raw model output (supporting fenced ```json blocks or bare JSON).
fn extract_json_object(text: &str) -> Option<serde_json::Map<String, Value>> {
    let trimmed = text.trim();
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
        return Some(map);
    }
    // Look for fenced ```json ... ``` or ``` ... ``` blocks (last valid block wins).
    let mut last_obj = None;
    let mut rest = trimmed;
    while let Some(start) = rest.find("```") {
        let after = rest.get(start + 3..).unwrap_or_default();
        let body_start = after.find('\n').map(|n| n + 1).unwrap_or(0);
        let body = after.get(body_start..).unwrap_or_default();
        let Some(end) = body.find("```") else { break };
        let candidate = body.get(..end).unwrap_or_default().trim();
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(candidate) {
            last_obj = Some(map);
        }
        rest = body.get(end + 3..).unwrap_or_default();
    }
    if last_obj.is_some() {
        return last_obj;
    }
    // Fallback: slice from first '{' to last '}'.
    if let (Some(first), Some(last)) = (trimmed.find('{'), trimmed.rfind('}'))
        && first < last
        && let Some(slice) = trimmed.get(first..=last)
        && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(slice)
    {
        return Some(map);
    }
    None
}

fn json_string_vec(map: &serde_json::Map<String, Value>, key: &str) -> Vec<String> {
    let Some(Value::Array(items)) = map.get(key) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        if let Some(s) = item.as_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() && !out.iter().any(|x| x == trimmed) {
                out.push(trimmed.to_string());
            }
        }
    }
    out
}

fn is_handoff_json(map: &serde_json::Map<String, Value>) -> bool {
    const KEYS: &[&str] = &["sample_summary", "target_locations", "evidence_ids", "hypotheses", "experiments", "remaining_acceptance", "final_summary"];
    KEYS.iter().any(|k| map.contains_key(*k))
}

/// Build a structured [`SubagentHandoff`] from raw final output plus observed runtime evidence.
#[allow(clippy::too_many_arguments)]
pub fn parse_subagent_handoff(
    id: String,
    name: String,
    status: SubagentStatus,
    skills: Vec<String>,
    allowed_toolsets: Vec<String>,
    final_text: &str,
    observed_evidence: &[String],
    error: Option<String>,
    turns_used: u32,
    tool_calls: u32,
) -> SubagentHandoff {
    let mut sample_summary = String::new();
    let mut target_locations = Vec::new();
    let mut json_evidence = Vec::new();
    let mut hypotheses = Vec::new();
    let mut experiments = Vec::new();
    let mut remaining_acceptance = Vec::new();
    let mut final_summary = String::new();

    if let Some(map) = extract_json_object(final_text).filter(is_handoff_json) {
        if let Some(s) = map.get("sample_summary").and_then(Value::as_str) {
            sample_summary = s.trim().to_string();
        }
        target_locations = json_string_vec(&map, "target_locations");
        json_evidence = json_string_vec(&map, "evidence_ids");
        hypotheses = json_string_vec(&map, "hypotheses");
        experiments = json_string_vec(&map, "experiments");
        remaining_acceptance = json_string_vec(&map, "remaining_acceptance");
        if let Some(s) = map.get("final_summary").and_then(Value::as_str) {
            final_summary = s.trim().to_string();
        }
    }

    if final_summary.is_empty() {
        let trimmed = final_text.trim();
        if !trimmed.is_empty() {
            final_summary = trimmed.chars().take(1500).collect();
        } else if let Some(err) = &error {
            final_summary = err.clone();
        } else {
            final_summary = match status {
                SubagentStatus::Completed => "Subagent completed.".into(),
                SubagentStatus::Cancelled => "Subagent cancelled.".into(),
                SubagentStatus::TimedOut => "Subagent timed out.".into(),
                SubagentStatus::Failed => "Subagent failed.".into(),
            };
        }
    }

    // Merge evidence IDs with runtime-observed evidence first (authoritative), then JSON & text.
    let mut evidence_ids = Vec::new();
    for ev in observed_evidence.iter().cloned().chain(json_evidence).chain(extract_evidence_ids(final_text)) {
        let trimmed = ev.trim();
        if !trimmed.is_empty() && !evidence_ids.iter().any(|x| x == trimmed) {
            evidence_ids.push(trimmed.to_string());
        }
    }

    SubagentHandoff {
        id,
        name,
        status,
        skills,
        allowed_toolsets,
        sample_summary,
        target_locations,
        evidence_ids,
        hypotheses,
        experiments,
        remaining_acceptance,
        final_summary,
        error,
        turns_used,
        tool_calls,
    }
}

/// Scoped [`ToolHost`] wrapper enforcing toolset whitelist, permission policy, forbidden terminal
/// workflow/cleanup/recursion guardrails, and cascading cancellation while sharing the parent's
/// underlying `Engine`, evidence ledger, and session.
pub struct ScopedToolHost {
    inner: Arc<dyn ToolHost>,
    subagent_id: String,
    allowed_toolsets: BTreeSet<Toolset>,
    policy: SubagentPolicy,
    skill_ctx: SkillSelectionContext,
    parent_cancel: CancelToken,
}

impl ScopedToolHost {
    pub fn new(
        inner: Arc<dyn ToolHost>,
        subagent_id: String,
        allowed_toolsets: BTreeSet<Toolset>,
        policy: SubagentPolicy,
        skill_ctx: SkillSelectionContext,
        parent_cancel: CancelToken,
    ) -> Self {
        Self { inner, subagent_id, allowed_toolsets, policy, skill_ctx, parent_cancel }
    }

    fn allows_tool(&self, id: &str) -> Result<(), ToolError> {
        if is_forbidden_for_subagent(id) {
            return Err(ToolError::new(
                ErrorCode::NoPermission,
                format!(
                    "Subagent `{}` is forbidden from calling `{id}`: terminal workflow sign-off, waivers, delivery approval, protected artifact cleanup, and recursive task spawning are reserved for the parent agent.",
                    self.subagent_id
                ),
            )
            .with_remediation("Report observed evidence IDs and remaining acceptance criteria in your final structured handoff instead."));
        }
        match self.inner.toolset_of(id) {
            Some(ts) if !self.allowed_toolsets.contains(&ts) => {
                return Err(ToolError::new(
                    ErrorCode::NoPermission,
                    format!("Subagent `{}` cannot call `{id}` because toolset `{}` is outside its allowed whitelist.", self.subagent_id, ts.id()),
                )
                .with_remediation("Stay within your assigned toolsets and report out-of-scope needs in remaining_acceptance."));
            }
            _ => {}
        }
        if self.policy == SubagentPolicy::ReadOnly {
            let effects = self.inner.effects(id);
            if !is_read_only_effects(effects) {
                return Err(ToolError::new(
                    ErrorCode::NoPermission,
                    format!("Subagent `{}` runs under read_only policy and cannot invoke mutating tool `{id}`.", self.subagent_id),
                )
                .with_remediation("Use read-only analysis tools or ask the parent agent to run mutating actions."));
            }
        }
        Ok(())
    }
}

impl ToolHost for ScopedToolHost {
    fn tools(&self, enabled: &BTreeSet<Toolset>) -> Vec<ToolDef> {
        let filtered: BTreeSet<Toolset> = enabled.intersection(&self.allowed_toolsets).copied().collect();
        self.inner.tools(&filtered).into_iter().filter(|t| self.allows_tool(&t.name).is_ok()).collect()
    }

    fn toolset_of(&self, id: &str) -> Option<Toolset> {
        self.inner.toolset_of(id)
    }

    fn toolsets(&self) -> Vec<Toolset> {
        self.inner.toolsets().into_iter().filter(|ts| self.allowed_toolsets.contains(ts)).collect()
    }

    fn call(&self, id: &str, input: Value, consent: bool, cancel: CancelToken) -> Result<ToolOutput, ToolError> {
        if self.parent_cancel.is_cancelled() || cancel.is_cancelled() {
            return Err(ToolError::cancelled());
        }
        self.allows_tool(id)?;
        self.inner.call(id, input, consent, cancel)
    }

    fn journal(&self, kind: &str, entry: Value) {
        self.inner.journal(kind, json!({"subagent_id": self.subagent_id, "entry": entry}));
    }

    fn investigation(&self) -> String {
        self.inner.investigation()
    }

    fn clean_room(&self) -> bool {
        self.inner.clean_room()
    }

    fn title(&self, id: &str) -> String {
        self.inner.title(id)
    }

    fn effects(&self, id: &str) -> Effects {
        self.inner.effects(id)
    }

    fn skill_context(&self, _user_intent: &str) -> SkillSelectionContext {
        self.skill_ctx.clone()
    }

    fn config_dir(&self) -> Option<PathBuf> {
        self.inner.config_dir()
    }

    fn spill_dir(&self) -> Option<PathBuf> {
        self.inner.spill_dir()
    }

    fn workflow_summary(&self) -> Option<String> {
        self.inner.workflow_summary()
    }

    fn evidence_summary(&self) -> Option<String> {
        self.inner.evidence_summary()
    }
}

/// Bounded concurrency semaphore using `craft_anything_platform::sync::Mutex` and cancellable
/// one-shot channel handoffs (zero busy-spin, instant wakeup, immediate cancellation response).
struct ConcurrencyGate {
    max: usize,
    state: Mutex<GateState>,
}

struct GateState {
    active: usize,
    waiters: VecDeque<Sender<()>>,
}

struct ConcurrencyPermit {
    gate: Arc<ConcurrencyGate>,
}

impl ConcurrencyGate {
    fn new(max: usize) -> Arc<Self> {
        Arc::new(Self { max: max.max(1), state: Mutex::new(GateState { active: 0, waiters: VecDeque::new() }) })
    }

    fn acquire(self: &Arc<Self>, stop: &Stop, cancel: &CancelToken) -> Option<ConcurrencyPermit> {
        if stop.is_stopped() || cancel.is_cancelled() {
            return None;
        }
        let rx = {
            let mut g = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if g.active < self.max {
                g.active += 1;
                return Some(ConcurrencyPermit { gate: self.clone() });
            }
            let (tx, rx) = mpsc::channel();
            g.waiters.push_back(tx);
            rx
        };
        loop {
            match rx.recv_timeout(Duration::from_millis(20)) {
                Ok(()) => {
                    // Ownership of an active slot was handed directly to us.
                    let permit = ConcurrencyPermit { gate: self.clone() };
                    if stop.is_stopped() || cancel.is_cancelled() {
                        drop(permit);
                        return None;
                    }
                    return Some(permit);
                }
                Err(RecvTimeoutError::Timeout) => {
                    if stop.is_stopped() || cancel.is_cancelled() {
                        return None;
                    }
                }
                Err(RecvTimeoutError::Disconnected) => return None,
            }
        }
    }

    fn release(&self) {
        let mut g = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while let Some(waiter) = g.waiters.pop_front() {
            if waiter.send(()).is_ok() {
                // Slot transferred directly to waiter; active count stays unchanged.
                return;
            }
        }
        g.active = g.active.saturating_sub(1);
    }
}

impl Drop for ConcurrencyPermit {
    fn drop(&mut self) {
        self.gate.release();
    }
}

struct DispatchRecord {
    count: usize,
    task_ids: Vec<String>,
}

struct SubagentEntry {
    id: String,
    name: String,
    skills: Vec<String>,
    allowed_toolsets: Vec<String>,
    stop: Stop,
    cancel: CancelToken,
    handoff: Arc<Mutex<Option<SubagentHandoff>>>,
    handle: Option<JoinHandle<()>>,
    collected: bool,
}

/// In-process concurrent subagent manager owned by a parent [`crate::agent::AgentLoop`] and shared
/// with [`crate::agent::ApiConversation`] for immediate stop propagation.
pub struct SubagentManager {
    cfg: SubagentManagerConfig,
    gate: Arc<ConcurrencyGate>,
    seq: AtomicU64,
    entries: Mutex<HashMap<String, SubagentEntry>>,
    order: Mutex<Vec<String>>,
    dispatches: Mutex<HashMap<String, DispatchRecord>>,
}

impl Default for SubagentManager {
    fn default() -> Self {
        Self::new(SubagentManagerConfig::default())
    }
}

impl SubagentManager {
    pub fn new(cfg: SubagentManagerConfig) -> Self {
        let max_concurrency = cfg.max_concurrency.max(1);
        let duplicate_dispatch_limit = cfg.duplicate_dispatch_limit.max(1);
        let cfg = SubagentManagerConfig { max_concurrency, duplicate_dispatch_limit, ..cfg };
        Self {
            cfg,
            gate: ConcurrencyGate::new(max_concurrency),
            seq: AtomicU64::new(0),
            entries: Mutex::new(HashMap::new()),
            order: Mutex::new(Vec::new()),
            dispatches: Mutex::new(HashMap::new()),
        }
    }

    pub fn config(&self) -> SubagentManagerConfig {
        self.cfg
    }

    /// Number of currently running (not yet finished) subagents.
    pub fn running_count(&self) -> usize {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.values().filter(|e| e.handoff.lock().unwrap_or_else(PoisonError::into_inner).is_none()).count()
    }

    /// Spawn a batch of subagent tasks concurrently, enforcing duplicate-dispatch circuit breaking,
    /// skill/toolset auto-routing, bounded concurrency, and cascading cancellation.
    pub(crate) fn spawn_batch(&self, specs: Vec<SubagentSpec>, env: SubagentLaunchEnv<'_>) -> Result<SubagentSpawnReport, ToolError> {
        if specs.is_empty() {
            return Err(ToolError::invalid("task_spawn requires at least one task in `tasks`."));
        }
        let available_toolsets = env.host.toolsets();
        let config_dir = env.base_cfg.skill_config_dir.clone().or_else(|| env.host.config_dir());

        let mut spawned = Vec::new();
        let mut rejected = Vec::new();

        for spec in specs {
            let display_name = if spec.name.trim().is_empty() { "subtask".to_string() } else { spec.name.trim().to_string() };
            if spec.task.trim().is_empty() {
                rejected.push(SubagentSpawnRejected { name: display_name, code: "invalid_task".into(), reason: "Task description must not be empty.".into() });
                continue;
            }

            // Duplicate-dispatch circuit breaker check.
            let fingerprint = normalize_task_fingerprint(&spec);
            {
                let dispatches = self.dispatches.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(rec) = dispatches.get(&fingerprint)
                    && rec.count >= self.cfg.duplicate_dispatch_limit
                {
                    let short_fp = fingerprint.get(..12).unwrap_or(&fingerprint);
                    rejected.push(SubagentSpawnRejected {
                        name: display_name,
                        code: "duplicate_dispatch".into(),
                        reason: format!(
                            "Duplicate-dispatch circuit breaker tripped (fingerprint {short_fp}): equivalent task was already dispatched {} time(s) [{}], reaching limit {}. Read existing handoff results or narrow/change the task scope before spawning again.",
                            rec.count,
                            rec.task_ids.join(", "),
                            self.cfg.duplicate_dispatch_limit
                        ),
                    });
                    continue;
                }
            }

            // Resolve skill & toolset routing for this task.
            let routing = match resolve_subagent_routing(&spec, &available_toolsets, config_dir.as_deref()) {
                Ok(r) => r,
                Err(e) => {
                    rejected.push(SubagentSpawnRejected { name: display_name, code: "invalid_routing".into(), reason: e.message });
                    continue;
                }
            };

            let max_turns = if spec.max_turns == 0 { self.cfg.default_max_turns.max(1) } else { spec.max_turns };
            let context_tokens = if spec.context_tokens == 0 { self.cfg.default_context_tokens } else { spec.context_tokens };

            // Fork independent ChatModel handles from the parent's backend chain.
            let child_chain: Vec<ModelSlot> = env.chain.iter().filter_map(|slot| slot.fork_for_subagent(max_turns, context_tokens)).collect();
            if child_chain.is_empty() {
                rejected.push(SubagentSpawnRejected {
                    name: display_name,
                    code: "model_unavailable".into(),
                    reason: "Active AI backend cannot fork concurrent handles for subagents.".into(),
                });
                continue;
            }

            // Allocate unique subagent ID.
            let id = self.allocate_id(&spec.id, &display_name);

            // Commit dispatch count now that validation succeeded.
            {
                let mut dispatches = self.dispatches.lock().unwrap_or_else(PoisonError::into_inner);
                let rec = dispatches.entry(fingerprint).or_insert_with(|| DispatchRecord { count: 0, task_ids: Vec::new() });
                rec.count += 1;
                rec.task_ids.push(id.clone());
            }

            let child_cancel = CancelToken::default();
            let child_stop = Stop::with_cancel_and_parent(child_cancel.clone(), env.parent_cancel.clone(), env.parent_stop.clone());
            let allowed_ids: Vec<String> = routing.allowed_toolsets.iter().map(|t| t.id().to_string()).collect();

            let scoped_host: Arc<dyn ToolHost> = Arc::new(ScopedToolHost::new(
                env.host.clone(),
                id.clone(),
                routing.allowed_toolsets.clone(),
                spec.policy,
                routing.skill_context.clone(),
                env.parent_cancel.clone(),
            ));

            let handoff_slot: Arc<Mutex<Option<SubagentHandoff>>> = Arc::new(Mutex::new(None));
            let gate = self.gate.clone();
            let parent_events = env.parent_events.clone();
            let waiters = env.waiters.clone();
            let prompt_waiters = env.prompt_waiters.clone();
            let child_cfg = LoopConfig {
                beginner: env.base_cfg.beginner,
                prices: env.base_cfg.prices.clone(),
                transcript: None,
                deep: env.base_cfg.deep,
                context_tokens,
                lean_for_local: false,
                logs: None,
                notes: None,
                detach_workspace_investigation: false,
                auto_advance_max: 0,
                protocol_leak_max: env.base_cfg.protocol_leak_max,
                transient_retry_max: env.base_cfg.transient_retry_max,
                zero_progress_limit: env.base_cfg.zero_progress_limit,
                repeat_failure_limit: env.base_cfg.repeat_failure_limit,
                spill_dir: env.base_cfg.spill_dir.clone(),
                skill_config_dir: env.base_cfg.skill_config_dir.clone(),
                skill_workspace_dir: env.base_cfg.skill_workspace_dir.clone(),
                subagent_max_concurrency: 1,
                subagent_duplicate_limit: 1,
            };

            let task_summary: String = spec.task.trim().chars().take(240).collect();
            let _ = parent_events.send(AgentEvent::SubagentStarted {
                id: id.clone(),
                name: display_name.clone(),
                skills: routing.skill_ids.clone(),
                task: task_summary.clone(),
            });

            let thread_id = id.clone();
            let thread_name = display_name.clone();
            let thread_skills = routing.skills.clone();
            let thread_skill_ids = routing.skill_ids.clone();
            let thread_allowed_toolsets = routing.allowed_toolsets.clone();
            let thread_allowed_ids = allowed_ids.clone();
            let thread_policy = spec.policy;
            let thread_task = build_subagent_user_prompt(&spec);
            let thread_stop = child_stop.clone();
            let thread_cancel = child_cancel.clone();
            let thread_handoff_slot = handoff_slot.clone();

            let handle = std::thread::Builder::new()
                .name(format!("ai-sub-{thread_id}"))
                .spawn(move || {
                    let observed_evidence = Arc::new(Mutex::new(Vec::new()));
                    let tool_calls = Arc::new(AtomicU32::new(0));
                    let last_error = Arc::new(Mutex::new(None));
                    let final_text = Arc::new(Mutex::new(String::new()));

                    let runtime_ctx = SubagentRuntimeContext {
                        id: thread_id.clone(),
                        name: thread_name.clone(),
                        policy: thread_policy,
                        parent_events: parent_events.clone(),
                        observed_evidence: observed_evidence.clone(),
                        tool_calls: tool_calls.clone(),
                        last_error: last_error.clone(),
                        final_text: final_text.clone(),
                    };

                    let outcome = match gate.acquire(&thread_stop, &thread_cancel) {
                        None => SubagentRunOutcome {
                            final_text: String::new(),
                            error: Some("Cancelled before acquiring execution slot.".into()),
                            cancelled: true,
                            turns_used: 0,
                            tool_calls: 0,
                            evidence_ids: Vec::new(),
                        },
                        Some(_permit) => {
                            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                run_subagent_loop(
                                    scoped_host,
                                    child_chain,
                                    child_cfg,
                                    thread_allowed_toolsets,
                                    thread_skills,
                                    runtime_ctx,
                                    waiters,
                                    prompt_waiters,
                                    thread_stop.clone(),
                                    thread_cancel.clone(),
                                    &thread_task,
                                )
                            }));
                            match res {
                                Ok(out) => out,
                                Err(_) => SubagentRunOutcome {
                                    final_text: String::new(),
                                    error: Some("Subagent worker panicked safely and was terminated.".into()),
                                    cancelled: false,
                                    turns_used: 0,
                                    tool_calls: tool_calls.load(Ordering::Relaxed),
                                    evidence_ids: observed_evidence.lock().unwrap_or_else(PoisonError::into_inner).clone(),
                                },
                            }
                        }
                    };

                    let status = if outcome.cancelled || thread_stop.is_stopped() || thread_cancel.is_cancelled() {
                        SubagentStatus::Cancelled
                    } else if outcome.error.is_some() {
                        SubagentStatus::Failed
                    } else {
                        SubagentStatus::Completed
                    };

                    let handoff = parse_subagent_handoff(
                        thread_id.clone(),
                        thread_name.clone(),
                        status,
                        thread_skill_ids,
                        thread_allowed_ids,
                        &outcome.final_text,
                        &outcome.evidence_ids,
                        outcome.error,
                        outcome.turns_used,
                        outcome.tool_calls,
                    );

                    *thread_handoff_slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(handoff.clone());
                    let _ = parent_events.send(AgentEvent::SubagentFinished {
                        id: handoff.id.clone(),
                        name: handoff.name.clone(),
                        ok: handoff.status.is_ok(),
                        summary: handoff.final_summary.clone(),
                        evidence_ids: handoff.evidence_ids.clone(),
                        handoff: Box::new(handoff),
                    });
                })
                .map_err(|e| ToolError::internal(format!("Couldn't start subagent thread for `{id}`: {e}")))?;

            let entry = SubagentEntry {
                id: id.clone(),
                name: display_name.clone(),
                skills: routing.skill_ids.clone(),
                allowed_toolsets: allowed_ids.clone(),
                stop: child_stop,
                cancel: child_cancel,
                handoff: handoff_slot,
                handle: Some(handle),
                collected: false,
            };
            self.entries.lock().unwrap_or_else(PoisonError::into_inner).insert(id.clone(), entry);
            self.order.lock().unwrap_or_else(PoisonError::into_inner).push(id.clone());

            spawned.push(SubagentSpawnRecord {
                id,
                name: display_name,
                skills: routing.skill_ids,
                allowed_toolsets: allowed_ids,
                policy: spec.policy,
                max_turns,
            });
        }

        let running_count = self.running_count();
        Ok(SubagentSpawnReport { spawned, rejected, running_count })
    }

    /// Wait for specified subagents (or all uncollected subagents when `task_ids` is empty) to
    /// finish and return their structured [`SubagentHandoff`] payloads plus merged evidence IDs.
    pub fn wait(
        &self,
        task_ids: &[String],
        timeout: Option<Duration>,
        parent_stop: &Stop,
        parent_cancel: &CancelToken,
    ) -> Result<SubagentWaitReport, ToolError> {
        let targets = self.resolve_wait_targets(task_ids)?;
        if targets.is_empty() {
            return Ok(SubagentWaitReport { handoffs: Vec::new(), evidence_ids: Vec::new(), timed_out: false, pending_ids: Vec::new() });
        }

        let deadline = timeout.map(|d| Instant::now() + d);
        loop {
            if parent_stop.is_stopped() || parent_cancel.is_cancelled() {
                self.cancel_all();
                return Ok(self.collect_targets(&targets, true));
            }

            let all_done = {
                let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
                targets.iter().all(|id| entries.get(id).is_none_or(|e| e.handoff.lock().unwrap_or_else(PoisonError::into_inner).is_some()))
            };
            if all_done {
                return Ok(self.collect_targets(&targets, false));
            }
            if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                return Ok(self.collect_targets(&targets, false));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Cancel specified subagents (or all running subagents when `all` is true) and join their
    /// threads so no background worker leaks.
    pub fn cancel_tasks(&self, task_ids: &[String], all: bool) -> SubagentCancelReport {
        let target_ids: Vec<String> = if all { self.order.lock().unwrap_or_else(PoisonError::into_inner).clone() } else { task_ids.to_vec() };

        let mut cancelled = Vec::new();
        let mut already_finished = Vec::new();
        let mut not_found = Vec::new();
        let mut handles_to_join: Vec<JoinHandle<()>> = Vec::new();

        {
            let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            for id in target_ids {
                let Some(entry) = entries.get_mut(&id) else {
                    if !all {
                        not_found.push(id);
                    }
                    continue;
                };
                let finished = entry.handoff.lock().unwrap_or_else(PoisonError::into_inner).is_some();
                if finished {
                    if !all {
                        already_finished.push(id);
                    }
                } else {
                    entry.stop.stop();
                    entry.cancel.cancel();
                    cancelled.push(id);
                }
                if let Some(h) = entry.handle.take() {
                    handles_to_join.push(h);
                }
            }
        }

        for h in handles_to_join {
            let _ = h.join();
        }

        SubagentCancelReport { cancelled, already_finished, not_found }
    }

    /// Signal cancellation to a single running subagent without blocking (safe to call from UI
    /// threads). Shares the exact same `stop` / `cancel` tokens as [`Self::cancel_tasks`].
    /// Returns `true` when the subagent existed and was still running.
    pub fn cancel_one(&self, subagent_id: &str) -> bool {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = entries.get(subagent_id) else {
            return false;
        };
        if entry.handoff.lock().unwrap_or_else(PoisonError::into_inner).is_some() {
            return false;
        }
        entry.stop.stop();
        entry.cancel.cancel();
        true
    }

    /// Signal cancellation to every tracked subagent without blocking (safe to call from
    /// [`crate::Conversation::stop`] on the UI thread).
    pub fn cancel_all(&self) {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        for entry in entries.values() {
            entry.stop.stop();
            entry.cancel.cancel();
        }
    }

    /// Cancel every tracked subagent and join all worker threads. Called when a parent turn ends
    /// or the conversation drops so no background subagent thread ever leaks.
    pub fn cancel_and_join_all(&self) {
        let mut handles = Vec::new();
        {
            let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            for entry in entries.values_mut() {
                entry.stop.stop();
                entry.cancel.cancel();
                if let Some(h) = entry.handle.take() {
                    handles.push(h);
                }
            }
        }
        for h in handles {
            let _ = h.join();
        }
    }

    fn allocate_id(&self, requested: &str, name: &str) -> String {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let req = sanitize_slug(requested);
        if !req.is_empty() && !entries.contains_key(&req) {
            return req;
        }
        let slug = sanitize_slug(name);
        loop {
            let n = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
            let candidate = if slug.is_empty() { format!("sub_{n}") } else { format!("sub_{n}_{slug}") };
            if !entries.contains_key(&candidate) {
                return candidate;
            }
        }
    }

    fn resolve_wait_targets(&self, task_ids: &[String]) -> Result<Vec<String>, ToolError> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if !task_ids.is_empty() {
            let mut out = Vec::new();
            for id in task_ids {
                if !entries.contains_key(id) {
                    return Err(ToolError::invalid(format!("Unknown subagent task_id {id:?}.")));
                }
                if !out.contains(id) {
                    out.push(id.clone());
                }
            }
            return Ok(out);
        }
        let order = self.order.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(order.iter().filter(|id| entries.get(*id).is_some_and(|e| !e.collected)).cloned().collect())
    }

    fn collect_targets(&self, targets: &[String], join_all_now: bool) -> SubagentWaitReport {
        let mut handles_to_join = Vec::new();
        if join_all_now {
            let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            for id in targets {
                if let Some(e) = entries.get_mut(id)
                    && let Some(h) = e.handle.take()
                {
                    handles_to_join.push(h);
                }
            }
        } else {
            let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            for id in targets {
                if let Some(e) = entries.get_mut(id)
                    && e.handoff.lock().unwrap_or_else(PoisonError::into_inner).is_some()
                    && let Some(h) = e.handle.take()
                {
                    handles_to_join.push(h);
                }
            }
        }
        for h in handles_to_join {
            let _ = h.join();
        }

        let mut handoffs = Vec::new();
        let mut evidence_ids = Vec::new();
        let mut pending_ids = Vec::new();

        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        for id in targets {
            let Some(entry) = entries.get_mut(id) else { continue };
            let maybe = entry.handoff.lock().unwrap_or_else(PoisonError::into_inner).clone();
            match maybe {
                Some(h) => {
                    entry.collected = true;
                    for ev in &h.evidence_ids {
                        if !evidence_ids.iter().any(|x| x == ev) {
                            evidence_ids.push(ev.clone());
                        }
                    }
                    handoffs.push(h);
                }
                None if join_all_now => {
                    entry.collected = true;
                    handoffs.push(SubagentHandoff {
                        id: entry.id.clone(),
                        name: entry.name.clone(),
                        status: SubagentStatus::Cancelled,
                        skills: entry.skills.clone(),
                        allowed_toolsets: entry.allowed_toolsets.clone(),
                        sample_summary: String::new(),
                        target_locations: Vec::new(),
                        evidence_ids: Vec::new(),
                        hypotheses: Vec::new(),
                        experiments: Vec::new(),
                        remaining_acceptance: Vec::new(),
                        final_summary: "Subagent cancelled.".into(),
                        error: Some("Cancelled by parent.".into()),
                        turns_used: 0,
                        tool_calls: 0,
                    });
                }
                None => pending_ids.push(id.clone()),
            }
        }

        let timed_out = !pending_ids.is_empty();
        SubagentWaitReport { handoffs, evidence_ids, timed_out, pending_ids }
    }
}

impl Drop for SubagentManager {
    fn drop(&mut self) {
        self.cancel_and_join_all();
    }
}

fn sanitize_slug(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_sep = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep && !out.is_empty() {
            out.push('_');
            prev_sep = true;
        }
        if out.len() >= 28 {
            break;
        }
    }
    out.trim_end_matches('_').to_string()
}

fn build_subagent_user_prompt(spec: &SubagentSpec) -> String {
    let mut parts = vec![format!("Subtask: {} ({})", spec.name.trim(), spec.policy.as_str())];
    if let Some(scope) = spec.target_scope.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(format!("Target scope: {scope}"));
    }
    if !spec.format_hints.is_empty() {
        parts.push(format!("Format hints: {}", spec.format_hints.join(", ")));
    }
    parts.push(format!("Assignment:\n{}", spec.task.trim()));
    parts.push(
        "Return a concise final answer containing a JSON block with keys: \
         sample_summary, target_locations, evidence_ids, hypotheses, experiments, remaining_acceptance, final_summary."
            .to_string(),
    );
    parts.join("\n\n")
}

/// Meta-tool definitions exposed to the root parent [`crate::agent::AgentLoop`].
pub fn meta_tool_defs() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: TASK_SPAWN_TOOL.into(),
            description: "Spawn one or more isolated reverse-engineering subagents in parallel. Automatically selects domain skills and restricted toolsets per subtask when omitted. Follow with task_wait to collect structured handoffs and evidence IDs.".into(),
            schema: json!({
                "type": "object",
                "properties": {
                    "tasks": {
                        "type": "array",
                        "minItems": 1,
                        "description": "Batch of independent reverse-engineering subtasks to run in parallel.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": {"type": "string", "description": "Optional unique task id; auto-generated when omitted."},
                                "name": {"type": "string", "description": "Short subtask name (e.g. 'apk-dex', 'native-so')."},
                                "task": {"type": "string", "description": "Concrete, self-contained reverse-engineering task."},
                                "target_scope": {"type": "string", "description": "Optional target file, class, binary, or endpoint focus."},
                                "format_hints": {"type": "array", "items": {"type": "string"}, "description": "Optional format hints such as ['apk','dex'] or ['elf','so']."},
                                "autoload_skills": {"type": "array", "items": {"type": "string"}, "description": "Optional explicit skill IDs; inferred automatically when omitted."},
                                "allowed_toolsets": {"type": "array", "items": {"type": "string"}, "description": "Optional toolset IDs whitelist; derived from selected skills when omitted."},
                                "policy": {"type": "string", "enum": ["read_only", "restricted"], "description": "Permission policy: 'read_only' (default) or 'restricted' (consent-gated tools bubble approval to parent)."},
                                "max_turns": {"type": "integer", "minimum": 1, "description": "Optional per-subagent turn budget."},
                                "context_tokens": {"type": "integer", "minimum": 0, "description": "Optional per-subagent context token budget."}
                            },
                            "required": ["name", "task"]
                        }
                    }
                },
                "required": ["tasks"]
            }),
        },
        ToolDef {
            name: TASK_WAIT_TOOL.into(),
            description: "Wait for specified running subagents (or all uncollected subagents when task_ids is omitted) to finish and return their structured SubagentHandoff records and merged evidence_ids.".into(),
            schema: json!({
                "type": "object",
                "properties": {
                    "task_ids": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional specific subagent IDs to wait for; omit to wait for all uncollected subagents."
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional wait timeout in milliseconds."
                    }
                }
            }),
        },
        ToolDef {
            name: TASK_CANCEL_TOOL.into(),
            description: "Immediately cancel one or more running subagents by task_ids (or cancel all running subagents when all=true).".into(),
            schema: json!({
                "type": "object",
                "properties": {
                    "task_ids": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Subagent IDs to cancel."
                    },
                    "all": {
                        "type": "boolean",
                        "description": "Set true to cancel all currently running subagents."
                    }
                }
            }),
        },
    ]
}

/// Parse `task_spawn` JSON arguments into a list of [`SubagentSpec`]s.
pub fn parse_spawn_input(input: &Value) -> Result<Vec<SubagentSpec>, ToolError> {
    if let Some(tasks_val) = input.get("tasks") {
        let specs: Vec<SubagentSpec> =
            serde_json::from_value(tasks_val.clone()).map_err(|e| ToolError::invalid(format!("Invalid task_spawn `tasks` payload: {e}")))?;
        if specs.is_empty() {
            return Err(ToolError::invalid("task_spawn `tasks` must contain at least one task."));
        }
        return Ok(specs);
    }
    if input.get("task").and_then(Value::as_str).is_some() {
        let spec: SubagentSpec = serde_json::from_value(input.clone()).map_err(|e| ToolError::invalid(format!("Invalid task_spawn payload: {e}")))?;
        return Ok(vec![spec]);
    }
    Err(ToolError::invalid("task_spawn requires a non-empty `tasks` array."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_fingerprint_normalizes_whitespace_case_and_ignores_name() {
        let a = SubagentSpec {
            id: "sub_a".into(),
            name: "apk-1".into(),
            task: "  Inspect   AndroidManifest.xml and DEX classes! ".into(),
            target_scope: Some("App.APK ".into()),
            format_hints: vec!["DEX".into(), "apk".into()],
            autoload_skills: Vec::new(),
            allowed_toolsets: vec!["android".into(), "core".into()],
            policy: SubagentPolicy::ReadOnly,
            max_turns: 8,
            context_tokens: 0,
        };
        let b = SubagentSpec {
            id: "sub_b".into(),
            name: "different-name".into(),
            task: "inspect androidmanifest.xml and dex classes".into(),
            target_scope: Some("app.apk".into()),
            format_hints: vec!["apk".into(), "dex".into(), "apk".into()],
            autoload_skills: Vec::new(),
            allowed_toolsets: vec!["core".into(), "android".into()],
            policy: SubagentPolicy::ReadOnly,
            max_turns: 16,
            context_tokens: 16_000,
        };
        assert_eq!(normalize_task_fingerprint(&a), normalize_task_fingerprint(&b));

        let mut c = b.clone();
        c.policy = SubagentPolicy::Restricted;
        assert_ne!(normalize_task_fingerprint(&a), normalize_task_fingerprint(&c));
    }

    #[test]
    fn routing_selects_domain_skills_and_restricted_toolsets_per_task() {
        let all = Toolset::ALL.to_vec();
        let apk = SubagentSpec {
            id: String::new(),
            name: "apk-dex".into(),
            task: "Analyze Android APK manifest and DEX entry points".into(),
            target_scope: Some("sample.apk".into()),
            format_hints: vec!["apk".into(), "dex".into()],
            autoload_skills: Vec::new(),
            allowed_toolsets: Vec::new(),
            policy: SubagentPolicy::ReadOnly,
            max_turns: 0,
            context_tokens: 0,
        };
        let apk_route = resolve_subagent_routing(&apk, &all, None).unwrap();
        assert!(apk_route.skill_ids.iter().any(|s| s == skills::ID_ANDROID), "{:?}", apk_route.skill_ids);
        assert!(!apk_route.skill_ids.iter().any(|s| s == skills::ID_NATIVE_BINARY), "{:?}", apk_route.skill_ids);
        assert!(apk_route.allowed_toolsets.contains(&Toolset::Android));
        assert!(!apk_route.allowed_toolsets.contains(&Toolset::Native));

        let elf = SubagentSpec {
            id: String::new(),
            name: "native-elf".into(),
            task: "Inspect ELF sections and disassemble crypto_init".into(),
            target_scope: Some("libcrypto.so".into()),
            format_hints: vec!["elf".into()],
            autoload_skills: Vec::new(),
            allowed_toolsets: Vec::new(),
            policy: SubagentPolicy::ReadOnly,
            max_turns: 0,
            context_tokens: 0,
        };
        let elf_route = resolve_subagent_routing(&elf, &all, None).unwrap();
        assert!(elf_route.skill_ids.iter().any(|s| s == skills::ID_NATIVE_BINARY), "{:?}", elf_route.skill_ids);
        assert!(!elf_route.skill_ids.iter().any(|s| s == skills::ID_ANDROID), "{:?}", elf_route.skill_ids);
        assert!(elf_route.allowed_toolsets.contains(&Toolset::Native));
        assert!(!elf_route.allowed_toolsets.contains(&Toolset::Android));
    }

    #[test]
    fn parse_handoff_extracts_structured_json_and_merges_evidence_ids() {
        let raw = r#"Done inspecting the APK.
```json
{
  "sample_summary": "Android APK v2.1 with JNI bridge",
  "target_locations": ["com.example.Auth.sign", "lib/arm64-v8a/libsign.so"],
  "evidence_ids": ["ev_json_2", "ev_obs_1"],
  "hypotheses": ["Signature uses HMAC-SHA256 inside native layer"],
  "experiments": ["Inspected DEX methods and JNI declarations"],
  "remaining_acceptance": ["Verify native key derivation in libsign.so"],
  "final_summary": "Located JNI sign bridge and native library."
}
```"#;
        let handoff = parse_subagent_handoff(
            "sub_1_apk".into(),
            "apk".into(),
            SubagentStatus::Completed,
            vec!["android-reverse".into()],
            vec!["core".into(), "android".into()],
            raw,
            &["ev_obs_1".into()],
            None,
            2,
            3,
        );
        assert_eq!(handoff.status, SubagentStatus::Completed);
        assert_eq!(handoff.sample_summary, "Android APK v2.1 with JNI bridge");
        assert_eq!(handoff.evidence_ids, vec!["ev_obs_1", "ev_json_2"]);
        assert_eq!(handoff.target_locations.len(), 2);
        assert_eq!(handoff.remaining_acceptance, vec!["Verify native key derivation in libsign.so"]);
    }

    #[test]
    fn forbidden_tools_always_block_workflow_signoff_waivers_cleanup_and_recursion() {
        for forbidden in SUBAGENT_FORBIDDEN_TOOLS {
            assert!(is_forbidden_for_subagent(forbidden), "{forbidden} must be forbidden");
        }
        assert!(!is_forbidden_for_subagent("core_target_triage"));
        assert!(!is_forbidden_for_subagent("android_package_show"));
        assert!(!is_forbidden_for_subagent("native_layout_show"));
    }

    #[test]
    fn cancel_one_signals_only_target_running_subagent() {
        let mgr = SubagentManager::default();
        let stop_a = Stop::default();
        let cancel_a = CancelToken::default();
        let stop_b = Stop::default();
        let cancel_b = CancelToken::default();
        let finished_handoff =
            parse_subagent_handoff("sub_done".into(), "done".into(), SubagentStatus::Completed, Vec::new(), Vec::new(), "finished", &[], None, 1, 0);
        {
            let mut entries = mgr.entries.lock().unwrap_or_else(PoisonError::into_inner);
            entries.insert(
                "sub_a".into(),
                SubagentEntry {
                    id: "sub_a".into(),
                    name: "alpha".into(),
                    skills: Vec::new(),
                    allowed_toolsets: Vec::new(),
                    stop: stop_a.clone(),
                    cancel: cancel_a.clone(),
                    handoff: Arc::new(Mutex::new(None)),
                    handle: None,
                    collected: false,
                },
            );
            entries.insert(
                "sub_b".into(),
                SubagentEntry {
                    id: "sub_b".into(),
                    name: "beta".into(),
                    skills: Vec::new(),
                    allowed_toolsets: Vec::new(),
                    stop: stop_b.clone(),
                    cancel: cancel_b.clone(),
                    handoff: Arc::new(Mutex::new(None)),
                    handle: None,
                    collected: false,
                },
            );
            entries.insert(
                "sub_done".into(),
                SubagentEntry {
                    id: "sub_done".into(),
                    name: "done".into(),
                    skills: Vec::new(),
                    allowed_toolsets: Vec::new(),
                    stop: Stop::default(),
                    cancel: CancelToken::default(),
                    handoff: Arc::new(Mutex::new(Some(finished_handoff))),
                    handle: None,
                    collected: false,
                },
            );
        }

        assert!(!mgr.cancel_one("sub_missing"));
        assert!(!mgr.cancel_one("sub_done"));
        assert!(mgr.cancel_one("sub_a"));
        assert!(stop_a.is_stopped());
        assert!(cancel_a.is_cancelled());
        assert!(!stop_b.is_stopped());
        assert!(!cancel_b.is_cancelled());
    }
}
