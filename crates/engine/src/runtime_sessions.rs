//! Unified runtime session registry for dynamic instrumentation and debugging backends
//! (Frida, Browser, DAP, IDA, Ghidra, Unidbg, Generic).
//!
//! Persists sanitized session metadata, heartbeats, timeout stale detection, deterministic
//! `RestorePlan` generation, and bounded `UniversalDynamicEvent` ring buffers inside
//! `<project.cany>/runtime_sessions/` (or session memory when no project is open).

use crate::journal;
use crate::project::write_atomic;
use crate::session::Session;
use craft_anything_evidence::{ErrorCode, ToolError, sha256_hex};
use craft_anything_platform::sync::Mutex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError};

pub const DEFAULT_STALE_TIMEOUT_SEC: u64 = 300;
pub const MIN_STALE_TIMEOUT_SEC: u64 = 10;
pub const MAX_REGISTRY_SESSIONS: usize = 100;
pub const DEFAULT_MAX_DYNAMIC_EVENT_CAPACITY: usize = 1000;
const MAX_METADATA_STRING_LEN: usize = 4096;
const MAX_SANITIZE_DEPTH: usize = 5;

const LIVE_HANDLE_KEYS: &[&str] =
    &["socket", "stream", "stdin", "stdout", "stderr", "_handle", "handle", "pipe", "child_process", "process_handle", "listeners"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeSessionKind {
    Frida,
    Browser,
    Dap,
    Ida,
    Ghidra,
    Unidbg,
    Generic,
}

impl RuntimeSessionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            RuntimeSessionKind::Frida => "frida",
            RuntimeSessionKind::Browser => "browser",
            RuntimeSessionKind::Dap => "dap",
            RuntimeSessionKind::Ida => "ida",
            RuntimeSessionKind::Ghidra => "ghidra",
            RuntimeSessionKind::Unidbg => "unidbg",
            RuntimeSessionKind::Generic => "generic",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeSessionStatus {
    #[default]
    Active,
    Idle,
    Stale,
    Closed,
    Failed,
    Unknown,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeSessionStatusSource {
    #[default]
    Registered,
    Heartbeat,
    CallerReported,
    StaleTimeout,
    MetadataProbe,
    Restored,
    Closed,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RuntimeSessionRecoveryHint {
    pub restore_tool: String,
    pub restore_action: String,
    #[serde(default)]
    pub restore_params: Value,
    #[serde(default)]
    pub instructions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prerequisites: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RestorePlan {
    pub session_id: String,
    pub kind: RuntimeSessionKind,
    pub status: RuntimeSessionStatus,
    pub can_restore: bool,
    pub restore_tool: String,
    pub restore_action: String,
    pub restore_params: Value,
    pub instructions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prerequisites: Vec<String>,
    pub reasoning: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DynamicEventSource {
    Frida,
    Browser,
    Dap,
    Ida,
    Ghidra,
    Unidbg,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DynamicEventKind {
    Stdout,
    Stderr,
    Message,
    Trace,
    Lifecycle,
    Error,
    Network,
    Crypto,
    Storage,
    Dom,
    Breakpoint,
    Step,
    Custom,
}

/// Normalized dynamic event stored in a bounded per-session ring buffer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct UniversalDynamicEvent {
    pub id: String,
    pub source: DynamicEventSource,
    pub session_id: String,
    pub seq: u64,
    pub timestamp: String,
    pub kind: DynamicEventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

/// Input payload for appending a dynamic event to a runtime session.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DynamicEventInput {
    pub source: DynamicEventSource,
    pub kind: DynamicEventKind,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub payload: Option<Value>,
    #[serde(default)]
    pub raw: Option<String>,
    #[serde(default)]
    pub metadata: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RuntimeSessionRecord {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub kind: RuntimeSessionKind,
    pub status: RuntimeSessionStatus,
    pub target_summary: String,
    #[serde(default)]
    pub target_details: Value,
    #[serde(default)]
    pub connection: Value,
    #[serde(default)]
    pub recovery_hints: Option<RuntimeSessionRecoveryHint>,
    pub created_at: String,
    pub updated_at: String,
    pub last_heartbeat_at: String,
    pub last_heartbeat_epoch_secs: u64,
    pub heartbeat_count: u64,
    pub stale_timeout_sec: u64,
    pub status_source: RuntimeSessionStatusSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    #[serde(default = "default_event_capacity")]
    pub max_event_capacity: usize,
    #[serde(default)]
    pub next_event_seq: u64,
    #[serde(default)]
    pub events: Vec<UniversalDynamicEvent>,
}

fn default_event_capacity() -> usize {
    DEFAULT_MAX_DYNAMIC_EVENT_CAPACITY
}

impl RuntimeSessionRecord {
    /// Evaluate timeout-based staleness at `now_secs`.
    /// Closed and Failed sessions are never overwritten to Stale.
    /// Returns `true` if status transitioned to `Stale`.
    pub fn evaluate_stale_at(&mut self, now_secs: u64) -> bool {
        if matches!(self.status, RuntimeSessionStatus::Closed | RuntimeSessionStatus::Failed) {
            return false;
        }
        let timeout = self.stale_timeout_sec.max(MIN_STALE_TIMEOUT_SEC);
        let elapsed = now_secs.saturating_sub(self.last_heartbeat_epoch_secs);
        if elapsed > timeout && self.status != RuntimeSessionStatus::Stale {
            self.status = RuntimeSessionStatus::Stale;
            self.status_source = RuntimeSessionStatusSource::StaleTimeout;
            return true;
        }
        false
    }

    /// Append events into the session's bounded buffer, retaining only the newest `max_event_capacity`.
    pub fn append_events(&mut self, inputs: Vec<DynamicEventInput>, now_iso: &str) -> Vec<UniversalDynamicEvent> {
        let cap = self.max_event_capacity.max(1);
        let mut appended = Vec::with_capacity(inputs.len());
        for ev in inputs {
            self.next_event_seq = self.next_event_seq.saturating_add(1);
            let seq = self.next_event_seq;
            let event = UniversalDynamicEvent {
                id: format!("evt_{}_{}", self.id, seq),
                source: ev.source,
                session_id: self.id.clone(),
                seq,
                timestamp: now_iso.to_string(),
                kind: ev.kind,
                channel: ev.channel,
                target: ev.target,
                payload: ev.payload.map(|v| sanitize_value(&v, 0)),
                raw: ev.raw.map(|s| truncate_str(&s, MAX_METADATA_STRING_LEN)),
                metadata: ev.metadata.map(|v| sanitize_value(&v, 0)),
            };
            self.events.push(event.clone());
            appended.push(event);
        }
        if self.events.len() > cap {
            let drain_count = self.events.len() - cap;
            self.events.drain(0..drain_count);
        }
        appended
    }
}

/// Input for registering a new runtime session.
#[derive(Debug, Clone)]
pub struct RegisterRuntimeSessionInput {
    pub id: Option<String>,
    pub name: Option<String>,
    pub kind: RuntimeSessionKind,
    pub target_summary: String,
    pub target_details: Value,
    pub connection: Value,
    pub recovery_hints: Option<RuntimeSessionRecoveryHint>,
    pub stale_timeout_sec: Option<u64>,
    pub max_event_capacity: Option<usize>,
    pub workflow_id: Option<String>,
    pub step_id: Option<String>,
    pub metadata: Option<Value>,
}

#[derive(Default)]
struct MemorySessionCache {
    sessions: BTreeMap<String, RuntimeSessionRecord>,
}

type Slot = Mutex<MemorySessionCache>;

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push_str("...(truncated)");
        out
    }
}

/// Sanitize arbitrary metadata/connection JSON: strip live IPC handle keys, redact secrets via
/// `journal::redacted`, cap recursion depth, and bound long strings.
pub fn sanitize_value(v: &Value, depth: usize) -> Value {
    if depth >= MAX_SANITIZE_DEPTH {
        return Value::String("<depth-capped>".into());
    }
    let redacted = if depth == 0 { journal::redacted(v) } else { v.clone() };
    match redacted {
        Value::Object(map) => {
            let mut clean = Map::new();
            for (k, val) in map {
                let low = k.to_ascii_lowercase();
                if LIVE_HANDLE_KEYS.contains(&low.as_str()) {
                    continue;
                }
                if low == "channel" && !val.is_string() {
                    continue;
                }
                clean.insert(k, sanitize_value(&val, depth + 1));
            }
            Value::Object(clean)
        }
        Value::Array(items) => Value::Array(items.into_iter().take(64).map(|x| sanitize_value(&x, depth + 1)).collect()),
        Value::String(s) => Value::String(truncate_str(&s, MAX_METADATA_STRING_LEN)),
        other => other,
    }
}

/// Build a deterministic [`RestorePlan`] for a runtime session record.
pub fn build_restore_plan(record: &RuntimeSessionRecord) -> RestorePlan {
    if let Some(hint) = &record.recovery_hints
        && !hint.restore_tool.trim().is_empty()
    {
        return RestorePlan {
            session_id: record.id.clone(),
            kind: record.kind,
            status: record.status,
            can_restore: true,
            restore_tool: hint.restore_tool.clone(),
            restore_action: hint.restore_action.clone(),
            restore_params: hint.restore_params.clone(),
            instructions: hint.instructions.clone(),
            prerequisites: hint.prerequisites.clone(),
            reasoning: "Using explicit session recovery hints.".into(),
        };
    }

    let has_key = |obj: &Value, keys: &[&str]| keys.iter().any(|k| obj.get(*k).is_some_and(|v| !v.is_null()));
    let details_or_conn = |keys: &[&str]| has_key(&record.target_details, keys) || has_key(&record.connection, keys);

    let (can_restore, restore_tool, restore_action, restore_params, instructions, prerequisites, reasoning) = match record.kind {
        RuntimeSessionKind::Frida => {
            let ok = details_or_conn(&["target", "pid", "package", "device", "spawn"]);
            (
                ok,
                "frida_session".into(),
                "attach".into(),
                json!({"target_details": record.target_details, "connection": record.connection}),
                vec!["Ensure target process or device is reachable, then re-attach Frida instrumentation.".into()],
                vec!["frida".into()],
                if ok {
                    "Frida session has sufficient target/connection metadata to re-attach.".into()
                } else {
                    "Missing target/pid/package metadata for Frida restore.".into()
                },
            )
        }
        RuntimeSessionKind::Browser => {
            let ok = details_or_conn(&["url", "cdp_url", "tab_name", "name", "port"]);
            (
                ok,
                "web_site_open".into(),
                "open".into(),
                json!({"target_details": record.target_details, "connection": record.connection}),
                vec!["Reopen target URL or reconnect to loopback CDP endpoint.".into()],
                vec!["chromium".into()],
                if ok { "Browser session carries URL/CDP connection details.".into() } else { "Missing URL or CDP endpoint metadata.".into() },
            )
        }
        RuntimeSessionKind::Dap => {
            let is_attach = record.connection.get("pid").is_some()
                || record.target_details.get("pid").is_some()
                || record.connection.get("mode").and_then(Value::as_str) == Some("attach");
            let ok = details_or_conn(&["program", "pid", "port", "binary"]);
            (
                ok,
                "gdb_session".into(),
                if is_attach { "attach".into() } else { "launch".into() },
                json!({"target_details": record.target_details, "connection": record.connection}),
                vec!["Restart or re-attach debugger adapter session using recorded target details.".into()],
                vec!["debugger".into()],
                if ok { "Debugger session carries program/pid/port details.".into() } else { "Missing program, pid, or port for debugger restore.".into() },
            )
        }
        RuntimeSessionKind::Ida => {
            let ok = details_or_conn(&["db", "idb", "path", "endpoint"]);
            (
                ok,
                "external_disasm".into(),
                "open".into(),
                json!({"target_details": record.target_details, "connection": record.connection}),
                vec!["Reopen IDA database or reconnect to IDA RPC bridge.".into()],
                vec!["ida".into()],
                if ok { "IDA database/endpoint path is recorded.".into() } else { "Missing IDA database path or endpoint.".into() },
            )
        }
        RuntimeSessionKind::Ghidra => {
            let ok = details_or_conn(&["path", "binary", "project", "program"]);
            (
                ok,
                "native_function_pseudocode".into(),
                "open".into(),
                json!({"target_details": record.target_details, "connection": record.connection}),
                vec!["Reopen binary in Ghidra headless/project backend.".into()],
                vec!["ghidra".into()],
                if ok { "Ghidra binary/project metadata is recorded.".into() } else { "Missing binary path for Ghidra restore.".into() },
            )
        }
        RuntimeSessionKind::Unidbg => {
            let ok = details_or_conn(&["library", "so_path", "apk_path", "abi", "entry"]);
            (
                ok,
                "unidbg_worker".into(),
                "emulate".into(),
                json!({"target_details": record.target_details, "connection": record.connection}),
                vec!["Re-initialize Unidbg ARM emulator with recorded library and ABI.".into()],
                vec!["java".into(), "unidbg".into()],
                if ok {
                    "Unidbg library/ABI metadata is present for offline emulation restore.".into()
                } else {
                    "Missing library or APK metadata for Unidbg restore.".into()
                },
            )
        }
        RuntimeSessionKind::Generic => (
            false,
            "unknown".into(),
            "restore".into(),
            json!({}),
            vec!["Provide explicit recovery_hints when registering a generic runtime session.".into()],
            Vec::new(),
            "Generic runtime session has no custom recovery hints.".into(),
        ),
    };

    RestorePlan {
        session_id: record.id.clone(),
        kind: record.kind,
        status: record.status,
        can_restore,
        restore_tool,
        restore_action,
        restore_params,
        instructions,
        prerequisites,
        reasoning,
    }
}

/// Registry managing persisted runtime sessions inside `<project.cany>/runtime_sessions/`.
pub struct RuntimeSessionRegistry;

impl RuntimeSessionRegistry {
    fn dir(session: &Session) -> Option<PathBuf> {
        session.project.as_ref().map(|p| p.root.join("runtime_sessions"))
    }

    fn safe_id(id: &str) -> Result<String, ToolError> {
        let trimmed = id.trim();
        if trimmed.is_empty() || trimmed.len() > 96 || !trimmed.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) {
            return Err(ToolError::invalid(format!("Invalid runtime session id '{id}'")));
        }
        Ok(trimmed.to_string())
    }

    pub(crate) fn clear_cache(session: &mut Session) {
        if let Some(slot) = session.ext.get::<Slot>() {
            slot.lock().unwrap_or_else(PoisonError::into_inner).sessions.clear();
        }
    }

    fn save_raw(session: &mut Session, record: &RuntimeSessionRecord) -> Result<(), ToolError> {
        let id = Self::safe_id(&record.id)?;
        if let Some(dir) = Self::dir(session) {
            std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
            let bytes = serde_json::to_vec_pretty(record).map_err(|e| ToolError::internal(e.to_string()))?;
            write_atomic(&dir.join(format!("{id}.json")), &bytes)?;
        } else {
            match session.ext.get::<Slot>() {
                Some(slot) => {
                    slot.lock().unwrap_or_else(PoisonError::into_inner).sessions.insert(id, record.clone());
                }
                None => {
                    let mut cache = MemorySessionCache::default();
                    cache.sessions.insert(id, record.clone());
                    session.ext.insert(Arc::new(Mutex::new(cache)));
                }
            }
        }
        Ok(())
    }

    fn remove_raw(session: &mut Session, id: &str) {
        if let Some(dir) = Self::dir(session) {
            let _ = std::fs::remove_file(dir.join(format!("{id}.json")));
        } else if let Some(slot) = session.ext.get::<Slot>() {
            slot.lock().unwrap_or_else(PoisonError::into_inner).sessions.remove(id);
        }
    }

    fn load_all_raw(session: &Session) -> Result<Vec<RuntimeSessionRecord>, ToolError> {
        if let Some(dir) = Self::dir(session) {
            let entries = match std::fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
                Err(e) => return Err(ToolError::io(dir.display(), e)),
            };
            let mut out = Vec::new();
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                if let Ok(bytes) = std::fs::read(&path)
                    && let Ok(rec) = serde_json::from_slice::<RuntimeSessionRecord>(&bytes)
                {
                    out.push(rec);
                }
            }
            return Ok(out);
        }
        Ok(session.ext.get::<Slot>().map(|slot| slot.lock().unwrap_or_else(PoisonError::into_inner).sessions.values().cloned().collect()).unwrap_or_default())
    }

    /// Register a new runtime session with sanitized metadata, enforcing `MAX_REGISTRY_SESSIONS`.
    pub fn register(session: &mut Session, input: RegisterRuntimeSessionInput, now_secs_override: Option<u64>) -> Result<RuntimeSessionRecord, ToolError> {
        if input.target_summary.trim().is_empty() {
            return Err(ToolError::invalid("Runtime session requires a non-empty target_summary"));
        }
        let (sys_secs, date, time) = journal::now_utc();
        let now_secs = now_secs_override.unwrap_or(sys_secs);
        let now_iso = format!("{date}T{time}Z");

        let mut existing = Self::load_all_raw(session)?;
        if existing.len() >= MAX_REGISTRY_SESSIONS {
            // Evict oldest closed/stale/failed session first, then oldest updated.
            existing.sort_by(|a, b| {
                let rank = |s: RuntimeSessionStatus| match s {
                    RuntimeSessionStatus::Closed => 0,
                    RuntimeSessionStatus::Stale | RuntimeSessionStatus::Failed => 1,
                    _ => 2,
                };
                rank(a.status).cmp(&rank(b.status)).then_with(|| a.updated_at.cmp(&b.updated_at))
            });
            if let Some(evict) = existing.first() {
                Self::remove_raw(session, &evict.id);
            }
        }

        let id = match input.id {
            Some(explicit) => Self::safe_id(&explicit)?,
            None => {
                let seed = format!("{}|{}|{}|{}", input.kind.as_str(), input.target_summary, now_secs, existing.len());
                format!("runt_{}_{}", input.kind.as_str(), &sha256_hex(seed.as_bytes())[..12])
            }
        };

        let stale_timeout_sec = input.stale_timeout_sec.unwrap_or(DEFAULT_STALE_TIMEOUT_SEC).max(MIN_STALE_TIMEOUT_SEC);
        let max_event_capacity = input.max_event_capacity.unwrap_or(DEFAULT_MAX_DYNAMIC_EVENT_CAPACITY).max(1);

        let record = RuntimeSessionRecord {
            id,
            name: input.name,
            kind: input.kind,
            status: RuntimeSessionStatus::Active,
            target_summary: truncate_str(input.target_summary.trim(), MAX_METADATA_STRING_LEN),
            target_details: sanitize_value(&input.target_details, 0),
            connection: sanitize_value(&input.connection, 0),
            recovery_hints: input.recovery_hints,
            created_at: now_iso.clone(),
            updated_at: now_iso.clone(),
            last_heartbeat_at: now_iso,
            last_heartbeat_epoch_secs: now_secs,
            heartbeat_count: 0,
            stale_timeout_sec,
            status_source: RuntimeSessionStatusSource::Registered,
            workflow_id: input.workflow_id,
            step_id: input.step_id,
            metadata: input.metadata.map(|v| sanitize_value(&v, 0)),
            max_event_capacity,
            next_event_seq: 0,
            events: Vec::new(),
        };

        Self::save_raw(session, &record)?;
        Ok(record)
    }

    /// Retrieve a session by ID, evaluating timeout staleness at `now_secs` (defaulting to current UTC).
    pub fn get(session: &mut Session, id: &str, now_secs_override: Option<u64>) -> Result<RuntimeSessionRecord, ToolError> {
        let safe = Self::safe_id(id)?;
        let (sys_secs, date, time) = journal::now_utc();
        let now_secs = now_secs_override.unwrap_or(sys_secs);

        let mut rec = Self::load_all_raw(session)?
            .into_iter()
            .find(|r| r.id == safe)
            .ok_or_else(|| ToolError::new(ErrorCode::NotFound, format!("Unknown runtime session '{safe}'")))?;

        if rec.evaluate_stale_at(now_secs) {
            rec.updated_at = format!("{date}T{time}Z");
            Self::save_raw(session, &rec)?;
        }
        Ok(rec)
    }

    /// List all registered runtime sessions, updating any timed-out sessions to `Stale`.
    pub fn list(
        session: &mut Session,
        kind_filter: Option<RuntimeSessionKind>,
        status_filter: Option<RuntimeSessionStatus>,
        now_secs_override: Option<u64>,
    ) -> Result<Vec<RuntimeSessionRecord>, ToolError> {
        let (sys_secs, date, time) = journal::now_utc();
        let now_secs = now_secs_override.unwrap_or(sys_secs);
        let now_iso = format!("{date}T{time}Z");

        let mut records = Self::load_all_raw(session)?;
        for rec in &mut records {
            if rec.evaluate_stale_at(now_secs) {
                rec.updated_at = now_iso.clone();
                Self::save_raw(session, rec)?;
            }
        }
        records.retain(|r| kind_filter.is_none_or(|k| r.kind == k) && status_filter.is_none_or(|s| r.status == s));
        records.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(records)
    }

    /// Read-only snapshot of registered runtime sessions, evaluating timeout staleness in memory
    /// without writing anything to disk.
    pub fn list_read_only(session: &Session, now_secs_override: Option<u64>) -> Result<Vec<RuntimeSessionRecord>, ToolError> {
        let (sys_secs, date, time) = journal::now_utc();
        let now_secs = now_secs_override.unwrap_or(sys_secs);
        let now_iso = format!("{date}T{time}Z");
        let mut records = Self::load_all_raw(session)?;
        for rec in &mut records {
            if rec.evaluate_stale_at(now_secs) {
                rec.updated_at = now_iso.clone();
            }
        }
        records.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(records)
    }

    /// Record a heartbeat for a runtime session, reviving `Stale` sessions back to `Active`.
    pub fn heartbeat(
        session: &mut Session,
        id: &str,
        status_override: Option<RuntimeSessionStatus>,
        now_secs_override: Option<u64>,
    ) -> Result<RuntimeSessionRecord, ToolError> {
        let mut rec = Self::get(session, id, now_secs_override)?;
        let (sys_secs, date, time) = journal::now_utc();
        let now_secs = now_secs_override.unwrap_or(sys_secs);
        let now_iso = format!("{date}T{time}Z");

        rec.last_heartbeat_epoch_secs = now_secs;
        rec.last_heartbeat_at = now_iso.clone();
        rec.updated_at = now_iso;
        rec.heartbeat_count = rec.heartbeat_count.saturating_add(1);

        if let Some(status) = status_override {
            rec.status = status;
            rec.status_source =
                if status == RuntimeSessionStatus::Closed { RuntimeSessionStatusSource::Closed } else { RuntimeSessionStatusSource::CallerReported };
        } else if rec.status == RuntimeSessionStatus::Stale || rec.status == RuntimeSessionStatus::Unknown {
            rec.status = RuntimeSessionStatus::Active;
            rec.status_source = RuntimeSessionStatusSource::Heartbeat;
        } else {
            rec.status_source = RuntimeSessionStatusSource::Heartbeat;
        }

        Self::save_raw(session, &rec)?;
        Ok(rec)
    }

    /// Append events into a session's bounded `UniversalDynamicEvent` buffer.
    pub fn push_events(
        session: &mut Session,
        id: &str,
        events: Vec<DynamicEventInput>,
        now_secs_override: Option<u64>,
    ) -> Result<(RuntimeSessionRecord, Vec<UniversalDynamicEvent>), ToolError> {
        let mut rec = Self::get(session, id, now_secs_override)?;
        let (_, date, time) = journal::now_utc();
        let now_iso = format!("{date}T{time}Z");
        let appended = rec.append_events(events, &now_iso);
        rec.updated_at = now_iso;
        Self::save_raw(session, &rec)?;
        Ok((rec, appended))
    }

    /// Generate a deterministic [`RestorePlan`] for a registered session.
    pub fn restore_plan(session: &mut Session, id: &str, now_secs_override: Option<u64>) -> Result<RestorePlan, ToolError> {
        let rec = Self::get(session, id, now_secs_override)?;
        Ok(build_restore_plan(&rec))
    }
}
