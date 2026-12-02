//! Web reverse engineering enhancement tools (L4):
//! - `js_hook_preset` (Clean Room): read-only JS instrumentation preset catalog & script generator.
//! - `browser_reverse_session` (Deep Mode): persistent browser reverse session integrated with
//!   `RuntimeSessionRegistry` (register / heartbeat / event capture / restore plan / CDP diagnostics).
//! - `websocket_observe` (Deep Mode): offline WebSocket capture analyzer for HAR `_webSocketMessages`,
//!   JSONL / CDP NDJSON, and structured frame arrays with filtering, redaction, and protocol summary.

use crate::runtime_sessions::{
    DynamicEventInput, DynamicEventKind, DynamicEventSource, RegisterRuntimeSessionInput, RuntimeSessionKind, RuntimeSessionRecoveryHint,
    RuntimeSessionRegistry, RuntimeSessionStatus,
};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use base64::Engine as _;
use craft_anything_engines::cdp::{Deadline, http_get, parse_endpoint};
use craft_anything_engines::js_presets::{DEFAULT_CAPTURE_KEY, DEFAULT_MAX_CAPTURES, JsHookFormat, JsHookRenderOptions, list_presets, render_preset};
use craft_anything_evidence::{Authority, Confidence, Coverage, Environment, ErrorCode, EvidenceBuilder, Limitation, Subject, ToolError, sha256_hex};
use regex::RegexBuilder;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

const MAX_CAPTURE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PARSED_FRAMES: usize = 50_000;
const PREVIEW_MAX_CHARS: usize = 400;
const DEFAULT_FRAME_LIMIT: usize = 50;
const MAX_FRAME_LIMIT: usize = 500;
const MAX_REGEX_BYTES: usize = 256 * 1024;

const SENSITIVE_KEYS: &[&str] = &[
    "authorization",
    "cookie",
    "setcookie",
    "password",
    "passwd",
    "secret",
    "token",
    "accesstoken",
    "refreshtoken",
    "apikey",
    "xapikey",
    "privatekey",
    "sessionid",
    "jwt",
    "bearer",
];

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: "js_hook_preset",
            title: "JavaScript hook preset library & generator",
            summary: "List built-in browser JavaScript instrumentation presets (`xhr_fetch`, `websocket`, `webcrypto`, `json_serde`, `storage_cookie`, `anti_debug_bypass`, `eval_function`, `dom_events`) or render a filtered, redacted, bounded-capture hook script ready for injection.",
            beginner: "Generate a ready-to-use JavaScript debugging hook script for network, WebSocket, crypto, storage, or DOM inspection.",
            toolset: Toolset::Javascript,
            effects: Effects::EVIDENCE,
            requires: Requires::Nothing,
            input_schema: schema_of::<JsHookPresetParams>,
            run: js_hook_preset,
        },
        ToolSpec {
            id: "browser_reverse_session",
            title: "Persistent browser reverse session manager",
            summary: "Manage persistent browser reverse-engineering sessions (`status`, `start`, `inject_preset`, `snapshot`, `stop`) integrated with `runtime_sessions` (registration, heartbeat, event buffer, restore plan). Mounts `js_hook_preset` scripts and honestly reports structured diagnostics and degraded guidance when no live loopback CDP browser is connected.",
            beginner: "Start, manage, and inspect a persistent browser reverse-engineering session.",
            toolset: Toolset::Browser,
            effects: Effects::MUTATES_SESSION | Effects::ACCESSES_NETWORK | Effects::EXECUTES_FOREIGN_CODE | Effects::CARRIES_TARGET_CONTENT,
            requires: Requires::Nothing,
            input_schema: schema_of::<BrowserReverseSessionParams>,
            run: browser_reverse_session,
        },
        ToolSpec {
            id: "websocket_observe",
            title: "WebSocket frame capture observer & protocol analyzer",
            summary: "Inspect, filter, and summarize captured WebSocket frames from offline HAR (`_webSocketMessages`), JSONL/CDP NDJSON, or structured frame arrays (`status`, `inspect_capture`, `filter`, `summarize`). Filters by direction, opcode, keyword/regex, and session ID, detects JSON/Protobuf/hex payloads, and redacts sensitive fields.",
            beginner: "Inspect and filter captured WebSocket messages from HAR, JSONL, or structured frame recordings.",
            toolset: Toolset::Browser,
            effects: Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
            requires: Requires::Nothing,
            input_schema: schema_of::<WebSocketObserveParams>,
            run: websocket_observe,
        },
    ]
}

// ============================================================================
// 1. js_hook_preset
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum JsHookPresetAction {
    List,
    Render,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum JsHookFormatParam {
    #[default]
    Snippet,
    Userscript,
    Devtools,
}

impl From<JsHookFormatParam> for JsHookFormat {
    fn from(v: JsHookFormatParam) -> Self {
        match v {
            JsHookFormatParam::Snippet => JsHookFormat::Snippet,
            JsHookFormatParam::Userscript => JsHookFormat::Userscript,
            JsHookFormatParam::Devtools => JsHookFormat::Devtools,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JsHookPresetParams {
    pub action: JsHookPresetAction,
    /// Preset id (`xhr_fetch`, `websocket`, `webcrypto`, `json_serde`, `storage_cookie`,
    /// `anti_debug_bypass`, `eval_function`, `dom_events`). Required for `render`.
    #[serde(default)]
    pub preset: Option<String>,
    /// Optional filter keywords (URL path, header, field, or event keywords).
    #[serde(default)]
    pub filter_keywords: Vec<String>,
    /// Maximum captured records retained by the generated hook (default 200, max 5000).
    #[serde(default)]
    pub max_captures: Option<usize>,
    /// Additional sensitive key names to mask in captured output.
    #[serde(default)]
    pub redact_keys: Vec<String>,
    /// Capture trimmed JS stack traces alongside hook events.
    #[serde(default)]
    pub include_stack_trace: bool,
    /// Output script wrapper format (`snippet`, `userscript`, or `devtools`).
    #[serde(default)]
    pub format: JsHookFormatParam,
    /// Global variable name used to buffer captured records (default `__craftHookCaptures`).
    #[serde(default)]
    pub capture_key: Option<String>,
}

fn js_hook_preset(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: JsHookPresetParams = parse_params(params)?;
    let env = Environment::builtin(ctx.session.clean_room());
    let subject = Subject { kind: "web_instrumentation".into(), name: Some("js_hook_preset".into()), sha256: None };

    match p.action {
        JsHookPresetAction::List => {
            let presets = list_presets();
            let count = presets.len();
            let result = json!({
                "action": "list",
                "preset_count": count,
                "presets": presets,
            });
            let ev = EvidenceBuilder::new("js_hook_preset", subject, env)
                .params(json!({ "action": "list" }))
                .result(result)
                .summary(format!("Listed {count} built-in JavaScript hook presets."))
                .confidence(Confidence::Observed)
                .authority(Authority::Reasoning)
                .coverage(Coverage::complete(count as u64))
                .build()?;
            Ok(ToolOutput::Evidence(Box::new(ev)))
        }
        JsHookPresetAction::Render => {
            let preset_name = p
                .preset
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolError::invalid("js_hook_preset(action: \"render\") requires a non-empty `preset` id"))?;
            let rendered = render_preset(&JsHookRenderOptions {
                preset: preset_name.to_string(),
                filter_keywords: p.filter_keywords.clone(),
                max_captures: p.max_captures.unwrap_or(DEFAULT_MAX_CAPTURES),
                redact_keys: p.redact_keys.clone(),
                include_stack_trace: p.include_stack_trace,
                format: p.format.into(),
                capture_key: p.capture_key.unwrap_or_else(|| DEFAULT_CAPTURE_KEY.to_string()),
            })?;

            let summary = format!(
                "Rendered JS hook preset '{}' ({:?}, {} bytes, max_captures={}).",
                rendered.preset,
                rendered.format,
                rendered.script.len(),
                rendered.max_captures
            );
            let result = json!({
                "action": "render",
                "preset": rendered.preset,
                "meta": rendered.meta,
                "format": rendered.format,
                "script": rendered.script,
                "sha256": rendered.sha256,
                "max_captures": rendered.max_captures,
                "filter_keywords": rendered.filter_keywords,
                "redact_keys": rendered.redact_keys,
                "include_stack_trace": rendered.include_stack_trace,
                "capture_key": rendered.capture_key,
                "retrieval_expression": rendered.retrieval_expression,
                "usage_instructions": rendered.usage_instructions,
            });
            let ev = EvidenceBuilder::new("js_hook_preset", subject, env)
                .params(json!({
                    "action": "render",
                    "preset": preset_name,
                    "format": p.format,
                    "max_captures": rendered.max_captures,
                }))
                .result(result)
                .summary(summary)
                .confidence(Confidence::Observed)
                .authority(Authority::Reasoning)
                .coverage(Coverage::complete(1))
                .build()?;
            Ok(ToolOutput::Evidence(Box::new(ev)))
        }
    }
}

// ============================================================================
// 2. browser_reverse_session
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BrowserReverseAction {
    Status,
    Start,
    InjectPreset,
    Snapshot,
    Stop,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BrowserReverseSessionParams {
    pub action: BrowserReverseAction,
    /// Existing browser reverse session ID (required for `inject_preset`, `snapshot`, `stop`; optional for `status`/`start`).
    #[serde(default)]
    pub session_id: Option<String>,
    /// Target page URL or label for `start`.
    #[serde(default)]
    pub target_url: Option<String>,
    /// Optional loopback CDP endpoint (e.g. `http://127.0.0.1:9222`).
    #[serde(default)]
    pub cdp_endpoint: Option<String>,
    /// Preset ID from `js_hook_preset` (required for `inject_preset`).
    #[serde(default)]
    pub preset: Option<String>,
    /// Optional filter keywords forwarded to `js_hook_preset`.
    #[serde(default)]
    pub filter_keywords: Vec<String>,
    /// Optional capture cap forwarded to `js_hook_preset`.
    #[serde(default)]
    pub max_captures: Option<usize>,
    /// Optional extra redaction keys forwarded to `js_hook_preset`.
    #[serde(default)]
    pub redact_keys: Vec<String>,
    /// Optional workflow ID linked to this browser reverse session.
    #[serde(default)]
    pub workflow_id: Option<String>,
    /// Optional workflow step ID linked to this browser reverse session.
    #[serde(default)]
    pub step_id: Option<String>,
    /// Optional stale timeout in seconds (minimum 10, default 300).
    #[serde(default)]
    pub stale_timeout_sec: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
struct CdpProbeStatus {
    endpoint: Option<String>,
    connected: bool,
    browser_version: Option<String>,
    diagnostic: String,
}

fn probe_cdp(endpoint_raw: Option<&str>, cancel: &crate::tool::CancelToken) -> CdpProbeStatus {
    let Some(raw) = endpoint_raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return CdpProbeStatus {
            endpoint: None,
            connected: false,
            browser_version: None,
            diagnostic: "No loopback CDP endpoint configured; start Chromium/Chrome with `--remote-debugging-port=9222` and pass `cdp_endpoint: \"http://127.0.0.1:9222\"`.".into(),
        };
    };
    let ep = match parse_endpoint(raw) {
        Ok(ep) => ep,
        Err(e) => {
            return CdpProbeStatus {
                endpoint: Some(raw.to_string()),
                connected: false,
                browser_version: None,
                diagnostic: format!("Invalid CDP endpoint '{raw}': {}", e.message),
            };
        }
    };
    let dl = Deadline::new(Duration::from_secs(2), cancel.clone());
    match http_get(&ep, "/json/version", &dl) {
        Ok((200, body)) => {
            let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let browser = parsed.get("Browser").and_then(Value::as_str).map(ToString::to_string);
            CdpProbeStatus {
                endpoint: Some(ep.origin),
                connected: true,
                browser_version: browser.clone(),
                diagnostic: format!("Loopback CDP endpoint responded OK ({}).", browser.as_deref().unwrap_or("unknown browser")),
            }
        }
        Ok((status, _)) => CdpProbeStatus {
            endpoint: Some(ep.origin),
            connected: false,
            browser_version: None,
            diagnostic: format!("Loopback CDP endpoint returned HTTP {status} for /json/version."),
        },
        Err(e) => CdpProbeStatus {
            endpoint: Some(ep.origin),
            connected: false,
            browser_version: None,
            diagnostic: format!("Loopback CDP probe failed: {}", e.message),
        },
    }
}

fn degraded_browser_guidance() -> Value {
    json!([
        { "tool": "js_hook_preset", "why": "Render standalone JS hooks and paste them into Browser DevTools Console or a Userscript manager." },
        { "tool": "websocket_observe", "why": "Analyze exported HAR (_webSocketMessages) or CDP JSONL captures offline." },
        { "tool": "web_browser_connect", "why": "Connect Craft Anything to a locally running Chromium instance with --remote-debugging-port." }
    ])
}

fn browser_reverse_session(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: BrowserReverseSessionParams = parse_params(params)?;
    let env = Environment::builtin(ctx.session.clean_room());
    let subject = Subject { kind: "browser_session".into(), name: Some("browser_reverse_session".into()), sha256: None };

    match p.action {
        BrowserReverseAction::Status => {
            let probe = probe_cdp(p.cdp_endpoint.as_deref(), &ctx.cancel);
            let sessions = RuntimeSessionRegistry::list(ctx.session, Some(RuntimeSessionKind::Browser), None, None)?;
            let selected = match p.session_id.as_deref() {
                Some(id) => Some(RuntimeSessionRegistry::get(ctx.session, id, None)?),
                None => sessions.first().cloned(),
            };
            let restore_plan = selected.as_ref().map(craft_anything_engine_restore_plan);
            let active_count = sessions.iter().filter(|s| s.status == RuntimeSessionStatus::Active).count();
            let status_str = if probe.connected { "cdp_connected" } else { "cdp_not_connected" };
            let summary = format!(
                "Browser reverse status: {} registered browser session(s) ({active_count} active); CDP: {}.",
                sessions.len(),
                if probe.connected { "connected" } else { "not connected" }
            );
            let mut builder = EvidenceBuilder::new("browser_reverse_session", subject, env)
                .params(json!({ "action": "status", "session_id": p.session_id, "cdp_endpoint": p.cdp_endpoint }))
                .result(json!({
                    "action": "status",
                    "status": status_str,
                    "cdp_connected": probe.connected,
                    "cdp": probe,
                    "session_count": sessions.len(),
                    "active_session_count": active_count,
                    "sessions": sessions,
                    "restore_plan": restore_plan,
                    "degraded_guidance": if probe.connected { json!([]) } else { degraded_browser_guidance() },
                }))
                .summary(summary)
                .confidence(Confidence::Observed)
                .authority(Authority::OurRun)
                .coverage(Coverage::complete(sessions.len() as u64));
            if !probe.connected {
                builder = builder.limitation(Limitation::new("cdp_not_connected", probe.diagnostic));
            }
            Ok(ToolOutput::Evidence(Box::new(builder.build()?)))
        }
        BrowserReverseAction::Start => {
            let target_url = p
                .target_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .or_else(|| ctx.session.active().ok().map(|t| t.target.name.clone()))
                .ok_or_else(|| ToolError::invalid("browser_reverse_session(action: \"start\") requires `target_url` (or an open active target)"))?;
            let safe_url = redact_url(&target_url).0;
            let probe = probe_cdp(p.cdp_endpoint.as_deref(), &ctx.cancel);

            let rec = RuntimeSessionRegistry::register(
                ctx.session,
                RegisterRuntimeSessionInput {
                    id: p.session_id.clone(),
                    name: Some(format!("browser: {safe_url}")),
                    kind: RuntimeSessionKind::Browser,
                    target_summary: safe_url.clone(),
                    target_details: json!({ "target_url": safe_url }),
                    connection: json!({
                        "cdp_endpoint": probe.endpoint,
                        "cdp_connected": probe.connected,
                        "browser_version": probe.browser_version,
                    }),
                    recovery_hints: Some(RuntimeSessionRecoveryHint {
                        restore_tool: "browser_reverse_session".into(),
                        restore_action: "start".into(),
                        restore_params: json!({
                            "action": "start",
                            "target_url": safe_url,
                            "cdp_endpoint": p.cdp_endpoint,
                        }),
                        instructions: vec![
                            "Start Chromium/Chrome with `--remote-debugging-port=9222`.".into(),
                            "Re-run browser_reverse_session(action: \"start\") with the loopback cdp_endpoint.".into(),
                        ],
                        prerequisites: vec!["loopback_cdp_browser".into()],
                        install_hint: Some("Install Chromium via setup_install_plan or launch local Chrome with --remote-debugging-port.".into()),
                    }),
                    stale_timeout_sec: p.stale_timeout_sec,
                    workflow_id: p.workflow_id.clone(),
                    step_id: p.step_id.clone(),
                    metadata: Some(json!({
                        "cdp_connected": probe.connected,
                        "mounted_presets": [],
                    })),
                    max_event_capacity: None,
                },
                None,
            )?;

            let (rec, _) = RuntimeSessionRegistry::push_events(
                ctx.session,
                &rec.id,
                vec![DynamicEventInput {
                    source: DynamicEventSource::Browser,
                    kind: DynamicEventKind::Lifecycle,
                    channel: Some("session".into()),
                    target: Some(safe_url.clone()),
                    payload: Some(json!({
                        "event": "session_started",
                        "cdp_connected": probe.connected,
                        "diagnostic": probe.diagnostic,
                    })),
                    raw: None,
                    metadata: None,
                }],
                None,
            )?;

            let restore_plan = RuntimeSessionRegistry::restore_plan(ctx.session, &rec.id, None)?;
            let status_str = if probe.connected { "connected" } else { "registered_without_cdp" };
            let summary = if probe.connected {
                format!("Started browser reverse session '{}' connected to CDP for {}.", rec.id, safe_url)
            } else {
                format!("Registered browser reverse session '{}' for {}, but no live CDP target is connected (degraded mode).", rec.id, safe_url)
            };

            let mut builder = EvidenceBuilder::new("browser_reverse_session", subject, env)
                .params(json!({ "action": "start", "target_url": safe_url, "cdp_endpoint": p.cdp_endpoint }))
                .result(json!({
                    "action": "start",
                    "status": status_str,
                    "session_id": rec.id,
                    "cdp_connected": probe.connected,
                    "cdp": probe,
                    "session": rec,
                    "restore_plan": restore_plan,
                    "degraded_guidance": if probe.connected { json!([]) } else { degraded_browser_guidance() },
                }))
                .summary(summary)
                .confidence(Confidence::Observed)
                .authority(Authority::OurRun)
                .coverage(Coverage::complete(1));
            if !probe.connected {
                builder = builder.limitation(Limitation::new("cdp_not_connected", probe.diagnostic));
            }
            Ok(ToolOutput::Evidence(Box::new(builder.build()?)))
        }
        BrowserReverseAction::InjectPreset => {
            let sid = p
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolError::invalid("browser_reverse_session(action: \"inject_preset\") requires `session_id`"))?;
            let preset_name = p
                .preset
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolError::invalid("browser_reverse_session(action: \"inject_preset\") requires `preset`"))?;

            let existing = RuntimeSessionRegistry::get(ctx.session, sid, None)?;
            if existing.kind != RuntimeSessionKind::Browser {
                return Err(ToolError::invalid(format!("Runtime session '{sid}' is {:?}, expected browser", existing.kind)));
            }
            if existing.status == RuntimeSessionStatus::Closed {
                return Err(ToolError::invalid(format!("Browser session '{sid}' is closed; start a new session first")));
            }

            let rendered = render_preset(&JsHookRenderOptions {
                preset: preset_name.to_string(),
                filter_keywords: p.filter_keywords.clone(),
                max_captures: p.max_captures.unwrap_or(DEFAULT_MAX_CAPTURES),
                redact_keys: p.redact_keys.clone(),
                include_stack_trace: true,
                format: JsHookFormat::Snippet,
                capture_key: DEFAULT_CAPTURE_KEY.to_string(),
            })?;

            let ep_from_session = existing.connection.get("cdp_endpoint").and_then(Value::as_str);
            let probe = probe_cdp(p.cdp_endpoint.as_deref().or(ep_from_session), &ctx.cancel);

            let _ = RuntimeSessionRegistry::heartbeat(ctx.session, sid, Some(RuntimeSessionStatus::Active), None)?;
            let (rec, _) = RuntimeSessionRegistry::push_events(
                ctx.session,
                sid,
                vec![DynamicEventInput {
                    source: DynamicEventSource::Browser,
                    kind: DynamicEventKind::Lifecycle,
                    channel: Some("js_hook_preset".into()),
                    target: Some(rendered.preset.clone()),
                    payload: Some(json!({
                        "event": "preset_staged",
                        "preset": rendered.preset,
                        "script_sha256": rendered.sha256,
                        "injected_live": false,
                        "cdp_connected": probe.connected,
                    })),
                    raw: None,
                    metadata: None,
                }],
                None,
            )?;

            // Honest boundary: probing /json/version alone does not execute JS inside a tab without
            // attaching to a specific Page WebSocket target. Report exact execution state honestly.
            let injected_live = false;
            let status_str = if probe.connected { "staged_cdp_tab_attach_required" } else { "staged_without_cdp" };
            let diagnostic = if probe.connected {
                "CDP endpoint is reachable, but live script evaluation requires attaching to a specific tab target (via `web_page_watch` or DevTools Console). Script is rendered and staged in session history.".to_string()
            } else {
                format!(
                    "No live CDP browser target connected ({}). Script was rendered and staged in session history for manual DevTools injection.",
                    probe.diagnostic
                )
            };

            let ev = EvidenceBuilder::new("browser_reverse_session", subject, env)
                .params(json!({ "action": "inject_preset", "session_id": sid, "preset": preset_name }))
                .result(json!({
                    "action": "inject_preset",
                    "status": status_str,
                    "session_id": rec.id,
                    "preset": rendered.preset,
                    "injected_live": injected_live,
                    "cdp_connected": probe.connected,
                    "cdp": probe,
                    "diagnostic": diagnostic,
                    "rendered_hook": rendered,
                    "session_event_count": rec.events.len(),
                    "degraded_guidance": degraded_browser_guidance(),
                }))
                .summary(format!("Staged JS hook preset '{}' on browser session '{}' (injected_live=false; {}).", preset_name, rec.id, status_str))
                .confidence(Confidence::Observed)
                .authority(Authority::OurRun)
                .limitation(Limitation::new(status_str, diagnostic))
                .coverage(Coverage::complete(1))
                .build()?;
            Ok(ToolOutput::Evidence(Box::new(ev)))
        }
        BrowserReverseAction::Snapshot => {
            let sid = p
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolError::invalid("browser_reverse_session(action: \"snapshot\") requires `session_id`"))?;
            let rec = RuntimeSessionRegistry::heartbeat(ctx.session, sid, None, None)?;
            let ep_from_session = rec.connection.get("cdp_endpoint").and_then(Value::as_str);
            let probe = probe_cdp(p.cdp_endpoint.as_deref().or(ep_from_session), &ctx.cancel);
            let restore_plan = RuntimeSessionRegistry::restore_plan(ctx.session, sid, None)?;

            let mut network_events = Vec::new();
            let mut dom_events = Vec::new();
            let mut console_events = Vec::new();
            let mut other_events = Vec::new();
            for ev in &rec.events {
                match ev.kind {
                    DynamicEventKind::Network => network_events.push(ev),
                    DynamicEventKind::Dom => dom_events.push(ev),
                    DynamicEventKind::Stdout | DynamicEventKind::Stderr | DynamicEventKind::Message => console_events.push(ev),
                    _ => other_events.push(ev),
                }
            }

            let status_str = if probe.connected { "session_snapshot_cdp_reachable" } else { "offline_session_snapshot" };
            let mut builder = EvidenceBuilder::new("browser_reverse_session", subject, env)
                .params(json!({ "action": "snapshot", "session_id": sid }))
                .result(json!({
                    "action": "snapshot",
                    "status": status_str,
                    "session_id": rec.id,
                    "session_status": rec.status,
                    "live_cdp_captured": false,
                    "cdp_connected": probe.connected,
                    "cdp": probe,
                    "counts": {
                        "total_events": rec.events.len(),
                        "network": network_events.len(),
                        "dom": dom_events.len(),
                        "console": console_events.len(),
                        "other": other_events.len(),
                    },
                    "network_summary": network_events,
                    "dom_summary": dom_events,
                    "console_summary": console_events,
                    "restore_plan": restore_plan,
                    "degraded_guidance": if probe.connected { json!([]) } else { degraded_browser_guidance() },
                }))
                .summary(format!(
                    "Snapshotted browser session '{}' ({} buffered events: {} network, {} dom, {} console; live_cdp_captured=false).",
                    rec.id,
                    rec.events.len(),
                    network_events.len(),
                    dom_events.len(),
                    console_events.len()
                ))
                .confidence(Confidence::Observed)
                .authority(Authority::OurRun)
                .coverage(Coverage::complete(rec.events.len() as u64));
            if !probe.connected {
                builder = builder.limitation(Limitation::new("cdp_not_connected", probe.diagnostic));
            }
            Ok(ToolOutput::Evidence(Box::new(builder.build()?)))
        }
        BrowserReverseAction::Stop => {
            let sid = p
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolError::invalid("browser_reverse_session(action: \"stop\") requires `session_id`"))?;
            let (rec, _) = RuntimeSessionRegistry::push_events(
                ctx.session,
                sid,
                vec![DynamicEventInput {
                    source: DynamicEventSource::Browser,
                    kind: DynamicEventKind::Lifecycle,
                    channel: Some("session".into()),
                    target: Some(sid.to_string()),
                    payload: Some(json!({ "event": "session_stopped" })),
                    raw: None,
                    metadata: None,
                }],
                None,
            )?;
            let closed = RuntimeSessionRegistry::heartbeat(ctx.session, &rec.id, Some(RuntimeSessionStatus::Closed), None)?;
            let restore_plan = RuntimeSessionRegistry::restore_plan(ctx.session, &closed.id, None)?;

            let ev = EvidenceBuilder::new("browser_reverse_session", subject, env)
                .params(json!({ "action": "stop", "session_id": sid }))
                .result(json!({
                    "action": "stop",
                    "status": "stopped",
                    "session_id": closed.id,
                    "session_status": closed.status,
                    "total_events": closed.events.len(),
                    "restore_plan": restore_plan,
                }))
                .summary(format!("Stopped browser reverse session '{}' ({} total events).", closed.id, closed.events.len()))
                .confidence(Confidence::Observed)
                .authority(Authority::OurRun)
                .coverage(Coverage::complete(1))
                .build()?;
            Ok(ToolOutput::Evidence(Box::new(ev)))
        }
    }
}

fn craft_anything_engine_restore_plan(rec: &crate::runtime_sessions::RuntimeSessionRecord) -> crate::runtime_sessions::RestorePlan {
    crate::runtime_sessions::build_restore_plan(rec)
}

// ============================================================================
// 3. websocket_observe
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WebSocketObserveAction {
    Status,
    InspectCapture,
    Filter,
    Summarize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WebSocketFormatHint {
    #[default]
    Auto,
    Har,
    Jsonl,
    Json,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebSocketObserveParams {
    pub action: WebSocketObserveAction,
    /// Absolute path to an offline WebSocket capture file (HAR, JSONL/NDJSON, or JSON).
    #[serde(default)]
    pub path: Option<String>,
    /// Inline structured WebSocket frame array (alternative to `path`).
    #[serde(default)]
    pub frames: Option<Vec<Value>>,
    /// Input capture format hint (`auto`, `har`, `jsonl`, `json`).
    #[serde(default)]
    pub format: WebSocketFormatHint,
    /// Filter by direction (`send`, `recv`, or `all`).
    #[serde(default)]
    pub direction: Option<String>,
    /// Filter by opcode (`text`, `binary`, `ping`, `pong`, `close`, `continuation`, or `all`).
    #[serde(default)]
    pub opcode: Option<String>,
    /// Case-insensitive substring match against payload or URL.
    #[serde(default)]
    pub keyword: Option<String>,
    /// Regular expression match against payload or URL (bounded).
    #[serde(default)]
    pub regex: Option<String>,
    /// Filter by WebSocket connection/session ID.
    #[serde(default)]
    pub session_id: Option<String>,
    /// Maximum frames to return (default 50, max 500).
    #[serde(default)]
    pub limit: Option<usize>,
    /// Frame pagination offset (default 0).
    #[serde(default)]
    pub offset: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
struct NormalizedWsFrame {
    index: usize,
    session_id: String,
    url: String,
    direction: String,
    opcode: String,
    opcode_num: Option<u8>,
    payload_kind: String,
    byte_len: usize,
    preview: String,
    truncated: bool,
    redacted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    json_keys: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message_type_hint: Option<String>,
}

fn is_sensitive_key(key: &str) -> bool {
    let normalized: String = key.chars().filter(|c| !matches!(c, '-' | '_' | ' ')).flat_map(char::to_lowercase).collect();
    SENSITIVE_KEYS.contains(&normalized.as_str())
}

fn mask_secret(raw: &str) -> String {
    let char_count = raw.chars().count();
    if char_count <= 8 {
        return "[REDACTED]".to_string();
    }
    let prefix: String = raw.chars().take(3).collect();
    let suffix: String = raw.chars().skip(char_count.saturating_sub(2)).collect();
    format!("{prefix}...<redacted:{char_count}>...{suffix}")
}

fn redact_url(raw: &str) -> (String, bool) {
    let mut changed = false;
    let Some((base, query)) = raw.split_once('?') else {
        return (raw.to_string(), false);
    };
    let mut pairs = Vec::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if is_sensitive_key(k) {
                changed = true;
                pairs.push(format!("{k}={}", mask_secret(v)));
            } else {
                pairs.push(pair.to_string());
            }
        } else {
            pairs.push(pair.to_string());
        }
    }
    (format!("{base}?{}", pairs.join("&")), changed)
}

fn redact_json_value(v: &Value, depth: usize, redacted: &mut bool) -> Value {
    if depth > 6 {
        return v.clone();
    }
    match v {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, val) in map {
                if is_sensitive_key(k) {
                    *redacted = true;
                    let masked = match val {
                        Value::String(s) => Value::String(mask_secret(s)),
                        _ => Value::String("[REDACTED]".to_string()),
                    };
                    out.insert(k.clone(), masked);
                } else {
                    out.insert(k.clone(), redact_json_value(val, depth + 1, redacted));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(|item| redact_json_value(item, depth + 1, redacted)).collect()),
        _ => v.clone(),
    }
}

fn normalize_direction(raw: Option<&str>) -> &'static str {
    let Some(s) = raw else { return "unknown" };
    match s.trim().to_ascii_lowercase().as_str() {
        "send" | "sent" | "out" | "outbound" | "client" | "tx" | "c2s" => "send",
        "recv" | "receive" | "received" | "in" | "inbound" | "server" | "rx" | "s2c" => "recv",
        _ => "unknown",
    }
}

fn normalize_opcode(raw: Option<&Value>) -> (&'static str, Option<u8>) {
    match raw {
        Some(Value::Number(n)) => match n.as_u64() {
            Some(0) => ("continuation", Some(0)),
            Some(1) => ("text", Some(1)),
            Some(2) => ("binary", Some(2)),
            Some(8) => ("close", Some(8)),
            Some(9) => ("ping", Some(9)),
            Some(10) => ("pong", Some(10)),
            Some(v) => ("other", u8::try_from(v).ok()),
            None => ("text", Some(1)),
        },
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "0" | "continuation" | "cont" => ("continuation", Some(0)),
            "1" | "text" | "utf8" => ("text", Some(1)),
            "2" | "binary" | "bin" => ("binary", Some(2)),
            "8" | "close" => ("close", Some(8)),
            "9" | "ping" => ("ping", Some(9)),
            "10" | "pong" => ("pong", Some(10)),
            _ => ("other", None),
        },
        _ => ("text", Some(1)),
    }
}

fn looks_like_hex_payload(s: &str) -> Option<Vec<u8>> {
    let trimmed = s.trim();
    let stripped = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")).unwrap_or(trimmed);
    let compact: String = stripped.chars().filter(|c| !c.is_ascii_whitespace() && *c != ':').collect();
    if compact.len() >= 4 && compact.len().is_multiple_of(2) && compact.bytes().all(|b| b.is_ascii_hexdigit()) { hex::decode(&compact).ok() } else { None }
}

/// Lightweight structural check for Protobuf wire-format fields (valid field numbers & wire types 0,1,2,5).
fn looks_like_protobuf(bytes: &[u8]) -> bool {
    if bytes.len() < 2 {
        return false;
    }
    let mut i = 0usize;
    let mut fields = 0usize;
    while i < bytes.len() && fields < 32 {
        // Read varint tag
        let mut tag: u64 = 0;
        let mut shift = 0u32;
        let mut ok = false;
        while i < bytes.len() && shift < 64 {
            let b = bytes[i];
            i += 1;
            tag |= u64::from(b & 0x7F) << shift;
            if b & 0x80 == 0 {
                ok = true;
                break;
            }
            shift += 7;
        }
        if !ok {
            return false;
        }
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        if field_num == 0 || field_num > 536_870_911 {
            return false;
        }
        match wire_type {
            0 => {
                // Varint
                let mut steps = 0;
                while i < bytes.len() && steps < 10 {
                    let b = bytes[i];
                    i += 1;
                    steps += 1;
                    if b & 0x80 == 0 {
                        break;
                    }
                }
            }
            1 => {
                if i + 8 > bytes.len() {
                    return false;
                }
                i += 8;
            }
            2 => {
                let mut len: u64 = 0;
                let mut lshift = 0u32;
                let mut lok = false;
                while i < bytes.len() && lshift < 64 {
                    let b = bytes[i];
                    i += 1;
                    len |= u64::from(b & 0x7F) << lshift;
                    if b & 0x80 == 0 {
                        lok = true;
                        break;
                    }
                    lshift += 7;
                }
                if !lok || i.saturating_add(len as usize) > bytes.len() {
                    return false;
                }
                i += len as usize;
            }
            5 => {
                if i + 4 > bytes.len() {
                    return false;
                }
                i += 4;
            }
            _ => return false,
        }
        fields += 1;
    }
    fields >= 1 && i == bytes.len()
}

fn classify_and_redact_payload(raw_payload: &str, opcode: &str) -> (String, usize, String, bool, bool, Vec<String>, Option<String>) {
    let mut redacted = false;
    if opcode == "binary" {
        if let Some(hex_bytes) = looks_like_hex_payload(raw_payload) {
            let kind = if looks_like_protobuf(&hex_bytes) { "protobuf_candidate" } else { "hex" };
            let preview = truncate_preview(raw_payload);
            return (kind.into(), hex_bytes.len(), preview.0, preview.1, false, Vec::new(), None);
        }
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(raw_payload.trim()) {
            let kind = if looks_like_protobuf(&decoded) { "protobuf_candidate" } else { "binary" };
            let hex_preview = hex::encode(&decoded[..decoded.len().min(64)]);
            let truncated = decoded.len() > 64;
            return (kind.into(), decoded.len(), hex_preview, truncated, false, Vec::new(), None);
        }
        let preview = truncate_preview(raw_payload);
        return ("binary".into(), raw_payload.len(), preview.0, preview.1, false, Vec::new(), None);
    }

    let trimmed = raw_payload.trim();
    if ((trimmed.starts_with('{') && trimmed.ends_with('}')) || (trimmed.starts_with('[') && trimmed.ends_with(']')))
        && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
    {
        let safe = redact_json_value(&parsed, 0, &mut redacted);
        let mut keys = Vec::new();
        let mut msg_hint = None;
        if let Some(obj) = safe.as_object() {
            keys = obj.keys().take(16).cloned().collect();
            for candidate in ["type", "op", "action", "event", "cmd", "method", "msgType"] {
                if let Some(val) = obj.get(candidate) {
                    if let Some(s) = val.as_str() {
                        msg_hint = Some(format!("{candidate}={s}"));
                        break;
                    } else if val.is_number() {
                        msg_hint = Some(format!("{candidate}={val}"));
                        break;
                    }
                }
            }
        }
        let rendered = serde_json::to_string(&safe).unwrap_or_else(|_| trimmed.to_string());
        let (preview, truncated) = truncate_preview(&rendered);
        return ("json".into(), raw_payload.len(), preview, truncated, redacted, keys, msg_hint);
    }

    if let Some(hex_bytes) = looks_like_hex_payload(trimmed) {
        let kind = if looks_like_protobuf(&hex_bytes) { "protobuf_candidate" } else { "hex" };
        let (preview, truncated) = truncate_preview(trimmed);
        return (kind.into(), hex_bytes.len(), preview, truncated, false, Vec::new(), None);
    }

    let (preview, truncated) = truncate_preview(raw_payload);
    ("text".into(), raw_payload.len(), preview, truncated, false, Vec::new(), None)
}

fn truncate_preview(s: &str) -> (String, bool) {
    let count = s.chars().count();
    if count <= PREVIEW_MAX_CHARS {
        (s.to_string(), false)
    } else {
        let cut: String = s.chars().take(PREVIEW_MAX_CHARS).collect();
        (format!("{cut}...[truncated]"), true)
    }
}

fn frame_from_object(obj: &serde_json::Map<String, Value>, index: usize, default_sid: &str, default_url: &str) -> Option<NormalizedWsFrame> {
    let dir_raw = obj.get("direction").or_else(|| obj.get("type")).or_else(|| obj.get("dir")).and_then(Value::as_str);
    let direction = normalize_direction(dir_raw).to_string();
    let (opcode, opcode_num) = normalize_opcode(obj.get("opcode").or_else(|| obj.get("op")));
    let payload_val = obj.get("data").or_else(|| obj.get("payload")).or_else(|| obj.get("payloadData")).or_else(|| obj.get("message"));
    let raw_payload = match payload_val {
        Some(Value::String(s)) => s.clone(),
        Some(other) if !other.is_null() => serde_json::to_string(other).unwrap_or_default(),
        _ => return None,
    };
    let sid = obj
        .get("session_id")
        .or_else(|| obj.get("sessionId"))
        .or_else(|| obj.get("requestId"))
        .or_else(|| obj.get("connection_id"))
        .and_then(Value::as_str)
        .unwrap_or(default_sid)
        .to_string();
    let raw_url = obj.get("url").and_then(Value::as_str).unwrap_or(default_url);
    let (safe_url, url_redacted) = redact_url(raw_url);
    let timestamp = obj.get("time").or_else(|| obj.get("timestamp")).or_else(|| obj.get("ts")).map(|v| match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    });
    let (payload_kind, byte_len, preview, truncated, body_redacted, json_keys, message_type_hint) = classify_and_redact_payload(&raw_payload, opcode);
    Some(NormalizedWsFrame {
        index,
        session_id: sid,
        url: safe_url,
        direction,
        opcode: opcode.to_string(),
        opcode_num,
        payload_kind,
        byte_len,
        preview,
        truncated,
        redacted: url_redacted || body_redacted,
        timestamp,
        json_keys,
        message_type_hint,
    })
}

fn parse_ws_capture_text(text: &str, hint: WebSocketFormatHint) -> Result<(&'static str, Vec<NormalizedWsFrame>), ToolError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(ToolError::invalid("WebSocket capture input is empty"));
    }

    if hint != WebSocketFormatHint::Jsonl
        && let Ok(root) = serde_json::from_str::<Value>(trimmed)
    {
        // 1. HAR 1.2: { "log": { "entries": [ { "_webSocketMessages": [...] } ] } }
        if let Some(entries) = root.get("log").and_then(|l| l.get("entries")).and_then(Value::as_array) {
            let mut frames = Vec::new();
            for (ei, entry) in entries.iter().enumerate() {
                let Some(msgs) = entry.get("_webSocketMessages").and_then(Value::as_array) else {
                    continue;
                };
                let url = entry.get("request").and_then(|r| r.get("url")).and_then(Value::as_str).unwrap_or("ws://unknown");
                let sid = entry
                    .get("connection")
                    .or_else(|| entry.get("_requestId"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
                    .unwrap_or_else(|| format!("ws_entry_{ei}"));
                for msg in msgs {
                    if frames.len() >= MAX_PARSED_FRAMES {
                        break;
                    }
                    if let Some(obj) = msg.as_object()
                        && let Some(f) = frame_from_object(obj, frames.len(), &sid, url)
                    {
                        frames.push(f);
                    }
                }
            }
            return Ok(("har", frames));
        }

        // 2. Structured JSON array or { frames / connections / websockets }
        if let Some(arr) = root.as_array() {
            let frames = parse_frame_array(arr, "ws_0", "ws://unknown");
            return Ok(("json_frames", frames));
        }
        if let Some(arr) = root.get("frames").and_then(Value::as_array) {
            let url = root.get("url").and_then(Value::as_str).unwrap_or("ws://unknown");
            let sid = root.get("session_id").and_then(Value::as_str).unwrap_or("ws_0");
            return Ok(("json_frames", parse_frame_array(arr, sid, url)));
        }
        if let Some(conns) = root.get("connections").or_else(|| root.get("websockets")).and_then(Value::as_array) {
            let mut frames = Vec::new();
            for (ci, conn) in conns.iter().enumerate() {
                let url = conn.get("url").and_then(Value::as_str).unwrap_or("ws://unknown");
                let sid =
                    conn.get("session_id").or_else(|| conn.get("id")).and_then(Value::as_str).map(ToString::to_string).unwrap_or_else(|| format!("ws_{ci}"));
                if let Some(arr) = conn.get("frames").or_else(|| conn.get("messages")).and_then(Value::as_array) {
                    for item in arr {
                        if frames.len() >= MAX_PARSED_FRAMES {
                            break;
                        }
                        if let Some(obj) = item.as_object()
                            && let Some(f) = frame_from_object(obj, frames.len(), &sid, url)
                        {
                            frames.push(f);
                        }
                    }
                }
            }
            return Ok(("json_frames", frames));
        }
        if hint == WebSocketFormatHint::Har {
            return Err(ToolError::invalid("Input JSON does not match HAR 1.2 (`log.entries[]._webSocketMessages`)"));
        }
    }

    // 3. JSONL / NDJSON (generic frame lines OR CDP `Network.webSocket*` events)
    let mut frames = Vec::new();
    let mut urls_by_req: BTreeMap<String, String> = BTreeMap::new();
    let mut is_cdp = false;
    let mut parsed_lines = 0usize;

    for line in trimmed.lines() {
        if frames.len() >= MAX_PARSED_FRAMES {
            break;
        }
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(l) else {
            continue;
        };
        let Some(obj) = val.as_object() else {
            continue;
        };
        parsed_lines += 1;

        if let Some(method) = obj.get("method").and_then(Value::as_str)
            && let Some(params) = obj.get("params").and_then(Value::as_object)
        {
            is_cdp = true;
            let req_id = params.get("requestId").and_then(Value::as_str).unwrap_or("cdp_ws_0").to_string();
            match method {
                "Network.webSocketCreated" => {
                    if let Some(url) = params.get("url").and_then(Value::as_str) {
                        urls_by_req.insert(req_id, url.to_string());
                    }
                }
                "Network.webSocketFrameSent" | "Network.webSocketFrameReceived" => {
                    let dir = if method.ends_with("Sent") { "send" } else { "recv" };
                    let url = urls_by_req.get(&req_id).map(String::as_str).unwrap_or("ws://unknown");
                    if let Some(resp) = params.get("response").and_then(Value::as_object) {
                        let mut synth = resp.clone();
                        synth.insert("direction".into(), Value::String(dir.into()));
                        if let Some(ts) = params.get("timestamp") {
                            synth.insert("timestamp".into(), ts.clone());
                        }
                        if let Some(f) = frame_from_object(&synth, frames.len(), &req_id, url) {
                            frames.push(f);
                        }
                    }
                }
                _ => {}
            }
            continue;
        }

        if let Some(f) = frame_from_object(obj, frames.len(), "ws_0", "ws://unknown") {
            frames.push(f);
        }
    }

    if parsed_lines == 0 {
        return Err(ToolError::invalid("Could not parse WebSocket capture as HAR, JSON, or JSONL"));
    }
    Ok((if is_cdp { "cdp_jsonl" } else { "jsonl" }, frames))
}

fn parse_frame_array(arr: &[Value], default_sid: &str, default_url: &str) -> Vec<NormalizedWsFrame> {
    let mut frames = Vec::new();
    for item in arr {
        if frames.len() >= MAX_PARSED_FRAMES {
            break;
        }
        if let Some(obj) = item.as_object()
            && let Some(f) = frame_from_object(obj, frames.len(), default_sid, default_url)
        {
            frames.push(f);
        }
    }
    frames
}

fn websocket_observe(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: WebSocketObserveParams = parse_params(params)?;
    let env = Environment::builtin(ctx.session.clean_room());
    let subject = Subject { kind: "websocket_capture".into(), name: Some(p.path.clone().unwrap_or_else(|| "websocket_observe".into())), sha256: None };

    if p.action == WebSocketObserveAction::Status {
        let browser_sessions =
            RuntimeSessionRegistry::list_read_only(ctx.session, None)?.into_iter().filter(|s| s.kind == RuntimeSessionKind::Browser).collect::<Vec<_>>();
        let ev = EvidenceBuilder::new("websocket_observe", subject, env)
            .params(json!({ "action": "status" }))
            .result(json!({
                "action": "status",
                "supported_formats": ["har", "jsonl", "cdp_jsonl", "json_frames"],
                "max_capture_bytes": MAX_CAPTURE_BYTES,
                "max_parsed_frames": MAX_PARSED_FRAMES,
                "registered_browser_sessions": browser_sessions.len(),
                "mode": "offline_capture_analysis",
            }))
            .summary(format!("WebSocket observer ready for offline HAR/JSONL/JSON captures ({} browser session(s) registered).", browser_sessions.len()))
            .confidence(Confidence::Observed)
            .authority(Authority::EarlierRecord)
            .coverage(Coverage::complete(1))
            .build()?;
        return Ok(ToolOutput::Evidence(Box::new(ev)));
    }

    // Load frames from file path OR inline structured frames array
    let (source_origin, detected_format, all_frames, source_sha) = if let Some(path_str) = p.path.as_deref() {
        let path = Path::new(path_str);
        if !path.is_absolute() {
            return Err(ToolError::invalid(format!("Capture path '{path_str}' must be absolute")));
        }
        let meta = std::fs::metadata(path).map_err(|e| ToolError::io(path.display(), e))?;
        if !meta.is_file() {
            return Err(ToolError::invalid(format!("Capture path '{path_str}' is not a regular file")));
        }
        if meta.len() > MAX_CAPTURE_BYTES {
            return Err(ToolError::new(ErrorCode::OverLimit, format!("Capture file exceeds {MAX_CAPTURE_BYTES} byte limit")));
        }
        let raw = std::fs::read(path).map_err(|e| ToolError::io(path.display(), e))?;
        let sha = sha256_hex(&raw);
        let text = String::from_utf8_lossy(&raw);
        let (fmt, frames) = parse_ws_capture_text(&text, p.format)?;
        ("offline_capture_file", fmt, frames, Some(sha))
    } else if let Some(inline) = &p.frames {
        let frames = parse_frame_array(inline, "ws_inline", "ws://inline");
        ("inline_frames", "json_frames", frames, None)
    } else {
        return Err(ToolError::invalid("websocket_observe requires either `path` (HAR/JSONL/JSON file) or `frames` array"));
    };

    // Compile optional filters
    let dir_filter = p.direction.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty() && s != "all");
    if let Some(d) = dir_filter.as_deref()
        && !matches!(d, "send" | "recv" | "unknown")
    {
        return Err(ToolError::invalid(format!("Invalid direction '{d}'; expected 'send', 'recv', or 'all'")));
    }
    let op_filter = p.opcode.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty() && s != "all");
    let kw_filter = p.keyword.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
    let sid_filter = p.session_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let compiled_re = match p.regex.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(pat) => Some(
            RegexBuilder::new(pat)
                .size_limit(MAX_REGEX_BYTES)
                .build()
                .map_err(|e| ToolError::invalid(format!("Invalid WebSocket filter regex '{pat}': {e}")))?,
        ),
        None => None,
    };

    let matched: Vec<&NormalizedWsFrame> = all_frames
        .iter()
        .filter(|f| dir_filter.as_deref().is_none_or(|d| f.direction == d))
        .filter(|f| op_filter.as_deref().is_none_or(|op| f.opcode == op))
        .filter(|f| sid_filter.is_none_or(|sid| f.session_id == sid))
        .filter(|f| kw_filter.as_deref().is_none_or(|kw| f.preview.to_ascii_lowercase().contains(kw) || f.url.to_ascii_lowercase().contains(kw)))
        .filter(|f| compiled_re.as_ref().is_none_or(|re| re.is_match(&f.preview) || re.is_match(&f.url)))
        .collect();

    let mut direction_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut opcode_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut payload_kind_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut session_summaries: BTreeMap<String, (String, usize, usize, usize)> = BTreeMap::new();
    let mut message_types: BTreeMap<String, usize> = BTreeMap::new();
    let mut redacted_frames = 0usize;

    for f in &matched {
        *direction_counts.entry(f.direction.clone()).or_default() += 1;
        *opcode_counts.entry(f.opcode.clone()).or_default() += 1;
        *payload_kind_counts.entry(f.payload_kind.clone()).or_default() += 1;
        if f.redacted {
            redacted_frames += 1;
        }
        if let Some(hint) = &f.message_type_hint {
            *message_types.entry(hint.clone()).or_default() += 1;
        }
        let entry = session_summaries.entry(f.session_id.clone()).or_insert_with(|| (f.url.clone(), 0, 0, 0));
        entry.1 += 1;
        if f.direction == "send" {
            entry.2 += 1;
        } else if f.direction == "recv" {
            entry.3 += 1;
        }
    }

    let limit = p.limit.unwrap_or(DEFAULT_FRAME_LIMIT).clamp(1, MAX_FRAME_LIMIT);
    let offset = p.offset.unwrap_or(0);
    let page: Vec<&NormalizedWsFrame> = matched.iter().skip(offset).take(limit).copied().collect();

    let sessions_json: Vec<Value> = session_summaries
        .into_iter()
        .map(|(sid, (url, total, send, recv))| json!({ "session_id": sid, "url": url, "total_frames": total, "send": send, "recv": recv }))
        .collect();

    let result = match p.action {
        WebSocketObserveAction::Summarize => json!({
            "action": "summarize",
            "source_origin": source_origin,
            "detected_format": detected_format,
            "source_sha256": source_sha,
            "total_frames": all_frames.len(),
            "matched_frames": matched.len(),
            "redacted_frames": redacted_frames,
            "sessions": sessions_json,
            "direction_counts": direction_counts,
            "opcode_counts": opcode_counts,
            "payload_kind_counts": payload_kind_counts,
            "detected_message_types": message_types,
            "sample_frames": page.iter().take(10).collect::<Vec<_>>(),
        }),
        _ => json!({
            "action": p.action,
            "source_origin": source_origin,
            "detected_format": detected_format,
            "source_sha256": source_sha,
            "total_frames": all_frames.len(),
            "matched_frames": matched.len(),
            "returned_frames": page.len(),
            "offset": offset,
            "limit": limit,
            "redacted_frames": redacted_frames,
            "sessions": sessions_json,
            "direction_counts": direction_counts,
            "opcode_counts": opcode_counts,
            "payload_kind_counts": payload_kind_counts,
            "frames": page,
        }),
    };

    let summary = format!(
        "Parsed {} WebSocket frame(s) from {} ({}); {} matched filters ({} redacted).",
        all_frames.len(),
        source_origin,
        detected_format,
        matched.len(),
        redacted_frames
    );
    let ev = EvidenceBuilder::new("websocket_observe", subject, env)
        .params(json!({
            "action": p.action,
            "path": p.path,
            "direction": p.direction,
            "opcode": p.opcode,
            "session_id": p.session_id,
        }))
        .result(result)
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .target_content(true)
        .coverage(Coverage::complete(all_frames.len() as u64))
        .build()?;
    Ok(ToolOutput::Evidence(Box::new(ev)))
}
