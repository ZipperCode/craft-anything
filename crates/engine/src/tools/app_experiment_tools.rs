//! Device-scoped Android application security experiment & proxy lifecycle tool (`app_experiment`).
//!
//! Safety & epistemic disciplines:
//! - Deep-mode only (excluded from `clean_room.rs`) with full honest Effects declarations
//!   (`MUTATES_DEVICE`, `EXECUTES_FOREIGN_CODE`, `ACCESSES_NETWORK`, `LAUNCHES_PROCESS`, `WRITES_FILESYSTEM`).
//! - Strictly requires explicit `serial` and `package` for all device operations — never guesses
//!   a device or package.
//! - Proxy lifecycle (`proxy_start` / `proxy_status` / `proxy_capture` / `proxy_stop`) integrates
//!   with both L3 `ProxyOwnershipRegistry` (PID + port + device `http_proxy` ownership verification)
//!   and L4 `RuntimeSessionRegistry`.
//! - Every observation carries `"verification_status": "pending_verification"` and explicit
//!   limitations: experimental observations NEVER automatically declare vulnerabilities or confirmed
//!   business impact.

use crate::runtime_sessions::{
    DynamicEventInput, DynamicEventKind, DynamicEventSource, RegisterRuntimeSessionInput, RuntimeSessionKind, RuntimeSessionRegistry, RuntimeSessionStatus,
};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_engines::adb::Adb;
use craft_anything_engines::capabilities::{CapabilityProbeContext, ToolAvailability};
use craft_anything_engines::protocol_workers::{
    AdbDeviceProxyOps, OwnedProxySession, ProxyOwnershipRegistry, SavedDeviceProxy, probe_protocol_tool, quote_device_arg,
};
use craft_anything_evidence::{AssuranceLevel, Authority, Confidence, Coverage, Environment, ErrorCode, EvidenceBuilder, Limitation, Subject, ToolError};
use craft_anything_formats::zip;
use craft_anything_platform::process::Process;
use craft_anything_platform::runtime_env::{current_process_env, load_managed_env};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const PENDING_VERIFICATION_STATUS: &str = "pending_verification";
const PENDING_VERIFICATION_LIMITATION: &str = "Application experiment observations are raw runtime signals (`pending_verification`); business impact and security conclusions require independent verification and are never claimed automatically.";
const DEFAULT_MAX_BYTES: u64 = 512 * 1024;
const HARD_MAX_BYTES: u64 = 10 * 1024 * 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 30;
const MAX_TIMEOUT_SECS: u64 = 300;

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: "app_experiment",
        title: "Device-scoped Android app experiment & proxy capture lifecycle",
        summary: "Run explicit device-serial and package-scoped Android experiments: `preflight`, `invoke_component` (Activity/Service/Broadcast), `query_provider`, `extract_sandbox_data` (`run-as`), `webview_debug`, `pinning_diagnose`, and owned proxy capture lifecycle (`proxy_start` / `proxy_status` / `proxy_capture` / `proxy_stop`) integrated with `RuntimeSessionRegistry`. Device proxy restoration verifies ownership before modifying `global http_proxy`. Observations stay `pending_verification`.",
        beginner: "Run a scoped Android app experiment (component invoke, provider query, sandbox read, TLS pinning check, or proxy capture) on an explicitly named device and package.",
        toolset: Toolset::Android,
        effects: Effects::MUTATES_SESSION
            | Effects::WRITES_FILESYSTEM
            | Effects::LAUNCHES_PROCESS
            | Effects::ACCESSES_NETWORK
            | Effects::EXECUTES_FOREIGN_CODE
            | Effects::MUTATES_DEVICE
            | Effects::CARRIES_TARGET_CONTENT,
        requires: Requires::Nothing,
        input_schema: schema_of::<AppExperimentParams>,
        run: app_experiment,
    }]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AppExperimentAction {
    Preflight,
    InvokeComponent,
    QueryProvider,
    ExtractSandboxData,
    WebviewDebug,
    PinningDiagnose,
    ProxyStart,
    ProxyStatus,
    ProxyCapture,
    ProxyStop,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ComponentType {
    #[default]
    Activity,
    Service,
    Broadcast,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WebviewOp {
    #[default]
    Discover,
    Forward,
    ListForwards,
    Cleanup,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppExperimentParams {
    pub action: AppExperimentAction,
    /// Explicit Android device serial (e.g. `emulator-5554`). Required for all device operations.
    #[serde(default)]
    pub serial: Option<String>,
    /// Explicit Android application package ID (e.g. `com.example.app`). Required for scoped app experiments.
    #[serde(default)]
    pub package: Option<String>,
    /// Local APK path for offline `pinning_diagnose`.
    #[serde(default)]
    pub apk_path: Option<String>,
    /// Component name (`com.example.app/.MainActivity`) for `invoke_component`.
    #[serde(default)]
    pub component: Option<String>,
    #[serde(default)]
    pub component_type: ComponentType,
    #[serde(default)]
    pub intent_action: Option<String>,
    #[serde(default)]
    pub intent_category: Option<String>,
    #[serde(default)]
    pub intent_data: Option<String>,
    #[serde(default)]
    pub intent_extras: BTreeMap<String, String>,
    /// `content://...` URI for `query_provider`.
    #[serde(default)]
    pub uri: Option<String>,
    #[serde(default)]
    pub projection: Option<String>,
    #[serde(default)]
    pub selection: Option<String>,
    #[serde(default)]
    pub sort_order: Option<String>,
    /// Relative sandbox subpath (e.g. `shared_prefs/app.xml`) for `extract_sandbox_data`.
    #[serde(default)]
    pub subpath: Option<String>,
    /// WebView operation (`discover`, `forward`, `list_forwards`, `cleanup`).
    #[serde(default)]
    pub webview_op: WebviewOp,
    #[serde(default)]
    pub socket_name: Option<String>,
    #[serde(default)]
    pub forward_port: Option<u16>,
    /// Proxy session identifier (used by `proxy_status` / `proxy_capture` / `proxy_stop`, optional override for `proxy_start`).
    #[serde(default)]
    pub session_id: Option<String>,
    /// Local mitmdump listening port (default 8080).
    #[serde(default = "d_proxy_port")]
    pub proxy_port: u16,
    /// Explicitly opt into setting device `global http_proxy` + `adb reverse` (default false).
    #[serde(default)]
    pub configure_device_proxy: bool,
    /// Maximum capture or extraction byte budget (default 512 KiB, hard cap 10 MiB).
    #[serde(default = "d_max_bytes")]
    pub max_bytes: u64,
    /// Execution or proxy session timeout in seconds (default 30, max 300).
    #[serde(default = "d_timeout")]
    pub timeout: u64,
}

fn d_proxy_port() -> u16 {
    8080
}
fn d_max_bytes() -> u64 {
    DEFAULT_MAX_BYTES
}
fn d_timeout() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

fn require_valid_serial(raw: Option<&str>) -> Result<String, ToolError> {
    let s = raw.map(str::trim).unwrap_or("");
    if s.is_empty() {
        return Err(ToolError::new(ErrorCode::BadInput, "app_experiment requires an explicit `serial` (e.g. 'emulator-5554'); never guesses a device.")
            .with_details(json!({ "status": "device_required" })));
    }
    if s.len() > 128 || !s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-')) {
        return Err(ToolError::invalid(format!("Invalid device serial '{s}'")));
    }
    Ok(s.to_string())
}

fn require_valid_package(raw: Option<&str>) -> Result<String, ToolError> {
    let pkg = raw.map(str::trim).unwrap_or("");
    if pkg.is_empty() {
        return Err(ToolError::new(ErrorCode::BadInput, "app_experiment requires an explicit `package` (e.g. 'com.example.app') to scope device operations.")
            .with_details(json!({ "status": "package_required" })));
    }
    let parts: Vec<&str> = pkg.split('.').collect();
    let valid = parts.len() >= 2
        && parts.iter().all(|seg| {
            let mut chars = seg.chars();
            chars.next().is_some_and(|c| c.is_ascii_alphabetic()) && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
    if !valid {
        return Err(ToolError::invalid(format!("Invalid Android package name '{pkg}'")));
    }
    Ok(pkg.to_string())
}

fn validate_component_in_package(component: &str, package: &str) -> Result<String, ToolError> {
    let c = component.trim();
    if c.is_empty() || !c.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'.' | b'/')) {
        return Err(ToolError::invalid(format!("Invalid component name '{component}'")));
    }
    let expected_prefix = format!("{package}/");
    if !c.starts_with(&expected_prefix) {
        return Err(ToolError::invalid(format!("Component '{c}' is outside authorized package scope '{package}' (must start with '{expected_prefix}')")));
    }
    Ok(c.to_string())
}

fn validate_safe_subpath(raw: &str) -> Result<String, ToolError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.contains("..") || trimmed.contains('\0') {
        return Err(ToolError::invalid(format!("Invalid relative sandbox subpath '{raw}'")));
    }
    if !trimmed.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-')) {
        return Err(ToolError::invalid(format!("Unsupported characters in sandbox subpath '{raw}'")));
    }
    Ok(trimmed.to_string())
}

fn validate_content_uri(raw: &str) -> Result<String, ToolError> {
    let u = raw.trim();
    if !u.starts_with("content://") || u.len() <= "content://".len() || u.chars().any(char::is_whitespace) {
        return Err(ToolError::invalid(format!("Invalid ContentProvider URI '{raw}' (must start with 'content://')")));
    }
    Ok(u.to_string())
}

fn validate_safe_sql_fragment(raw: &str, label: &str) -> Result<String, ToolError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains(';') || trimmed.contains("--") || trimmed.contains("/*") || trimmed.contains('\n') {
        return Err(ToolError::invalid(format!("Unsafe SQL characters rejected in `{label}`")));
    }
    Ok(trimmed.to_string())
}

fn resolve_adb(ctx: &Ctx<'_>, probe_ctx: &CapabilityProbeContext<'_>, timeout: Duration) -> Result<Adb, ToolError> {
    let rep = probe_protocol_tool("adb", probe_ctx)?;
    let Some(path) = rep.found_path else {
        return Err(ToolError::new(ErrorCode::EngineMissing, "Android Debug Bridge (`adb`) was not found.")
            .with_details(json!({ "status": "missing_dependency", "dependency": "adb" }))
            .with_remediation("Install Android platform-tools (`adb`) via `setup_install_plan` or Settings -> Engines."));
    };
    let cancel = ctx.cancel.clone();
    Ok(Adb::new(path).timeout(timeout).cancel(std::sync::Arc::new(move || cancel.is_cancelled())))
}

fn app_experiment(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: AppExperimentParams = parse_params(params)?;
    let max_bytes = p.max_bytes.clamp(1024, HARD_MAX_BYTES);
    let timeout = Duration::from_secs(p.timeout.clamp(1, MAX_TIMEOUT_SECS));

    let store_dir = ctx.session.settings.engine_store_dir();
    let managed_env = load_managed_env(&ctx.session.config_dir().join(".env")).unwrap_or_default();
    let process_env = current_process_env();
    let overrides = ctx.session.settings.engines.tools.clone();
    let workspace_dir = ctx.session.project.as_ref().map(|pr| pr.root.clone());
    let probe_ctx = CapabilityProbeContext {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        store_dir: &store_dir,
        overrides: &overrides,
        managed_env: &managed_env,
        process_env: &process_env,
        workspace_dir: workspace_dir.as_deref(),
        only_configured: ctx.session.settings.engines.only_configured,
        runtime_observations: BTreeMap::new(),
    };

    match p.action {
        AppExperimentAction::PinningDiagnose => handle_pinning_diagnose(ctx, &p),

        AppExperimentAction::Preflight => {
            let serial = require_valid_serial(p.serial.as_deref())?;
            let package = require_valid_package(p.package.as_deref())?;
            let adb_rep = probe_protocol_tool("adb", &probe_ctx)?;
            let mitm_rep = probe_protocol_tool("mitmproxy", &probe_ctx)?;
            let tshark_rep = probe_protocol_tool("tshark", &probe_ctx)?;
            let body = json!({
                "action": "preflight",
                "serial": serial,
                "package": package,
                "verification_status": PENDING_VERIFICATION_STATUS,
                "dependencies": {
                    "adb": adb_rep,
                    "mitmproxy": mitm_rep,
                    "tshark": tshark_rep,
                },
            });
            build_experiment_evidence(ctx, "preflight", &package, body, AssuranceLevel::StaticCandidate)
        }

        AppExperimentAction::InvokeComponent => {
            let serial = require_valid_serial(p.serial.as_deref())?;
            let package = require_valid_package(p.package.as_deref())?;
            let comp = p.component.as_deref().ok_or_else(|| ToolError::invalid("invoke_component requires `component`"))?;
            let component = validate_component_in_package(comp, &package)?;
            let adb = resolve_adb(ctx, &probe_ctx, timeout)?;

            let subcmd = match p.component_type {
                ComponentType::Activity => "start",
                ComponentType::Service => "startservice",
                ComponentType::Broadcast => "broadcast",
            };
            let mut shell_parts = vec!["am".to_string(), subcmd.to_string(), "-n".to_string(), quote_device_arg(&component)];
            if let Some(act) = &p.intent_action {
                shell_parts.push("-a".into());
                shell_parts.push(quote_device_arg(act));
            }
            if let Some(cat) = &p.intent_category {
                shell_parts.push("-c".into());
                shell_parts.push(quote_device_arg(cat));
            }
            if let Some(data) = &p.intent_data {
                shell_parts.push("-d".into());
                shell_parts.push(quote_device_arg(data));
            }
            for (k, v) in &p.intent_extras {
                shell_parts.push("--es".into());
                shell_parts.push(quote_device_arg(k));
                shell_parts.push(quote_device_arg(v));
            }
            let shell_cmd = shell_parts.join(" ");
            let out = adb.run(["-s", &serial, "shell", &shell_cmd])?;
            let body = json!({
                "action": "invoke_component",
                "serial": serial,
                "package": package,
                "component": component,
                "component_type": p.component_type,
                "exit_code": out.code,
                "success": out.success,
                "stdout": out.stdout_text(),
                "stderr": out.stderr_text(),
                "verification_status": PENDING_VERIFICATION_STATUS,
            });
            build_experiment_evidence(ctx, "invoke_component", &package, body, AssuranceLevel::DynamicCallObservation)
        }

        AppExperimentAction::QueryProvider => {
            let serial = require_valid_serial(p.serial.as_deref())?;
            let package = require_valid_package(p.package.as_deref())?;
            let raw_uri = p.uri.as_deref().ok_or_else(|| ToolError::invalid("query_provider requires `uri` (content://...)"))?;
            let uri = validate_content_uri(raw_uri)?;
            let adb = resolve_adb(ctx, &probe_ctx, timeout)?;

            let mut parts = vec!["content".to_string(), "query".to_string(), "--uri".to_string(), quote_device_arg(&uri)];
            if let Some(proj) = &p.projection {
                parts.push("--projection".into());
                parts.push(quote_device_arg(&validate_safe_sql_fragment(proj, "projection")?));
            }
            if let Some(sel) = &p.selection {
                parts.push("--where".into());
                parts.push(quote_device_arg(&validate_safe_sql_fragment(sel, "selection")?));
            }
            if let Some(sort) = &p.sort_order {
                parts.push("--sort".into());
                parts.push(quote_device_arg(&validate_safe_sql_fragment(sort, "sort_order")?));
            }
            let out = adb.stdout_cap(max_bytes as usize).run(["-s", &serial, "shell", &parts.join(" ")])?;
            let body = json!({
                "action": "query_provider",
                "serial": serial,
                "package": package,
                "uri": uri,
                "exit_code": out.code,
                "success": out.success,
                "truncated": out.stdout_truncated,
                "stdout": out.stdout_text(),
                "stderr": out.stderr_text(),
                "verification_status": PENDING_VERIFICATION_STATUS,
            });
            build_experiment_evidence(ctx, "query_provider", &package, body, AssuranceLevel::DynamicCallObservation)
        }

        AppExperimentAction::ExtractSandboxData => {
            let serial = require_valid_serial(p.serial.as_deref())?;
            let package = require_valid_package(p.package.as_deref())?;
            let raw_sub = p.subpath.as_deref().ok_or_else(|| ToolError::invalid("extract_sandbox_data requires `subpath`"))?;
            let subpath = validate_safe_subpath(raw_sub)?;
            let adb = resolve_adb(ctx, &probe_ctx, timeout)?;

            let cmd = format!("run-as {} head -c {} {}", quote_device_arg(&package), max_bytes, quote_device_arg(&subpath));
            let out = adb.stdout_cap(max_bytes as usize).run(["-s", &serial, "shell", &cmd])?;
            let body = json!({
                "action": "extract_sandbox_data",
                "serial": serial,
                "package": package,
                "subpath": subpath,
                "exit_code": out.code,
                "success": out.success,
                "bytes_captured": out.stdout.len(),
                "truncated": out.stdout_truncated || out.stdout.len() as u64 >= max_bytes,
                "preview_utf8": String::from_utf8_lossy(&out.stdout[..out.stdout.len().min(4096)]),
                "stderr": out.stderr_text(),
                "verification_status": PENDING_VERIFICATION_STATUS,
            });
            build_experiment_evidence(ctx, "extract_sandbox_data", &package, body, AssuranceLevel::DynamicCallObservation)
        }

        AppExperimentAction::WebviewDebug => {
            let serial = require_valid_serial(p.serial.as_deref())?;
            let package = require_valid_package(p.package.as_deref())?;
            let adb = resolve_adb(ctx, &probe_ctx, timeout)?;

            let out = match p.webview_op {
                WebviewOp::Discover => adb.run(["-s", &serial, "shell", "cat /proc/net/unix"])?,
                WebviewOp::ListForwards => adb.run(["-s", &serial, "forward", "--list"])?,
                WebviewOp::Forward => {
                    let port = p.forward_port.ok_or_else(|| ToolError::invalid("webview_debug forward requires `forward_port`"))?;
                    if port == 0 {
                        return Err(ToolError::invalid("forward_port must be 1..=65535"));
                    }
                    let sock = p.socket_name.as_deref().ok_or_else(|| ToolError::invalid("webview_debug forward requires `socket_name`"))?;
                    if !sock.starts_with("webview_devtools_remote") {
                        return Err(ToolError::invalid("socket_name must start with 'webview_devtools_remote'"));
                    }
                    adb.run(["-s", &serial, "forward", &format!("tcp:{port}"), &format!("localabstract:{sock}")])?
                }
                WebviewOp::Cleanup => {
                    let port = p.forward_port.ok_or_else(|| ToolError::invalid("webview_debug cleanup requires `forward_port`"))?;
                    adb.run(["-s", &serial, "forward", "--remove", &format!("tcp:{port}")])?
                }
            };
            let body = json!({
                "action": "webview_debug",
                "webview_op": p.webview_op,
                "serial": serial,
                "package": package,
                "exit_code": out.code,
                "success": out.success,
                "stdout": out.stdout_text(),
                "stderr": out.stderr_text(),
                "verification_status": PENDING_VERIFICATION_STATUS,
            });
            build_experiment_evidence(ctx, "webview_debug", &package, body, AssuranceLevel::DynamicCallObservation)
        }

        AppExperimentAction::ProxyStart => handle_proxy_start(ctx, &p, &probe_ctx, max_bytes, timeout),
        AppExperimentAction::ProxyStatus => handle_proxy_status(ctx, &p),
        AppExperimentAction::ProxyCapture => handle_proxy_capture(ctx, &p, max_bytes),
        AppExperimentAction::ProxyStop => handle_proxy_stop(ctx, &p, &probe_ctx, timeout),
    }
}

fn handle_pinning_diagnose(ctx: &Ctx<'_>, p: &AppExperimentParams) -> Result<ToolOutput, ToolError> {
    let apk_path = p.apk_path.as_deref().ok_or_else(|| ToolError::invalid("pinning_diagnose requires `apk_path`"))?;
    let bytes = std::fs::read(apk_path).map_err(|e| ToolError::io(apk_path, e))?;
    if !zip::looks_like_zip(&bytes) {
        return Err(ToolError::invalid(format!("'{}' is not a valid APK/ZIP archive", apk_path)));
    }
    let archive = zip::parse(&bytes, 100_000).map_err(|e| ToolError::invalid(format!("Failed to parse APK ZIP: {e}")))?;

    let mut nsc_entries = Vec::new();
    let mut cert_entries = Vec::new();
    let mut pinning_indicators = Vec::new();

    for entry in &archive.entries {
        let lower = entry.name.to_ascii_lowercase();
        if lower.contains("network_security_config") {
            nsc_entries.push(entry.name.clone());
        }
        if lower.ends_with(".cer") || lower.ends_with(".crt") || lower.ends_with(".pem") || lower.ends_with(".bks") {
            cert_entries.push(entry.name.clone());
        }
        if lower.contains("okhttp") || lower.contains("conscrypt") || lower.contains("trustkit") {
            pinning_indicators.push(entry.name.clone());
        }
    }

    let body = json!({
        "action": "pinning_diagnose",
        "apk_path": apk_path,
        "network_security_config_entries": nsc_entries,
        "bundled_cert_entries": cert_entries,
        "library_indicators": pinning_indicators,
        "verification_status": PENDING_VERIFICATION_STATUS,
    });
    build_experiment_evidence(ctx, "pinning_diagnose", apk_path, body, AssuranceLevel::StaticCandidate)
}

fn handle_proxy_start(
    ctx: &mut Ctx<'_>,
    p: &AppExperimentParams,
    probe_ctx: &CapabilityProbeContext<'_>,
    max_bytes: u64,
    timeout: Duration,
) -> Result<ToolOutput, ToolError> {
    let serial = require_valid_serial(p.serial.as_deref())?;
    let package = require_valid_package(p.package.as_deref())?;
    if p.proxy_port == 0 {
        return Err(ToolError::invalid("proxy_port must be in 1..=65535"));
    }

    let mitm_rep = probe_protocol_tool("mitmproxy", probe_ctx)?;
    let Some(mitm_bin) = mitm_rep.found_path.filter(|_| mitm_rep.availability == ToolAvailability::Ready) else {
        let body = json!({
            "action": "proxy_start",
            "status": "missing_dependency",
            "dependency": "mitmproxy",
            "serial": serial,
            "package": package,
            "verification_status": PENDING_VERIFICATION_STATUS,
            "setup_hint": "Install mitmproxy (`mitmdump`) and inspect readiness via `setup_capabilities_show`.",
        });
        return build_experiment_evidence(ctx, "proxy_start", &package, body, AssuranceLevel::StaticCandidate);
    };

    let capture_dir = if let Some(proj) = &ctx.session.project {
        proj.root.join("artifacts").join("app_experiment")
    } else {
        ctx.session.config_dir().join("artifacts").join("app_experiment")
    };
    std::fs::create_dir_all(&capture_dir).map_err(|e| ToolError::io(capture_dir.display(), e))?;

    let session_id =
        p.session_id.clone().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| format!("proxy_{}_{}", p.proxy_port, Instant::now().elapsed().as_nanos()));
    let capture_path = capture_dir.join(format!("{session_id}.mitm"));

    let running = Process::new(&mitm_bin)
        .args(["--listen-host", "127.0.0.1", "--listen-port", &p.proxy_port.to_string(), "-w"])
        .arg(&capture_path)
        .timeout(timeout)
        .label(format!("app-experiment-proxy:{session_id}"))
        .spawn()?;
    let pid = running.pid();

    let mut saved_device_proxy = None;
    if p.configure_device_proxy {
        let adb = resolve_adb(ctx, probe_ctx, Duration::from_secs(15))?;
        let prev =
            adb.run(["-s", &serial, "shell", "settings", "get", "global", "http_proxy"]).ok().filter(|o| o.success).map(|o| o.stdout_text().trim().to_string());
        let rev_spec = format!("tcp:{}", p.proxy_port);
        let rev_ok = adb.run(["-s", &serial, "reverse", &rev_spec, &rev_spec])?.success;
        let written_value = format!("127.0.0.1:{}", p.proxy_port);
        let put_cmd = format!("settings put global http_proxy {}", quote_device_arg(&written_value));
        let _ = adb.run(["-s", &serial, "shell", &put_cmd])?;
        saved_device_proxy = Some(SavedDeviceProxy {
            serial: serial.clone(),
            port: p.proxy_port,
            written_value,
            previous_value: prev,
            reverse_owned: rev_ok,
            last_error: None,
            pending_retry: false,
        });
    }

    ProxyOwnershipRegistry::global().insert(OwnedProxySession {
        session_id: session_id.clone(),
        serial: serial.clone(),
        package: package.clone(),
        port: p.proxy_port,
        pid,
        capture_path: capture_path.clone(),
        max_capture_bytes: max_bytes,
        started_at: Instant::now(),
        timeout,
        process: Some(running),
        saved_device_proxy: saved_device_proxy.clone(),
    });

    // Register in unified Craft L4 RuntimeSessionRegistry.
    let rs_rec = RuntimeSessionRegistry::register(
        ctx.session,
        RegisterRuntimeSessionInput {
            id: Some(session_id.clone()),
            name: Some(format!("proxy:{package}@{}", p.proxy_port)),
            kind: RuntimeSessionKind::Generic,
            target_summary: format!("{package} on {serial} (proxy 127.0.0.1:{})", p.proxy_port),
            target_details: json!({ "serial": serial, "package": package, "port": p.proxy_port }),
            connection: json!({ "host": "127.0.0.1", "port": p.proxy_port, "pid": pid, "capture_path": capture_path.display().to_string() }),
            recovery_hints: None,
            stale_timeout_sec: Some(timeout.as_secs().max(10)),
            max_event_capacity: None,
            workflow_id: None,
            step_id: None,
            metadata: Some(json!({ "owner": "app_experiment", "device_proxy_configured": saved_device_proxy.is_some() })),
        },
        None,
    )?;

    let body = json!({
        "action": "proxy_start",
        "status": "running",
        "session_id": rs_rec.id,
        "serial": serial,
        "package": package,
        "port": p.proxy_port,
        "pid": pid,
        "capture_path": capture_path.display().to_string(),
        "device_proxy_configured": saved_device_proxy.is_some(),
        "verification_status": PENDING_VERIFICATION_STATUS,
    });
    build_experiment_evidence(ctx, "proxy_start", &package, body, AssuranceLevel::DynamicCallObservation)
}

fn handle_proxy_status(ctx: &Ctx<'_>, p: &AppExperimentParams) -> Result<ToolOutput, ToolError> {
    let sid = p.session_id.as_deref().ok_or_else(|| ToolError::invalid("proxy_status requires `session_id`"))?;
    let snap = ProxyOwnershipRegistry::global()
        .inspect_status(sid)
        .ok_or_else(|| ToolError::new(ErrorCode::NotFound, format!("No owned proxy session found with id '{sid}'")))?;
    let pkg = snap.package.clone();
    let body = json!({
        "action": "proxy_status",
        "snapshot": snap,
        "verification_status": PENDING_VERIFICATION_STATUS,
    });
    build_experiment_evidence(ctx, "proxy_status", &pkg, body, AssuranceLevel::DynamicCallObservation)
}

fn handle_proxy_capture(ctx: &mut Ctx<'_>, p: &AppExperimentParams, max_bytes: u64) -> Result<ToolOutput, ToolError> {
    let sid = p.session_id.as_deref().ok_or_else(|| ToolError::invalid("proxy_capture requires `session_id`"))?;
    let snap = ProxyOwnershipRegistry::global()
        .inspect_status(sid)
        .ok_or_else(|| ToolError::new(ErrorCode::NotFound, format!("No owned proxy session found with id '{sid}'")))?;

    let preview_cap = (max_bytes as usize).min(64 * 1024);
    let (exists, total_bytes, preview_hex) = match std::fs::read(&snap.capture_path) {
        Ok(raw) => {
            let cut = raw.len().min(preview_cap);
            (true, raw.len() as u64, hex::encode(&raw[..cut]))
        }
        Err(_) => (false, 0, String::new()),
    };

    let _ = RuntimeSessionRegistry::push_events(
        ctx.session,
        sid,
        vec![DynamicEventInput {
            source: DynamicEventSource::Custom,
            kind: DynamicEventKind::Network,
            channel: Some("proxy_capture".into()),
            target: Some(snap.package.clone()),
            payload: Some(json!({ "capture_path": snap.capture_path, "bytes": total_bytes })),
            raw: Some(format!("Proxy capture snapshot ({total_bytes} bytes)")),
            metadata: Some(json!({ "tags": ["proxy_capture"] })),
        }],
        None,
    );

    let body = json!({
        "action": "proxy_capture",
        "session_id": sid,
        "capture_exists": exists,
        "capture_path": snap.capture_path,
        "capture_bytes": total_bytes,
        "preview_hex_len": preview_hex.len(),
        "alive": snap.alive,
        "verification_status": PENDING_VERIFICATION_STATUS,
    });
    build_experiment_evidence(ctx, "proxy_capture", &snap.package, body, AssuranceLevel::DynamicCallObservation)
}

fn handle_proxy_stop(ctx: &mut Ctx<'_>, p: &AppExperimentParams, probe_ctx: &CapabilityProbeContext<'_>, timeout: Duration) -> Result<ToolOutput, ToolError> {
    let sid = p.session_id.as_deref().ok_or_else(|| ToolError::invalid("proxy_stop requires `session_id`"))?;
    let adb_opt = resolve_adb(ctx, probe_ctx, timeout).ok();
    let cleanup = match &adb_opt {
        Some(adb) => {
            let ops = AdbDeviceProxyOps { adb };
            ProxyOwnershipRegistry::global().stop_and_cleanup(sid, Some(&ops))
        }
        None => ProxyOwnershipRegistry::global().stop_and_cleanup(sid, None),
    }
    .ok_or_else(|| ToolError::new(ErrorCode::NotFound, format!("No owned proxy session found with id '{sid}'")))?;

    let _ = RuntimeSessionRegistry::heartbeat(
        ctx.session,
        sid,
        Some(if cleanup.pending_retry { RuntimeSessionStatus::Failed } else { RuntimeSessionStatus::Closed }),
        None,
    );

    let body = json!({
        "action": "proxy_stop",
        "session_id": sid,
        "cleanup": cleanup,
        "verification_status": PENDING_VERIFICATION_STATUS,
    });
    build_experiment_evidence(ctx, "proxy_stop", sid, body, AssuranceLevel::DynamicCallObservation)
}

fn build_experiment_evidence(ctx: &Ctx<'_>, action: &str, subject_name: &str, result: Value, assurance: AssuranceLevel) -> Result<ToolOutput, ToolError> {
    let ev = EvidenceBuilder::new(
        "app_experiment",
        Subject { kind: "android_app".into(), sha256: None, name: Some(subject_name.to_string()) },
        Environment::builtin(ctx.session.clean_room()),
    )
    .summary(format!("app_experiment({action}) completed [pending_verification]"))
    .result(result)
    .authority(Authority::OurRun)
    .confidence(Confidence::Observed)
    .assurance_level(assurance)
    .coverage(Coverage::complete(1))
    .limitation(Limitation::new("pending_verification", PENDING_VERIFICATION_LIMITATION))
    .build()?;
    Ok(ToolOutput::evidence(ev))
}
