//! Protocol, Kaitai, proxy ownership, bounded HTTP replay, algorithm sampling, and
//! cross-platform runtime (Hermes / Unity IL2CPP / Flutter Blutter) workers (L3).
//!
//! Disciplines:
//! - Embedded Kaitai Python worker (`include_str!`) materialized under `<store_dir>/workers/protocol/`.
//! - All external processes run exclusively through [`craft_anything_platform::process::Process`].
//! - All shared locks use [`craft_anything_platform::sync::Mutex`].
//! - Proxy sessions track exact PID, port, and device `http_proxy` ownership: cleanup only restores
//!   device `http_proxy` when the live device value still matches what this session wrote, and
//!   retains retry metadata on partial cleanup failure.
//! - HTTP replay enforces manual redirect control (`max_redirects(0)`), exact origin allowlists,
//!   bounded response body capture, and secret scrubbing.

use crate::adb::Adb;
use crate::capabilities::{CapabilityProbeContext, ToolProbeReport, probe_tool};
use crate::engine;
use craft_anything_evidence::{ErrorCode, ToolError, sha256_hex};
use craft_anything_platform::fs::write_atomic;
use craft_anything_platform::process::{Cancel, Process, RunningProcess};
use craft_anything_platform::runtime_env::{ManagedEnv, current_process_env, resolve_python_runtime};
use craft_anything_platform::sync::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, PoisonError};
use std::time::{Duration, Instant};

/// Embedded Kaitai Struct Python parser worker (MIT OR Apache-2.0).
pub const FORMAT_INSPECT_WORKER_PY: &str = include_str!("../workers/protocol/format-inspect-worker.py");

/// Hermes bytecode magic header (8 bytes).
pub const HERMES_MAGIC: [u8; 8] = [0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f];
/// Unity `global-metadata.dat` little-endian sanity magic (`0xFAB11BAF`).
pub const UNITY_METADATA_MAGIC: u32 = 0xfab1_1baf;
/// hbctool officially supported HBC bytecode versions.
pub const HBCTOOL_SUPPORTED_VERSIONS: &[u32] = &[59, 62, 74, 76];

pub const DEFAULT_PROTOCOL_WORKER_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_PROTOCOL_WORKER_STDOUT_CAP: usize = 4 * 1024 * 1024;
pub const DEFAULT_PROTOCOL_WORKER_STDERR_CAP: usize = 512 * 1024;
pub const MAX_KSY_BYTES: usize = 1024 * 1024;

// ============================================================================
// 1. Embedded Kaitai Worker Staging & Static KSY Validation
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolMissingDependency {
    pub dependency: String,
    pub message: String,
    pub setup_hint: String,
}

impl ProtocolMissingDependency {
    pub fn to_json(&self) -> Value {
        json!({
            "status": "missing_dependency",
            "dependency": self.dependency,
            "message": self.message,
            "setup_hint": self.setup_hint,
        })
    }
}

#[derive(Debug, Clone)]
pub enum ProtocolWorkerOutcome {
    Ok { response: Value, stderr: String, duration_ms: u64, stdout_truncated: bool },
    MissingDependency(ProtocolMissingDependency),
    Failed { message: String, stderr: String, exit_code: Option<i32> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedKsyMeta {
    pub id: String,
    pub entry_class: String,
    pub line_count: usize,
    pub byte_len: usize,
    pub sha256: String,
}

/// Perform strict static validation on a `.ksy` schema before invoking `ksc` or Python.
/// Checks size bounds, valid `meta.id`, and rejects arbitrary non-builtin `process:` handlers.
pub fn validate_ksy_source(raw: &str, label: &str) -> Result<ValidatedKsyMeta, ToolError> {
    if raw.is_empty() {
        return Err(ToolError::invalid(format!("Kaitai schema '{label}' is empty")));
    }
    if raw.len() > MAX_KSY_BYTES {
        return Err(ToolError::invalid(format!("Kaitai schema '{label}' exceeds {MAX_KSY_BYTES} bytes")));
    }

    let mut in_meta = false;
    let mut meta_indent: Option<usize> = None;
    let mut meta_id: Option<String> = None;

    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();

        // Check for dangerous custom `process:` values (only builtin zlib/xor/rol/ror allowed).
        if let Some(rest) = trimmed.strip_prefix("process:") {
            let expr = rest.trim().trim_matches('"').trim_matches('\'');
            let allowed = expr == "zlib" || expr.starts_with("xor(") || expr.starts_with("rol(") || expr.starts_with("ror(");
            if !allowed {
                return Err(ToolError::invalid(format!(
                    "Kaitai schema '{label}' line {} uses custom processor '{expr}'; only built-in zlib/xor/rol/ror processors are permitted",
                    idx + 1
                )));
            }
        }

        if trimmed == "meta:" {
            in_meta = true;
            meta_indent = Some(indent);
            continue;
        }
        if in_meta {
            if let Some(base_indent) = meta_indent
                && indent <= base_indent
            {
                in_meta = false;
            } else if let Some(rest) = trimmed.strip_prefix("id:") {
                let candidate = rest.trim().trim_matches('"').trim_matches('\'').to_string();
                meta_id = Some(candidate);
            }
        }
    }

    let id = meta_id.ok_or_else(|| ToolError::invalid(format!("Kaitai schema '{label}' is missing required `meta.id`")))?;
    if !is_valid_kaitai_ident(&id) {
        return Err(ToolError::invalid(format!("Kaitai schema '{label}' has invalid meta.id '{id}' (expected lowercase ASCII identifier [a-z][a-z0-9_]*)")));
    }

    let entry_class = snake_to_pascal(&id);
    Ok(ValidatedKsyMeta { id, entry_class, line_count: raw.lines().count(), byte_len: raw.len(), sha256: sha256_hex(raw.as_bytes()) })
}

fn is_valid_kaitai_ident(id: &str) -> bool {
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_lowercase() && id.len() <= 128 && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn snake_to_pascal(s: &str) -> String {
    let mut out = String::new();
    for part in s.split('_').filter(|p| !p.is_empty()) {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.extend(chars);
        }
    }
    out
}

/// Content-addressed staging directory under `<store_dir>/workers/protocol/<bundle>-<digest16>/`.
pub fn materialize_protocol_worker_bundle(store_dir: &Path, bundle_name: &str, files: &[(&str, &str)]) -> Result<PathBuf, ToolError> {
    if bundle_name.is_empty() || bundle_name.contains('/') || bundle_name.contains('\\') || bundle_name.contains("..") {
        return Err(ToolError::invalid(format!("Invalid protocol worker bundle name '{bundle_name}'")));
    }
    let mut hasher = Sha256::new();
    hasher.update(bundle_name.as_bytes());
    hasher.update(b"\0");
    for (name, content) in files {
        if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
            return Err(ToolError::invalid(format!("Invalid protocol worker file name '{name}'")));
        }
        hasher.update(name.as_bytes());
        hasher.update(b"\0");
        hasher.update(content.as_bytes());
        hasher.update(b"\0");
    }
    let digest = hex::encode(hasher.finalize());
    let short = digest.get(..16).unwrap_or(&digest);
    let dir = store_dir.join("workers").join("protocol").join(format!("{bundle_name}-{short}"));
    std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
    for (name, content) in files {
        let dest = dir.join(name);
        let needs_write = match std::fs::read(&dest) {
            Ok(existing) => existing.as_slice() != content.as_bytes(),
            Err(_) => true,
        };
        if needs_write {
            write_atomic(&dest, content.as_bytes())?;
        }
    }
    Ok(dir)
}

pub struct KaitaiWorkerRequest<'a> {
    pub store_dir: &'a Path,
    pub managed_env: &'a ManagedEnv,
    pub probe_ctx: &'a CapabilityProbeContext<'a>,
    pub ksy_path: &'a Path,
    pub ksy_meta: &'a ValidatedKsyMeta,
    pub sample_paths: &'a [PathBuf],
    pub max_input_bytes: usize,
    pub max_depth: usize,
    pub max_fields: usize,
    pub max_output_bytes: usize,
    pub timeout: Duration,
    pub cancel: Option<Cancel>,
}

/// Compile `.ksy` via `ksc` into a private staging directory and execute `format-inspect-worker.py`
/// via Craft Anything's managed Python runtime.
pub fn run_kaitai_parse_worker(req: &KaitaiWorkerRequest<'_>) -> Result<ProtocolWorkerOutcome, ToolError> {
    let ksc_report = probe_protocol_tool("kaitaistruct", req.probe_ctx)?;
    let Some(ksc_path) = ksc_report.found_path.as_deref() else {
        return Ok(ProtocolWorkerOutcome::MissingDependency(ProtocolMissingDependency {
            dependency: "kaitaistruct".into(),
            message: "Kaitai Struct compiler (`ksc` / `kaitai-struct-compiler`) was not found.".into(),
            setup_hint: "Install kaitai-struct-compiler (`ksc`) and Python `kaitaistruct` runtime; check `setup_capabilities_show` and `setup_install_plan`."
                .into(),
        }));
    };
    if !ksc_report.missing_prerequisites.is_empty() {
        return Ok(ProtocolWorkerOutcome::MissingDependency(ProtocolMissingDependency {
            dependency: "kaitaistruct".into(),
            message: format!("Kaitai Struct is missing prerequisites: {}", ksc_report.missing_prerequisites.join(", ")),
            setup_hint: "Provision Java (for `ksc`) and isolated Python runtime with `kaitaistruct` via `setup_install_plan`.".into(),
        }));
    }

    let process_env = current_process_env();
    let Some(py) = resolve_python_runtime(req.store_dir, req.managed_env, req.probe_ctx.workspace_dir, None, &process_env, req.probe_ctx.only_configured)
    else {
        return Ok(ProtocolWorkerOutcome::MissingDependency(ProtocolMissingDependency {
            dependency: "python".into(),
            message: "Managed Python 3.9+ runtime was not found for format-inspect-worker.py.".into(),
            setup_hint: "Provision an isolated Python venv with `kaitaistruct` via `setup_install_plan`.".into(),
        }));
    };

    // Create private staging dir for this schema SHA-256 + worker.
    let bundle_name = format!("kaitai-{}", req.ksy_meta.sha256.get(..12).unwrap_or("schema"));
    let stage_dir = materialize_protocol_worker_bundle(req.store_dir, &bundle_name, &[("format-inspect-worker.py", FORMAT_INSPECT_WORKER_PY)])?;

    // Compile `.ksy` -> Python module with `--read-pos`.
    let mut ksc_proc = Process::new(ksc_path)
        .args(["-t", "python", "--read-pos", "-d"])
        .arg(&stage_dir)
        .arg(req.ksy_path)
        .timeout(req.timeout)
        .stdout_cap(DEFAULT_PROTOCOL_WORKER_STDERR_CAP)
        .stderr_cap(DEFAULT_PROTOCOL_WORKER_STDERR_CAP)
        .label("ksc-compile");
    if let Some(c) = req.cancel.clone() {
        ksc_proc = ksc_proc.cancel(c);
    }
    let ksc_out = ksc_proc.run()?;
    if !ksc_out.success {
        let msg = if !ksc_out.stderr_text().trim().is_empty() { ksc_out.stderr_text().trim().to_string() } else { ksc_out.stdout_text().trim().to_string() };
        return Ok(ProtocolWorkerOutcome::Failed { message: format!("ksc compilation failed: {msg}"), stderr: ksc_out.stderr_text(), exit_code: ksc_out.code });
    }

    let generated_py = stage_dir.join(format!("{}.py", req.ksy_meta.id));
    if !generated_py.is_file() {
        return Ok(ProtocolWorkerOutcome::Failed {
            message: format!("ksc succeeded but expected generated parser '{}' was not created", generated_py.display()),
            stderr: ksc_out.stderr_text(),
            exit_code: ksc_out.code,
        });
    }

    let stdin_payload = json!({
        "entry_module": req.ksy_meta.id,
        "entry_class": req.ksy_meta.entry_class,
        "allowed_modules": [req.ksy_meta.id],
        "sample_paths": req.sample_paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "field_type_hints": {},
        "processed_field_hints": {},
        "limits": {
            "max_input_bytes": req.max_input_bytes,
            "max_depth": req.max_depth,
            "max_fields": req.max_fields,
            "max_output_bytes": req.max_output_bytes,
            "timeout_ms": req.timeout.as_millis() as u64,
        }
    });
    let payload_bytes = serde_json::to_vec(&stdin_payload).map_err(|e| ToolError::internal(format!("Failed to serialize Kaitai worker payload: {e}")))?;

    let worker_script = stage_dir.join("format-inspect-worker.py");
    let mut py_proc = Process::new(&py.python_bin)
        .arg(&worker_script)
        .stdin_bytes(payload_bytes)
        .timeout(req.timeout)
        .stdout_cap(DEFAULT_PROTOCOL_WORKER_STDOUT_CAP)
        .stderr_cap(DEFAULT_PROTOCOL_WORKER_STDERR_CAP)
        .label("protocol-worker:format-inspect-worker.py");
    if let Some(c) = req.cancel.clone() {
        py_proc = py_proc.cancel(c);
    }
    for (k, v) in &py.isolated_env {
        py_proc = py_proc.env(k, v);
    }
    for k in &py.env_removals {
        py_proc = py_proc.env_remove(k);
    }
    py_proc = py_proc.env("PYTHONPATH", &stage_dir);

    let out = py_proc.run()?;
    let duration_ms = out.duration.as_millis() as u64;
    let stdout_text = out.stdout_text();
    let stderr_text = out.stderr_text();
    let trimmed = stdout_text.trim();

    if !trimmed.is_empty()
        && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
    {
        let missing = parsed.get("status").and_then(Value::as_str) == Some("missing_dependency")
            || parsed.get("error_code").and_then(Value::as_str) == Some("missing_kaitaistruct");
        if missing {
            let msg = parsed.get("error").and_then(Value::as_str).unwrap_or("Python `kaitaistruct` runtime package is not installed.");
            return Ok(ProtocolWorkerOutcome::MissingDependency(ProtocolMissingDependency {
                dependency: "kaitaistruct".into(),
                message: msg.to_string(),
                setup_hint: "Install Python `kaitaistruct` inside Craft Anything's isolated venv (`setup_install_plan`).".into(),
            }));
        }
        return Ok(ProtocolWorkerOutcome::Ok { response: parsed, stderr: stderr_text, duration_ms, stdout_truncated: out.stdout_truncated });
    }

    Ok(ProtocolWorkerOutcome::Failed {
        message: if !stderr_text.trim().is_empty() { stderr_text.trim().to_string() } else { format!("Kaitai worker exited with {:?}", out.code) },
        stderr: stderr_text,
        exit_code: out.code,
    })
}

// ============================================================================
// 2. Proxy Session Ownership & Safe Device Proxy Restoration
// ============================================================================

/// Saved Android device global proxy ownership record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedDeviceProxy {
    pub serial: String,
    pub port: u16,
    /// Exact value written by this session (`127.0.0.1:<port>`).
    pub written_value: String,
    /// Previous device `settings get global http_proxy` value before this session touched it.
    pub previous_value: Option<String>,
    /// Whether this session installed `adb reverse tcp:<port> tcp:<port>`.
    pub reverse_owned: bool,
    /// Last cleanup error if a device operation failed; record stays retained for safe retry.
    pub last_error: Option<String>,
    /// True if cleanup was attempted and needs retry.
    pub pending_retry: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyCleanupResult {
    pub process_stopped: bool,
    pub reverse_removed: bool,
    pub proxy_restored: bool,
    pub proxy_skipped_external_change: bool,
    pub observed_device_proxy: Option<String>,
    pub pending_retry: bool,
    pub last_error: Option<String>,
}

/// Abstract ADB proxy operations so device proxy ownership/restore logic is 100% unit-testable offline.
pub trait DeviceProxyOps {
    fn list_reverse(&self, serial: &str) -> Result<Vec<(String, String)>, String>;
    fn remove_reverse(&self, serial: &str, local_spec: &str) -> Result<(), String>;
    fn get_global_http_proxy(&self, serial: &str) -> Result<String, String>;
    fn put_global_http_proxy(&self, serial: &str, value: &str) -> Result<(), String>;
    fn delete_global_http_proxy(&self, serial: &str) -> Result<(), String>;
}

/// Live ADB implementation of [`DeviceProxyOps`].
pub struct AdbDeviceProxyOps<'a> {
    pub adb: &'a Adb,
}

impl DeviceProxyOps for AdbDeviceProxyOps<'_> {
    fn list_reverse(&self, serial: &str) -> Result<Vec<(String, String)>, String> {
        let out = self.adb.run(["-s", serial, "reverse", "--list"]).map_err(|e| e.to_string())?;
        if !out.success {
            return Err(format!("adb reverse --list failed: {}", out.stderr_text().trim()));
        }
        Ok(parse_adb_reverse_list(&out.stdout_text()))
    }

    fn remove_reverse(&self, serial: &str, local_spec: &str) -> Result<(), String> {
        let out = self.adb.run(["-s", serial, "reverse", "--remove", local_spec]).map_err(|e| e.to_string())?;
        if !out.success {
            return Err(format!("adb reverse --remove failed: {}", out.stderr_text().trim()));
        }
        Ok(())
    }

    fn get_global_http_proxy(&self, serial: &str) -> Result<String, String> {
        let out = self.adb.run(["-s", serial, "shell", "settings", "get", "global", "http_proxy"]).map_err(|e| e.to_string())?;
        if !out.success {
            return Err(format!("settings get global http_proxy failed: {}", out.stderr_text().trim()));
        }
        Ok(out.stdout_text().trim().to_string())
    }

    fn put_global_http_proxy(&self, serial: &str, value: &str) -> Result<(), String> {
        let quoted = quote_device_arg(value);
        let cmd = format!("settings put global http_proxy {quoted}");
        let out = self.adb.run(["-s", serial, "shell", &cmd]).map_err(|e| e.to_string())?;
        if !out.success {
            return Err(format!("settings put global http_proxy failed: {}", out.stderr_text().trim()));
        }
        Ok(())
    }

    fn delete_global_http_proxy(&self, serial: &str) -> Result<(), String> {
        let out = self.adb.run(["-s", serial, "shell", "settings", "delete", "global", "http_proxy"]).map_err(|e| e.to_string())?;
        if !out.success {
            return Err(format!("settings delete global http_proxy failed: {}", out.stderr_text().trim()));
        }
        Ok(())
    }
}

pub fn quote_device_arg(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "'\\''"))
}

pub fn parse_adb_reverse_list(output: &str) -> Vec<(String, String)> {
    let mut entries = Vec::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 {
            let local = parts[parts.len() - 2].to_string();
            let remote = parts[parts.len() - 1].to_string();
            entries.push((local, remote));
        }
    }
    entries
}

/// Safely clean up a device proxy configuration owned by a session.
///
/// Guarantees:
/// 1. Only restores/deletes `global http_proxy` if the live device value equals `saved.written_value`.
/// 2. If the user or another tool changed `http_proxy` externally, leaves it untouched and records
///    `proxy_skipped_external_change: true`.
/// 3. If ADB queries or restores fail, keeps `saved` retained (`Some(...)`) with `pending_retry = true`
///    and `last_error` so a later stop/retry can complete safely.
pub fn cleanup_device_proxy_with_ops(saved_slot: &mut Option<SavedDeviceProxy>, ops: &dyn DeviceProxyOps) -> ProxyCleanupResult {
    let Some(saved) = saved_slot.as_mut() else {
        return ProxyCleanupResult {
            process_stopped: false,
            reverse_removed: false,
            proxy_restored: false,
            proxy_skipped_external_change: false,
            observed_device_proxy: None,
            pending_retry: false,
            last_error: None,
        };
    };

    let mut reverse_removed = false;
    let mut proxy_restored = false;
    let mut proxy_skipped_external_change = false;
    let mut observed_device_proxy = None;
    let mut last_error: Option<String> = None;

    // 1. Remove owned adb reverse mapping only after verifying presence (fail-closed on list failure).
    if saved.reverse_owned {
        let spec = format!("tcp:{}", saved.port);
        match ops.list_reverse(&saved.serial) {
            Ok(list) => {
                let exists = list.iter().any(|(l, r)| l == &spec && r == &spec);
                if exists {
                    match ops.remove_reverse(&saved.serial, &spec) {
                        Ok(()) => {
                            saved.reverse_owned = false;
                            reverse_removed = true;
                        }
                        Err(err) => {
                            last_error = Some(err);
                        }
                    }
                } else {
                    saved.reverse_owned = false;
                }
            }
            Err(err) => {
                last_error = Some(err);
            }
        }
    }

    // 2. Verify live `settings get global http_proxy` matches `saved.written_value` before restoring.
    let mut proxy_cleaned = false;
    match ops.get_global_http_proxy(&saved.serial) {
        Ok(current) => {
            let trimmed = current.trim().to_string();
            observed_device_proxy = Some(trimmed.clone());
            if trimmed == saved.written_value {
                let prev = saved.previous_value.as_deref().map(str::trim).unwrap_or("");
                let restore_res = if !prev.is_empty() && prev != "null" && prev != ":0" {
                    ops.put_global_http_proxy(&saved.serial, prev)
                } else {
                    ops.delete_global_http_proxy(&saved.serial)
                };
                match restore_res {
                    Ok(()) => {
                        proxy_restored = true;
                        proxy_cleaned = true;
                    }
                    Err(err) => {
                        last_error = Some(err);
                    }
                }
            } else {
                // External user modification detected — never clobber!
                proxy_skipped_external_change = true;
                proxy_cleaned = true;
            }
        }
        Err(err) => {
            last_error = Some(err);
        }
    }

    let pending_retry = saved.reverse_owned || !proxy_cleaned;
    if pending_retry {
        saved.pending_retry = true;
        saved.last_error = last_error.clone();
    } else {
        *saved_slot = None;
    }

    ProxyCleanupResult {
        process_stopped: false,
        reverse_removed,
        proxy_restored,
        proxy_skipped_external_change,
        observed_device_proxy,
        pending_retry,
        last_error,
    }
}

pub struct OwnedProxySession {
    pub session_id: String,
    pub serial: String,
    pub package: String,
    pub port: u16,
    pub pid: u32,
    pub capture_path: PathBuf,
    pub max_capture_bytes: u64,
    pub started_at: Instant,
    pub timeout: Duration,
    pub process: Option<RunningProcess>,
    pub saved_device_proxy: Option<SavedDeviceProxy>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxySessionSnapshot {
    pub session_id: String,
    pub serial: String,
    pub package: String,
    pub port: u16,
    pub pid: u32,
    pub alive: bool,
    pub capture_path: String,
    pub capture_bytes: u64,
    pub max_capture_bytes: u64,
    pub elapsed_ms: u64,
    pub auto_stopped_reason: Option<String>,
    pub device_proxy_owned: bool,
    pub pending_retry: bool,
    pub last_error: Option<String>,
}

/// Process-wide registry of live proxy sessions owned by `app_experiment`.
/// Uses `craft_anything_platform::sync::Mutex` and strictly terminates only its own `RunningProcess`.
pub struct ProxyOwnershipRegistry {
    sessions: Mutex<BTreeMap<String, OwnedProxySession>>,
}

impl ProxyOwnershipRegistry {
    pub fn global() -> &'static Self {
        static REGISTRY: LazyLock<ProxyOwnershipRegistry> = LazyLock::new(|| ProxyOwnershipRegistry { sessions: Mutex::new(BTreeMap::new()) });
        &REGISTRY
    }

    pub fn insert(&self, session: OwnedProxySession) {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner).insert(session.session_id.clone(), session);
    }

    /// Inspect session status, automatically terminating ONLY the owned process if timeout or
    /// `max_capture_bytes` is exceeded.
    pub fn inspect_status(&self, session_id: &str) -> Option<ProxySessionSnapshot> {
        let mut guard = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = guard.get_mut(session_id)?;
        let capture_bytes = std::fs::metadata(&entry.capture_path).map(|m| m.len()).unwrap_or(0);
        let elapsed = entry.started_at.elapsed();
        let mut auto_stopped_reason = None;

        if let Some(proc) = entry.process.as_mut()
            && !proc.is_finished()
        {
            if elapsed >= entry.timeout {
                let _ = proc.kill_and_wait(Duration::from_secs(2));
                auto_stopped_reason = Some(format!("timeout_exceeded ({}s)", entry.timeout.as_secs()));
            } else if capture_bytes > entry.max_capture_bytes {
                let _ = proc.kill_and_wait(Duration::from_secs(2));
                auto_stopped_reason = Some(format!("capture_size_exceeded ({capture_bytes} > {} bytes)", entry.max_capture_bytes));
            }
        }
        let alive = entry.process.as_mut().is_some_and(|p| !p.is_finished());
        let (device_proxy_owned, pending_retry, last_error) = match &entry.saved_device_proxy {
            Some(saved) => (true, saved.pending_retry, saved.last_error.clone()),
            None => (false, false, None),
        };

        Some(ProxySessionSnapshot {
            session_id: entry.session_id.clone(),
            serial: entry.serial.clone(),
            package: entry.package.clone(),
            port: entry.port,
            pid: entry.pid,
            alive,
            capture_path: entry.capture_path.display().to_string(),
            capture_bytes,
            max_capture_bytes: entry.max_capture_bytes,
            elapsed_ms: elapsed.as_millis() as u64,
            auto_stopped_reason,
            device_proxy_owned,
            pending_retry,
            last_error,
        })
    }

    /// Stop the owned proxy process and perform ownership-verified device proxy cleanup.
    /// If device cleanup fails, the entry remains in the registry with `pending_retry: true` for retry.
    pub fn stop_and_cleanup(&self, session_id: &str, ops: Option<&dyn DeviceProxyOps>) -> Option<ProxyCleanupResult> {
        let mut guard = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = guard.get_mut(session_id)?;
        let mut process_stopped = false;
        if let Some(mut proc) = entry.process.take() {
            let _ = proc.kill_and_wait(Duration::from_secs(3));
            process_stopped = true;
        }

        let mut result = if let Some(ops) = ops {
            cleanup_device_proxy_with_ops(&mut entry.saved_device_proxy, ops)
        } else {
            let pending = entry.saved_device_proxy.is_some();
            if let Some(saved) = entry.saved_device_proxy.as_mut() {
                saved.pending_retry = true;
                saved.last_error = Some("ADB unavailable during proxy cleanup; retry stop once ADB is reachable".into());
            }
            ProxyCleanupResult {
                process_stopped,
                reverse_removed: false,
                proxy_restored: false,
                proxy_skipped_external_change: false,
                observed_device_proxy: None,
                pending_retry: pending,
                last_error: entry.saved_device_proxy.as_ref().and_then(|s| s.last_error.clone()),
            }
        };
        result.process_stopped = process_stopped;

        if !result.pending_retry {
            guard.remove(session_id);
        }
        Some(result)
    }
}

// ============================================================================
// 3. Bounded Manual-Redirect HTTP Replay Executor
// ============================================================================

#[derive(Debug, Clone)]
pub struct HttpReplaySpec {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub allowed_origins: Vec<String>,
    pub follow_same_origin_redirects: bool,
    pub max_redirects: usize,
    pub max_response_bytes: usize,
    pub timeout: Duration,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpReplayResult {
    pub final_url: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body_bytes: Vec<u8>,
    pub body_size_bytes: usize,
    pub body_truncated: bool,
    pub body_sha256: Option<String>,
    pub redirect_chain: Vec<String>,
    pub duration_ms: u64,
}

/// Exact origin validator callback `(url, allowed_origins) -> Result<(), ToolError>`.
pub type OriginChecker<'a> = &'a dyn Fn(&str, &[String]) -> Result<(), ToolError>;
/// Relative-to-absolute redirect target resolver `(current_url, location) -> Result<String, ToolError>`.
pub type RedirectResolver<'a> = &'a dyn Fn(&str, &str) -> Result<String, ToolError>;

/// Execute a single HTTP request with manual redirect control (`max_redirects(0)`),
/// exact origin allowlist enforcement on every redirect hop, and bounded response capture.
pub fn execute_http_replay(
    spec: &HttpReplaySpec,
    origin_checker: OriginChecker<'_>,
    redirect_resolver: RedirectResolver<'_>,
) -> Result<HttpReplayResult, ToolError> {
    origin_checker(&spec.url, &spec.allowed_origins)?;

    let started = Instant::now();
    let is_loopback = spec.url.contains("://127.0.0.1") || spec.url.contains("://localhost") || spec.url.contains("://[::1]");
    let mut cfg = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(spec.timeout))
        .user_agent("CraftAnything-NetworkReplay/1.0");
    if is_loopback {
        cfg = cfg.proxy(None);
    }
    let agent = cfg.build().new_agent();

    let mut current_url = spec.url.clone();
    let mut current_method = spec.method.to_ascii_uppercase();
    let mut current_body = spec.body.clone();
    let mut redirect_chain = Vec::new();
    let max_hops = spec.max_redirects.min(10);

    loop {
        let mut resp = send_one_ureq(&agent, &current_method, &current_url, &spec.headers, current_body.as_deref())?;
        let status = resp.status().as_u16();
        let headers: Vec<(String, String)> =
            resp.headers().iter().filter_map(|(k, v)| v.to_str().ok().map(|vs| (k.as_str().to_string(), vs.to_string()))).collect();

        if matches!(status, 301 | 302 | 303 | 307 | 308)
            && let Some((_, location)) = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("location"))
        {
            let next_url = redirect_resolver(&current_url, location)?;
            // ALWAYS verify redirect destination against allowed_origins — block cross-origin redirects!
            origin_checker(&next_url, &spec.allowed_origins).map_err(|e| {
                ToolError::new(ErrorCode::BadInput, format!("Manual redirect guard blocked cross-origin redirect from '{current_url}' to '{next_url}': {e}"))
                    .with_details(json!({
                        "reason": "cross_origin_redirect_blocked",
                        "status": status,
                        "from_url": current_url,
                        "redirect_target": next_url,
                        "allowed_origins": spec.allowed_origins,
                    }))
            })?;

            if spec.follow_same_origin_redirects {
                if redirect_chain.len() >= max_hops {
                    return Err(ToolError::invalid(format!("Exceeded maximum same-origin redirect hops ({max_hops})")));
                }
                redirect_chain.push(next_url.clone());
                if status == 303 || ((status == 301 || status == 302) && current_method == "POST") {
                    current_method = "GET".to_string();
                    current_body = None;
                }
                current_url = next_url;
                continue;
            }
        }

        // Bounded body read: read up to `max_response_bytes + 1` to detect truncation accurately.
        let cap = spec.max_response_bytes.max(1);
        let mut buf = Vec::new();
        resp.body_mut()
            .as_reader()
            .take((cap as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| ToolError::new(ErrorCode::ProgramFailed, format!("Failed reading HTTP response body: {e}")))?;

        let truncated = buf.len() > cap;
        if truncated {
            buf.truncate(cap);
        }
        let body_size_bytes = buf.len();
        let body_sha256 = if truncated || buf.is_empty() { None } else { Some(sha256_hex(&buf)) };

        return Ok(HttpReplayResult {
            final_url: current_url,
            status,
            headers,
            body_bytes: buf,
            body_size_bytes,
            body_truncated: truncated,
            body_sha256,
            redirect_chain,
            duration_ms: started.elapsed().as_millis() as u64,
        });
    }
}

fn send_one_ureq(
    agent: &ureq::Agent,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<ureq::http::Response<ureq::Body>, ToolError> {
    let map_err = |e: ureq::Error| {
        let code = if matches!(e, ureq::Error::Timeout(_)) { ErrorCode::TimedOut } else { ErrorCode::ProgramFailed };
        ToolError::new(code, format!("HTTP replay request to '{url}' failed: {e}"))
    };

    match method {
        "GET" => {
            let mut req = agent.get(url);
            for (k, v) in headers {
                req = req.header(k, v);
            }
            req.call().map_err(map_err)
        }
        "HEAD" => {
            let mut req = agent.head(url);
            for (k, v) in headers {
                req = req.header(k, v);
            }
            req.call().map_err(map_err)
        }
        "DELETE" => {
            let mut req = agent.delete(url);
            for (k, v) in headers {
                req = req.header(k, v);
            }
            req.call().map_err(map_err)
        }
        "OPTIONS" => {
            let mut req = agent.options(url);
            for (k, v) in headers {
                req = req.header(k, v);
            }
            req.call().map_err(map_err)
        }
        "POST" => {
            let mut req = agent.post(url);
            for (k, v) in headers {
                req = req.header(k, v);
            }
            req.send(body.unwrap_or(&[])).map_err(map_err)
        }
        "PUT" => {
            let mut req = agent.put(url);
            for (k, v) in headers {
                req = req.header(k, v);
            }
            req.send(body.unwrap_or(&[])).map_err(map_err)
        }
        "PATCH" => {
            let mut req = agent.patch(url);
            for (k, v) in headers {
                req = req.header(k, v);
            }
            req.send(body.unwrap_or(&[])).map_err(map_err)
        }
        other => Err(ToolError::invalid(format!("Unsupported HTTP method '{other}'"))),
    }
}

// ============================================================================
// 4. Runtime Toolchain Probing & Format Analyzers (Hermes / IL2CPP / Blutter)
// ============================================================================

/// Probe one protocol/runtime external tool strictly through `capabilities::probe_tool`.
pub fn probe_protocol_tool(tool_id: &str, ctx: &CapabilityProbeContext<'_>) -> Result<ToolProbeReport, ToolError> {
    let e = engine(tool_id).ok_or_else(|| ToolError::invalid(format!("Unknown engine capability id '{tool_id}'")))?;
    Ok(probe_tool(e, ctx))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HermesHeaderInfo {
    pub is_hermes_bytecode: bool,
    pub is_plain_js_bundle: bool,
    pub bytecode_version: Option<u32>,
    pub file_length: Option<u32>,
    pub source_hash_hex: Option<String>,
    pub supported_by_hbctool: bool,
    pub supported_by_hermes_dec: bool,
    pub recommended_backend: Option<String>,
}

/// Inspect raw bundle bytes for Hermes Bytecode (HBC) magic, version, and backend compatibility.
pub fn inspect_hermes_bytes(bytes: &[u8]) -> HermesHeaderInfo {
    if bytes.len() >= 40 && bytes[..8] == HERMES_MAGIC {
        let bytecode_version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let source_hash_hex = hex::encode(&bytes[12..32]);
        let file_length = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let supported_by_hbctool = HBCTOOL_SUPPORTED_VERSIONS.contains(&bytecode_version);
        let supported_by_hermes_dec = (61..=96).contains(&bytecode_version);
        let recommended_backend = if supported_by_hbctool {
            Some("hbctool".into())
        } else if supported_by_hermes_dec {
            Some("hermes-dec".into())
        } else {
            None
        };
        return HermesHeaderInfo {
            is_hermes_bytecode: true,
            is_plain_js_bundle: false,
            bytecode_version: Some(bytecode_version),
            file_length: Some(file_length),
            source_hash_hex: Some(source_hash_hex),
            supported_by_hbctool,
            supported_by_hermes_dec,
            recommended_backend,
        };
    }

    let sample = &bytes[..bytes.len().min(4096)];
    let is_plain_js_bundle = !sample.is_empty()
        && !sample.contains(&0)
        && std::str::from_utf8(sample)
            .is_ok_and(|s| s.contains("__d(") || s.contains("function") || s.contains("var ") || s.contains("const ") || s.contains("export "));

    HermesHeaderInfo {
        is_hermes_bytecode: false,
        is_plain_js_bundle,
        bytecode_version: None,
        file_length: None,
        source_hash_hex: None,
        supported_by_hbctool: false,
        supported_by_hermes_dec: false,
        recommended_backend: None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfRuntimeCharacteristics {
    pub is_elf: bool,
    pub machine: u16,
    pub architecture: String,
    pub is_dart_aot: bool,
    pub is_flutter_engine: bool,
    pub is_il2cpp_binary: bool,
    pub dart_sdk_version: Option<String>,
    pub dart_snapshot_hash: Option<String>,
    pub has_compressed_pointers: Option<bool>,
}

/// Inspect ELF machine architecture and Flutter/Dart/IL2CPP binary markers without panicking.
pub fn parse_elf_runtime_characteristics(bytes: &[u8]) -> ElfRuntimeCharacteristics {
    let is_elf = bytes.len() >= 20 && &bytes[..4] == b"\x7fELF";
    let (machine, architecture) = if is_elf {
        let is_be = bytes[5] == 2;
        let m = if is_be { u16::from_be_bytes([bytes[18], bytes[19]]) } else { u16::from_le_bytes([bytes[18], bytes[19]]) };
        let arch = match m {
            183 => "arm64-v8a",
            40 => "armeabi-v7a",
            62 => "x86_64",
            3 => "x86",
            _ => "unknown",
        };
        (m, arch.to_string())
    } else {
        (0, "non-elf".to_string())
    };

    let is_dart_aot = contains_subslice(bytes, b"_kDartVmSnapshotData") || contains_subslice(bytes, b"_kDartVmSnapshotInstructions");
    let is_flutter_engine =
        contains_subslice(bytes, b"libflutter.so") || contains_subslice(bytes, b"flutter::") || contains_subslice(bytes, b"Dart_Initialize");
    let is_il2cpp_binary = contains_subslice(bytes, b"il2cpp_init") || contains_subslice(bytes, b"il2cpp_domain_get");

    let dart_sdk_version = extract_dart_sdk_version(bytes);
    let dart_snapshot_hash = extract_dart_snapshot_hash(bytes);
    let has_compressed_pointers = extract_dart_compressed_pointers_flag(bytes);

    ElfRuntimeCharacteristics {
        is_elf,
        machine,
        architecture,
        is_dart_aot,
        is_flutter_engine,
        is_il2cpp_binary,
        dart_sdk_version,
        dart_snapshot_hash,
        has_compressed_pointers,
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Scan rodata for Dart SDK version pattern `X.Y.Z (stable|beta|dev|main)` (preceded by NUL or whitespace).
fn extract_dart_sdk_version(bytes: &[u8]) -> Option<String> {
    let channels: &[&[u8]] = &[b" (stable)", b" (beta)", b" (dev)", b" (main)"];
    for ch in channels {
        let mut offset = 0usize;
        while offset + ch.len() <= bytes.len() {
            let Some(rel) = bytes[offset..].windows(ch.len()).position(|w| w == *ch) else {
                break;
            };
            let pos = offset + rel;
            let start = pos.saturating_sub(24);
            let prefix = &bytes[start..pos];
            // Walk backward over digits and dots.
            let mut ver_start = prefix.len();
            while ver_start > 0 && (prefix[ver_start - 1].is_ascii_digit() || prefix[ver_start - 1] == b'.') {
                ver_start -= 1;
            }
            if let Ok(ver) = std::str::from_utf8(&prefix[ver_start..]) {
                let parts: Vec<&str> = ver.split('.').collect();
                if parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) {
                    return Some(ver.to_string());
                }
            }
            offset = pos + 1;
        }
    }
    None
}

/// Scan for 32-hex Dart snapshot version hash adjacent to snapshot markers or Dart flags.
fn extract_dart_snapshot_hash(bytes: &[u8]) -> Option<String> {
    let markers: &[&[u8]] = &[b"product no-dwarf_stack_traces", b"compressed-pointers", b"no-compressed-pointers"];
    for marker in markers {
        if let Some(pos) = bytes.windows(marker.len()).position(|w| w == *marker) {
            let window_start = pos.saturating_sub(96);
            let window = &bytes[window_start..pos];
            if let Some(hash) = find_32_lower_hex(window) {
                return Some(hash);
            }
        }
    }
    None
}

fn find_32_lower_hex(buf: &[u8]) -> Option<String> {
    let mut run_start = 0usize;
    let mut run_len = 0usize;
    for (i, &b) in buf.iter().enumerate() {
        let is_hex = b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
        if is_hex {
            if run_len == 0 {
                run_start = i;
            }
            run_len += 1;
            if run_len == 32 {
                let next_ok = buf.get(i + 1).is_none_or(|&nb| !(nb.is_ascii_digit() || (b'a'..=b'f').contains(&nb)));
                if next_ok {
                    return std::str::from_utf8(&buf[run_start..run_start + 32]).ok().map(ToString::to_string);
                }
            }
        } else {
            run_len = 0;
        }
    }
    None
}

fn extract_dart_compressed_pointers_flag(bytes: &[u8]) -> Option<bool> {
    if contains_subslice(bytes, b"no-compressed-pointers") {
        Some(false)
    } else if contains_subslice(bytes, b"compressed-pointers") {
        Some(true)
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnityMetadataInfo {
    pub valid: bool,
    pub version: Option<u32>,
    pub size_bytes: usize,
    pub error: Option<String>,
}

/// Validate Unity `global-metadata.dat` magic `0xFAB11BAF` and read format version.
pub fn inspect_unity_metadata_bytes(bytes: &[u8]) -> UnityMetadataInfo {
    if bytes.len() < 8 {
        return UnityMetadataInfo { valid: false, version: None, size_bytes: bytes.len(), error: Some("global-metadata.dat is shorter than 8 bytes".into()) };
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if magic != UNITY_METADATA_MAGIC {
        return UnityMetadataInfo {
            valid: false,
            version: None,
            size_bytes: bytes.len(),
            error: Some(format!("Invalid Unity global-metadata.dat magic: 0x{magic:08x} (expected 0x{UNITY_METADATA_MAGIC:08x})")),
        };
    }
    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    UnityMetadataInfo { valid: true, version: Some(version), size_bytes: bytes.len(), error: None }
}

/// Outcome of checking Blutter prebuilt backend availability for a verified Flutter arm64-v8a target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BlutterBackendResolution {
    Ready { executable_path: String, expected_binary: String, dart_version: String, compressed_pointers: bool },
    MissingDependency { message: String, setup_hint: String },
    BackendBuildRequired { reason: String, expected_binary: Option<String>, searched_bin_dir: Option<String>, dart_version: Option<String> },
}

/// Resolve the exact prebuilt Blutter Dart VM backend without silently running `blutter.py`
/// to fetch or compile Dart SDK sources.
pub fn resolve_blutter_prebuilt_backend(
    blutter_report: &ToolProbeReport,
    dart_version: Option<&str>,
    has_compressed_pointers: Option<bool>,
) -> BlutterBackendResolution {
    let Some(blutter_path) = blutter_report.found_path.as_deref() else {
        return BlutterBackendResolution::MissingDependency {
            message: "Blutter is not installed or not configured in Craft Anything.".into(),
            setup_hint:
                "Install Blutter prerequisites (Python 3.9+, CMake, Ninja, C++20 compiler, ICU, Capstone) and configure BLUTTER_HOME or Settings -> Engines."
                    .into(),
        };
    };

    let Some(ver) = dart_version else {
        return BlutterBackendResolution::BackendBuildRequired {
            reason: "Dart SDK version could not be extracted from libflutter.so/libapp.so rodata. Matching prebuilt Blutter Dart VM cannot be resolved automatically without silently compiling Dart SDK sources.".into(),
            expected_binary: None,
            searched_bin_dir: None,
            dart_version: None,
        };
    };

    let Some(compressed) = has_compressed_pointers else {
        return BlutterBackendResolution::BackendBuildRequired {
            reason: "Dart snapshot compressed-pointers ABI flag could not be verified. Automated analysis will not guess ABI; build matching Blutter backend explicitly.".into(),
            expected_binary: None,
            searched_bin_dir: None,
            dart_version: Some(ver.to_string()),
        };
    };

    let mut parts = ver.split('.');
    let major: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let minor: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let is_dart_old = major == 2 && minor < 15;

    let mut suffix = String::new();
    if !compressed {
        suffix.push_str("_no-compressed-ptrs");
    }
    if is_dart_old {
        suffix.push_str("_no-analysis");
    }
    let ext = if cfg!(windows) { ".exe" } else { "" };
    let expected_binary = format!("blutter_dartvm{ver}_android_arm64{suffix}{ext}");

    let raw_path = Path::new(blutter_path);
    let parent = raw_path.parent().unwrap_or_else(|| Path::new("."));
    let bin_dir = if parent.file_name().and_then(|n| n.to_str()) == Some("bin") { parent.to_path_buf() } else { parent.join("bin") };
    let candidate = bin_dir.join(&expected_binary);

    if candidate.is_file() {
        BlutterBackendResolution::Ready {
            executable_path: candidate.display().to_string(),
            expected_binary,
            dart_version: ver.to_string(),
            compressed_pointers: compressed,
        }
    } else {
        BlutterBackendResolution::BackendBuildRequired {
            reason: format!(
                "Prebuilt Blutter backend '{expected_binary}' was not found in '{}'. Automated analysis never silently checks out or compiles Dart SDK sources; build the matching backend explicitly.",
                bin_dir.display()
            ),
            expected_binary: Some(expected_binary),
            searched_bin_dir: Some(bin_dir.display().to_string()),
            dart_version: Some(ver.to_string()),
        }
    }
}

// ============================================================================
// 5. External Process Sampler for `algorithm_verify`
// ============================================================================

#[derive(Debug, Clone)]
pub struct AlgorithmExecSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub stdin_bytes: Vec<u8>,
    pub env: BTreeMap<String, String>,
    pub cwd: Option<PathBuf>,
    pub timeout: Duration,
    pub stdout_cap: usize,
    pub stderr_cap: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlgorithmExecObservation {
    pub exit_code: i32,
    pub stdout_hex: String,
    pub stderr_text: String,
    pub timed_out: bool,
    pub truncated: bool,
    pub duration_ms: u64,
}

/// Run an external oracle or candidate executable strictly via [`craft_anything_platform::process::Process`].
pub fn run_algorithm_executable(spec: &AlgorithmExecSpec, cancel: Option<Cancel>) -> Result<AlgorithmExecObservation, ToolError> {
    let mut proc = Process::new(&spec.program)
        .args(&spec.args)
        .stdin_bytes(spec.stdin_bytes.clone())
        .timeout(spec.timeout)
        .stdout_cap(spec.stdout_cap)
        .stderr_cap(spec.stderr_cap)
        .label(format!("algorithm-verify:{}", spec.program.display()));
    if let Some(cwd) = &spec.cwd {
        proc = proc.cwd(cwd);
    }
    if let Some(c) = cancel {
        proc = proc.cancel(c);
    }
    for (k, v) in &spec.env {
        proc = proc.env(k, v);
    }

    match proc.run() {
        Ok(out) => Ok(AlgorithmExecObservation {
            exit_code: out.code.unwrap_or(-1),
            stdout_hex: hex::encode(&out.stdout),
            stderr_text: out.stderr_text(),
            timed_out: false,
            truncated: out.stdout_truncated || out.stderr_truncated,
            duration_ms: out.duration.as_millis() as u64,
        }),
        Err(e) if e.code == ErrorCode::TimedOut => Ok(AlgorithmExecObservation {
            exit_code: -1,
            stdout_hex: String::new(),
            stderr_text: e.message,
            timed_out: true,
            truncated: false,
            duration_ms: spec.timeout.as_millis() as u64,
        }),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capabilities::{ReadinessStage, ToolAvailability};
    use crate::table::{AccessKind, PlatformSupport};
    use std::cell::RefCell;

    struct FakeDeviceProxyOps {
        reverse_list: RefCell<Vec<(String, String)>>,
        http_proxy: RefCell<String>,
        fail_get_proxy: bool,
        put_calls: RefCell<Vec<String>>,
        delete_calls: RefCell<usize>,
        remove_reverse_calls: RefCell<Vec<String>>,
    }

    impl DeviceProxyOps for FakeDeviceProxyOps {
        fn list_reverse(&self, _serial: &str) -> Result<Vec<(String, String)>, String> {
            Ok(self.reverse_list.borrow().clone())
        }

        fn remove_reverse(&self, _serial: &str, local_spec: &str) -> Result<(), String> {
            self.remove_reverse_calls.borrow_mut().push(local_spec.to_string());
            self.reverse_list.borrow_mut().retain(|(l, _)| l != local_spec);
            Ok(())
        }

        fn get_global_http_proxy(&self, _serial: &str) -> Result<String, String> {
            if self.fail_get_proxy {
                return Err("device offline".into());
            }
            Ok(self.http_proxy.borrow().clone())
        }

        fn put_global_http_proxy(&self, _serial: &str, value: &str) -> Result<(), String> {
            self.put_calls.borrow_mut().push(value.to_string());
            *self.http_proxy.borrow_mut() = value.to_string();
            Ok(())
        }

        fn delete_global_http_proxy(&self, _serial: &str) -> Result<(), String> {
            *self.delete_calls.borrow_mut() += 1;
            *self.http_proxy.borrow_mut() = "null".to_string();
            Ok(())
        }
    }

    #[test]
    fn device_proxy_cleanup_restores_only_when_owned_value_matches() {
        // Case 1: Matching owned value -> restores previous user proxy & removes reverse.
        let ops = FakeDeviceProxyOps {
            reverse_list: RefCell::new(vec![("tcp:8888".into(), "tcp:8888".into())]),
            http_proxy: RefCell::new("127.0.0.1:8888".into()),
            fail_get_proxy: false,
            put_calls: RefCell::new(Vec::new()),
            delete_calls: RefCell::new(0),
            remove_reverse_calls: RefCell::new(Vec::new()),
        };
        let mut slot = Some(SavedDeviceProxy {
            serial: "emulator-5554".into(),
            port: 8888,
            written_value: "127.0.0.1:8888".into(),
            previous_value: Some("10.0.0.2:3128".into()),
            reverse_owned: true,
            last_error: None,
            pending_retry: false,
        });
        let res = cleanup_device_proxy_with_ops(&mut slot, &ops);
        assert!(res.proxy_restored);
        assert!(res.reverse_removed);
        assert!(!res.pending_retry);
        assert!(slot.is_none());
        assert_eq!(ops.http_proxy.borrow().as_str(), "10.0.0.2:3128");

        // Case 2: Externally modified proxy -> MUST NOT overwrite user's new proxy.
        let ops2 = FakeDeviceProxyOps {
            reverse_list: RefCell::new(vec![("tcp:8888".into(), "tcp:8888".into())]),
            http_proxy: RefCell::new("192.168.1.99:9090".into()),
            fail_get_proxy: false,
            put_calls: RefCell::new(Vec::new()),
            delete_calls: RefCell::new(0),
            remove_reverse_calls: RefCell::new(Vec::new()),
        };
        let mut slot2 = Some(SavedDeviceProxy {
            serial: "emulator-5554".into(),
            port: 8888,
            written_value: "127.0.0.1:8888".into(),
            previous_value: Some("10.0.0.2:3128".into()),
            reverse_owned: true,
            last_error: None,
            pending_retry: false,
        });
        let res2 = cleanup_device_proxy_with_ops(&mut slot2, &ops2);
        assert!(!res2.proxy_restored);
        assert!(res2.proxy_skipped_external_change);
        assert!(res2.reverse_removed);
        assert!(slot2.is_none());
        assert_eq!(ops2.http_proxy.borrow().as_str(), "192.168.1.99:9090");
        assert!(ops2.put_calls.borrow().is_empty());
        assert_eq!(*ops2.delete_calls.borrow(), 0);

        // Case 3: Failed cleanup preserves retry metadata.
        let ops3 = FakeDeviceProxyOps {
            reverse_list: RefCell::new(Vec::new()),
            http_proxy: RefCell::new("127.0.0.1:8888".into()),
            fail_get_proxy: true,
            put_calls: RefCell::new(Vec::new()),
            delete_calls: RefCell::new(0),
            remove_reverse_calls: RefCell::new(Vec::new()),
        };
        let mut slot3 = Some(SavedDeviceProxy {
            serial: "emulator-5554".into(),
            port: 8888,
            written_value: "127.0.0.1:8888".into(),
            previous_value: None,
            reverse_owned: false,
            last_error: None,
            pending_retry: false,
        });
        let res3 = cleanup_device_proxy_with_ops(&mut slot3, &ops3);
        assert!(res3.pending_retry);
        assert!(slot3.is_some());
        assert!(slot3.as_ref().unwrap().last_error.is_some());
    }

    #[test]
    fn blutter_missing_prebuilt_backend_returns_backend_build_required() {
        let dir = tempfile::tempdir().unwrap();
        let blutter_script = dir.path().join("blutter.py");
        std::fs::write(&blutter_script, "# dummy\n").unwrap();
        let report = ToolProbeReport {
            id: "blutter".into(),
            name: "Blutter".into(),
            needed_for: "Flutter".into(),
            availability: ToolAvailability::Ready,
            stage: ReadinessStage::Configured,
            platform_support: PlatformSupport::Any,
            platform_supported: true,
            platform_reason: None,
            access: AccessKind::ManualBuildRequired,
            found_path: Some(blutter_script.display().to_string()),
            install_kind: "manual".into(),
            pinned_sha256: None,
            installable_here: false,
            prerequisites: vec!["python".into()],
            missing_prerequisites: Vec::new(),
            env_vars: vec!["BLUTTER_HOME".into()],
            notes: String::new(),
        };
        let resolved = resolve_blutter_prebuilt_backend(&report, Some("3.4.0"), Some(true));
        assert!(matches!(
            &resolved,
            BlutterBackendResolution::BackendBuildRequired { expected_binary: Some(bin), .. }
            if bin.starts_with("blutter_dartvm3.4.0_android_arm64")
        ));
    }

    #[test]
    fn hermes_and_unity_metadata_headers_parse_accurately() {
        let mut hbc = vec![0u8; 64];
        hbc[..8].copy_from_slice(&HERMES_MAGIC);
        hbc[8..12].copy_from_slice(&76u32.to_le_bytes());
        hbc[32..36].copy_from_slice(&64u32.to_le_bytes());
        let info = inspect_hermes_bytes(&hbc);
        assert!(info.is_hermes_bytecode);
        assert_eq!(info.bytecode_version, Some(76));
        assert!(info.supported_by_hbctool);
        assert!(info.supported_by_hermes_dec);

        let mut meta = vec![0u8; 16];
        meta[..4].copy_from_slice(&UNITY_METADATA_MAGIC.to_le_bytes());
        meta[4..8].copy_from_slice(&29u32.to_le_bytes());
        let m = inspect_unity_metadata_bytes(&meta);
        assert!(m.valid);
        assert_eq!(m.version, Some(29));
    }
}
