//! Thin embedded Android workers (Python & Java) and pure-Rust DEX structural census.
//!
//! All worker scripts are MIT / Apache-2.0 and embedded via `include_str!`. They are
//! materialized on demand into Craft Anything's managed engine store cache
//! (`<store_dir>/workers/android/<hash>/`) and executed exclusively through
//! [`craft_anything_platform::process::Process`] with managed Python/JDK isolation.

use crate::capabilities::{CapabilityProbeContext, ToolAvailability, probe_tool};
use crate::{ToolPathLookup, engine};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::fs::write_atomic;
use craft_anything_platform::process::{Cancel, Process};
use craft_anything_platform::runtime_env::{ManagedEnv, current_process_env, resolve_default_jdk, resolve_python_runtime};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Embedded pure-Python Dalvik DEX reader (MIT, apk-reverse).
pub const DEXUTIL_PY: &str = include_str!("../workers/android/dexutil.py");
/// Embedded DEX inspect/validate/patch worker (MIT, apk-reverse).
pub const DEX_PATCH_WORKER_PY: &str = include_str!("../workers/android/dex-patch-worker.py");
/// Embedded FART offline DEX CodeItem repair worker (Apache-2.0).
pub const DEX_REPAIR_WORKER_PY: &str = include_str!("../workers/android/dex-repair-worker.py");
/// Embedded APK diff/repack/sign/verify worker (MIT, apk-reverse).
pub const APK_ARTIFACT_WORKER_PY: &str = include_str!("../workers/android/apk-artifact-worker.py");
/// Embedded DexKit reflection bridge (Apache-2.0; external LGPL core never bundled).
pub const DEX_SEARCH_BRIDGE_JAVA: &str = include_str!("../workers/android/DexSearchBridge.java");
/// Embedded Frida NDJSON session helper worker.
pub const FRIDA_WORKER_PY: &str = include_str!("../workers/android/frida-worker.py");
/// Embedded jnitrace-engine v1.1.1 bundle (MIT, Copyright (c) 2019 chame1eon).
pub const JNITRACE_ENGINE_BUNDLE_JS: &str = include_str!("../workers/android/jnitrace-engine-bundle.js");
/// Embedded Android NDK JNIEnv API metadata table.
pub const JNI_API_METADATA_JSON: &str = include_str!("../workers/android/jni-api-metadata.json");

pub const DEFAULT_WORKER_TIMEOUT: Duration = Duration::from_secs(120);
pub const DEFAULT_WORKER_STDOUT_CAP: usize = 8 * 1024 * 1024;
pub const DEFAULT_WORKER_STDERR_CAP: usize = 512 * 1024;
pub const DEX_SEARCH_START_TOKEN: &str = "<<<DEX_SEARCH_OUTPUT_START>>>";
pub const DEX_SEARCH_END_TOKEN: &str = "<<<DEX_SEARCH_OUTPUT_END>>>";

/// Structured dependency gap returned when Python, JDK, or DexKit is unavailable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingDependencyInfo {
    pub dependency: String,
    pub message: String,
    pub setup_hint: String,
}

/// Outcome of running an embedded Python or JVM worker.
#[derive(Debug, Clone)]
pub enum WorkerOutcome {
    Ok { response: Value, stderr: String, duration_ms: u64, stdout_truncated: bool },
    MissingDependency(MissingDependencyInfo),
    Failed { message: String, stderr: String, exit_code: Option<i32> },
}

/// Options controlling a Python worker invocation.
pub struct PythonWorkerRequest<'a> {
    pub store_dir: &'a Path,
    pub managed_env: &'a ManagedEnv,
    pub workspace_dir: Option<&'a Path>,
    pub explicit_python: Option<&'a Path>,
    pub only_configured_python: bool,
    pub entry_file: &'a str,
    pub files: &'a [(&'a str, &'a str)],
    pub payload: &'a Value,
    pub extra_env: &'a BTreeMap<String, String>,
    pub cwd: Option<&'a Path>,
    pub timeout: Duration,
    pub stdout_cap: usize,
    pub cancel: Option<Cancel>,
}

/// Content-addressed staging directory under `<store_dir>/workers/android/<digest>/`.
pub fn materialize_worker_bundle(store_dir: &Path, bundle_name: &str, files: &[(&str, &str)]) -> Result<PathBuf, ToolError> {
    let mut hasher = Sha256::new();
    hasher.update(bundle_name.as_bytes());
    hasher.update(b"\0");
    for (name, content) in files {
        if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
            return Err(ToolError::invalid(format!("Invalid embedded worker filename '{name}'")));
        }
        hasher.update(name.as_bytes());
        hasher.update(b"\0");
        hasher.update(content.as_bytes());
        hasher.update(b"\0");
    }
    let digest = hex::encode(hasher.finalize());
    let short = digest.get(..16).unwrap_or(&digest);
    let dir = store_dir.join("workers").join("android").join(format!("{bundle_name}-{short}"));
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

/// Execute an embedded Python worker via Craft Anything's managed Python runtime and `Process`.
pub fn run_python_worker(req: &PythonWorkerRequest<'_>) -> Result<WorkerOutcome, ToolError> {
    let process_env = current_process_env();
    let Some(py) = resolve_python_runtime(req.store_dir, req.managed_env, req.workspace_dir, req.explicit_python, &process_env, req.only_configured_python)
    else {
        return Ok(WorkerOutcome::MissingDependency(MissingDependencyInfo {
            dependency: "python".into(),
            message: "Python 3.9+ runtime was not found in Craft Anything's managed venv or PATH.".into(),
            setup_hint: "Run `setup_capabilities_show` and `setup_install_plan` (or configure CRAFT_PYTHON_VENV) to provision an isolated Python runtime."
                .into(),
        }));
    };

    let stage_dir = materialize_worker_bundle(req.store_dir, req.entry_file.trim_end_matches(".py"), req.files)?;
    let entry_path = stage_dir.join(req.entry_file);
    let payload_bytes = serde_json::to_vec(req.payload).map_err(|e| ToolError::internal(format!("Failed to serialize worker payload: {e}")))?;

    let mut proc = Process::new(&py.python_bin)
        .arg(&entry_path)
        .stdin_bytes(payload_bytes)
        .timeout(req.timeout)
        .stdout_cap(req.stdout_cap)
        .stderr_cap(DEFAULT_WORKER_STDERR_CAP)
        .label(format!("android-worker:{}", req.entry_file));

    if let Some(cwd) = req.cwd {
        proc = proc.cwd(cwd);
    }
    if let Some(cancel) = req.cancel.clone() {
        proc = proc.cancel(cancel);
    }

    // Apply managed isolated Python env vars, then put stage_dir on PYTHONPATH so dexutil.py resolves.
    for (k, v) in &py.isolated_env {
        proc = proc.env(k, v);
    }
    for k in &py.env_removals {
        proc = proc.env_remove(k);
    }
    proc = proc.env("PYTHONPATH", &stage_dir);
    for (k, v) in req.extra_env {
        proc = proc.env(k, v);
    }

    let out = proc.run()?;
    let duration_ms = out.duration.as_millis() as u64;
    let stdout_text = out.stdout_text();
    let stderr_text = out.stderr_text();

    let trimmed = stdout_text.trim();
    if !trimmed.is_empty()
        && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
    {
        return Ok(WorkerOutcome::Ok { response: parsed, stderr: stderr_text, duration_ms, stdout_truncated: out.stdout_truncated });
    }

    if !out.success {
        let detail = if !stderr_text.trim().is_empty() {
            stderr_text.trim().to_string()
        } else if !trimmed.is_empty() {
            trimmed.to_string()
        } else {
            format!("Worker exited with status {:?}", out.code)
        };
        return Ok(WorkerOutcome::Failed { message: detail, stderr: stderr_text, exit_code: out.code });
    }

    Ok(WorkerOutcome::Failed { message: format!("Worker {} returned non-JSON output", req.entry_file), stderr: stderr_text, exit_code: out.code })
}

/// Extract JSON delimited by `<<<DEX_SEARCH_OUTPUT_START>>>` and `<<<DEX_SEARCH_OUTPUT_END>>>`,
/// falling back to whole-stdout JSON parsing.
pub fn parse_dex_search_stdout(stdout: &str) -> Option<Value> {
    if let Some(start_pos) = stdout.find(DEX_SEARCH_START_TOKEN) {
        let after_start = &stdout[start_pos + DEX_SEARCH_START_TOKEN.len()..];
        if let Some(end_pos) = after_start.rfind(DEX_SEARCH_END_TOKEN) {
            let body = after_start[..end_pos].trim();
            if let Ok(v) = serde_json::from_str::<Value>(body)
                && v.is_object()
            {
                return Some(v);
            }
        }
    }
    let trimmed = stdout.trim();
    if !trimmed.is_empty()
        && let Ok(v) = serde_json::from_str::<Value>(trimmed)
        && v.is_object()
    {
        return Some(v);
    }
    None
}

/// Options for executing DexKit via `DexSearchBridge.java`.
pub struct DexSearchRequest<'a> {
    pub store_dir: &'a Path,
    pub managed_env: &'a ManagedEnv,
    pub overrides: &'a dyn ToolPathLookup,
    pub payload: &'a Value,
    pub cwd: Option<&'a Path>,
    pub timeout: Duration,
    pub stdout_cap: usize,
    pub cancel: Option<Cancel>,
}

/// Probe DexKit readiness and run `DexSearchBridge.java` through `Process`.
pub fn run_dex_search_bridge(req: &DexSearchRequest<'_>) -> Result<WorkerOutcome, ToolError> {
    let process_env = current_process_env();
    let probe_ctx = CapabilityProbeContext {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        store_dir: req.store_dir,
        managed_env: req.managed_env,
        overrides: req.overrides,
        workspace_dir: req.cwd,
        process_env: &process_env,
        only_configured: false,
        runtime_observations: BTreeMap::new(),
    };
    let dexkit_report = engine("dexkit").map(|e| probe_tool(e, &probe_ctx));
    let dexkit_path =
        dexkit_report.as_ref().filter(|r| matches!(r.availability, ToolAvailability::Ready)).and_then(|r| r.found_path.as_deref().map(PathBuf::from));

    let Some(dexkit_entry) = dexkit_path else {
        return Ok(WorkerOutcome::MissingDependency(MissingDependencyInfo {
            dependency: "dexkit".into(),
            message: "DexKit runtime (LuckyPray/DexKit JAR + native JNI library) is not installed.".into(),
            setup_hint: "Run `setup_capabilities_show` and `setup_install_plan` for `dex_patching` / `dexkit`, or configure its path in Settings -> Engines."
                .into(),
        }));
    };

    let Some(jdk) = resolve_default_jdk(req.store_dir, req.managed_env, None, &process_env, false) else {
        return Ok(WorkerOutcome::MissingDependency(MissingDependencyInfo {
            dependency: "java".into(),
            message: "A JDK runtime (`java`) is required to run DexSearchBridge.".into(),
            setup_hint: "Install a JDK or configure `JAVA_HOME` in managed settings via `setup_install_plan`.".into(),
        }));
    };

    let lib_dir =
        if dexkit_entry.is_dir() { dexkit_entry.clone() } else { dexkit_entry.parent().map(Path::to_path_buf).unwrap_or_else(|| dexkit_entry.clone()) };

    // Materialize DexSearchBridge.java and compile it if a prebuilt bridge script/jar isn't present.
    let stage_dir = materialize_worker_bundle(req.store_dir, "dex-search", &[("DexSearchBridge.java", DEX_SEARCH_BRIDGE_JAVA)])?;
    let classes_dir = stage_dir.join("classes");
    let bridge_class = classes_dir.join("org").join("reverse").join("dexsearch").join("DexSearchBridge.class");

    let req_file = stage_dir.join(format!("req-{}.json", std::process::id()));
    let payload_bytes = serde_json::to_vec_pretty(req.payload).map_err(|e| ToolError::internal(format!("Failed to serialize dex_search payload: {e}")))?;
    write_atomic(&req_file, &payload_bytes)?;

    let bridge_script =
        if dexkit_entry.is_file() && !dexkit_entry.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("jar")) { Some(dexkit_entry.clone()) } else { None };

    let result = (|| -> Result<WorkerOutcome, ToolError> {
        let mut proc = if let Some(script) = bridge_script {
            Process::new(&script).arg("--input-file").arg(&req_file)
        } else {
            if !bridge_class.exists() {
                let Some(javac_bin) = jdk.javac_bin.as_ref() else {
                    return Ok(WorkerOutcome::MissingDependency(MissingDependencyInfo {
                        dependency: "javac".into(),
                        message: "JDK compiler (`javac`) is required to compile DexSearchBridge.java.".into(),
                        setup_hint: "Install a full JDK (not JRE-only) and configure `JAVA_HOME`.".into(),
                    }));
                };
                std::fs::create_dir_all(&classes_dir).map_err(|e| ToolError::io(classes_dir.display(), e))?;
                let comp = Process::new(javac_bin)
                    .args(["-encoding", "UTF-8", "-d"])
                    .arg(&classes_dir)
                    .arg(stage_dir.join("DexSearchBridge.java"))
                    .timeout(Duration::from_secs(60))
                    .label("dex-search:javac")
                    .run()?;
                if !comp.success {
                    return Ok(WorkerOutcome::Failed {
                        message: format!("Failed to compile DexSearchBridge.java: {}", comp.end_text()),
                        stderr: comp.stderr_text(),
                        exit_code: comp.code,
                    });
                }
            }
            let sep = if cfg!(windows) { ";" } else { ":" };
            let cp = format!("{}{sep}{}", classes_dir.display(), lib_dir.join("*").display());
            Process::new(&jdk.java_bin)
                .arg(format!("-Djava.library.path={}", lib_dir.display()))
                .args(["-cp", &cp, "org.reverse.dexsearch.DexSearchBridge", "--input-file"])
                .arg(&req_file)
        };

        proc = proc.timeout(req.timeout).stdout_cap(req.stdout_cap).stderr_cap(DEFAULT_WORKER_STDERR_CAP).label("dex-search:bridge");
        if let Some(cwd) = req.cwd {
            proc = proc.cwd(cwd);
        }
        if let Some(cancel) = req.cancel.clone() {
            proc = proc.cancel(cancel);
        }

        let out = proc.run()?;
        let duration_ms = out.duration.as_millis() as u64;
        let stdout_text = out.stdout_text();
        let stderr_text = out.stderr_text();

        if let Some(parsed) = parse_dex_search_stdout(&stdout_text) {
            return Ok(WorkerOutcome::Ok { response: parsed, stderr: stderr_text, duration_ms, stdout_truncated: out.stdout_truncated });
        }
        Ok(WorkerOutcome::Failed { message: format!("DexSearchBridge returned non-JSON output: {}", out.end_text()), stderr: stderr_text, exit_code: out.code })
    })();

    let _ = std::fs::remove_file(&req_file);
    result
}

// ---------------------------------------------------------------------------
// Pure-Rust DEX Structural Census (for dex_unpack & offline header checks)
// ---------------------------------------------------------------------------

/// Per-file Dalvik DEX header & method boundary census.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexFileCensus {
    pub path: String,
    pub staged_path: String,
    pub filename: String,
    pub size: usize,
    pub sha256: String,
    pub valid_header: bool,
    pub magic: String,
    pub declared_file_size: u32,
    pub file_size_matches: bool,
    pub declared_adler32: u32,
    pub computed_adler32: u32,
    pub checksum_valid: bool,
    pub signature_valid: bool,
    pub class_defs_size: u32,
    pub method_ids_size: u32,
    pub methods_with_code: u64,
    pub methods_empty_or_stripped: u64,
    pub methods_stub: u64,
    pub needs_repair: bool,
}

/// Aggregate boundary assessment across all unpacked DEX files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncompleteMethodBoundary {
    pub total_methods: u64,
    pub methods_with_code: u64,
    pub methods_without_code: u64,
    pub stub_methods: u64,
    pub needs_repair: bool,
    pub diagnosis: String,
}

/// Compute standard Adler-32 checksum (RFC 1950) over `data`.
pub fn compute_adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}

/// Decode unsigned LEB128 with strict Dalvik 5-byte boundary enforcement.
fn read_uleb128(buf: &[u8], offset: usize) -> Option<(u32, usize)> {
    let mut result: u32 = 0;
    let mut shift: u32 = 0;
    let mut pos = offset;
    for count in 1..=5 {
        let b = *buf.get(pos)?;
        pos += 1;
        if count == 5 && (b & 0xf0) != 0 {
            return None;
        }
        result |= u32::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Some((result, pos));
        }
        shift += 7;
    }
    None
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off.checked_add(4)?)?;
    let bytes: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// Inspect a raw DEX buffer for header integrity, SHA-256, Adler-32, SHA-1 signature,
/// and incomplete/stripped method bodies (`needs_repair`).
pub fn census_dex_buffer(file_path: &str, staged_path: &str, buf: &[u8]) -> DexFileCensus {
    let filename = Path::new(file_path).file_name().and_then(|s| s.to_str()).unwrap_or(file_path).to_string();
    let sha256 = hex::encode(Sha256::digest(buf));

    if buf.len() < 0x70 {
        return DexFileCensus {
            path: file_path.to_string(),
            staged_path: staged_path.to_string(),
            filename,
            size: buf.len(),
            sha256,
            valid_header: false,
            magic: String::new(),
            declared_file_size: 0,
            file_size_matches: false,
            declared_adler32: 0,
            computed_adler32: 0,
            checksum_valid: false,
            signature_valid: false,
            class_defs_size: 0,
            method_ids_size: 0,
            methods_with_code: 0,
            methods_empty_or_stripped: 0,
            methods_stub: 0,
            needs_repair: true,
        };
    }

    let raw_magic = &buf[0..8];
    let magic_end = raw_magic.iter().position(|&b| b == 0).unwrap_or(8);
    let magic = String::from_utf8_lossy(&raw_magic[..magic_end]).into_owned();
    let valid_header = magic.starts_with("dex\n");

    let declared_adler32 = read_u32_le(buf, 8).unwrap_or(0);
    let computed_adler32 = compute_adler32(&buf[12..]);
    let declared_sig = &buf[12..32];
    let computed_sig = Sha1::digest(&buf[32..]);
    let declared_file_size = read_u32_le(buf, 0x20).unwrap_or(0);
    let method_ids_size = read_u32_le(buf, 0x58).unwrap_or(0);
    let class_defs_size = read_u32_le(buf, 0x60).unwrap_or(0);
    let class_defs_off = read_u32_le(buf, 0x64).unwrap_or(0) as usize;

    let mut methods_with_code: u64 = 0;
    let mut methods_empty_or_stripped: u64 = 0;
    let mut methods_stub: u64 = 0;

    if class_defs_off > 0 && class_defs_off < buf.len() {
        for i in 0..(class_defs_size as usize) {
            let Some(c_off) = class_defs_off.checked_add(i.saturating_mul(32)) else { break };
            if c_off.saturating_add(28) > buf.len() {
                break;
            }
            let cd_off = read_u32_le(buf, c_off + 24).unwrap_or(0) as usize;
            if cd_off == 0 || cd_off >= buf.len() {
                continue;
            }
            let Some((sf, p)) = read_uleb128(buf, cd_off) else { break };
            let Some((inf, p)) = read_uleb128(buf, p) else { break };
            let Some((dm, p)) = read_uleb128(buf, p) else { break };
            let Some((vm, mut p)) = read_uleb128(buf, p) else { break };

            let mut fields_ok = true;
            for _ in 0..sf.saturating_add(inf) {
                let Some((_, np)) = read_uleb128(buf, p) else {
                    fields_ok = false;
                    break;
                };
                let Some((_, np)) = read_uleb128(buf, np) else {
                    fields_ok = false;
                    break;
                };
                p = np;
            }
            if !fields_ok {
                break;
            }

            let mut methods_ok = true;
            for _ in 0..dm.saturating_add(vm) {
                let Some((_, np)) = read_uleb128(buf, p) else {
                    methods_ok = false;
                    break;
                };
                let Some((m_flags, np)) = read_uleb128(buf, np) else {
                    methods_ok = false;
                    break;
                };
                let Some((code_off, np)) = read_uleb128(buf, np) else {
                    methods_ok = false;
                    break;
                };
                p = np;
                if code_off == 0 {
                    // ACC_NATIVE (0x0100) | ACC_ABSTRACT (0x0400) legitimately lack code_item.
                    if (m_flags & 0x0500) == 0 {
                        methods_empty_or_stripped += 1;
                    }
                } else {
                    methods_with_code += 1;
                    let co = code_off as usize;
                    if co.saturating_add(16) <= buf.len()
                        && let Some(insns_size) = read_u32_le(buf, co + 12)
                        && insns_size <= 2
                    {
                        methods_stub += 1;
                    }
                }
            }
            if !methods_ok {
                break;
            }
        }
    }

    let checksum_valid = declared_adler32 == computed_adler32;
    let signature_valid = declared_sig == computed_sig.as_slice();
    let file_size_matches = declared_file_size as usize == buf.len();
    let corrupt_header = !valid_header || !checksum_valid || !signature_valid || !file_size_matches;
    let needs_repair = corrupt_header || methods_empty_or_stripped > 0 || (methods_with_code == 0 && method_ids_size > 0);

    DexFileCensus {
        path: file_path.to_string(),
        staged_path: staged_path.to_string(),
        filename,
        size: buf.len(),
        sha256,
        valid_header,
        magic,
        declared_file_size,
        file_size_matches,
        declared_adler32,
        computed_adler32,
        checksum_valid,
        signature_valid,
        class_defs_size,
        method_ids_size,
        methods_with_code,
        methods_empty_or_stripped,
        methods_stub,
        needs_repair,
    }
}

/// Compute aggregate `IncompleteMethodBoundary` across a set of censused DEX files.
pub fn summarize_incomplete_method_boundary(files: &[DexFileCensus]) -> IncompleteMethodBoundary {
    let mut total_methods = 0u64;
    let mut methods_with_code = 0u64;
    let mut methods_without_code = 0u64;
    let mut stub_methods = 0u64;
    let mut any_needs_repair = false;

    for f in files {
        total_methods = total_methods.saturating_add(u64::from(f.method_ids_size));
        methods_with_code = methods_with_code.saturating_add(f.methods_with_code);
        methods_without_code = methods_without_code.saturating_add(f.methods_empty_or_stripped);
        stub_methods = stub_methods.saturating_add(f.methods_stub);
        if f.needs_repair {
            any_needs_repair = true;
        }
    }

    let needs_repair = any_needs_repair || methods_without_code > 0 || (methods_with_code == 0 && total_methods > 0);
    let diagnosis = if files.is_empty() {
        "No DEX files dumped. The process memory may not contain loaded Dalvik structures or deep_search may be needed.".into()
    } else if needs_repair {
        format!(
            "{methods_without_code} concrete method(s) have empty/stripped code items or header checksums require reconstruction; hand off to `dex_repair`."
        )
    } else {
        "All dumped DEX files have valid Dalvik headers and intact method code items.".into()
    };

    IncompleteMethodBoundary { total_methods, methods_with_code, methods_without_code, stub_methods, needs_repair, diagnosis }
}

/// Build a structured `ToolError` when an optional dependency is missing.
pub fn missing_dependency_json(info: &MissingDependencyInfo) -> Value {
    json!({
        "status": "missing_dependency",
        "dependency": info.dependency,
        "message": info.message,
        "setup_hint": info.setup_hint,
    })
}

/// Validate that `ErrorCode` imports remain cleanly mapped if callers escalate.
pub fn missing_dependency_error(info: &MissingDependencyInfo) -> ToolError {
    ToolError::new(ErrorCode::EngineMissing, &info.message).with_remediation(&info.setup_hint)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_dex_with_header(empty_concrete_method: bool) -> Vec<u8> {
        let mut buf = vec![0u8; 0x100];
        buf[0..8].copy_from_slice(b"dex\n035\0");
        // file_size at 0x20
        let total_len = buf.len() as u32;
        buf[0x20..0x24].copy_from_slice(&total_len.to_le_bytes());
        // header_size at 0x24
        buf[0x24..0x28].copy_from_slice(&0x70u32.to_le_bytes());
        // endian_tag at 0x28
        buf[0x28..0x2c].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        // method_ids_size = 1 at 0x58
        buf[0x58..0x5c].copy_from_slice(&1u32.to_le_bytes());
        // class_defs_size = 1 at 0x60, class_defs_off = 0x70 at 0x64
        buf[0x60..0x64].copy_from_slice(&1u32.to_le_bytes());
        buf[0x64..0x68].copy_from_slice(&0x70u32.to_le_bytes());
        // class_def[0] at 0x70..0x90: class_data_off = 0x90 at +24 (0x88)
        buf[0x88..0x8c].copy_from_slice(&0x90u32.to_le_bytes());
        // class_data at 0x90: sf=0, inf=0, dm=1, vm=0
        buf[0x90] = 0;
        buf[0x91] = 0;
        buf[0x92] = 1;
        buf[0x93] = 0;
        // direct_method[0]: method_idx_diff=0, access_flags=0x0001 (ACC_PUBLIC), code_off
        buf[0x94] = 0;
        buf[0x95] = 1;
        if empty_concrete_method {
            buf[0x96] = 0; // stripped code_off == 0 on non-native/non-abstract method
        } else {
            // code_off = 0xa0 -> ULEB128 = [0xa0, 0x01]
            buf[0x96] = 0xa0;
            buf[0x97] = 0x01;
            // code_item at 0xa0: insns_size = 4 at +12
            buf[0xac..0xb0].copy_from_slice(&4u32.to_le_bytes());
        }
        // Recompute SHA-1 at 12..32 over [32..]
        let sig = Sha1::digest(&buf[32..]);
        buf[12..32].copy_from_slice(sig.as_slice());
        // Recompute Adler-32 at 8..12 over [12..]
        let adler = compute_adler32(&buf[12..]);
        buf[8..12].copy_from_slice(&adler.to_le_bytes());
        buf
    }

    #[test]
    fn census_detects_valid_and_stripped_dex_boundaries() {
        let intact = minimal_dex_with_header(false);
        let c_ok = census_dex_buffer("classes.dex", "classes.dex", &intact);
        assert!(c_ok.valid_header);
        assert!(c_ok.checksum_valid);
        assert!(c_ok.signature_valid);
        assert!(c_ok.file_size_matches);
        assert_eq!(c_ok.methods_with_code, 1);
        assert_eq!(c_ok.methods_empty_or_stripped, 0);
        assert!(!c_ok.needs_repair);

        let stripped = minimal_dex_with_header(true);
        let c_bad = census_dex_buffer("classes2.dex", "classes2.dex", &stripped);
        assert!(c_bad.valid_header);
        assert!(c_bad.checksum_valid);
        assert_eq!(c_bad.methods_empty_or_stripped, 1);
        assert!(c_bad.needs_repair);

        let boundary = summarize_incomplete_method_boundary(&[c_ok, c_bad]);
        assert!(boundary.needs_repair);
        assert_eq!(boundary.methods_without_code, 1);
        assert!(boundary.diagnosis.contains("dex_repair"));
    }

    #[test]
    fn parse_dex_search_stdout_extracts_sentinel_json() {
        let raw = format!("noise line\n{DEX_SEARCH_START_TOKEN}\n{{\"success\":true,\"total\":2}}\n{DEX_SEARCH_END_TOKEN}\ntrailing");
        let parsed = parse_dex_search_stdout(&raw);
        assert_eq!(parsed.as_ref().and_then(|v| v["total"].as_u64()), Some(2));
    }
}
