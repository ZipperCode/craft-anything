//! Thin embedded native reverse-engineering Python workers (LIEF, capa, Triton, DSE/verify,
//! d810-ng, msynth), bounded output spillover to artifact files, and host platform gates.
//!
//! All embedded workers are MIT / Apache-2.0 (`include_str!`), materialized on demand under
//! `<store_dir>/workers/native/<bundle>-<sha256_16>/`, and executed exclusively through
//! [`craft_anything_platform::process::Process`] with managed Python runtime isolation.
//! No GPL source code (such as FindCrypt plugin sources or signature databases) is embedded.

use crate::capabilities::{CapabilityProbeContext, ToolAvailability, probe_tool};
use crate::table::PlatformSupport;
use craft_anything_evidence::{ErrorCode, ToolError, sha256_hex};
use craft_anything_platform::fs::write_atomic;
use craft_anything_platform::process::{Cancel, Process};
use craft_anything_platform::runtime_env::{ManagedEnv, current_process_env, resolve_python_runtime};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Embedded LIEF deep ELF inspection & SoFixer validation worker.
pub const ELF_INSPECT_WORKER_PY: &str = include_str!("../workers/native/elf-inspect-worker.py");
/// Embedded lossless Mandiant capa JSON normalizer worker (Python stdlib only).
pub const CAPABILITY_INSPECT_WORKER_PY: &str = include_str!("../workers/native/capability-inspect-worker.py");
/// Embedded Triton Salwan trace replay & bounded symbolic analysis worker.
pub const TRITON_ANALYZE_WORKER_PY: &str = include_str!("../workers/native/triton-analyze-worker.py");
/// Embedded bounded DSE / handler discovery / multi-path merge worker.
pub const NATIVE_RECOVER_WORKER_PY: &str = include_str!("../workers/native/native-recover-worker.py");
/// Embedded dual-execution (Triton vs MCJIT) & Z3 SMT equivalence verifier worker.
pub const NATIVE_RECOVER_VERIFY_PY: &str = include_str!("../workers/native/native-recover-verify.py");
/// Embedded IDA 9+ / d810-ng headless microcode deobfuscation batch driver.
pub const DEOBFUSCATE_D810_WORKER_PY: &str = include_str!("../workers/native/deobfuscate-d810-worker.py");
/// Embedded msynth MBA simplification & Z3 SMT equivalence worker (MIT).
pub const DEOBFUSCATE_MSYNTH_WORKER_PY: &str = include_str!("../workers/native/deobfuscate-msynth-worker.py");

pub const DEFAULT_NATIVE_WORKER_TIMEOUT: Duration = Duration::from_secs(120);
pub const DEFAULT_NATIVE_WORKER_STDOUT_CAP: usize = 8 * 1024 * 1024;
pub const DEFAULT_NATIVE_WORKER_STDERR_CAP: usize = 512 * 1024;
/// Default inline byte budget before large AST/IR/LLVM `.ll`/VTIL/capa payloads spill to an artifact file.
pub const DEFAULT_ARTIFACT_SPILL_BYTES: usize = 32 * 1024;
const PREVIEW_CHAR_LIMIT: usize = 2048;

/// Structured missing-dependency descriptor returned when a managed Python runtime or
/// optional native backend is absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeMissingDependency {
    pub dependency: String,
    pub message: String,
    pub setup_hint: String,
}

impl NativeMissingDependency {
    pub fn to_json(&self) -> Value {
        json!({
            "status": "missing_dependency",
            "dependency": self.dependency,
            "message": self.message,
            "setup_hint": self.setup_hint,
        })
    }
}

/// Outcome of running an embedded native Python worker.
#[derive(Debug, Clone)]
pub enum NativeWorkerOutcome {
    Ok { response: Value, stderr: String, duration_ms: u64, stdout_truncated: bool },
    MissingDependency(NativeMissingDependency),
    Failed { message: String, stderr: String, exit_code: Option<i32> },
}

/// Request parameters for invoking an embedded native Python worker.
pub struct NativePythonWorkerRequest<'a> {
    pub store_dir: &'a Path,
    pub managed_env: &'a ManagedEnv,
    pub workspace_dir: Option<&'a Path>,
    pub explicit_python: Option<&'a Path>,
    pub only_configured_python: bool,
    pub bundle_name: &'a str,
    pub entry_file: &'a str,
    pub files: &'a [(&'a str, &'a str)],
    pub args: &'a [String],
    pub stdin_payload: Option<&'a Value>,
    pub extra_env: &'a BTreeMap<String, String>,
    pub cwd: Option<&'a Path>,
    pub timeout: Duration,
    pub stdout_cap: usize,
    pub cancel: Option<Cancel>,
}

/// Content-addressed staging directory under `<store_dir>/workers/native/<bundle>-<digest16>/`.
pub fn materialize_native_worker_bundle(store_dir: &Path, bundle_name: &str, files: &[(&str, &str)]) -> Result<PathBuf, ToolError> {
    if bundle_name.is_empty() || bundle_name.contains('/') || bundle_name.contains('\\') || bundle_name.contains("..") {
        return Err(ToolError::invalid(format!("Invalid native worker bundle name '{bundle_name}'")));
    }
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
    let dir = store_dir.join("workers").join("native").join(format!("{bundle_name}-{short}"));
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

/// Execute an embedded native Python worker via Craft Anything's managed Python runtime and `Process`.
pub fn run_native_python_worker(req: &NativePythonWorkerRequest<'_>) -> Result<NativeWorkerOutcome, ToolError> {
    let process_env = current_process_env();
    let Some(py) = resolve_python_runtime(req.store_dir, req.managed_env, req.workspace_dir, req.explicit_python, &process_env, req.only_configured_python)
    else {
        return Ok(NativeWorkerOutcome::MissingDependency(NativeMissingDependency {
            dependency: "python".into(),
            message: "Python 3.9+ runtime was not found in Craft Anything's managed venv or PATH.".into(),
            setup_hint: "Run `setup_capabilities_show` and `setup_install_plan` (or configure CRAFT_PYTHON_VENV) to provision an isolated Python runtime."
                .into(),
        }));
    };

    let stage_dir = materialize_native_worker_bundle(req.store_dir, req.bundle_name, req.files)?;
    let entry_path = stage_dir.join(req.entry_file);

    let mut proc = Process::new(&py.python_bin)
        .arg(&entry_path)
        .args(req.args)
        .timeout(req.timeout)
        .stdout_cap(req.stdout_cap)
        .stderr_cap(DEFAULT_NATIVE_WORKER_STDERR_CAP)
        .label(format!("native-worker:{}", req.entry_file));

    if let Some(payload) = req.stdin_payload {
        let payload_bytes = serde_json::to_vec(payload).map_err(|e| ToolError::internal(format!("Failed to serialize worker payload: {e}")))?;
        proc = proc.stdin_bytes(payload_bytes);
    }
    if let Some(cwd) = req.cwd {
        proc = proc.cwd(cwd);
    }
    if let Some(cancel) = req.cancel.clone() {
        proc = proc.cancel(cancel);
    }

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
        if parsed.get("status").and_then(Value::as_str) == Some("missing_dependency") {
            let msg = parsed
                .get("error")
                .or_else(|| parsed.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("Required Python library for native worker is not installed.");
            return Ok(NativeWorkerOutcome::MissingDependency(NativeMissingDependency {
                dependency: req.bundle_name.to_string(),
                message: msg.to_string(),
                setup_hint: "Check `setup_capabilities_show` and `setup_install_plan` to install the required Python package into the managed venv.".into(),
            }));
        }
        return Ok(NativeWorkerOutcome::Ok { response: parsed, stderr: stderr_text, duration_ms, stdout_truncated: out.stdout_truncated });
    }

    if !out.success {
        let detail = if !stderr_text.trim().is_empty() {
            stderr_text.trim().to_string()
        } else if !trimmed.is_empty() {
            trimmed.to_string()
        } else {
            format!("Worker exited with status {:?}", out.code)
        };
        return Ok(NativeWorkerOutcome::Failed { message: detail, stderr: stderr_text, exit_code: out.code });
    }

    Ok(NativeWorkerOutcome::Failed { message: format!("Worker {} returned non-JSON output", req.entry_file), stderr: stderr_text, exit_code: out.code })
}

/// Summary returned when large AST/IR/LLVM `.ll`/VTIL/JSON output is spilled to disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpilledArtifactSummary {
    pub spilled: bool,
    pub total_bytes: usize,
    pub total_lines: usize,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_head: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_tail: Option<String>,
}

fn char_prefix(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn char_suffix(s: &str, max_chars: usize) -> String {
    let total = s.chars().count();
    if total <= max_chars { s.to_string() } else { s.chars().skip(total - max_chars).collect() }
}

/// Spill large textual outputs (AST, SMT2, LLVM `.ll`, VTIL, capa JSON) to `artifact_dir/<file_name>`
/// when `content.len() > inline_budget_bytes`, returning a compact summary with SHA-256 and head/tail preview.
pub fn spill_large_text_artifact(artifact_dir: &Path, file_name: &str, content: &str, inline_budget_bytes: usize) -> Result<SpilledArtifactSummary, ToolError> {
    if file_name.is_empty() || file_name.contains('/') || file_name.contains('\\') || file_name.contains("..") {
        return Err(ToolError::invalid(format!("Invalid artifact filename '{file_name}'")));
    }
    let total_bytes = content.len();
    let total_lines = content.lines().count();
    let digest = sha256_hex(content.as_bytes());
    let budget = inline_budget_bytes.max(1024);

    if total_bytes <= budget {
        return Ok(SpilledArtifactSummary {
            spilled: false,
            total_bytes,
            total_lines,
            sha256: digest,
            artifact_path: None,
            inline_content: Some(content.to_string()),
            preview_head: None,
            preview_tail: None,
        });
    }

    std::fs::create_dir_all(artifact_dir).map_err(|e| ToolError::io(artifact_dir.display(), e))?;
    let dest = artifact_dir.join(file_name);
    write_atomic(&dest, content.as_bytes())?;

    Ok(SpilledArtifactSummary {
        spilled: true,
        total_bytes,
        total_lines,
        sha256: digest,
        artifact_path: Some(dest.display().to_string()),
        inline_content: None,
        preview_head: Some(char_prefix(content, PREVIEW_CHAR_LIMIT)),
        preview_tail: Some(char_suffix(content, PREVIEW_CHAR_LIMIT / 2)),
    })
}

/// Host platform availability report for Windows-focused native protection tools
/// (`vmpdump`, `mergen`, `novmp`), delegating strictly to `capabilities::probe_tool`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativePlatformToolStatus {
    pub tool_id: String,
    pub host_os: String,
    pub host_arch: String,
    pub platform_support: PlatformSupport,
    pub platform_supported: bool,
    pub available: bool,
    pub availability: ToolAvailability,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub notes: String,
}

/// Evaluate availability and host platform constraints for one external native tool id
/// (e.g. `vmpdump`, `mergen`, `novmp`, `sofixer`, `capa`, `lief`, `triton`, `qbdi`, `msynth`, `d810-ng`, `simplify`, `blackdex`, `jadx`).
pub fn probe_native_tool_status(tool_id: &str, ctx: &CapabilityProbeContext<'_>) -> Result<NativePlatformToolStatus, ToolError> {
    let ext = crate::engine(tool_id).ok_or_else(|| ToolError::new(ErrorCode::Internal, format!("Unknown engine capability id '{tool_id}'")))?;
    let report = probe_tool(ext, ctx);
    let available = report.availability == ToolAvailability::Ready && report.platform_supported;
    let reason = if !report.platform_supported {
        report.platform_reason.clone().or_else(|| Some(format!("{} is not supported on {}/{} ({:?}).", report.name, ctx.os, ctx.arch, report.platform_support)))
    } else if !available {
        Some(format!("{} is not installed or missing prerequisites ({:?}).", report.name, report.missing_prerequisites))
    } else {
        None
    };

    Ok(NativePlatformToolStatus {
        tool_id: report.id,
        host_os: ctx.os.to_string(),
        host_arch: ctx.arch.to_string(),
        platform_support: report.platform_support,
        platform_supported: report.platform_supported,
        available,
        availability: report.availability,
        binary_path: report.found_path,
        reason,
        notes: report.notes,
    })
}

/// Strictly check whether a Windows x64-only native tool (`vmpdump`) can execute on `(os, arch)`.
pub fn is_windows_x64_host(os: &str, arch: &str) -> bool {
    os.eq_ignore_ascii_case("windows") && arch.eq_ignore_ascii_case("x86_64")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ToolPathLookup;

    struct NoOverrides;
    impl ToolPathLookup for NoOverrides {
        fn override_for(&self, _id: &str) -> Option<PathBuf> {
            None
        }
    }

    #[test]
    fn embedded_native_workers_are_non_empty_and_materialize_deterministically() {
        assert!(ELF_INSPECT_WORKER_PY.contains("handle_probe"));
        assert!(CAPABILITY_INSPECT_WORKER_PY.contains("_normalize_address"));
        assert!(TRITON_ANALYZE_WORKER_PY.contains("get_arch_spec"));
        assert!(NATIVE_RECOVER_WORKER_PY.contains("RegisterBitTracker"));
        assert!(NATIVE_RECOVER_VERIFY_PY.contains("MAX_SAFE_INT"));
        assert!(DEOBFUSCATE_D810_WORKER_PY.contains("run_d810_deobfuscation"));
        assert!(DEOBFUSCATE_MSYNTH_WORKER_PY.contains("verify_smt_equivalence"));

        let tmp = tempfile::tempdir().unwrap();
        let d1 = materialize_native_worker_bundle(tmp.path(), "elf-inspect", &[("elf-inspect-worker.py", ELF_INSPECT_WORKER_PY)]).unwrap();
        let d2 = materialize_native_worker_bundle(tmp.path(), "elf-inspect", &[("elf-inspect-worker.py", ELF_INSPECT_WORKER_PY)]).unwrap();
        assert_eq!(d1, d2);
        assert!(d1.join("elf-inspect-worker.py").is_file());
    }

    #[test]
    fn large_text_artifact_spills_when_over_budget_and_stays_inline_when_small() {
        let tmp = tempfile::tempdir().unwrap();
        let small = spill_large_text_artifact(tmp.path(), "small.ll", "define i32 @f() { ret i32 0 }\n", 4096).unwrap();
        assert!(!small.spilled);
        assert!(small.artifact_path.is_none());
        assert!(small.inline_content.is_some());

        let big_text = "define i64 @vmp_lifted() {\n".to_string() + &"  %x = add i64 1, 2\n".repeat(400) + "  ret i64 %x\n}\n";
        let big = spill_large_text_artifact(tmp.path(), "lifted.ll", &big_text, 2048).unwrap();
        assert!(big.spilled);
        assert!(big.inline_content.is_none());
        let path = PathBuf::from(big.artifact_path.unwrap());
        assert!(path.is_file());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), big_text);
        assert!(big.preview_head.unwrap().starts_with("define i64 @vmp_lifted()"));
    }

    #[test]
    fn vmpdump_reports_platform_unsupported_on_non_windows_hosts() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = CapabilityProbeContext {
            os: "macos",
            arch: "aarch64",
            store_dir: tmp.path(),
            overrides: &NoOverrides,
            managed_env: &ManagedEnv::default(),
            process_env: &BTreeMap::new(),
            workspace_dir: None,
            only_configured: true,
            runtime_observations: BTreeMap::new(),
        };
        let status = probe_native_tool_status("vmpdump", &ctx).unwrap();
        assert!(!status.platform_supported);
        assert!(!status.available);
        assert_eq!(status.availability, ToolAvailability::PlatformUnsupported);
        assert!(!is_windows_x64_host("macos", "aarch64"));
        assert!(is_windows_x64_host("windows", "x86_64"));
    }
}
