//! Controlled reverse-engineering Python sandbox tool (`reverse_python`).
//!
//! Runs inline Python code or a workspace-scoped Python script inside the managed Python
//! environment (`craft_anything_platform::runtime_env`), enforced with:
//! - Deep Mode only (never listed in `clean_room.rs`; declares foreign-code execution effects)
//! - Workspace/session boundary validation for `script_path`, `cwd`, and `working_files`
//! - Protected workflow/artifact directory guards (both pre-flight in Rust and runtime via
//!   Python `sys.addaudithook`)
//! - Process-tree wall-clock timeout termination via `craft_anything_platform::process::Process`
//! - Bounded inline `stdout`/`stderr` with full captured output spilled to a session artifact file

use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::fs::write_atomic_private;
use craft_anything_platform::process::Process;
use craft_anything_platform::runtime_env::{ManagedEnv, ManagedPythonRuntime, current_process_env, load_managed_env, resolve_python_runtime};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Default execution timeout (seconds).
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;
/// Hard upper bound for execution timeout (seconds).
pub const MAX_TIMEOUT_SECS: u64 = 300;
/// Maximum inline `stdout` returned directly in JSON (16 KiB).
pub const INLINE_STDOUT_MAX_BYTES: usize = 16 * 1024;
/// Maximum inline `stderr` returned directly in JSON (8 KiB).
pub const INLINE_STDERR_MAX_BYTES: usize = 8 * 1024;
/// Maximum `stdout` captured into the run artifact (4 MiB).
const PROCESS_STDOUT_CAP_BYTES: usize = 4 * 1024 * 1024;
/// Maximum `stderr` captured into the run artifact (1 MiB).
const PROCESS_STDERR_CAP_BYTES: usize = 1024 * 1024;
/// Maximum inline script size accepted (512 KiB).
const MAX_INLINE_CODE_BYTES: usize = 512 * 1024;

static RUN_SEQ: AtomicU64 = AtomicU64::new(0);

/// Bootstrap runner executed before user code to enforce `allow_write` and protected-directory
/// boundaries inside the Python runtime using `sys.addaudithook`.
const PYTHON_SANDBOX_BOOTSTRAP: &str = r#"
import json
import os
import runpy
import sys

def _parse_paths(env_key):
    raw = os.environ.get(env_key, "")
    if not raw:
        return []
    try:
        items = json.loads(raw)
    except Exception:
        return []
    out = []
    for item in items:
        if isinstance(item, str) and item:
            out.append(os.path.realpath(item))
    return out

_ALLOW_WRITE = os.environ.get("CRAFT_REVERSE_PY_ALLOW_WRITE") == "1"
_ALLOWED_ROOTS = _parse_paths("CRAFT_REVERSE_PY_ALLOWED_ROOTS")
_PROTECTED_DIRS = _parse_paths("CRAFT_REVERSE_PY_PROTECTED_DIRS")
_TARGET_SCRIPT = os.environ.get("CRAFT_REVERSE_PY_SCRIPT", "")
_SCRIPT_LABEL = os.environ.get("CRAFT_REVERSE_PY_LABEL", _TARGET_SCRIPT)

for _k in (
    "CRAFT_REVERSE_PY_ALLOW_WRITE",
    "CRAFT_REVERSE_PY_ALLOWED_ROOTS",
    "CRAFT_REVERSE_PY_PROTECTED_DIRS",
    "CRAFT_REVERSE_PY_SCRIPT",
    "CRAFT_REVERSE_PY_LABEL",
):
    os.environ.pop(_k, None)

def _resolve_target(raw_path):
    if isinstance(raw_path, bytes):
        raw_path = os.fsdecode(raw_path)
    elif isinstance(raw_path, os.PathLike):
        raw_path = os.fspath(raw_path)
    if not isinstance(raw_path, str):
        return None
    if not os.path.isabs(raw_path):
        raw_path = os.path.join(os.getcwd(), raw_path)
    return os.path.realpath(raw_path)

def _is_within(path, root):
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:
        return False

def _check_write_target(raw_path, op):
    if raw_path is None or isinstance(raw_path, int):
        return
    resolved = _resolve_target(raw_path)
    if resolved is None:
        return
    if not _ALLOW_WRITE:
        raise PermissionError(
            f"reverse_python blocked write operation ({op}) to {resolved}: set allow_write=true to permit workspace writes"
        )
    for protected in _PROTECTED_DIRS:
        if _is_within(resolved, protected):
            raise PermissionError(
                f"reverse_python blocked write operation ({op}) inside protected directory: {resolved}"
            )
    if not any(_is_within(resolved, root) for root in _ALLOWED_ROOTS):
        raise PermissionError(
            f"reverse_python blocked write operation ({op}) escaping workspace/session boundary: {resolved}"
        )

_WRITE_FLAGS = (
    getattr(os, "O_WRONLY", 0)
    | getattr(os, "O_RDWR", 0)
    | getattr(os, "O_CREAT", 0)
    | getattr(os, "O_TRUNC", 0)
    | getattr(os, "O_APPEND", 0)
)

def _mode_is_write(mode):
    if not isinstance(mode, str):
        return False
    return any(ch in mode for ch in ("w", "a", "x", "+"))

def _craft_audit_hook(event, args):
    if event == "open":
        path = args[0] if len(args) > 0 else None
        mode = args[1] if len(args) > 1 else None
        flags = args[2] if len(args) > 2 else 0
        is_write = _mode_is_write(mode) or (isinstance(flags, int) and bool(flags & _WRITE_FLAGS))
        if is_write:
            _check_write_target(path, "open")
    elif event in ("os.remove", "os.unlink", "os.rmdir", "os.mkdir", "os.truncate", "os.chmod", "shutil.rmtree"):
        if args:
            _check_write_target(args[0], event)
    elif event in ("os.rename", "os.replace", "os.link", "os.symlink"):
        if len(args) > 0:
            _check_write_target(args[0], event)
        if len(args) > 1:
            _check_write_target(args[1], event)

with open(_TARGET_SCRIPT, "rb") as _fh:
    _CODE_BYTES = _fh.read()

sys.argv = [_SCRIPT_LABEL] + sys.argv[1:]
sys.addaudithook(_craft_audit_hook)

_GLOBALS = {
    "__name__": "__main__",
    "__file__": _SCRIPT_LABEL,
    "__package__": None,
    "__cached__": None,
}
exec(compile(_CODE_BYTES, _SCRIPT_LABEL, "exec"), _GLOBALS, _GLOBALS)
"#;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReversePythonEnvProfile {
    /// Prefer managed Craft Anything venv, falling back to active venv, workspace venv, or system Python.
    #[default]
    Managed,
    /// Strictly require a configured/managed venv (fail if unavailable).
    ManagedOnly,
    /// Prefer workspace `.venv`/`venv` first, falling back to managed/system Python.
    Workspace,
    /// Prefer active `VIRTUAL_ENV` or system Python, skipping managed venv lookup.
    System,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ReversePythonParams {
    /// Inline Python script source to execute (mutually exclusive with `script_path`).
    #[serde(default)]
    code: Option<String>,
    /// Workspace-scoped path to a Python script to execute (mutually exclusive with `code`).
    #[serde(default)]
    script_path: Option<String>,
    /// Command-line arguments forwarded to the script as `sys.argv[1:]`.
    #[serde(default)]
    args: Vec<String>,
    /// Wall-clock timeout in seconds (default 30, maximum 300).
    #[serde(default)]
    timeout_secs: Option<u64>,
    /// Working directory inside the workspace/session root (defaults to workspace/session root).
    #[serde(default)]
    cwd: Option<String>,
    /// Optional read-only target file hints exposed to Python via `CRAFT_WORKING_FILES`.
    #[serde(default)]
    working_files: Vec<String>,
    /// Explicitly opt into workspace-bounded writes (default false). Even when true, writing
    /// outside the workspace/session boundary or inside protected `.cany` workflow/artifact
    /// directories is forbidden.
    #[serde(default)]
    allow_write: bool,
    /// Python runtime selection profile (`managed` default, `managed_only`, `workspace`, `system`).
    #[serde(default)]
    env_profile: ReversePythonEnvProfile,
}

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: "reverse_python",
        title: "Run reverse-engineering Python script",
        summary: "Execute a bounded Python script in the managed reverse-engineering sandbox for algorithm reconstruction, decryption, parsing, or Z3/symbolic helpers (Deep Mode only; process-tree timeout + bounded output artifact).",
        beginner: "Run a short Python helper script inside Craft Anything's controlled sandbox to decode data or verify an algorithm.",
        toolset: Toolset::Core,
        effects: Effects::LAUNCHES_PROCESS.union(Effects::EXECUTES_FOREIGN_CODE).union(Effects::WRITES_FILESYSTEM),
        requires: Requires::Nothing,
        input_schema: schema_of::<ReversePythonParams>,
        run: reverse_python,
    }]
}
/// Drop guard that always removes the temporary per-run scratch directory.
struct ScratchDirGuard(PathBuf);

impl Drop for ScratchDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn reverse_python(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ReversePythonParams = parse_params(params)?;

    // 1. Validate `code` vs `script_path` mutual exclusion.
    let code = p.code.as_deref().map(str::trim_end).filter(|s| !s.trim().is_empty());
    let script_path_raw = p.script_path.as_deref().map(str::trim).filter(|s| !s.is_empty());
    match (code, script_path_raw) {
        (Some(_), Some(_)) => {
            return Err(ToolError::invalid("Provide either `code` or `script_path`, not both."));
        }
        (None, None) => {
            return Err(ToolError::invalid("Either `code` or `script_path` must be provided."));
        }
        (Some(src), None) if src.len() > MAX_INLINE_CODE_BYTES => {
            return Err(ToolError::invalid(format!(
                "Inline `code` exceeds the {MAX_INLINE_CODE_BYTES}-byte limit; write a script inside the workspace and pass `script_path`."
            )));
        }
        _ => {}
    }

    // 2. Validate timeout bounds.
    let timeout_secs = p.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS);
    if timeout_secs == 0 || timeout_secs > MAX_TIMEOUT_SECS {
        return Err(ToolError::invalid(format!("`timeout_secs` must be between 1 and {MAX_TIMEOUT_SECS} seconds (got {timeout_secs}).")));
    }

    // 3. Determine workspace/session boundary root and protected directories.
    let workspace_root = resolve_workspace_root(ctx)?;
    let outputs_dir = resolve_outputs_dir(ctx, &workspace_root)?;
    let mut protected_dirs = collect_protected_dirs(ctx, &workspace_root, &outputs_dir);

    // 4. Resolve and validate `cwd`.
    let resolved_cwd = match p.cwd.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let dir = resolve_bounded_existing_path(raw, &workspace_root, &workspace_root, "cwd")?;
            if !dir.is_dir() {
                return Err(ToolError::invalid(format!("`cwd` is not a directory: {}", dir.display())));
            }
            if is_inside_any(&dir, &protected_dirs) {
                return Err(ToolError::invalid(format!("`cwd` cannot point inside a protected workflow/artifact directory: {}", dir.display())));
            }
            dir
        }
        None => workspace_root.clone(),
    };

    // 5. Resolve and validate `script_path` (if provided).
    let resolved_script = match script_path_raw {
        Some(raw) => {
            let script = resolve_bounded_existing_path(raw, &workspace_root, &resolved_cwd, "script_path")?;
            if !script.is_file() {
                return Err(ToolError::invalid(format!("`script_path` is not a readable file: {}", script.display())));
            }
            if is_inside_any(&script, &protected_dirs) {
                return Err(ToolError::invalid(format!("`script_path` cannot target a protected workflow/artifact directory: {}", script.display())));
            }
            Some(script)
        }
        None => None,
    };
    // 6. Resolve and validate `working_files` (read-only hints).
    let open_target_paths: Vec<PathBuf> = ctx.session.targets().filter_map(|t| std::fs::canonicalize(&t.target.path).ok()).collect();
    let mut resolved_working_files = Vec::with_capacity(p.working_files.len());
    for raw in &p.working_files {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resolved = resolve_working_file(trimmed, &workspace_root, &resolved_cwd, &open_target_paths)?;
        resolved_working_files.push(resolved.display().to_string());
    }

    // 7. Resolve Python runtime using managed_env / profile.
    let runtime = resolve_python_for_profile(ctx, &workspace_root, p.env_profile)?;
    let python_executable = runtime.python_bin.display().to_string();

    // 8. Stage scratch dir with bootstrapper (and inline script if `code` was provided).
    let seq = RUN_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
    let stamp = unix_millis();
    let scratch_dir = outputs_dir.join(format!(".run-{}-{stamp}-{seq}", std::process::id()));
    std::fs::create_dir_all(&scratch_dir).map_err(|e| ToolError::internal(format!("failed to create reverse_python scratch dir: {e}")))?;
    let _scratch_guard = ScratchDirGuard(scratch_dir.clone());
    let canonical_scratch = std::fs::canonicalize(&scratch_dir).unwrap_or_else(|_| scratch_dir.clone());
    protected_dirs.push(canonical_scratch.clone());

    let bootstrap_path = canonical_scratch.join("_craft_bootstrap.py");
    write_atomic_private(&bootstrap_path, PYTHON_SANDBOX_BOOTSTRAP.as_bytes())
        .map_err(|e| ToolError::internal(format!("failed to write reverse_python bootstrapper: {e}")))?;

    let (target_script_path, script_label) = match (code, resolved_script) {
        (Some(src), None) => {
            let inline_path = canonical_scratch.join("inline_script.py");
            write_atomic_private(&inline_path, src.as_bytes()).map_err(|e| ToolError::internal(format!("failed to stage inline Python script: {e}")))?;
            (inline_path, "<inline>".to_string())
        }
        (None, Some(script)) => {
            let label = script.display().to_string();
            (script, label)
        }
        _ => return Err(ToolError::invalid("Provide either `code` or `script_path`, not both.")),
    };

    // 9. Build isolated `Process` command with process-tree timeout & cancel support.
    let allowed_roots_json = serde_json::to_string(&vec![workspace_root.display().to_string()])
        .map_err(|e| ToolError::internal(format!("failed to serialize allowed roots: {e}")))?;
    let protected_dirs_json = serde_json::to_string(&protected_dirs.iter().map(|d| d.display().to_string()).collect::<Vec<_>>())
        .map_err(|e| ToolError::internal(format!("failed to serialize protected dirs: {e}")))?;
    let working_files_json =
        serde_json::to_string(&resolved_working_files).map_err(|e| ToolError::internal(format!("failed to serialize working_files: {e}")))?;

    let mut proc = Process::new(&runtime.python_bin)
        .label("reverse_python")
        .arg("-I")
        .arg(&bootstrap_path)
        .args(&p.args)
        .cwd(&resolved_cwd)
        .timeout(Duration::from_secs(timeout_secs))
        .stdout_cap(PROCESS_STDOUT_CAP_BYTES)
        .stderr_cap(PROCESS_STDERR_CAP_BYTES)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("PYTHONUTF8", "1")
        .env("PYTHONIOENCODING", "utf-8")
        .env("CRAFT_REVERSE_PY_ALLOW_WRITE", if p.allow_write { "1" } else { "0" })
        .env("CRAFT_REVERSE_PY_ALLOWED_ROOTS", &allowed_roots_json)
        .env("CRAFT_REVERSE_PY_PROTECTED_DIRS", &protected_dirs_json)
        .env("CRAFT_REVERSE_PY_SCRIPT", target_script_path.as_os_str())
        .env("CRAFT_REVERSE_PY_LABEL", &script_label)
        .env("CRAFT_WORKSPACE_ROOT", workspace_root.as_os_str())
        .env("CRAFT_WORKING_FILES", &working_files_json)
        .env("CRAFT_WORKING_FILES_READONLY", "1");

    for key in &runtime.env_removals {
        proc = proc.env_remove(key);
    }
    for (k, v) in &runtime.isolated_env {
        proc = proc.env(k, v);
    }
    let cancel_token = ctx.cancel.clone();
    proc = proc.cancel_when(move || cancel_token.is_cancelled());

    let started = Instant::now();
    let run_result = proc.run();
    let elapsed_ms = started.elapsed().as_millis() as u64;

    let (exit_code, full_stdout, full_stderr, process_truncated, timed_out, duration_ms) = match run_result {
        Ok(out) => {
            let stdout = out.stdout_text();
            let stderr = out.stderr_text();
            let proc_trunc = out.stdout_truncated || out.stderr_truncated;
            (out.code, stdout, stderr, proc_trunc, false, out.duration.as_millis() as u64)
        }
        Err(err) if err.code == ErrorCode::TimedOut => {
            let partial_stdout =
                err.details.as_ref().and_then(|d| d.get("partial")).and_then(|p| p.get("stdout_tail")).and_then(Value::as_str).unwrap_or_default().to_string();
            let partial_stderr =
                err.details.as_ref().and_then(|d| d.get("partial")).and_then(|p| p.get("stderr_tail")).and_then(Value::as_str).unwrap_or_default().to_string();
            let timeout_msg = if partial_stderr.is_empty() {
                format!("reverse_python timed out after {timeout_secs}s and terminated the process tree.")
            } else {
                format!("{partial_stderr}\n[reverse_python timed out after {timeout_secs}s and terminated the process tree]")
            };
            (None, partial_stdout, timeout_msg, false, true, elapsed_ms)
        }
        Err(err) => return Err(err),
    };

    // 10. Persist full output to a session artifact file and truncate inline payload.
    let artifact_path = write_run_artifact(
        &outputs_dir,
        stamp,
        seq,
        &python_executable,
        &script_label,
        &resolved_cwd,
        exit_code,
        timed_out,
        duration_ms,
        &full_stdout,
        &full_stderr,
    )?;

    let (inline_stdout, stdout_inline_trunc) = truncate_utf8_bytes(&full_stdout, INLINE_STDOUT_MAX_BYTES);
    let (inline_stderr, stderr_inline_trunc) = truncate_utf8_bytes(&full_stderr, INLINE_STDERR_MAX_BYTES);
    let truncated = process_truncated || stdout_inline_trunc || stderr_inline_trunc;

    Ok(ToolOutput::Value(json!({
        "exit_code": exit_code,
        "stdout": inline_stdout,
        "stderr": inline_stderr,
        "truncated": truncated,
        "stdout_bytes": full_stdout.len(),
        "stderr_bytes": full_stderr.len(),
        "artifact_path": artifact_path.display().to_string(),
        "duration_ms": duration_ms,
        "python_executable": python_executable,
        "python_source": runtime.source,
        "timed_out": timed_out,
        "allow_write": p.allow_write,
        "cwd": resolved_cwd.display().to_string(),
        "working_files": resolved_working_files,
    })))
}
fn resolve_workspace_root(ctx: &Ctx<'_>) -> Result<PathBuf, ToolError> {
    let raw = if let Some(proj) = &ctx.session.project {
        proj.root.clone()
    } else {
        let cfg_dir = ctx.session.config_dir();
        std::fs::create_dir_all(&cfg_dir).map_err(|e| ToolError::internal(format!("failed to prepare session directory: {e}")))?;
        cfg_dir
    };
    std::fs::canonicalize(&raw).map_err(|e| ToolError::internal(format!("failed to resolve workspace root {}: {e}", raw.display())))
}

fn resolve_outputs_dir(ctx: &Ctx<'_>, workspace_root: &Path) -> Result<PathBuf, ToolError> {
    let base =
        if ctx.session.project.is_some() { workspace_root.join("reverse-python-outputs") } else { ctx.session.config_dir().join("reverse-python-outputs") };
    std::fs::create_dir_all(&base).map_err(|e| ToolError::internal(format!("failed to prepare reverse_python output directory: {e}")))?;
    Ok(std::fs::canonicalize(&base).unwrap_or(base))
}

fn collect_protected_dirs(ctx: &Ctx<'_>, workspace_root: &Path, outputs_dir: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    // Protect `.cany` metadata/workflow/artifact tree under workspace root.
    let dot_cany = workspace_root.join(".cany");
    dirs.push(std::fs::canonicalize(&dot_cany).unwrap_or(dot_cany));
    for sub in ["artifacts", "workflows", "knowledge", "evidence", "unknowns", "annotations"] {
        let nested = workspace_root.join(".cany").join(sub);
        dirs.push(std::fs::canonicalize(&nested).unwrap_or(nested));
    }
    // If a `.cany` project store itself is the root, protect its internal store directories.
    if let Some(proj) = &ctx.session.project {
        let proj_root = std::fs::canonicalize(&proj.root).unwrap_or_else(|_| proj.root.clone());
        let is_cany_bundle = proj_root.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("cany"));
        if is_cany_bundle {
            for sub in ["artifacts", "workflows", "knowledge", "evidence", "unknowns", "annotations"] {
                let p = proj_root.join(sub);
                dirs.push(std::fs::canonicalize(&p).unwrap_or(p));
            }
        }
    }
    // Protect the run outputs log folder from script tampering.
    dirs.push(outputs_dir.to_path_buf());
    dirs
}

fn has_parent_dir_component(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::ParentDir))
}

fn resolve_bounded_existing_path(raw: &str, workspace_root: &Path, base_dir: &Path, field: &str) -> Result<PathBuf, ToolError> {
    let input = Path::new(raw);
    if has_parent_dir_component(input) {
        return Err(ToolError::invalid(format!("`{field}` cannot contain parent traversal (`..`): {raw}")));
    }
    let candidate = if input.is_absolute() { input.to_path_buf() } else { base_dir.join(input) };
    let canonical = std::fs::canonicalize(&candidate).map_err(|e| ToolError::invalid(format!("`{field}` could not be resolved ({raw}): {e}")))?;
    if !canonical.starts_with(workspace_root) {
        return Err(ToolError::invalid(format!("`{field}` escapes the workspace/session boundary ({}): {}", workspace_root.display(), canonical.display())));
    }
    Ok(canonical)
}

fn resolve_working_file(raw: &str, workspace_root: &Path, base_dir: &Path, open_targets: &[PathBuf]) -> Result<PathBuf, ToolError> {
    let input = Path::new(raw);
    if has_parent_dir_component(input) {
        return Err(ToolError::invalid(format!("`working_files` entry cannot contain parent traversal (`..`): {raw}")));
    }
    let candidate = if input.is_absolute() { input.to_path_buf() } else { base_dir.join(input) };
    let canonical = std::fs::canonicalize(&candidate).map_err(|e| ToolError::invalid(format!("`working_files` entry does not exist ({raw}): {e}")))?;
    if canonical.starts_with(workspace_root) || open_targets.iter().any(|t| t == &canonical) {
        return Ok(canonical);
    }
    Err(ToolError::invalid(format!("`working_files` entry escapes workspace/session boundary and is not an open target: {}", canonical.display())))
}

fn is_inside_any(path: &Path, protected_dirs: &[PathBuf]) -> bool {
    protected_dirs.iter().any(|dir| path.starts_with(dir))
}

fn resolve_python_for_profile(ctx: &Ctx<'_>, workspace_root: &Path, profile: ReversePythonEnvProfile) -> Result<ManagedPythonRuntime, ToolError> {
    let store = ctx.session.settings.engine_store_dir();
    let managed_env = load_managed_env(&ctx.session.config_dir().join(".env")).unwrap_or_default();
    let process_env = if ctx.session.settings.engines.only_configured { BTreeMap::new() } else { current_process_env() };

    let resolved = match profile {
        ReversePythonEnvProfile::Managed => {
            resolve_python_runtime(&store, &managed_env, Some(workspace_root), None, &process_env, ctx.session.settings.engines.only_configured)
        }
        ReversePythonEnvProfile::ManagedOnly => resolve_python_runtime(&store, &managed_env, Some(workspace_root), None, &process_env, true),
        ReversePythonEnvProfile::Workspace => {
            let empty_managed = ManagedEnv::default();
            // Check workspace venv first by probing with empty env & empty managed env, then fall back to managed.
            let mut ws_only = None;
            for name in [".venv", "venv"] {
                let candidate = workspace_root.join(name);
                if candidate.is_dir() {
                    ws_only = resolve_python_runtime(&store, &empty_managed, Some(workspace_root), Some(&candidate), &process_env, false);
                    if ws_only.is_some() {
                        break;
                    }
                }
            }
            ws_only.or_else(|| resolve_python_runtime(&store, &managed_env, Some(workspace_root), None, &process_env, false))
        }
        ReversePythonEnvProfile::System => {
            let empty_managed = ManagedEnv::default();
            let empty_store = store.join("__no_managed_venv__");
            resolve_python_runtime(&empty_store, &empty_managed, None, None, &process_env, false)
        }
    };
    resolved.ok_or_else(|| {
        ToolError::new(ErrorCode::EngineMissing, "No Python interpreter was found for reverse_python.")
            .with_remediation("Run setup_install_plan / setup_install_run to provision the managed Python venv, or install Python 3.9+.")
    })
}

#[allow(clippy::too_many_arguments)]
fn write_run_artifact(
    outputs_dir: &Path,
    stamp: u128,
    seq: u64,
    python_executable: &str,
    script_label: &str,
    cwd: &Path,
    exit_code: Option<i32>,
    timed_out: bool,
    duration_ms: u64,
    stdout: &str,
    stderr: &str,
) -> Result<PathBuf, ToolError> {
    let filename = format!("run-{}-{stamp}-{seq}.log", std::process::id());
    let path = outputs_dir.join(filename);
    let mut content = String::with_capacity(stdout.len() + stderr.len() + 256);
    content.push_str("# reverse_python run output\n");
    content.push_str(&format!("python_executable: {python_executable}\n"));
    content.push_str(&format!("script: {script_label}\n"));
    content.push_str(&format!("cwd: {}\n", cwd.display()));
    content.push_str(&format!("exit_code: {}\n", exit_code.map_or_else(|| "null".to_string(), |c| c.to_string())));
    content.push_str(&format!("timed_out: {timed_out}\n"));
    content.push_str(&format!("duration_ms: {duration_ms}\n"));
    content.push_str("\n--- STDOUT ---\n");
    content.push_str(stdout);
    if !stdout.ends_with('\n') && !stdout.is_empty() {
        content.push('\n');
    }
    content.push_str("\n--- STDERR ---\n");
    content.push_str(stderr);
    if !stderr.ends_with('\n') && !stderr.is_empty() {
        content.push('\n');
    }
    write_atomic_private(&path, content.as_bytes()).map_err(|e| ToolError::internal(format!("failed to write reverse_python artifact: {e}")))?;
    Ok(path)
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_string(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = s[..end].to_string();
    out.push_str(&format!("\n...[truncated inline output; full {} bytes written to artifact_path]", s.len()));
    (out, true)
}

fn unix_millis() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CallOptions, Caller, Consent, Engine, Session};
    use tempfile::tempdir;

    fn deep_engine(dir: &Path) -> Engine {
        let mut session = Session::isolated(dir);
        session.settings.deep_mode = true;
        Engine::new(session)
    }

    fn clean_room_engine(dir: &Path) -> Engine {
        let mut session = Session::isolated(dir);
        session.settings.deep_mode = false;
        Engine::new(session)
    }

    fn call_granted(engine: &Engine, params: Value) -> Result<Value, ToolError> {
        let out = engine.call("reverse_python", params, CallOptions::new(Caller::Ui).with_consent(Consent::Granted))?;
        match out {
            ToolOutput::Value(v) => Ok(v),
            ToolOutput::Evidence(e) => Ok(serde_json::to_value(e).unwrap_or(Value::Null)),
        }
    }

    #[test]
    fn reverse_python_runs_inline_script_in_deep_mode() {
        let tmp = tempdir().unwrap();
        let engine = deep_engine(tmp.path());
        let val = call_granted(
            &engine,
            json!({
                "code": "import sys, json\nprint(json.dumps({'args': sys.argv[1:], 'sum': 21 + 21}))\n",
                "args": ["hello", "world"],
            }),
        )
        .expect("reverse_python should succeed in Deep Mode");
        assert_eq!(val["exit_code"].as_i64(), Some(0));
        assert_eq!(val["timed_out"].as_bool(), Some(false));
        assert_eq!(val["truncated"].as_bool(), Some(false));
        assert!(val["python_executable"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(val["duration_ms"].as_u64().is_some());
        let stdout = val["stdout"].as_str().unwrap_or_default();
        let parsed: Value = serde_json::from_str(stdout.trim()).expect("stdout should be JSON");
        assert_eq!(parsed["sum"], 42);
        assert_eq!(parsed["args"], json!(["hello", "world"]));
        let artifact_path = val["artifact_path"].as_str().expect("artifact_path must be returned");
        assert!(Path::new(artifact_path).is_file(), "artifact_path must exist on disk");
    }

    #[test]
    fn reverse_python_blocked_in_clean_room_and_requires_consent_for_agent() {
        let tmp = tempdir().unwrap();
        let engine = clean_room_engine(tmp.path());
        let err = call_granted(&engine, json!({ "code": "print('hi')" })).expect_err("Clean Room must block reverse_python");
        assert!(crate::clean_room::is_refusal(&err));

        let deep = deep_engine(tmp.path());
        let err = deep
            .call("reverse_python", json!({ "code": "print('hi')" }), CallOptions::new(Caller::Agent))
            .expect_err("Deep Mode agent call without consent must be refused");
        assert_eq!(err.code, ErrorCode::ConsentRequired);
    }

    #[test]
    fn reverse_python_enforces_timeout_and_kills_process_tree() {
        let tmp = tempdir().unwrap();
        let engine = deep_engine(tmp.path());
        let val = call_granted(
            &engine,
            json!({
                "code": "import time, sys\nprint('before-sleep', flush=True)\ntime.sleep(30)\n",
                "timeout_secs": 1,
            }),
        )
        .expect("timeout should return structured JSON with timed_out=true");
        assert_eq!(val["timed_out"].as_bool(), Some(true));
        assert!(val["exit_code"].is_null());
        assert!(val["duration_ms"].as_u64().unwrap_or(99_999) < 15_000);
        let artifact = val["artifact_path"].as_str().expect("artifact_path must exist on timeout");
        assert!(Path::new(artifact).is_file());
    }

    #[test]
    fn reverse_python_truncates_large_output_and_writes_full_artifact() {
        let tmp = tempdir().unwrap();
        let engine = deep_engine(tmp.path());
        let val = call_granted(
            &engine,
            json!({
                "code": "for i in range(600):\n    print(f'LINE-{i:04d}-' + 'A'*60)\n",
            }),
        )
        .expect("large output run should succeed");
        assert_eq!(val["exit_code"].as_i64(), Some(0));
        assert_eq!(val["truncated"].as_bool(), Some(true));
        let inline_stdout = val["stdout"].as_str().unwrap_or_default();
        assert!(inline_stdout.len() < 20 * 1024, "inline stdout should be bounded");
        assert!(inline_stdout.contains("truncated inline output"));

        let artifact_path = val["artifact_path"].as_str().expect("artifact_path must be present");
        let full_log = std::fs::read_to_string(artifact_path).expect("full artifact log should be readable");
        assert!(full_log.contains("LINE-0000-"));
        assert!(full_log.contains("LINE-0599-"));
    }

    #[test]
    fn reverse_python_rejects_path_escape_and_protected_dirs() {
        let tmp = tempdir().unwrap();
        let protected = tmp.path().join(".cany").join("artifacts");
        std::fs::create_dir_all(&protected).unwrap();
        let protected_script = protected.join("evil.py");
        std::fs::write(&protected_script, "print('nope')").unwrap();

        let engine = deep_engine(tmp.path());

        // 1. Parent traversal in script_path rejected.
        let err = call_granted(&engine, json!({ "script_path": "../escape.py" })).expect_err(".. traversal must be rejected");
        assert_eq!(err.code, ErrorCode::BadInput);

        // 2. Absolute path outside workspace rejected for cwd.
        let outside = tempdir().unwrap();
        let err =
            call_granted(&engine, json!({ "code": "print('x')", "cwd": outside.path().display().to_string() })).expect_err("outside cwd must be rejected");
        assert_eq!(err.code, ErrorCode::BadInput);

        // 3. Protected `.cany/artifacts` rejected for script_path and cwd.
        let err = call_granted(&engine, json!({ "script_path": ".cany/artifacts/evil.py" })).expect_err("protected script_path must be rejected");
        assert_eq!(err.code, ErrorCode::BadInput);
        let err = call_granted(&engine, json!({ "code": "print('x')", "cwd": ".cany/artifacts" })).expect_err("protected cwd must be rejected");
        assert_eq!(err.code, ErrorCode::BadInput);

        // 4. Runtime write blocked when allow_write=false (default).
        let val = call_granted(
            &engine,
            json!({
                "code": "open('blocked.txt', 'w').write('secret')\n",
            }),
        )
        .expect("runtime write block returns non-zero exit code");
        assert_ne!(val["exit_code"].as_i64(), Some(0));
        assert!(val["stderr"].as_str().unwrap_or_default().contains("PermissionError"));
        assert!(!tmp.path().join("blocked.txt").exists());

        // 5. Runtime write into protected `.cany/artifacts` blocked even when allow_write=true.
        let val = call_granted(
            &engine,
            json!({
                "code": "open('.cany/artifacts/tamper.txt', 'w').write('bad')\n",
                "allow_write": true,
            }),
        )
        .expect("protected dir write block returns non-zero exit code");
        assert_ne!(val["exit_code"].as_i64(), Some(0));
        assert!(val["stderr"].as_str().unwrap_or_default().contains("protected directory"));
        assert!(!protected.join("tamper.txt").exists());

        // 6. Runtime write escaping workspace via absolute path blocked even when allow_write=true.
        let escape_target = outside.path().join("escape.txt");
        let val = call_granted(
            &engine,
            json!({
                "code": format!("open({:?}, 'w').write('escape')\n", escape_target.display().to_string()),
                "allow_write": true,
            }),
        )
        .expect("escape write block returns non-zero exit code");
        assert_ne!(val["exit_code"].as_i64(), Some(0));
        assert!(val["stderr"].as_str().unwrap_or_default().contains("escaping workspace"));
        assert!(!escape_target.exists());
    }
}
