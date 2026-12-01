//! Managed runtime environment resolver: isolated Python virtual environments,
//! Unidbg-dedicated JDK 8 (never polluting default/global Java), and atomic `.env`
//! persistence that preserves Windows literal paths and never mutates system `PATH`
//! or shell rc files.

use crate::fs::write_atomic_private;
use crate::process::{Cancel, Process};
use crate::which::{which, which_all};
use craft_anything_evidence::{ErrorCode, ToolError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Managed `.env` keys owned by Craft Anything.
pub const KEY_JAVA_HOME: &str = "JAVA_HOME";
pub const KEY_UNIDBG_JAVA_HOME: &str = "UNIDBG_JAVA_HOME";
pub const KEY_UNIDBG_HOME: &str = "UNIDBG_HOME";
pub const KEY_CRAFT_PYTHON_VENV: &str = "CRAFT_PYTHON_VENV";
pub const KEY_CRAFT_TOOL_PATHS: &str = "CRAFT_TOOL_PATHS";

const MANAGED_KEYS: &[&str] = &[KEY_JAVA_HOME, KEY_UNIDBG_JAVA_HOME, KEY_UNIDBG_HOME, KEY_CRAFT_PYTHON_VENV, KEY_CRAFT_TOOL_PATHS];

/// Maximum `.env` size we will read to stay bounded against accidental giant files.
const MAX_DOTENV_BYTES: u64 = 1024 * 1024;

/// Where a discovered Python interpreter came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PythonRuntimeSource {
    Explicit,
    ManagedVenv,
    WorkspaceVenv,
    VirtualEnv,
    Conda,
    SystemPath,
}

/// A resolved Python interpreter and the isolated subprocess environment needed to run it
/// without leaking user-site or foreign `PYTHONPATH`/`PYTHONHOME` settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedPythonRuntime {
    pub python_bin: PathBuf,
    pub venv_dir: Option<PathBuf>,
    pub source: PythonRuntimeSource,
    pub isolated_env: BTreeMap<String, String>,
    pub env_removals: Vec<String>,
}

/// Which Java role a resolved JDK serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JdkRole {
    /// Default Java runtime (Ghidra, JADX, Apktool, Vineflower, DexKit, etc.).
    Default,
    /// Strict JDK 8 dedicated to Unidbg (never leaks into global/default `JAVA_HOME`).
    UnidbgJdk8,
}

/// Read-only metadata about a JDK installation on disk (parsed from `<home>/release` without
/// spawning `java`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JdkInfo {
    pub home: PathBuf,
    pub java_bin: PathBuf,
    pub javac_bin: Option<PathBuf>,
    pub major: Option<u32>,
    pub version_raw: Option<String>,
    pub role: JdkRole,
}

/// Persisted managed environment values loaded from `<config_dir>/.env`.
/// Never writes or modifies system `PATH` or shell startup files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedEnv {
    pub java_home: Option<String>,
    pub unidbg_java_home: Option<String>,
    pub unidbg_home: Option<String>,
    pub craft_python_venv: Option<String>,
    pub craft_tool_paths: Vec<String>,
}

/// Incremental patch applied to `<config_dir>/.env`.
/// `None` leaves a key untouched; `Some(None)` removes it; `Some(Some(val))` sets it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManagedEnvUpdate {
    pub java_home: Option<Option<String>>,
    pub unidbg_java_home: Option<Option<String>>,
    pub unidbg_home: Option<Option<String>>,
    pub craft_python_venv: Option<Option<String>>,
    pub extra_tool_paths: Vec<String>,
}

impl ManagedEnv {
    /// Build isolated subprocess environment overrides for running Unidbg with JDK 8
    /// without mutating the parent process's `JAVA_HOME` or system `PATH`.
    pub fn unidbg_subprocess_env(&self, jdk8: &JdkInfo) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        let home = jdk8.home.display().to_string();
        out.insert(KEY_JAVA_HOME.to_string(), home.clone());
        out.insert(KEY_UNIDBG_JAVA_HOME.to_string(), home);
        if let Some(unidbg_home) = &self.unidbg_home
            && !unidbg_home.is_empty()
        {
            out.insert(KEY_UNIDBG_HOME.to_string(), unidbg_home.clone());
        }
        out
    }

    /// Build isolated subprocess environment overrides for default (non-Unidbg) Java tools.
    /// Deliberately excludes `UNIDBG_JAVA_HOME` so JDK 8 never leaks into modern Java tools.
    pub fn default_java_subprocess_env(&self, default_jdk: &JdkInfo) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        out.insert(KEY_JAVA_HOME.to_string(), default_jdk.home.display().to_string());
        out
    }

    /// Parse managed keys from an arbitrary `.env` key-value map.
    pub fn from_map(map: &BTreeMap<String, String>) -> Self {
        let non_empty = |key: &str| map.get(key).map(|v| v.trim()).filter(|v| !v.is_empty()).map(str::to_string);
        let tool_paths = non_empty(KEY_CRAFT_TOOL_PATHS).map(|raw| split_tool_paths(&raw)).unwrap_or_default();
        ManagedEnv {
            java_home: non_empty(KEY_JAVA_HOME),
            unidbg_java_home: non_empty(KEY_UNIDBG_JAVA_HOME),
            unidbg_home: non_empty(KEY_UNIDBG_HOME),
            craft_python_venv: non_empty(KEY_CRAFT_PYTHON_VENV),
            craft_tool_paths: tool_paths,
        }
    }
}

/// Split persisted `CRAFT_TOOL_PATHS` using the host path list separator (`;` on Windows, `:` on
/// Unix) while preserving Windows drive letters (`C:\...`) even when inspected on Unix.
pub fn split_tool_paths(raw: &str) -> Vec<String> {
    let sep = if raw.contains(';') || is_windows_drive_path(raw) { ';' } else { ':' };
    raw.split(sep).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect()
}

/// Join tool paths using `;` if any path looks like a Windows path (or on Windows), else `:`.
pub fn join_tool_paths(paths: &[String]) -> String {
    let mut deduped = Vec::new();
    for p in paths {
        let trimmed = p.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !deduped.iter().any(|existing: &String| existing == trimmed) {
            deduped.push(trimmed.to_string());
        }
    }
    let sep = if cfg!(windows) || deduped.iter().any(|p| is_windows_drive_path(p) || p.contains('\\')) { ";" } else { ":" };
    deduped.join(sep)
}

fn is_windows_drive_path(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/')
}

/// Quote a `.env` value without corrupting Windows backslashes.
///
/// Prefers single quotes (`'...'`) which carry zero backslash escape semantics; falls back to
/// double quotes with `\` and `"` escaped only when the value itself contains `'`. Rejects raw
/// newlines (`\r` or `\n`).
pub fn quote_dotenv_value(value: &str) -> Result<String, ToolError> {
    if value.contains('\r') || value.contains('\n') {
        return Err(ToolError::invalid("Environment values persisted to .env cannot contain line breaks."));
    }
    if !value.contains('\'') {
        return Ok(format!("'{value}'"));
    }
    let mut out = String::with_capacity(value.len() + 4);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

/// Parse a `.env` document into key-value pairs while preserving Windows literal paths.
///
/// - Single-quoted values (`KEY='C:\Users\new\jdk8'`) are kept verbatim with zero escape expansion.
/// - Double-quoted values (`KEY="C:\\Users\\new\\jdk8"` or legacy `KEY="C:\new\release\jdk8"`)
///   preserve Windows backslashes intact rather than turning `\n`/`\r`/`\t` into control characters.
/// - Unquoted values are trimmed and keep backslashes verbatim.
pub fn parse_dotenv(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed.strip_prefix("export ").map(str::trim_start).unwrap_or(trimmed);
        let Some((raw_key, raw_val)) = body.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        if !is_valid_env_key(key) {
            continue;
        }
        let val = parse_dotenv_value(raw_val.trim());
        map.insert(key.to_string(), val);
    }
    map
}

fn parse_dotenv_value(raw: &str) -> String {
    if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        return raw[1..raw.len() - 1].to_string();
    }
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        let inner = &raw[1..raw.len() - 1];
        // Legacy double-quoted Windows paths like "C:\new\release\jdk8" have single backslashes
        // before letters like n/r/t; never interpret those as control characters.
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.peek().copied() {
                    Some('\\') => {
                        chars.next();
                        out.push('\\');
                    }
                    Some('"') => {
                        chars.next();
                        out.push('"');
                    }
                    _ => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        return out;
    }
    raw.to_string()
}

fn is_valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Read `<path>` as a `.env` map; returns an empty map when the file does not exist yet.
pub fn read_dotenv(path: &Path) -> Result<BTreeMap<String, String>, ToolError> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let bytes = crate::fs::read_file_capped(path, MAX_DOTENV_BYTES)?;
    let text = String::from_utf8(bytes).map_err(|_| ToolError::new(ErrorCode::FileError, format!("{} is not valid UTF-8.", path.display())))?;
    Ok(parse_dotenv(&text))
}

/// Read managed runtime settings from `<env_path>` (pure read-only; returns defaults if missing).
pub fn load_managed_env(env_path: &Path) -> Result<ManagedEnv, ToolError> {
    let map = read_dotenv(env_path)?;
    Ok(ManagedEnv::from_map(&map))
}

/// Apply key updates to a `.env` file atomically (0600 on Unix), preserving existing comments,
/// unrelated keys, and line endings (`\r\n` vs `\n`). Refuses to write `PATH`.
pub fn write_dotenv_updates(path: &Path, updates: &BTreeMap<String, Option<String>>) -> Result<(), ToolError> {
    for key in updates.keys() {
        if !is_valid_env_key(key) {
            return Err(ToolError::invalid(format!("Invalid environment variable name: {key}")));
        }
        if key.eq_ignore_ascii_case("PATH") {
            return Err(ToolError::new(ErrorCode::NoPermission, "Refusing to mutate PATH in .env: managed tool paths must be stored in CRAFT_TOOL_PATHS."));
        }
    }

    let existing = if path.exists() {
        let bytes = crate::fs::read_file_capped(path, MAX_DOTENV_BYTES)?;
        String::from_utf8(bytes).map_err(|_| ToolError::new(ErrorCode::FileError, format!("{} is not valid UTF-8.", path.display())))?
    } else {
        String::new()
    };

    let eol = if existing.contains("\r\n") { "\r\n" } else { "\n" };
    let mut rendered: Vec<String> = Vec::new();
    let mut applied: BTreeMap<&str, bool> = BTreeMap::new();

    for raw_line in existing.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim_start();
        let body = trimmed.strip_prefix("export ").map(str::trim_start).unwrap_or(trimmed);
        let parsed_key =
            if !trimmed.is_empty() && !trimmed.starts_with('#') { body.split_once('=').map(|(k, _)| k.trim()).filter(|k| is_valid_env_key(k)) } else { None };

        if let Some(key) = parsed_key
            && let Some(change) = updates.get(key)
        {
            applied.insert(key, true);
            if let Some(value) = change {
                let quoted = quote_dotenv_value(value)?;
                rendered.push(format!("{key}={quoted}"));
            }
            continue;
        }
        rendered.push(line.to_string());
    }

    for (key, change) in updates {
        if applied.contains_key(key.as_str()) {
            continue;
        }
        if let Some(value) = change {
            let quoted = quote_dotenv_value(value)?;
            rendered.push(format!("{key}={quoted}"));
        }
    }

    let mut content = rendered.join(eol);
    if !content.is_empty() {
        content.push_str(eol);
    }
    write_atomic_private(path, content.as_bytes())
}

/// Persist managed runtime variables (`JAVA_HOME`, `UNIDBG_JAVA_HOME`, `UNIDBG_HOME`,
/// `CRAFT_PYTHON_VENV`, `CRAFT_TOOL_PATHS`) into `<env_path>`. Never modifies system `PATH`
/// or user shell startup files (`.bashrc`, `.zshrc`, `.profile`, PowerShell profile).
pub fn persist_managed_env(env_path: &Path, update: &ManagedEnvUpdate) -> Result<ManagedEnv, ToolError> {
    let current = load_managed_env(env_path)?;
    let mut patch: BTreeMap<String, Option<String>> = BTreeMap::new();

    if let Some(java_home) = &update.java_home {
        patch.insert(KEY_JAVA_HOME.to_string(), java_home.clone());
    }
    if let Some(unidbg_java_home) = &update.unidbg_java_home {
        patch.insert(KEY_UNIDBG_JAVA_HOME.to_string(), unidbg_java_home.clone());
    }
    if let Some(unidbg_home) = &update.unidbg_home {
        patch.insert(KEY_UNIDBG_HOME.to_string(), unidbg_home.clone());
    }
    if let Some(venv) = &update.craft_python_venv {
        patch.insert(KEY_CRAFT_PYTHON_VENV.to_string(), venv.clone());
    }
    if !update.extra_tool_paths.is_empty() {
        let mut combined = current.craft_tool_paths;
        combined.extend(update.extra_tool_paths.iter().cloned());
        let joined = join_tool_paths(&combined);
        if !joined.is_empty() {
            patch.insert(KEY_CRAFT_TOOL_PATHS.to_string(), Some(joined));
        }
    }

    if !patch.is_empty() {
        write_dotenv_updates(env_path, &patch)?;
    }
    load_managed_env(env_path)
}

/// Canonical managed key names owned by `runtime_env`.
pub fn managed_env_keys() -> &'static [&'static str] {
    MANAGED_KEYS
}

// ---------------------------------------------------------------------------
// Python managed venv discovery & creation
// ---------------------------------------------------------------------------

/// Path to a named isolated venv inside Craft Anything's managed engine store:
/// `<store_dir>/venvs/<name>`. Rejects unsafe names (path separators, `..`, empty).
pub fn managed_venv_dir(store_dir: &Path, name: &str) -> Result<PathBuf, ToolError> {
    if name.is_empty() || name.len() > 64 || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
        return Err(ToolError::invalid(format!("Invalid managed venv name '{name}': use lowercase ASCII letters, digits, '-' or '_'.")));
    }
    Ok(store_dir.join("venvs").join(name))
}

/// The Python interpreter executable inside a venv directory (`Scripts/python.exe` on Windows,
/// `bin/python3` or `bin/python` on Unix).
pub fn venv_python_bin(venv_dir: &Path) -> Option<PathBuf> {
    let candidates: &[&[&str]] = if cfg!(windows) {
        &[&["Scripts", "python.exe"], &["bin", "python3"], &["bin", "python"]]
    } else {
        &[&["bin", "python3"], &["bin", "python"], &["Scripts", "python.exe"]]
    };
    for parts in candidates {
        let mut p = venv_dir.to_path_buf();
        for part in *parts {
            p.push(part);
        }
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Detect whether `python_bin` belongs to a virtual environment (checks `pyvenv.cfg` beside its
/// parent `bin`/`Scripts` folder).
pub fn venv_root_for_python(python_bin: &Path) -> Option<PathBuf> {
    let bin_dir = python_bin.parent()?;
    let root = bin_dir.parent()?;
    if root.join("pyvenv.cfg").is_file() { Some(root.to_path_buf()) } else { None }
}

fn build_python_runtime(python_bin: PathBuf, explicit_venv: Option<PathBuf>, source: PythonRuntimeSource) -> ManagedPythonRuntime {
    let venv_dir = explicit_venv.or_else(|| venv_root_for_python(&python_bin));
    let mut isolated_env = BTreeMap::new();
    isolated_env.insert("PYTHONNOUSERSITE".to_string(), "1".to_string());
    if let Some(venv) = &venv_dir {
        isolated_env.insert("VIRTUAL_ENV".to_string(), venv.display().to_string());
    }
    ManagedPythonRuntime { python_bin, venv_dir, source, isolated_env, env_removals: vec!["PYTHONPATH".to_string(), "PYTHONHOME".to_string()] }
}

/// Read-only discovery of a Python runtime in deterministic priority order:
/// 1. `explicit` (either a python binary or a venv directory)
/// 2. Managed venv from `managed_env.craft_python_venv` or `<store_dir>/venvs/default`
/// 3. Active `VIRTUAL_ENV` or `CONDA_PREFIX` in `env`
/// 4. `<workspace_dir>/.venv` or `<workspace_dir>/venv`
/// 5. System `PATH` (`python3`, `python`), unless `only_configured` is true.
///
/// Never spawns a process or creates files.
pub fn resolve_python_runtime(
    store_dir: &Path,
    managed_env: &ManagedEnv,
    workspace_dir: Option<&Path>,
    explicit: Option<&Path>,
    env: &BTreeMap<String, String>,
    only_configured: bool,
) -> Option<ManagedPythonRuntime> {
    if let Some(exp) = explicit {
        if exp.is_file() {
            return Some(build_python_runtime(exp.to_path_buf(), None, PythonRuntimeSource::Explicit));
        }
        if exp.is_dir()
            && let Some(py) = venv_python_bin(exp)
        {
            return Some(build_python_runtime(py, Some(exp.to_path_buf()), PythonRuntimeSource::Explicit));
        }
    }

    if let Some(configured_venv) = &managed_env.craft_python_venv {
        let dir = PathBuf::from(configured_venv);
        if let Some(py) = venv_python_bin(&dir) {
            return Some(build_python_runtime(py, Some(dir), PythonRuntimeSource::ManagedVenv));
        }
    }

    let default_managed = store_dir.join("venvs").join("default");
    if let Some(py) = venv_python_bin(&default_managed) {
        return Some(build_python_runtime(py, Some(default_managed), PythonRuntimeSource::ManagedVenv));
    }

    if only_configured {
        return None;
    }

    if let Some(venv) = env.get("VIRTUAL_ENV").filter(|v| !v.is_empty()) {
        let dir = PathBuf::from(venv);
        if let Some(py) = venv_python_bin(&dir) {
            return Some(build_python_runtime(py, Some(dir), PythonRuntimeSource::VirtualEnv));
        }
    }

    if let Some(conda) = env.get("CONDA_PREFIX").filter(|v| !v.is_empty()) {
        let dir = PathBuf::from(conda);
        if let Some(py) = venv_python_bin(&dir) {
            return Some(build_python_runtime(py, Some(dir), PythonRuntimeSource::Conda));
        }
    }

    if let Some(ws) = workspace_dir {
        for name in [".venv", "venv"] {
            let dir = ws.join(name);
            if let Some(py) = venv_python_bin(&dir) {
                return Some(build_python_runtime(py, Some(dir), PythonRuntimeSource::WorkspaceVenv));
            }
        }
    }

    let names: &[&str] = if cfg!(windows) { &["python.exe", "python3.exe"] } else { &["python3", "python"] };
    for name in names {
        for candidate in which_all(name) {
            if !is_windows_store_stub(&candidate) {
                return Some(build_python_runtime(candidate, None, PythonRuntimeSource::SystemPath));
            }
        }
    }
    None
}

fn is_windows_store_stub(path: &Path) -> bool {
    let s = path.to_string_lossy().to_ascii_lowercase();
    s.contains("windowsapps\\python") || s.contains("windowsapps/python")
}

/// Create an isolated managed Python venv at `venv_dir` using `base_python -m venv`.
/// Only invoked from an explicit approved setup step; never called during read-only discovery.
pub fn create_managed_venv(venv_dir: &Path, base_python: &Path, cancel: Option<Cancel>) -> Result<ManagedPythonRuntime, ToolError> {
    if let Some(existing) = venv_python_bin(venv_dir)
        && venv_dir.join("pyvenv.cfg").is_file()
    {
        return Ok(build_python_runtime(existing, Some(venv_dir.to_path_buf()), PythonRuntimeSource::ManagedVenv));
    }
    if let Some(parent) = venv_dir.parent() {
        std::fs::create_dir_all(parent).map_err(|e| ToolError::io(parent.display(), e))?;
    }
    let mut proc = Process::new(base_python)
        .args(["-m", "venv"])
        .arg(venv_dir)
        .env("PYTHONNOUSERSITE", "1")
        .env_remove("PYTHONPATH")
        .env_remove("PYTHONHOME")
        .timeout(Duration::from_secs(120))
        .label("python -m venv");
    if let Some(c) = cancel {
        proc = proc.cancel(c);
    }
    proc.run_checked()?;
    let python_bin = venv_python_bin(venv_dir).ok_or_else(|| {
        ToolError::new(ErrorCode::ProgramFailed, format!("Python venv created at {} but no python executable was found inside it.", venv_dir.display()))
    })?;
    Ok(build_python_runtime(python_bin, Some(venv_dir.to_path_buf()), PythonRuntimeSource::ManagedVenv))
}

// ---------------------------------------------------------------------------
// JDK 8 (Unidbg-isolated) vs Default JDK resolution
// ---------------------------------------------------------------------------

fn java_bin_name() -> &'static str {
    if cfg!(windows) { "java.exe" } else { "java" }
}

fn javac_bin_name() -> &'static str {
    if cfg!(windows) { "javac.exe" } else { "javac" }
}

fn is_macos_java_stub_home(path: &Path) -> bool {
    matches!(path.to_str(), Some("/usr" | "/usr/local" | "/usr/bin"))
}

/// Parse a `JAVA_VERSION` value from a JDK `release` file (`"1.8.0_402"` -> `8`, `"21.0.5"` -> `21`).
pub fn parse_java_major(version_str: &str) -> Option<u32> {
    let trimmed = version_str.trim().trim_matches('"');
    let mut parts = trimmed.split(['.', '_', '-', '+']);
    let first: u32 = parts.next()?.parse().ok()?;
    if first == 1 { parts.next()?.parse().ok() } else { Some(first) }
}

fn read_release_java_version(home: &Path) -> Option<String> {
    let text = std::fs::read_to_string(home.join("release")).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("JAVA_VERSION=") {
            let v = rest.trim().trim_matches('"');
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// Read-only inspection of a candidate JDK folder (supports both `<dir>/bin/java` and macOS
/// `<dir>/Contents/Home/bin/java`, plus one nested versioned folder inside a managed JDK store).
pub fn inspect_jdk_home(dir: &Path, role: JdkRole) -> Option<JdkInfo> {
    let home = locate_jdk_home_in(dir)?;
    if is_macos_java_stub_home(&home) {
        return None;
    }
    let java_bin = home.join("bin").join(java_bin_name());
    if !java_bin.is_file() {
        return None;
    }
    let javac_candidate = home.join("bin").join(javac_bin_name());
    let javac_bin = javac_candidate.is_file().then_some(javac_candidate);
    let version_raw = read_release_java_version(&home);
    let major = version_raw.as_deref().and_then(parse_java_major);
    Some(JdkInfo { home, java_bin, javac_bin, major, version_raw, role })
}

fn locate_jdk_home_in(dir: &Path) -> Option<PathBuf> {
    let exe = java_bin_name();
    if dir.join("bin").join(exe).is_file() {
        return Some(dir.to_path_buf());
    }
    let mac_home = dir.join("Contents").join("Home");
    if mac_home.join("bin").join(exe).is_file() {
        return Some(mac_home);
    }
    // Managed store folders like `<store>/jdk8/jdk8u422-b05/Contents/Home/bin/java`.
    let mut subdirs: Vec<PathBuf> = std::fs::read_dir(dir).ok()?.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_dir()).collect();
    subdirs.sort();
    subdirs.reverse();
    for sub in subdirs {
        if sub.join("bin").join(exe).is_file() {
            return Some(sub);
        }
        let mac_sub = sub.join("Contents").join("Home");
        if mac_sub.join("bin").join(exe).is_file() {
            return Some(mac_sub);
        }
    }
    None
}

fn validate_unidbg_jdk8_dir(dir: &Path) -> Result<JdkInfo, ToolError> {
    let info = inspect_jdk_home(dir, JdkRole::UnidbgJdk8).ok_or_else(|| {
        ToolError::new(ErrorCode::EngineMissing, format!("{} is not a valid JDK 8 home (missing bin/{}).", dir.display(), java_bin_name()))
            .with_remediation("Point UNIDBG_JAVA_HOME at a JDK 8 installation (not a JRE or macOS /usr/bin/java stub).")
    })?;
    if info.javac_bin.is_none() {
        return Err(ToolError::new(
            ErrorCode::EngineMissing,
            format!("{} contains java but is missing javac (JRE-only installs cannot build Unidbg workers).", info.home.display()),
        )
        .with_remediation("Install a full JDK 8 (with javac) and set UNIDBG_JAVA_HOME in Craft Anything's isolated .env."));
    }
    match info.major {
        Some(8) => Ok(info),
        Some(other) => Err(ToolError::new(
            ErrorCode::NotSupported,
            format!("Unidbg requires JDK 8, but {} is Java {other} (JDK 9+ fails due to java.lang.Module vs com.github.unidbg.Module).", info.home.display()),
        )
        .with_remediation("Install a dedicated JDK 8 for UNIDBG_JAVA_HOME without replacing your default JAVA_HOME.")),
        None => Err(ToolError::new(
            ErrorCode::EngineMissing,
            format!("Could not verify Java version for {} (missing or unreadable release file).", info.home.display()),
        )
        .with_remediation("Ensure the JDK 8 directory contains a standard `release` file with JAVA_VERSION=\"1.8.0_...\"")),
    }
}

/// Resolve an isolated JDK 8 strictly for Unidbg.
///
/// Priority:
/// 1. `explicit_home` — if supplied and invalid or not JDK 8, fails immediately with NO silent fallback.
/// 2. `managed_env.unidbg_java_home`
/// 3. `process_env["UNIDBG_JAVA_HOME"]` (unless `only_configured`)
/// 4. `<store_dir>/jdk8`
/// 5. `managed_env.java_home` / `process_env["JAVA_HOME"]` ONLY if it is Java 8 with `javac`.
pub fn resolve_unidbg_jdk8(
    store_dir: &Path,
    managed_env: &ManagedEnv,
    explicit_home: Option<&Path>,
    process_env: &BTreeMap<String, String>,
    only_configured: bool,
) -> Result<JdkInfo, ToolError> {
    if let Some(exp) = explicit_home {
        return validate_unidbg_jdk8_dir(exp);
    }

    let mut last_error: Option<ToolError> = None;
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(h) = &managed_env.unidbg_java_home {
        candidates.push(PathBuf::from(h));
    }
    if !only_configured && let Some(h) = process_env.get(KEY_UNIDBG_JAVA_HOME).filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(h));
    }
    let managed_jdk8 = store_dir.join("jdk8");
    if managed_jdk8.is_dir() {
        candidates.push(managed_jdk8);
    }
    if let Some(h) = &managed_env.java_home {
        candidates.push(PathBuf::from(h));
    }
    if !only_configured && let Some(h) = process_env.get(KEY_JAVA_HOME).filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(h));
    }

    for candidate in candidates {
        match validate_unidbg_jdk8_dir(&candidate) {
            Ok(info) => return Ok(info),
            Err(err) => {
                if last_error.is_none() {
                    last_error = Some(err);
                }
            }
        }
    }

    Err(last_error.unwrap_or_else(|| {
        ToolError::new(ErrorCode::EngineMissing, "No JDK 8 installation found for Unidbg.")
            .with_remediation("Install JDK 8 into the managed store or configure UNIDBG_JAVA_HOME in Craft Anything's isolated .env.")
    }))
}

/// Resolve the default (non-Unidbg) JDK independently of `UNIDBG_JAVA_HOME`.
///
/// Priority:
/// 1. `explicit_home`
/// 2. `managed_env.java_home`
/// 3. `<store_dir>/jdk`
/// 4. `process_env["JAVA_HOME"]` and `PATH` (`java`), unless `only_configured`.
pub fn resolve_default_jdk(
    store_dir: &Path,
    managed_env: &ManagedEnv,
    explicit_home: Option<&Path>,
    process_env: &BTreeMap<String, String>,
    only_configured: bool,
) -> Option<JdkInfo> {
    if let Some(exp) = explicit_home
        && let Some(info) = inspect_jdk_home(exp, JdkRole::Default)
    {
        return Some(info);
    }
    if let Some(h) = &managed_env.java_home
        && let Some(info) = inspect_jdk_home(Path::new(h), JdkRole::Default)
    {
        return Some(info);
    }
    let managed_jdk = store_dir.join("jdk");
    if let Some(info) = inspect_jdk_home(&managed_jdk, JdkRole::Default) {
        return Some(info);
    }
    if only_configured {
        return None;
    }
    if let Some(h) = process_env.get(KEY_JAVA_HOME).filter(|v| !v.is_empty())
        && let Some(info) = inspect_jdk_home(Path::new(h), JdkRole::Default)
    {
        return Some(info);
    }
    if let Some(java_exe) = which(java_bin_name()) {
        let resolved = std::fs::canonicalize(&java_exe).unwrap_or(java_exe);
        if let Some(home) = resolved.parent().and_then(Path::parent)
            && let Some(info) = inspect_jdk_home(home, JdkRole::Default)
        {
            return Some(info);
        }
    }
    None
}

/// Snapshot current process environment variables into a `BTreeMap` (UTF-8 lossy values).
pub fn current_process_env() -> BTreeMap<String, String> {
    std::env::vars_os().map(|(k, v)| (k.to_string_lossy().into_owned(), v.to_string_lossy().into_owned())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_fake_jdk(root: &Path, name: &str, version: &str, with_javac: bool) -> PathBuf {
        let home = root.join(name);
        let bin = home.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join(java_bin_name()), b"stub").unwrap();
        if with_javac {
            std::fs::write(bin.join(javac_bin_name()), b"stub").unwrap();
        }
        std::fs::write(home.join("release"), format!("JAVA_VERSION=\"{version}\"\n")).unwrap();
        home
    }

    #[test]
    fn dotenv_round_trip_preserves_windows_paths_comments_and_forbids_path() {
        let dir = tempfile::tempdir().unwrap();
        let env_file = dir.path().join(".env");
        std::fs::write(&env_file, "# keep my comment\r\nCUSTOM_FLAG=true\r\nLEGACY_WIN=\"C:\\new\\release\\tab\\jdk8\"\r\n").unwrap();

        let win_jdk8 = r"C:\Users\new\release\tab\jdk8";
        let win_java = r"C:\Program Files\Eclipse Adoptium\jdk-25.0.5";
        let win_venv = r"D:\work\reverse\tools\venv\default";
        let win_unidbg = r"C:\tools\unidbg\rev\new";

        let loaded = persist_managed_env(
            &env_file,
            &ManagedEnvUpdate {
                java_home: Some(Some(win_java.to_string())),
                unidbg_java_home: Some(Some(win_jdk8.to_string())),
                unidbg_home: Some(Some(win_unidbg.to_string())),
                craft_python_venv: Some(Some(win_venv.to_string())),
                extra_tool_paths: vec![r"C:\tools\bin".to_string(), r"D:\rev\bin".to_string()],
            },
        )
        .unwrap();

        assert_eq!(loaded.java_home.as_deref(), Some(win_java));
        assert_eq!(loaded.unidbg_java_home.as_deref(), Some(win_jdk8));
        assert_eq!(loaded.unidbg_home.as_deref(), Some(win_unidbg));
        assert_eq!(loaded.craft_python_venv.as_deref(), Some(win_venv));
        assert_eq!(loaded.craft_tool_paths, vec![r"C:\tools\bin", r"D:\rev\bin"]);

        // Re-read raw file: comments, CRLF, custom keys, and legacy double-quoted Windows path stay intact.
        let raw = std::fs::read_to_string(&env_file).unwrap();
        assert!(raw.contains("# keep my comment\r\n"), "{raw}");
        assert!(raw.contains("CUSTOM_FLAG=true\r\n"), "{raw}");
        assert!(!raw.contains("PATH="), "must never write PATH: {raw}");
        let parsed = read_dotenv(&env_file).unwrap();
        assert_eq!(parsed.get("LEGACY_WIN").map(String::as_str), Some(r"C:\new\release\tab\jdk8"));

        // Direct attempt to mutate PATH is rejected.
        let mut bad = BTreeMap::new();
        bad.insert("PATH".to_string(), Some("/tmp/bad".to_string()));
        let err = write_dotenv_updates(&env_file, &bad).unwrap_err();
        assert_eq!(err.code, ErrorCode::NoPermission);
    }

    #[test]
    fn unidbg_jdk8_and_default_jdk_stay_isolated() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        let jdk8 = make_fake_jdk(dir.path(), "jdk8", "1.8.0_422", true);
        let jdk25 = make_fake_jdk(dir.path(), "jdk25", "25.0.5", true);
        let jre8 = make_fake_jdk(dir.path(), "jre8", "1.8.0_422", false);

        let managed = ManagedEnv { java_home: Some(jdk25.display().to_string()), unidbg_java_home: Some(jdk8.display().to_string()), ..Default::default() };
        let empty_env = BTreeMap::new();

        // Default JDK resolves to JDK 25 and ignores UNIDBG_JAVA_HOME.
        let default_info = resolve_default_jdk(&store, &managed, None, &empty_env, true).unwrap();
        assert_eq!(default_info.major, Some(25));
        assert_eq!(default_info.home, jdk25);

        // Unidbg resolves strictly to JDK 8 with javac.
        let unidbg_info = resolve_unidbg_jdk8(&store, &managed, None, &empty_env, true).unwrap();
        assert_eq!(unidbg_info.major, Some(8));
        assert_eq!(unidbg_info.home, jdk8);

        // Explicit JDK 25 for Unidbg fails immediately without falling back to managed JDK 8.
        let err = resolve_unidbg_jdk8(&store, &managed, Some(&jdk25), &empty_env, true).unwrap_err();
        assert_eq!(err.code, ErrorCode::NotSupported);

        // Explicit JRE 8 (missing javac) fails explicitly.
        let err_jre = resolve_unidbg_jdk8(&store, &managed, Some(&jre8), &empty_env, true).unwrap_err();
        assert_eq!(err_jre.code, ErrorCode::EngineMissing);

        // Subprocess env maps keep both roles isolated.
        let u_env = managed.unidbg_subprocess_env(&unidbg_info);
        assert_eq!(u_env.get(KEY_JAVA_HOME).map(String::as_str), Some(jdk8.to_str().unwrap()));
        let d_env = managed.default_java_subprocess_env(&default_info);
        assert_eq!(d_env.get(KEY_JAVA_HOME).map(String::as_str), Some(jdk25.to_str().unwrap()));
        assert!(!d_env.contains_key(KEY_UNIDBG_JAVA_HOME));
    }

    #[test]
    fn python_venv_resolution_prefers_managed_and_isolates_env() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        let venv = managed_venv_dir(&store, "default").unwrap();
        let bin_dir = if cfg!(windows) { venv.join("Scripts") } else { venv.join("bin") };
        let py_exe = if cfg!(windows) { "python.exe" } else { "python3" };
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::write(bin_dir.join(py_exe), b"stub").unwrap();
        std::fs::write(venv.join("pyvenv.cfg"), "home = /usr/bin\n").unwrap();

        let rt = resolve_python_runtime(&store, &ManagedEnv::default(), None, None, &BTreeMap::new(), true).unwrap();
        assert_eq!(rt.source, PythonRuntimeSource::ManagedVenv);
        assert_eq!(rt.venv_dir.as_deref(), Some(venv.as_path()));
        assert_eq!(rt.isolated_env.get("PYTHONNOUSERSITE").map(String::as_str), Some("1"));
        assert_eq!(rt.isolated_env.get("VIRTUAL_ENV").map(String::as_str), Some(venv.to_str().unwrap()));
        assert!(rt.env_removals.iter().any(|k| k == "PYTHONPATH"));
        assert!(rt.env_removals.iter().any(|k| k == "PYTHONHOME"));

        // Invalid venv name rejected.
        assert!(managed_venv_dir(&store, "../escape").is_err());
    }
}
