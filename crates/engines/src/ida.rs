//! IDA Pro four-layer backend detection and headless `idalib` worker orchestration.
//!
//! Strictly separates the four IDA layers so they are NEVER conflated:
//! 1. **IDA GUI desktop application** (`gui_app`: `ida64`/`ida`/`idat64`/`idat`, `IDADIR`, `/Applications/IDA*.app`, `Program Files\IDA*`)
//! 2. **idalib headless Python SDK runtime** (`idalib_runtime`: ordered interpreter probing for Python version, startup, `idapro`, `ida_domain`, and license diagnostics)
//! 3. **Local IDA database file** (`local_database`: `.i64` / `.idb` directly or sidecar next to target)
//! 4. **Optional MCP bridge** (`mcp_bridge`: `ida-mcp` / `ida-pro-mcp` binary or endpoint)
//!
//! Core invariant: **bridge absent != whole IDA absent**. Each layer reports independent presence,
//! version, path, and diagnostic details.

use crate::ToolPathLookup;
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::fs::write_atomic;
use craft_anything_platform::process::{Cancel, Process};
use craft_anything_platform::runtime_env::{ManagedEnv, venv_python_bin};
use craft_anything_platform::which::which;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Embedded thin NDJSON worker driving `idapro` / `ida_domain`.
pub const IDA_WORKER_PY: &str = include_str!("../workers/native/ida-worker.py");

/// Default bounded timeout for probing one Python interpreter's `idalib` imports.
pub const DEFAULT_IDALIB_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default bounded timeout for one `ida-worker.py` operation.
pub const DEFAULT_IDA_WORKER_TIMEOUT: Duration = Duration::from_secs(120);
pub const DEFAULT_IDA_WORKER_STDOUT_CAP: usize = 8 * 1024 * 1024;
pub const DEFAULT_IDA_WORKER_STDERR_CAP: usize = 512 * 1024;

/// Layer 1: IDA Pro GUI / desktop installation status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdaGuiLayerStatus {
    pub installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gui_binary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headless_binary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub diagnostic: String,
}

/// License status observed while probing `idapro` / `ida_domain`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdaLicenseStatus {
    Ok,
    Missing,
    Invalid,
    #[default]
    Unknown,
}

/// Diagnostic probe result for one candidate Python interpreter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdaPythonProbeAttempt {
    pub python_path: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub python_version: Option<String>,
    pub startup_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_error: Option<String>,
    pub idapro_import_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idapro_error: Option<String>,
    pub ida_domain_import_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ida_domain_error: Option<String>,
    pub license_status: IdaLicenseStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_diagnostic: Option<String>,
    pub timed_out: bool,
    pub ready: bool,
}

/// Layer 2: `idalib` headless Python SDK runtime status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdaLibLayerStatus {
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_python: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub python_version: Option<String>,
    pub idapro_import_ok: bool,
    pub ida_domain_import_ok: bool,
    pub license_status: IdaLicenseStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_diagnostic: Option<String>,
    pub attempts: Vec<IdaPythonProbeAttempt>,
    pub diagnostic: String,
}

/// Format of a local IDA database file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdaDatabaseFormat {
    I64,
    Idb,
}

impl IdaDatabaseFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            IdaDatabaseFormat::I64 => "i64",
            IdaDatabaseFormat::Idb => "idb",
        }
    }
}

/// Layer 3: Local `.i64` / `.idb` database presence status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdaDatabaseLayerStatus {
    pub present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<IdaDatabaseFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    pub is_direct_database_target: bool,
    pub diagnostic: String,
}

/// Layer 4: Optional IDA MCP bridge status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdaMcpBridgeLayerStatus {
    pub optional: bool,
    pub installed: bool,
    pub configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub diagnostic: String,
}

/// Effective highest execution mode derived strictly from the four independent layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdaEffectiveMode {
    /// Headless `idalib` (`idapro` + `ida_domain`) ready for direct worker execution.
    IdalibHeadless,
    /// Optional `ida-mcp` bridge configured/available.
    McpBridge,
    /// IDA desktop application installed (GUI/batch `idat64`), but headless `idalib` SDK not ready.
    GuiInstalledOnly,
    /// Local `.idb`/`.i64` database file exists on disk, but no live IDA runtime is configured.
    LocalDatabaseOnly,
    /// None of the four IDA layers were detected.
    Unavailable,
}

/// Complete four-layer IDA backend detection report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdaFourLayerStatus {
    pub gui_app: IdaGuiLayerStatus,
    pub idalib_runtime: IdaLibLayerStatus,
    pub local_database: IdaDatabaseLayerStatus,
    pub mcp_bridge: IdaMcpBridgeLayerStatus,
    /// True if ANY IDA layer (GUI app, idalib SDK, local DB, or MCP bridge) is present.
    pub any_layer_present: bool,
    /// True if IDA GUI, idalib, or MCP bridge is installed/available (independent of MCP bridge absence).
    pub any_backend_available: bool,
    /// True only when headless `idalib` can execute `ida-worker.py` immediately.
    pub headless_execution_ready: bool,
    pub effective_mode: IdaEffectiveMode,
    /// Explicit reminder when optional MCP bridge is absent while another IDA layer is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge_absent_note: Option<String>,
    pub diagnostics: Vec<String>,
}

/// Inputs for deterministic four-layer IDA backend probing.
pub struct IdaProbeRequest<'a> {
    pub os: &'a str,
    pub store_dir: &'a Path,
    pub overrides: &'a dyn ToolPathLookup,
    pub managed_env: &'a ManagedEnv,
    pub process_env: &'a BTreeMap<String, String>,
    pub workspace_dir: Option<&'a Path>,
    pub target_path: Option<&'a Path>,
    pub explicit_python: Option<&'a Path>,
    pub explicit_mcp_url: Option<&'a str>,
    pub only_configured: bool,
    pub probe_timeout: Duration,
    /// When false, skips spawning external Python subprocesses (for fast static checks or injected probes).
    pub run_idalib_probe: bool,
}

/// A candidate Python interpreter ordered by priority for `idalib` probing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonCandidate {
    pub path: PathBuf,
    pub source: String,
}

/// Collect candidate Python interpreters in unified priority order for `idalib`:
/// 1. Explicit `explicit_python` / `IDALIB_PYTHON` / `IDA_PYTHON`
/// 2. Craft managed venv (`CRAFT_PYTHON_VENV` / `<store>/python-venv`)
/// 3. Workspace `.venv` / active `VIRTUAL_ENV` / `CONDA_PREFIX`
/// 4. IDA-bundled Python inside `ida_install_dir` (if discovered)
/// 5. System `PATH` (`python3`, `python`) when `!only_configured`
pub fn collect_idalib_python_candidates(req: &IdaProbeRequest<'_>, ida_install_dir: Option<&Path>) -> Vec<PythonCandidate> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push = |p: PathBuf, source: &str| {
        let key = p.to_string_lossy().to_string();
        if !key.is_empty() && seen.insert(key) {
            out.push(PythonCandidate { path: p, source: source.to_string() });
        }
    };

    if let Some(p) = req.explicit_python
        && p.is_file()
    {
        push(p.to_path_buf(), "explicit_param");
    }
    for env_key in ["IDALIB_PYTHON", "IDA_PYTHON"] {
        if let Some(raw) = req.process_env.get(env_key).map(String::as_str).map(str::trim).filter(|s| !s.is_empty()) {
            let p = PathBuf::from(raw);
            if p.is_file() {
                push(p, &format!("env:{env_key}"));
            }
        }
    }

    if let Some(venv) = &req.managed_env.craft_python_venv
        && let Some(bin) = venv_python_bin(Path::new(venv))
    {
        push(bin, "managed_env:CRAFT_PYTHON_VENV");
    }
    if let Some(venv) = req.process_env.get("CRAFT_PYTHON_VENV").map(String::as_str).map(str::trim).filter(|s| !s.is_empty())
        && let Some(bin) = venv_python_bin(Path::new(venv))
    {
        push(bin, "env:CRAFT_PYTHON_VENV");
    }
    if let Some(store_venv) = venv_python_bin(&req.store_dir.join("python-venv")) {
        push(store_venv, "store_venv");
    }

    if let Some(ws) = req.workspace_dir {
        for sub in [".venv", "venv"] {
            if let Some(bin) = venv_python_bin(&ws.join(sub)) {
                push(bin, &format!("workspace:{sub}"));
            }
        }
    }
    if let Some(venv) = req.process_env.get("VIRTUAL_ENV").map(String::as_str).map(str::trim).filter(|s| !s.is_empty())
        && let Some(bin) = venv_python_bin(Path::new(venv))
    {
        push(bin, "env:VIRTUAL_ENV");
    }
    if let Some(conda) = req.process_env.get("CONDA_PREFIX").map(String::as_str).map(str::trim).filter(|s| !s.is_empty())
        && let Some(bin) = venv_python_bin(Path::new(conda))
    {
        push(bin, "env:CONDA_PREFIX");
    }

    if let Some(dir) = ida_install_dir {
        for rel in [
            "python3/bin/python3",
            "python/bin/python3",
            "python3/python.exe",
            "python/python.exe",
            "../Frameworks/Python.framework/Versions/Current/bin/python3",
        ] {
            let candidate = dir.join(rel);
            if candidate.is_file() {
                push(candidate, "ida_bundled_python");
            }
        }
    }

    if !req.only_configured {
        for name in ["python3", "python"] {
            if let Some(found) = which(name) {
                push(found, &format!("path:{name}"));
            }
        }
    }

    out
}

/// Probe Layer 1: IDA Pro desktop GUI and headless (`idat64`/`idat`) installation.
pub fn probe_ida_gui_layer(req: &IdaProbeRequest<'_>) -> IdaGuiLayerStatus {
    let gui_names: &[&str] = if req.os == "windows" { &["ida64.exe", "ida.exe"] } else { &["ida64", "ida"] };
    let headless_names: &[&str] = if req.os == "windows" { &["idat64.exe", "idat.exe"] } else { &["idat64", "idat"] };

    let check_dir = |dir: &Path, source: &str| -> Option<IdaGuiLayerStatus> {
        if !dir.exists() {
            return None;
        }
        let search_dirs: Vec<PathBuf> = if dir.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("app")) {
            vec![dir.join("Contents/MacOS"), dir.to_path_buf()]
        } else {
            vec![dir.to_path_buf(), dir.join("Contents/MacOS")]
        };
        for sd in search_dirs {
            let gui = gui_names.iter().map(|n| sd.join(n)).find(|p| p.is_file());
            let headless = headless_names.iter().map(|n| sd.join(n)).find(|p| p.is_file());
            if gui.is_some() || headless.is_some() {
                return Some(IdaGuiLayerStatus {
                    installed: true,
                    install_dir: Some(sd.display().to_string()),
                    gui_binary: gui.map(|p| p.display().to_string()),
                    headless_binary: headless.map(|p| p.display().to_string()),
                    source: Some(source.to_string()),
                    diagnostic: format!("IDA desktop installation found via {source} at {}", sd.display()),
                });
            }
        }
        None
    };

    // 1. User settings override (`ida`).
    if let Some(ovr) = req.overrides.override_for("ida") {
        if ovr.is_file() {
            let parent = ovr.parent().map(Path::to_path_buf);
            let name = ovr.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_ascii_lowercase();
            let is_headless = name.starts_with("idat");
            let sibling_gui = parent.as_deref().and_then(|d| gui_names.iter().map(|n| d.join(n)).find(|p| p.is_file()));
            let sibling_headless = parent.as_deref().and_then(|d| headless_names.iter().map(|n| d.join(n)).find(|p| p.is_file()));
            return IdaGuiLayerStatus {
                installed: true,
                install_dir: parent.map(|p| p.display().to_string()),
                gui_binary: if is_headless { sibling_gui.map(|p| p.display().to_string()) } else { Some(ovr.display().to_string()) },
                headless_binary: if is_headless { Some(ovr.display().to_string()) } else { sibling_headless.map(|p| p.display().to_string()) },
                source: Some("settings_override".to_string()),
                diagnostic: format!("IDA binary configured via Settings override: {}", ovr.display()),
            };
        }
        if let Some(found) = check_dir(&ovr, "settings_override") {
            return found;
        }
    }

    // 2. IDADIR environment variable.
    if let Some(idadir) = req.process_env.get("IDADIR").map(String::as_str).map(str::trim).filter(|s| !s.is_empty())
        && let Some(found) = check_dir(Path::new(idadir), "env:IDADIR")
    {
        return found;
    }

    // 3. Managed tool paths from `.env`.
    for raw in &req.managed_env.craft_tool_paths {
        if let Some(found) = check_dir(Path::new(raw), "managed_env:CRAFT_TOOL_PATHS") {
            return found;
        }
    }

    // 4. PATH + standard install locations when not strictly only_configured.
    if !req.only_configured {
        for exe in headless_names.iter().chain(gui_names.iter()) {
            if let Some(found) = which(exe) {
                let parent = found.parent().map(Path::to_path_buf);
                let is_headless = exe.starts_with("idat");
                let sibling_gui = parent.as_deref().and_then(|d| gui_names.iter().map(|n| d.join(n)).find(|p| p.is_file()));
                let sibling_headless = parent.as_deref().and_then(|d| headless_names.iter().map(|n| d.join(n)).find(|p| p.is_file()));
                return IdaGuiLayerStatus {
                    installed: true,
                    install_dir: parent.map(|p| p.display().to_string()),
                    gui_binary: if is_headless { sibling_gui.map(|p| p.display().to_string()) } else { Some(found.display().to_string()) },
                    headless_binary: if is_headless { Some(found.display().to_string()) } else { sibling_headless.map(|p| p.display().to_string()) },
                    source: Some(format!("path:{exe}")),
                    diagnostic: format!("IDA executable found on PATH: {}", found.display()),
                };
            }
        }

        // Standard OS folders.
        let standard_roots: Vec<PathBuf> = match req.os {
            "macos" => vec![PathBuf::from("/Applications")],
            "windows" => vec![PathBuf::from(r"C:\Program Files"), PathBuf::from(r"C:\Program Files (x86)")],
            _ => vec![PathBuf::from("/opt"), PathBuf::from("/usr/local")],
        };
        for root in standard_roots {
            if let Ok(entries) = std::fs::read_dir(&root) {
                let mut candidates: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                            let low = n.to_ascii_lowercase();
                            low.starts_with("ida") || low.starts_with("idapro")
                        })
                    })
                    .collect();
                // Sort descending so newer versions (e.g. IDA 9.1 > IDA 9.0) win first.
                candidates.sort();
                candidates.reverse();
                for cand in candidates {
                    if let Some(found) = check_dir(&cand, "standard_install_dir") {
                        return found;
                    }
                }
            }
        }
    }

    IdaGuiLayerStatus {
        installed: false,
        install_dir: None,
        gui_binary: None,
        headless_binary: None,
        source: None,
        diagnostic: "IDA GUI/desktop installation was not found (checked settings override, IDADIR, PATH, and standard install folders).".to_string(),
    }
}

/// Probe Layer 3: Local `.i64` / `.idb` database file (direct target or sidecar next to target).
pub fn probe_ida_database_layer(target_path: Option<&Path>) -> IdaDatabaseLayerStatus {
    let Some(target) = target_path else {
        return IdaDatabaseLayerStatus {
            present: false,
            database_path: None,
            format: None,
            size_bytes: None,
            is_direct_database_target: false,
            diagnostic: "No target path supplied to check for local .i64/.idb database files.".to_string(),
        };
    };

    let ext_format = |p: &Path| -> Option<IdaDatabaseFormat> {
        let ext = p.extension()?.to_str()?;
        if ext.eq_ignore_ascii_case("i64") {
            Some(IdaDatabaseFormat::I64)
        } else if ext.eq_ignore_ascii_case("idb") {
            Some(IdaDatabaseFormat::Idb)
        } else {
            None
        }
    };

    if let Some(fmt) = ext_format(target) {
        if let Ok(meta) = std::fs::metadata(target)
            && meta.is_file()
        {
            return IdaDatabaseLayerStatus {
                present: true,
                database_path: Some(target.display().to_string()),
                format: Some(fmt),
                size_bytes: Some(meta.len()),
                is_direct_database_target: true,
                diagnostic: format!("Direct local IDA database (.{}) present at {} ({} bytes).", fmt.as_str(), target.display(), meta.len()),
            };
        }
        return IdaDatabaseLayerStatus {
            present: false,
            database_path: Some(target.display().to_string()),
            format: Some(fmt),
            size_bytes: None,
            is_direct_database_target: true,
            diagnostic: format!("Specified IDA database file does not exist: {}", target.display()),
        };
    }

    // Check sidecar databases `<binary>.i64`, `<binary>.idb`, and `<stem>.i64`, `<stem>.idb`.
    let raw = target.to_string_lossy();
    let mut sidecars = vec![(PathBuf::from(format!("{raw}.i64")), IdaDatabaseFormat::I64), (PathBuf::from(format!("{raw}.idb")), IdaDatabaseFormat::Idb)];
    if target.extension().is_some() {
        sidecars.push((target.with_extension("i64"), IdaDatabaseFormat::I64));
        sidecars.push((target.with_extension("idb"), IdaDatabaseFormat::Idb));
    }

    for (cand, fmt) in sidecars {
        if let Ok(meta) = std::fs::metadata(&cand)
            && meta.is_file()
        {
            return IdaDatabaseLayerStatus {
                present: true,
                database_path: Some(cand.display().to_string()),
                format: Some(fmt),
                size_bytes: Some(meta.len()),
                is_direct_database_target: false,
                diagnostic: format!("Sidecar local IDA database (.{}) found at {} ({} bytes).", fmt.as_str(), cand.display(), meta.len()),
            };
        }
    }

    IdaDatabaseLayerStatus {
        present: false,
        database_path: None,
        format: None,
        size_bytes: None,
        is_direct_database_target: false,
        diagnostic: format!("No local .i64 or .idb database found for target {}.", target.display()),
    }
}

/// Probe Layer 4: Optional IDA MCP bridge (`ida-mcp` / `ida-pro-mcp` executable or configured endpoint).
pub fn probe_ida_mcp_bridge_layer(req: &IdaProbeRequest<'_>) -> IdaMcpBridgeLayerStatus {
    let endpoint = req
        .explicit_mcp_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| req.process_env.get("IDA_MCP_URL").map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));

    let bin_override = req.overrides.override_for("ida-mcp").filter(|p| p.is_file());
    let bin_path = bin_override.or_else(|| {
        if req.only_configured {
            None
        } else {
            let names: &[&str] = if req.os == "windows" { &["ida-mcp.exe", "ida-pro-mcp.exe"] } else { &["ida-mcp", "ida-pro-mcp"] };
            names.iter().find_map(|n| which(n))
        }
    });

    let installed = bin_path.is_some();
    let configured = installed || endpoint.is_some();
    let diagnostic = match (&bin_path, &endpoint) {
        (Some(p), Some(ep)) => format!("Optional IDA MCP bridge installed at {} with endpoint {ep}.", p.display()),
        (Some(p), None) => format!("Optional IDA MCP bridge executable found at {}.", p.display()),
        (None, Some(ep)) => format!("Optional IDA MCP bridge endpoint configured at {ep}."),
        (None, None) => "Optional IDA MCP bridge (`ida-mcp` / `IDA_MCP_URL`) is not installed or configured; this does NOT imply IDA GUI, idalib, or local databases are missing.".to_string(),
    };

    IdaMcpBridgeLayerStatus { optional: true, installed, configured, binary_path: bin_path.map(|p| p.display().to_string()), endpoint, diagnostic }
}

/// Inline Python probe script executed under a strict timeout to diagnose one interpreter's
/// Python version, `idapro` import, `ida_domain` import, and IDA license state independently.
const IDALIB_PROBE_SNIPPET: &str = r#"import json, sys
out = {
    "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
    "idapro_ok": False,
    "idapro_error": None,
    "ida_domain_ok": False,
    "ida_domain_error": None,
}
try:
    import idapro  # noqa: F401
    out["idapro_ok"] = True
except BaseException as exc:
    out["idapro_error"] = f"{type(exc).__name__}: {exc}"
if out["idapro_ok"]:
    try:
        import ida_domain  # noqa: F401
        out["ida_domain_ok"] = True
    except BaseException as exc:
        out["ida_domain_error"] = f"{type(exc).__name__}: {exc}"
print(json.dumps(out))
"#;

/// Classify license errors from `idapro` / `ida_domain` import output or stderr.
pub fn classify_ida_license_diagnostic(
    idapro_err: Option<&str>,
    ida_domain_err: Option<&str>,
    stderr: &str,
    idapro_ok: bool,
) -> (IdaLicenseStatus, Option<String>) {
    let combined = format!("{}\n{}\n{}", idapro_err.unwrap_or_default(), ida_domain_err.unwrap_or_default(), stderr);
    let low = combined.to_ascii_lowercase();
    if low.contains("no license") || low.contains("license not found") || low.contains("missing license") || low.contains("no valid license") {
        return (IdaLicenseStatus::Missing, Some("IDA license not found during idalib initialization.".to_string()));
    }
    if low.contains("license")
        && (low.contains("invalid") || low.contains("expired") || low.contains("denied") || low.contains("error") || low.contains("failed"))
    {
        return (IdaLicenseStatus::Invalid, Some("IDA license validation failed during idalib initialization.".to_string()));
    }
    if idapro_ok {
        return (IdaLicenseStatus::Ok, None);
    }
    (IdaLicenseStatus::Unknown, None)
}

/// Probe a single Python interpreter with bounded timeout via `craft_anything_platform::process::Process`.
pub fn probe_python_idalib_candidate(candidate: &PythonCandidate, idadir: Option<&str>, timeout: Duration, cancel: Option<Cancel>) -> IdaPythonProbeAttempt {
    let mut proc =
        Process::new(&candidate.path).args(["-c", IDALIB_PROBE_SNIPPET]).timeout(timeout).stdout_cap(64 * 1024).stderr_cap(64 * 1024).label("ida-idalib-probe");
    if let Some(dir) = idadir
        && !dir.is_empty()
    {
        proc = proc.env("IDADIR", dir);
    }
    if let Some(c) = cancel {
        proc = proc.cancel(c);
    }

    match proc.run() {
        Err(e) => {
            let timed_out = e.code == ErrorCode::TimedOut;
            IdaPythonProbeAttempt {
                python_path: candidate.path.display().to_string(),
                source: candidate.source.clone(),
                python_version: None,
                startup_ok: false,
                startup_error: Some(e.message),
                idapro_import_ok: false,
                idapro_error: None,
                ida_domain_import_ok: false,
                ida_domain_error: None,
                license_status: IdaLicenseStatus::Unknown,
                license_diagnostic: None,
                timed_out,
                ready: false,
            }
        }
        Ok(out) => {
            let stdout = out.stdout_text();
            let stderr = out.stderr_text();
            let parsed = stdout.lines().rev().find_map(|line| serde_json::from_str::<Value>(line.trim()).ok());
            if let Some(val) = parsed {
                let python_version = val.get("python_version").and_then(Value::as_str).map(str::to_string);
                let idapro_ok = val.get("idapro_ok").and_then(Value::as_bool).unwrap_or(false);
                let idapro_err = val.get("idapro_error").and_then(Value::as_str).map(str::to_string);
                let ida_domain_ok = val.get("ida_domain_ok").and_then(Value::as_bool).unwrap_or(false);
                let ida_domain_err = val.get("ida_domain_error").and_then(Value::as_str).map(str::to_string);
                let (license_status, license_diagnostic) =
                    classify_ida_license_diagnostic(idapro_err.as_deref(), ida_domain_err.as_deref(), &stderr, idapro_ok);
                let ready = idapro_ok && ida_domain_ok && matches!(license_status, IdaLicenseStatus::Ok | IdaLicenseStatus::Unknown);
                IdaPythonProbeAttempt {
                    python_path: candidate.path.display().to_string(),
                    source: candidate.source.clone(),
                    python_version,
                    startup_ok: true,
                    startup_error: None,
                    idapro_import_ok: idapro_ok,
                    idapro_error: idapro_err,
                    ida_domain_import_ok: ida_domain_ok,
                    ida_domain_error: ida_domain_err,
                    license_status,
                    license_diagnostic,
                    timed_out: false,
                    ready,
                }
            } else {
                let (license_status, license_diagnostic) = classify_ida_license_diagnostic(None, None, &stderr, false);
                let err_msg = if !stderr.trim().is_empty() {
                    stderr.trim().to_string()
                } else {
                    format!("Python interpreter exited with status {:?} without JSON diagnostic output", out.code)
                };
                IdaPythonProbeAttempt {
                    python_path: candidate.path.display().to_string(),
                    source: candidate.source.clone(),
                    python_version: None,
                    startup_ok: false,
                    startup_error: Some(err_msg),
                    idapro_import_ok: false,
                    idapro_error: None,
                    ida_domain_import_ok: false,
                    ida_domain_error: None,
                    license_status,
                    license_diagnostic,
                    timed_out: false,
                    ready: false,
                }
            }
        }
    }
}

/// Assemble Layer 2 (`IdaLibLayerStatus`) from an ordered list of Python probe attempts.
pub fn summarize_idalib_attempts(attempts: Vec<IdaPythonProbeAttempt>) -> IdaLibLayerStatus {
    if let Some(winner) = attempts.iter().find(|a| a.ready).cloned() {
        let diag = format!(
            "idalib headless SDK ready via {} (Python {}, source={}): idapro and ida_domain imported cleanly.",
            winner.python_path,
            winner.python_version.as_deref().unwrap_or("unknown"),
            winner.source
        );
        return IdaLibLayerStatus {
            ready: true,
            selected_python: Some(winner.python_path),
            python_version: winner.python_version,
            idapro_import_ok: true,
            ida_domain_import_ok: true,
            license_status: winner.license_status,
            license_diagnostic: winner.license_diagnostic,
            attempts,
            diagnostic: diag,
        };
    }

    if attempts.is_empty() {
        return IdaLibLayerStatus {
            ready: false,
            selected_python: None,
            python_version: None,
            idapro_import_ok: false,
            ida_domain_import_ok: false,
            license_status: IdaLicenseStatus::Unknown,
            license_diagnostic: None,
            attempts,
            diagnostic: "No candidate Python interpreter was found to probe idalib (`idapro` / `ida_domain`).".to_string(),
        };
    }

    // Report the most informative attempt (prefer one where idapro imported or license failed).
    let best = attempts
        .iter()
        .find(|a| a.idapro_import_ok || matches!(a.license_status, IdaLicenseStatus::Missing | IdaLicenseStatus::Invalid))
        .or_else(|| attempts.iter().find(|a| a.startup_ok))
        .unwrap_or(&attempts[0])
        .clone();

    let diag = if !best.startup_ok {
        format!(
            "Checked {} Python candidate(s); interpreter startup failed for {}: {}",
            attempts.len(),
            best.python_path,
            best.startup_error.as_deref().unwrap_or("unknown startup error")
        )
    } else if matches!(best.license_status, IdaLicenseStatus::Missing | IdaLicenseStatus::Invalid) {
        format!(
            "Python {} ({}) reached idalib, but license check failed: {}",
            best.python_version.as_deref().unwrap_or("unknown"),
            best.python_path,
            best.license_diagnostic.as_deref().unwrap_or("invalid or missing IDA license")
        )
    } else if !best.idapro_import_ok {
        format!(
            "Checked {} Python candidate(s); `import idapro` failed in {} (Python {}): {}",
            attempts.len(),
            best.python_path,
            best.python_version.as_deref().unwrap_or("unknown"),
            best.idapro_error.as_deref().unwrap_or("module not installed")
        )
    } else {
        format!(
            "Python {} ({}) imported `idapro` successfully, but `import ida_domain` failed: {}",
            best.python_version.as_deref().unwrap_or("unknown"),
            best.python_path,
            best.ida_domain_error.as_deref().unwrap_or("module not installed")
        )
    };

    IdaLibLayerStatus {
        ready: false,
        selected_python: None,
        python_version: best.python_version,
        idapro_import_ok: best.idapro_import_ok,
        ida_domain_import_ok: best.ida_domain_import_ok,
        license_status: best.license_status,
        license_diagnostic: best.license_diagnostic,
        attempts,
        diagnostic: diag,
    }
}

/// Combine the four independent IDA layer reports into the canonical [`IdaFourLayerStatus`].
///
/// Strictly enforces: **bridge absent != whole IDA absent**.
pub fn compose_four_layer_status(
    gui_app: IdaGuiLayerStatus,
    idalib_runtime: IdaLibLayerStatus,
    local_database: IdaDatabaseLayerStatus,
    mcp_bridge: IdaMcpBridgeLayerStatus,
) -> IdaFourLayerStatus {
    let any_backend_available = gui_app.installed || idalib_runtime.ready || mcp_bridge.configured;
    let any_layer_present = any_backend_available || local_database.present;
    let headless_execution_ready = idalib_runtime.ready;

    let effective_mode = if idalib_runtime.ready {
        IdaEffectiveMode::IdalibHeadless
    } else if mcp_bridge.configured {
        IdaEffectiveMode::McpBridge
    } else if gui_app.installed {
        IdaEffectiveMode::GuiInstalledOnly
    } else if local_database.present {
        IdaEffectiveMode::LocalDatabaseOnly
    } else {
        IdaEffectiveMode::Unavailable
    };

    let bridge_absent_note = if !mcp_bridge.configured && (gui_app.installed || idalib_runtime.ready || local_database.present) {
        Some("Optional IDA MCP bridge is absent, but other IDA layers are present; bridge absence does NOT indicate IDA is missing.".to_string())
    } else {
        None
    };

    let mut diagnostics = vec![
        format!("L1(gui_app): {}", gui_app.diagnostic),
        format!("L2(idalib_runtime): {}", idalib_runtime.diagnostic),
        format!("L3(local_database): {}", local_database.diagnostic),
        format!("L4(mcp_bridge): {}", mcp_bridge.diagnostic),
    ];
    if let Some(note) = &bridge_absent_note {
        diagnostics.push(note.clone());
    }

    IdaFourLayerStatus {
        gui_app,
        idalib_runtime,
        local_database,
        mcp_bridge,
        any_layer_present,
        any_backend_available,
        headless_execution_ready,
        effective_mode,
        bridge_absent_note,
        diagnostics,
    }
}

/// Probe all four IDA backend layers independently.
pub fn probe_four_layers(req: &IdaProbeRequest<'_>, cancel: Option<Cancel>) -> IdaFourLayerStatus {
    let gui_app = probe_ida_gui_layer(req);
    let ida_dir_path = gui_app.install_dir.as_deref().map(Path::new);
    let idadir_env = req.process_env.get("IDADIR").map(String::as_str).or(gui_app.install_dir.as_deref());

    let idalib_runtime = if req.run_idalib_probe {
        let candidates = collect_idalib_python_candidates(req, ida_dir_path);
        let mut attempts = Vec::new();
        for cand in &candidates {
            let attempt = probe_python_idalib_candidate(cand, idadir_env, req.probe_timeout, cancel.clone());
            let is_ready = attempt.ready;
            attempts.push(attempt);
            if is_ready {
                break;
            }
        }
        summarize_idalib_attempts(attempts)
    } else {
        IdaLibLayerStatus {
            ready: false,
            selected_python: None,
            python_version: None,
            idapro_import_ok: false,
            ida_domain_import_ok: false,
            license_status: IdaLicenseStatus::Unknown,
            license_diagnostic: None,
            attempts: Vec::new(),
            diagnostic: "idalib Python probe was skipped (static inspection only).".to_string(),
        }
    };

    let local_database = probe_ida_database_layer(req.target_path);
    let mcp_bridge = probe_ida_mcp_bridge_layer(req);
    compose_four_layer_status(gui_app, idalib_runtime, local_database, mcp_bridge)
}

/// Materialize `ida-worker.py` into `<store_dir>/workers/native/ida-worker-<hash>/ida-worker.py`.
pub fn materialize_ida_worker(store_dir: &Path) -> Result<PathBuf, ToolError> {
    let mut hasher = Sha256::new();
    hasher.update(b"ida-worker.py\0");
    hasher.update(IDA_WORKER_PY.as_bytes());
    let digest = hex::encode(hasher.finalize());
    let short = digest.get(..16).unwrap_or(&digest);
    let dir = store_dir.join("workers").join("native").join(format!("ida-worker-{short}"));
    std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
    let dest = dir.join("ida-worker.py");
    let needs_write = match std::fs::read(&dest) {
        Ok(existing) => existing.as_slice() != IDA_WORKER_PY.as_bytes(),
        Err(_) => true,
    };
    if needs_write {
        write_atomic(&dest, IDA_WORKER_PY.as_bytes())?;
    }
    Ok(dest)
}

/// Parameters for a one-shot headless `ida-worker.py` invocation.
pub struct IdaWorkerRequest<'a> {
    pub store_dir: &'a Path,
    pub python_bin: &'a Path,
    pub idadir: Option<&'a str>,
    pub target_path: &'a Path,
    pub method: &'a str,
    pub params: &'a Value,
    pub auto_analysis: bool,
    pub timeout: Duration,
    pub cancel: Option<Cancel>,
}

/// One-shot headless `ida-worker.py` invocation: sends `open` -> `<method>` -> `close` over NDJSON.
pub fn run_ida_worker_oneshot(req: IdaWorkerRequest<'_>) -> Result<Value, ToolError> {
    let worker_script = materialize_ida_worker(req.store_dir)?;
    let method = req.method;
    let open_req = json!({
        "id": 1,
        "method": "open",
        "params": {
            "path": req.target_path.display().to_string(),
            "auto_analysis": req.auto_analysis,
            "save_on_close": false
        }
    });
    let op_req = json!({
        "id": 2,
        "method": method,
        "params": req.params
    });
    let close_req = json!({
        "id": 3,
        "method": "close",
        "params": {"save": false}
    });
    let stdin_payload = format!("{open_req}\n{op_req}\n{close_req}\n");

    let mut proc = Process::new(req.python_bin)
        .arg(&worker_script)
        .stdin_bytes(stdin_payload.into_bytes())
        .timeout(req.timeout)
        .stdout_cap(DEFAULT_IDA_WORKER_STDOUT_CAP)
        .stderr_cap(DEFAULT_IDA_WORKER_STDERR_CAP)
        .label(format!("ida-worker:{method}"));
    if let Some(dir) = req.idadir
        && !dir.is_empty()
    {
        proc = proc.env("IDADIR", dir);
    }
    if let Some(c) = req.cancel {
        proc = proc.cancel(c);
    }
    let out = proc.run()?;
    let stdout = out.stdout_text();
    let stderr = out.stderr_text();

    let mut responses: BTreeMap<u64, Value> = BTreeMap::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(trimmed)
            && let Some(id) = v.get("id").and_then(Value::as_u64)
        {
            responses.insert(id, v);
        }
    }

    if let Some(open_resp) = responses.get(&1)
        && open_resp.get("ok").and_then(Value::as_bool) == Some(false)
    {
        let msg = open_resp.pointer("/error/message").and_then(Value::as_str).unwrap_or("Failed to open IDA database");
        return Err(ToolError::new(ErrorCode::ProgramFailed, format!("idalib open failed: {msg}")).with_details(open_resp.clone()));
    }

    if let Some(op_resp) = responses.get(&2) {
        if op_resp.get("ok").and_then(Value::as_bool) == Some(true) {
            return Ok(op_resp.get("result").cloned().unwrap_or(Value::Null));
        }
        let msg = op_resp.pointer("/error/message").and_then(Value::as_str).unwrap_or("IDA worker operation failed");
        return Err(ToolError::new(ErrorCode::ProgramFailed, format!("idalib {method} failed: {msg}")).with_details(op_resp.clone()));
    }

    let detail = if !stderr.trim().is_empty() {
        stderr.trim().to_string()
    } else if !stdout.trim().is_empty() {
        stdout.trim().to_string()
    } else {
        format!("ida-worker exited with code {:?} without returning a response for '{method}'", out.code)
    };
    Err(ToolError::new(ErrorCode::ProgramFailed, detail))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoOverrides;
    impl ToolPathLookup for NoOverrides {
        fn override_for(&self, _id: &str) -> Option<PathBuf> {
            None
        }
    }

    #[test]
    fn four_layer_matrix_bridge_absent_does_not_mark_ida_unavailable() {
        let gui = IdaGuiLayerStatus {
            installed: true,
            install_dir: Some("/Applications/IDA Pro 9.1.app/Contents/MacOS".into()),
            gui_binary: Some("/Applications/IDA Pro 9.1.app/Contents/MacOS/ida64".into()),
            headless_binary: Some("/Applications/IDA Pro 9.1.app/Contents/MacOS/idat64".into()),
            source: Some("standard_install_dir".into()),
            diagnostic: "found".into(),
        };
        let idalib = summarize_idalib_attempts(vec![IdaPythonProbeAttempt {
            python_path: "/opt/venv/bin/python3".into(),
            source: "store_venv".into(),
            python_version: Some("3.12.4".into()),
            startup_ok: true,
            startup_error: None,
            idapro_import_ok: true,
            idapro_error: None,
            ida_domain_import_ok: true,
            ida_domain_error: None,
            license_status: IdaLicenseStatus::Ok,
            license_diagnostic: None,
            timed_out: false,
            ready: true,
        }]);
        let db = IdaDatabaseLayerStatus {
            present: true,
            database_path: Some("/tmp/sample.i64".into()),
            format: Some(IdaDatabaseFormat::I64),
            size_bytes: Some(4096),
            is_direct_database_target: false,
            diagnostic: "sidecar".into(),
        };
        let bridge_absent =
            IdaMcpBridgeLayerStatus { optional: true, installed: false, configured: false, binary_path: None, endpoint: None, diagnostic: "absent".into() };

        let status = compose_four_layer_status(gui, idalib, db, bridge_absent);
        assert!(status.any_backend_available);
        assert!(status.headless_execution_ready);
        assert_eq!(status.effective_mode, IdaEffectiveMode::IdalibHeadless);
        assert!(status.bridge_absent_note.is_some());
        assert!(!status.mcp_bridge.configured);
        assert!(status.gui_app.installed);
        assert!(status.idalib_runtime.ready);
        assert!(status.local_database.present);
    }

    #[test]
    fn four_layer_matrix_gui_only_and_db_only_remain_distinct() {
        let no_gui = IdaGuiLayerStatus::default();
        let no_idalib = summarize_idalib_attempts(vec![]);
        let db_present = IdaDatabaseLayerStatus {
            present: true,
            database_path: Some("/tmp/a.idb".into()),
            format: Some(IdaDatabaseFormat::Idb),
            size_bytes: Some(128),
            is_direct_database_target: true,
            diagnostic: "present".into(),
        };
        let no_bridge = IdaMcpBridgeLayerStatus { optional: true, ..Default::default() };

        let db_only = compose_four_layer_status(no_gui.clone(), no_idalib.clone(), db_present.clone(), no_bridge.clone());
        assert!(db_only.any_layer_present);
        assert!(!db_only.any_backend_available);
        assert!(!db_only.headless_execution_ready);
        assert_eq!(db_only.effective_mode, IdaEffectiveMode::LocalDatabaseOnly);
        assert!(db_only.bridge_absent_note.is_some());

        let gui_only = compose_four_layer_status(
            IdaGuiLayerStatus { installed: true, diagnostic: "gui".into(), ..Default::default() },
            no_idalib,
            IdaDatabaseLayerStatus::default(),
            no_bridge,
        );
        assert!(gui_only.any_backend_available);
        assert!(!gui_only.headless_execution_ready);
        assert_eq!(gui_only.effective_mode, IdaEffectiveMode::GuiInstalledOnly);
    }

    #[test]
    fn idalib_probe_summary_separates_idapro_vs_ida_domain_and_license() {
        let missing_domain = summarize_idalib_attempts(vec![IdaPythonProbeAttempt {
            python_path: "/usr/bin/python3".into(),
            source: "path:python3".into(),
            python_version: Some("3.11.9".into()),
            startup_ok: true,
            startup_error: None,
            idapro_import_ok: true,
            idapro_error: None,
            ida_domain_import_ok: false,
            ida_domain_error: Some("ModuleNotFoundError: No module named 'ida_domain'".into()),
            license_status: IdaLicenseStatus::Ok,
            license_diagnostic: None,
            timed_out: false,
            ready: false,
        }]);
        assert!(!missing_domain.ready);
        assert!(missing_domain.idapro_import_ok);
        assert!(!missing_domain.ida_domain_import_ok);
        assert!(missing_domain.diagnostic.contains("ida_domain"));

        let (lic_status, lic_diag) = classify_ida_license_diagnostic(Some("RuntimeError: No valid license found"), None, "", false);
        assert_eq!(lic_status, IdaLicenseStatus::Missing);
        assert!(lic_diag.is_some());
    }

    #[test]
    fn probe_database_detects_direct_and_sidecar_files() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("target.so");
        let sidecar = tmp.path().join("target.so.i64");
        std::fs::write(&bin, b"\x7fELF").unwrap();
        std::fs::write(&sidecar, b"IDA64").unwrap();

        let direct = probe_ida_database_layer(Some(&sidecar));
        assert!(direct.present);
        assert!(direct.is_direct_database_target);
        assert_eq!(direct.format, Some(IdaDatabaseFormat::I64));

        let side = probe_ida_database_layer(Some(&bin));
        assert!(side.present);
        assert!(!side.is_direct_database_target);
        assert_eq!(side.format, Some(IdaDatabaseFormat::I64));

        let req = IdaProbeRequest {
            os: "macos",
            store_dir: tmp.path(),
            overrides: &NoOverrides,
            managed_env: &ManagedEnv::default(),
            process_env: &BTreeMap::new(),
            workspace_dir: None,
            target_path: Some(&bin),
            explicit_python: None,
            explicit_mcp_url: None,
            only_configured: true,
            probe_timeout: Duration::from_secs(2),
            run_idalib_probe: false,
        };
        let status = probe_four_layers(&req, None);
        assert_eq!(status.effective_mode, IdaEffectiveMode::LocalDatabaseOnly);
    }
}
