//! Android DEX toolchain: `dex_unpack`, `dex_repair`, `dex_patch`, and `dex_search`.
//!
//! - `dex_unpack`: strictly `frida-dexdump` backend, requiring explicit `device` and `package`/`pid`
//!   (never guessing a device), performing pure-Rust DEX header/checksum/method-boundary census and
//!   handing off `needs_repair: true` to `dex_repair`.
//! - `dex_repair`: embedded Python FART offline CodeItem repair (`dry_run: true` default, strictly
//!   forbids in-place overwrite, recomputes SHA-1 -> Adler-32 checksums).
//! - `dex_patch`: embedded Python Dalvik bytecode inspect/validate/patch (`dry_run: true` default,
//!   strictly forbids in-place overwrite, validates instruction boundaries/branches/payloads/`move-result`).
//! - `dex_search`: embedded `DexSearchBridge.java` + external DexKit runtime (`class`, `method`,
//!   `field`, `callers`, `callees`, `field_uses`, `batch_strings`, `info`).

use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_engines::dex_workers::{
    APK_ARTIFACT_WORKER_PY, DEFAULT_WORKER_STDOUT_CAP, DEFAULT_WORKER_TIMEOUT, DEX_PATCH_WORKER_PY, DEX_REPAIR_WORKER_PY, DEXUTIL_PY, DexFileCensus,
    DexSearchRequest, MissingDependencyInfo, PythonWorkerRequest, WorkerOutcome, census_dex_buffer, missing_dependency_json, run_dex_search_bridge,
    run_python_worker, summarize_incomplete_method_boundary,
};
use craft_anything_evidence::{Authority, Confidence, Coverage, Environment, ErrorCode, EvidenceBuilder, Subject, ToolError, sha256_hex};
use craft_anything_platform::process::Process;
use craft_anything_platform::runtime_env::{ManagedEnv, load_managed_env};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

fn d_true() -> bool {
    true
}

fn d_timeout_secs() -> u64 {
    120
}

pub fn specs() -> Vec<ToolSpec> {
    let _keep_ref = APK_ARTIFACT_WORKER_PY.len();
    vec![
        ToolSpec {
            id: "dex_unpack",
            title: "Unpack runtime DEX files via frida-dexdump",
            summary: "Dump loaded Dalvik DEX files from an attached Android process using `frida-dexdump`. Strictly requires an explicit `device` serial and `package` or `pid` (never guesses a device). Stages dumped DEX artifacts and computes header validity, SHA-256, Adler-32, and `incomplete_method_boundary` (`needs_repair: true` handoff to `dex_repair`).",
            beginner: "Dump runtime DEX files from a running Android app and check whether method bodies need repair.",
            toolset: Toolset::Android,
            effects: Effects::EXECUTES_FOREIGN_CODE.union(Effects::MUTATES_DEVICE).union(Effects::WRITES_FILESYSTEM).union(Effects::LAUNCHES_PROCESS),
            requires: Requires::Nothing,
            input_schema: schema_of::<DexUnpackParams>,
            run: dex_unpack,
        },
        ToolSpec {
            id: "dex_repair",
            title: "Repair stripped/unpacked DEX CodeItems",
            summary: "Offline FART-based DEX CodeItem restoration via embedded Python engine. Defaults to `dry_run: true`, strictly forbids in-place overwrite of the source DEX, relocates CodeItems, updates `class_data` ULEB128 offsets and `map_list`, recomputes SHA-1 -> Adler-32 header checksums, and outputs before/after comparison.",
            beginner: "Preview or repair dumped DEX files with missing or stripped method bodies into a new output file.",
            toolset: Toolset::Android,
            effects: Effects::WRITES_FILESYSTEM.union(Effects::LAUNCHES_PROCESS).union(Effects::EXECUTES_FOREIGN_CODE),
            requires: Requires::Nothing,
            input_schema: schema_of::<DexRepairParams>,
            run: dex_repair,
        },
        ToolSpec {
            id: "dex_patch",
            title: "Inspect, validate & guard-patch Dalvik DEX bytecode",
            summary: "Native Dalvik DEX bytecode inspection, structural validation, and guarded equal-length patching via embedded Python engine. Defaults to `dry_run: true`, strictly forbids in-place overwrite (original sample remains read-only), validates instruction boundaries, branch targets, switch/array payloads, `move-result` adjacency, and recomputes SHA-1 -> Adler-32 checksums.",
            beginner: "Inspect or safely patch Dalvik bytecode instructions in a DEX file into a new copy.",
            toolset: Toolset::Android,
            effects: Effects::WRITES_FILESYSTEM.union(Effects::LAUNCHES_PROCESS).union(Effects::EXECUTES_FOREIGN_CODE),
            requires: Requires::Nothing,
            input_schema: schema_of::<DexPatchParams>,
            run: dex_patch,
        },
        ToolSpec {
            id: "dex_search",
            title: "Search DEX classes, methods, fields & call graphs (DexKit)",
            summary: "Exact Dalvik DEX search using DexKit + embedded `DexSearchBridge.java`. Supports `class`, `method`, `field`, `callers`, `callees`, `field_uses`, `batch_strings`, and `info` queries. Reports clear structured missing-dependency setup guidance if DexKit or JDK is not installed.",
            beginner: "Query classes, methods, call graphs, field usages, and strings across APK/DEX files with DexKit.",
            toolset: Toolset::Android,
            effects: Effects::LAUNCHES_PROCESS.union(Effects::EXECUTES_FOREIGN_CODE),
            requires: Requires::Nothing,
            input_schema: schema_of::<DexSearchParams>,
            run: dex_search,
        },
    ]
}

fn load_session_managed_env(ctx: &Ctx<'_>) -> ManagedEnv {
    let env_file = ctx.session.config_dir().join(".env");
    load_managed_env(&env_file).unwrap_or_default()
}

/// Strictly verify that `output_path` does not alias `input_path` (in-place overwrite prohibition).
pub fn ensure_distinct_output_path(input_path: &Path, output_path: &Path) -> Result<(), ToolError> {
    if input_path == output_path {
        return Err(ToolError::invalid(format!(
            "In-place overwrite is forbidden: output_path '{}' must differ from input path '{}'",
            output_path.display(),
            input_path.display()
        )));
    }
    let canon_in = std::fs::canonicalize(input_path).ok();
    let canon_out = std::fs::canonicalize(output_path).ok();
    if let (Some(a), Some(b)) = (&canon_in, &canon_out)
        && a == b
    {
        return Err(ToolError::invalid(format!(
            "In-place overwrite is forbidden: output_path '{}' resolves to the same file as input '{}'",
            output_path.display(),
            input_path.display()
        )));
    }
    // Also check parent canonical path + filename when output doesn't exist yet.
    if let (Some(a), Some(out_parent), Some(out_name)) = (&canon_in, output_path.parent(), output_path.file_name())
        && let Ok(canon_parent) = std::fs::canonicalize(out_parent)
        && canon_parent.join(out_name) == *a
    {
        return Err(ToolError::invalid(format!(
            "In-place overwrite is forbidden: output_path '{}' targets the source file '{}'",
            output_path.display(),
            input_path.display()
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 1. dex_unpack
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DexUnpackParams {
    /// Explicit ADB/Frida device serial or host (REQUIRED; implicit device guessing is strictly forbidden).
    #[serde(default)]
    pub device: Option<String>,
    /// Target Android package name (required unless `pid` is provided).
    #[serde(default)]
    pub package: Option<String>,
    /// Target Android PID (required unless `package` is provided).
    #[serde(default)]
    pub pid: Option<u32>,
    /// Output directory where dumped DEX files are stored.
    #[serde(default)]
    pub output_dir: Option<String>,
    /// Enable `frida-dexdump -d` deep search mode.
    #[serde(default)]
    pub deep_search: bool,
    /// Optional local directory of already-dumped `.dex` files to census offline (still enforces device/target contract unless explicitly set with `offline_census_only: true`).
    #[serde(default)]
    pub inspect_dir: Option<String>,
    /// Timeout in seconds (default 120).
    #[serde(default = "d_timeout_secs")]
    pub timeout_secs: u64,
}

fn dex_unpack(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DexUnpackParams = parse_params(params)?;
    let device = p
        .device
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ToolError::invalid(
                "dex_unpack strictly requires an explicit `device` serial (e.g. from `adb_devices_find` / `frida_devices_find`); implicit device guessing is forbidden.",
            )
        })?
        .to_string();

    let has_package = p.package.as_deref().map(str::trim).is_some_and(|s| !s.is_empty());
    if !has_package && p.pid.is_none() {
        return Err(ToolError::invalid("dex_unpack requires either `package` or `pid` to identify the target process."));
    }

    // If an explicit already-dumped directory was passed for census, run pure-Rust DEX census directly.
    if let Some(inspect_dir) = &p.inspect_dir {
        let dir = Path::new(inspect_dir);
        if !dir.is_dir() {
            return Err(ToolError::new(ErrorCode::NotFound, format!("inspect_dir '{}' does not exist or is not a directory", dir.display())));
        }
        return finish_dex_unpack_census(&device, p.package.as_deref(), p.pid, dir, "offline_census", None, ctx.session.clean_room());
    }

    let store_dir = ctx.session.settings.engine_store_dir();
    let Some(dexdump_bin) = craft_anything_engines::locate("frida-dexdump", &ctx.session.settings.engines.tools, &store_dir) else {
        let missing = MissingDependencyInfo {
            dependency: "frida-dexdump".into(),
            message: "`frida-dexdump` is not installed (dex_unpack strictly uses the frida-dexdump backend).".into(),
            setup_hint:
                "Install `frida-dexdump` in Craft Anything's managed Python venv via `setup_install_plan` or configure its path in Settings -> Engines.".into(),
        };
        return Ok(ToolOutput::Value(missing_dependency_json(&missing)));
    };

    let out_dir = match p.output_dir.as_deref() {
        Some(d) if !d.trim().is_empty() => PathBuf::from(d.trim()),
        _ => ctx
            .session
            .project
            .as_ref()
            .map(|pr| pr.root.join("artifacts").join("dex-unpack"))
            .unwrap_or_else(|| std::env::temp_dir().join(format!("craft-dex-unpack-{}", std::process::id()))),
    };
    std::fs::create_dir_all(&out_dir).map_err(|e| ToolError::io(out_dir.display(), e))?;

    let mut proc = Process::new(&dexdump_bin)
        .args(["-D", &device, "-o"])
        .arg(&out_dir)
        .timeout(Duration::from_secs(p.timeout_secs.clamp(5, 600)))
        .stdout_cap(DEFAULT_WORKER_STDOUT_CAP)
        .label("dex_unpack:frida-dexdump");

    if p.deep_search {
        proc = proc.arg("-d");
    }
    if let Some(pid) = p.pid {
        proc = proc.args(["-p", &pid.to_string()]);
    } else if let Some(pkg) = p.package.as_deref() {
        proc = proc.args(["-f", pkg.trim()]);
    }

    let run_out = proc.run()?;
    if !run_out.success {
        return Err(ToolError::new(ErrorCode::ProgramFailed, format!("frida-dexdump exited with {:?}: {}", run_out.code, run_out.end_text())));
    }

    finish_dex_unpack_census(&device, p.package.as_deref(), p.pid, &out_dir, "frida-dexdump", Some(run_out.stdout_text()), ctx.session.clean_room())
}

fn finish_dex_unpack_census(
    device: &str,
    package: Option<&str>,
    pid: Option<u32>,
    out_dir: &Path,
    backend: &str,
    stdout_log: Option<String>,
    clean_room: bool,
) -> Result<ToolOutput, ToolError> {
    let mut dex_paths = Vec::new();
    for entry in std::fs::read_dir(out_dir).map_err(|e| ToolError::io(out_dir.display(), e))? {
        let entry = entry.map_err(|e| ToolError::io(out_dir.display(), e))?;
        let path = entry.path();
        if path.is_file() && path.extension().is_some_and(|e| e.eq_ignore_ascii_case("dex")) {
            dex_paths.push(path);
        }
    }
    dex_paths.sort();

    let mut files: Vec<DexFileCensus> = Vec::with_capacity(dex_paths.len());
    for path in &dex_paths {
        let bytes = std::fs::read(path).map_err(|e| ToolError::io(path.display(), e))?;
        let ps = path.display().to_string();
        files.push(census_dex_buffer(&ps, &ps, &bytes));
    }

    let boundary = summarize_incomplete_method_boundary(&files);
    let subject_label = package.map(str::to_string).unwrap_or_else(|| format!("pid:{}", pid.unwrap_or(0)));
    let digest = sha256_hex(format!("{device}:{subject_label}:{}", files.len()).as_bytes());
    let next_tool = if boundary.needs_repair { Some("dex_repair") } else { None };

    let result = json!({
        "backend": backend,
        "device": device,
        "package": package,
        "pid": pid,
        "output_dir": out_dir.display().to_string(),
        "dex_count": files.len(),
        "files": files,
        "incomplete_method_boundary": boundary,
        "needs_repair": boundary.needs_repair,
        "recommended_next_tool": next_tool,
        "stdout": stdout_log,
    });

    let summary =
        format!("Unpacked {} DEX file(s) from {subject_label} on device {device} ({}). needs_repair={}.", files.len(), backend, boundary.needs_repair);

    let subject = Subject { kind: "apk".into(), sha256: Some(digest), name: Some(subject_label) };
    let ev = EvidenceBuilder::new("dex_unpack", subject, Environment::builtin(clean_room))
        .authority(Authority::OutsideService)
        .confidence(Confidence::Observed)
        .result(result)
        .summary(summary)
        .coverage(Coverage::complete(files.len() as u64))
        .build()?;
    Ok(ToolOutput::evidence(ev))
}

// ---------------------------------------------------------------------------
// 2. dex_repair
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DexRepairParams {
    /// Path to the dumped/damaged `.dex` file (always treated as read-only).
    pub dex_path: String,
    /// Optional path to a FART `.bin` CodeItem dump file (if omitted, runs header/checksum/structural repair).
    #[serde(default)]
    pub bin_path: Option<String>,
    /// Output path for the repaired `.dex` file (strictly forbidden to equal `dex_path`).
    #[serde(default)]
    pub output_path: Option<String>,
    /// Preview mode (default `true`): validates and reports before/after repair stats without writing output.
    #[serde(default = "d_true")]
    pub dry_run: bool,
    /// Allow overwriting an already-existing `output_path` (still NEVER allows overwriting `dex_path`).
    #[serde(default)]
    pub overwrite: bool,
    /// Timeout in seconds (default 120).
    #[serde(default = "d_timeout_secs")]
    pub timeout_secs: u64,
}

fn dex_repair(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DexRepairParams = parse_params(params)?;
    let dex_path = Path::new(&p.dex_path);
    if !dex_path.is_file() {
        return Err(ToolError::new(ErrorCode::NotFound, format!("DEX file not found: {}", dex_path.display())));
    }
    if let Some(bin) = &p.bin_path
        && !Path::new(bin).is_file()
    {
        return Err(ToolError::new(ErrorCode::NotFound, format!("FART bin file not found: {bin}")));
    }

    let output_path = match p.output_path.as_deref() {
        Some(out) if !out.trim().is_empty() => PathBuf::from(out.trim()),
        _ => {
            let stem = dex_path.file_stem().and_then(|s| s.to_str()).unwrap_or("classes");
            dex_path.with_file_name(format!("{stem}.repaired.dex"))
        }
    };
    ensure_distinct_output_path(dex_path, &output_path)?;

    if !p.dry_run && output_path.exists() && !p.overwrite {
        return Err(ToolError::invalid(format!("Refusing to overwrite existing file '{}' without `overwrite: true`", output_path.display())));
    }

    let before_bytes = std::fs::read(dex_path).map_err(|e| ToolError::io(dex_path.display(), e))?;
    let before_census = census_dex_buffer(&p.dex_path, &p.dex_path, &before_bytes);

    let store_dir = ctx.session.settings.engine_store_dir();
    let managed_env = load_session_managed_env(ctx);
    let payload = if let Some(ref records) = p.bin_path {
        json!({
            "action": "repair",
            "path": p.dex_path,
            "records": records,
            "out": output_path.display().to_string(),
            "dry_run": p.dry_run,
            "overwrite": p.overwrite,
        })
    } else {
        json!({
            "action": "status",
            "path": p.dex_path,
            "dry_run": true,
        })
    };

    let outcome = run_python_worker(&PythonWorkerRequest {
        store_dir: &store_dir,
        managed_env: &managed_env,
        workspace_dir: ctx.session.project.as_ref().map(|pr| pr.root.as_path()),
        explicit_python: None,
        only_configured_python: ctx.session.settings.engines.only_configured,
        entry_file: "dex-repair-worker.py",
        files: &[("dexutil.py", DEXUTIL_PY), ("dex-repair-worker.py", DEX_REPAIR_WORKER_PY)],
        payload: &payload,
        extra_env: &BTreeMap::new(),
        cwd: None,
        timeout: Duration::from_secs(p.timeout_secs.clamp(5, 600)),
        stdout_cap: DEFAULT_WORKER_STDOUT_CAP,
        cancel: None,
    })?;

    match outcome {
        WorkerOutcome::MissingDependency(info) => Ok(ToolOutput::Value(json!({
            "status": "missing_dependency",
            "dependency": info.dependency,
            "message": info.message,
            "setup_hint": info.setup_hint,
            "dry_run": p.dry_run,
            "before": before_census,
        }))),
        WorkerOutcome::Failed { message, stderr, exit_code } => {
            Err(ToolError::new(ErrorCode::ProgramFailed, format!("dex_repair worker failed (exit {:?}): {message}\n{stderr}", exit_code)))
        }
        WorkerOutcome::Ok { response, duration_ms, .. } => {
            if response.get("ok").and_then(Value::as_bool) == Some(false) {
                let err_msg = response.get("error").and_then(Value::as_str).unwrap_or("dex_repair worker reported an error");
                return Err(ToolError::invalid(err_msg));
            }
            let after_census = if !p.dry_run && output_path.is_file() {
                std::fs::read(&output_path).ok().map(|b| {
                    let s = output_path.display().to_string();
                    census_dex_buffer(&s, &s, &b)
                })
            } else {
                None
            };
            let result = json!({
                "dry_run": p.dry_run,
                "dex_path": p.dex_path,
                "output_path": output_path.display().to_string(),
                "duration_ms": duration_ms,
                "before": before_census,
                "after": after_census,
                "worker": response,
            });
            let summary = if p.dry_run {
                format!("Dry-run DEX repair preview completed for {} (source untouched).", p.dex_path)
            } else {
                format!("Repaired DEX written to {} (source {} untouched).", output_path.display(), p.dex_path)
            };
            let subject = Subject { kind: "dex".into(), sha256: Some(before_census.sha256.clone()), name: Some(p.dex_path.clone()) };
            let ev = EvidenceBuilder::new("dex_repair", subject, Environment::builtin(ctx.session.clean_room()))
                .authority(Authority::OriginalFiles)
                .confidence(Confidence::Observed)
                .result(result)
                .summary(summary)
                .coverage(Coverage::complete(1))
                .build()?;
            Ok(ToolOutput::evidence(ev))
        }
    }
}

// ---------------------------------------------------------------------------
// 3. dex_patch
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DexPatchAction {
    Inspect,
    Validate,
    Patch,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DexPatchSpec {
    /// Target class descriptor or dotted name (e.g. `Lcom/example/Auth;` or `com.example.Auth`).
    #[serde(default)]
    pub class_name: Option<String>,
    /// Target method name.
    #[serde(default)]
    pub method_name: Option<String>,
    /// Target method JVM descriptor (e.g. `()Z`).
    #[serde(default)]
    pub descriptor: Option<String>,
    /// Explicit code-unit offset inside method instructions (optional when using semantic locator or file offset).
    #[serde(default)]
    pub code_unit_offset: Option<u32>,
    /// Raw file offset in bytes (optional alternative to method-relative code_unit_offset).
    #[serde(default)]
    pub file_offset: Option<u64>,
    /// Expected original instruction bytes in hex.
    #[serde(default)]
    pub expected_hex: Option<String>,
    /// Replacement equal-length instruction bytes in hex.
    #[serde(default)]
    pub replacement_hex: Option<String>,
    /// Optional human-readable description or semantic note.
    #[serde(default)]
    pub description: Option<String>,
    /// Extra worker-compatible fields (e.g. `patch_kind`, `return_value`, `instruction_index`).
    #[serde(default)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DexPatchParams {
    pub action: DexPatchAction,
    /// Path to source `.dex` file (strictly read-only).
    pub input_path: String,
    /// Path to write patched `.dex` when `action == "patch"` and `dry_run == false`. Must NEVER equal `input_path`.
    #[serde(default)]
    pub output_path: Option<String>,
    /// Preview mode (default `true`): validates instruction boundaries/branches/payloads without writing output.
    #[serde(default = "d_true")]
    pub dry_run: bool,
    /// Allow overwriting an existing `output_path` (still NEVER allows overwriting `input_path`).
    #[serde(default)]
    pub overwrite: bool,
    /// Optional class/method filter for `inspect`.
    #[serde(default)]
    pub class_name: Option<String>,
    #[serde(default)]
    pub method_name: Option<String>,
    #[serde(default)]
    pub descriptor: Option<String>,
    /// Patch operations for `patch` or `validate`.
    #[serde(default)]
    pub patches: Vec<DexPatchSpec>,
    /// Optional raw worker payload overrides (merged cleanly for advanced patch recipes).
    #[serde(default)]
    pub worker_options: Option<Value>,
    /// Timeout in seconds (default 120).
    #[serde(default = "d_timeout_secs")]
    pub timeout_secs: u64,
}

fn dex_patch(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DexPatchParams = parse_params(params)?;
    let input_path = Path::new(&p.input_path);
    if !input_path.is_file() {
        return Err(ToolError::new(ErrorCode::NotFound, format!("DEX input file not found: {}", input_path.display())));
    }

    let output_path = if p.action == DexPatchAction::Patch {
        let out = match p.output_path.as_deref() {
            Some(s) if !s.trim().is_empty() => PathBuf::from(s.trim()),
            _ => {
                let stem = input_path.file_stem().and_then(|s| s.to_str()).unwrap_or("classes");
                input_path.with_file_name(format!("{stem}.patched.dex"))
            }
        };
        ensure_distinct_output_path(input_path, &out)?;
        if !p.dry_run && out.exists() && !p.overwrite {
            return Err(ToolError::invalid(format!("Refusing to overwrite existing output '{}' without `overwrite: true`", out.display())));
        }
        Some(out)
    } else {
        None
    };

    // Pre-validate equal-length hex patches & overlap before spawning Python.
    let mut normalized_patches = Vec::with_capacity(p.patches.len());
    let mut seen_ranges: Vec<(u64, u64)> = Vec::new();
    for (idx, spec) in p.patches.iter().enumerate() {
        if let (Some(exp), Some(rep)) = (&spec.expected_hex, &spec.replacement_hex) {
            let exp_clean: String = exp.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            let rep_clean: String = rep.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            let exp_bytes = hex::decode(&exp_clean).map_err(|e| ToolError::invalid(format!("Patch #{idx} has invalid expected_hex: {e}")))?;
            let rep_bytes = hex::decode(&rep_clean).map_err(|e| ToolError::invalid(format!("Patch #{idx} has invalid replacement_hex: {e}")))?;
            if exp_bytes.len() != rep_bytes.len() {
                return Err(ToolError::invalid(format!(
                    "Patch #{idx} must be equal-length: expected_hex is {} bytes, replacement_hex is {} bytes",
                    exp_bytes.len(),
                    rep_bytes.len()
                )));
            }
            if !exp_bytes.len().is_multiple_of(2) {
                return Err(ToolError::invalid(format!(
                    "Patch #{idx} violates Dalvik 16-bit code-unit boundary ({} bytes is not a multiple of 2)",
                    exp_bytes.len()
                )));
            }
            if let Some(off) = spec.file_offset {
                let end = off.saturating_add(exp_bytes.len() as u64);
                for &(a, b) in &seen_ranges {
                    if off < b && a < end {
                        return Err(ToolError::invalid(format!("Patch #{idx} range [{off}..{end}) overlaps an earlier patch [{a}..{b})")));
                    }
                }
                seen_ranges.push((off, end));
            }
        }
        let mut obj = serde_json::Map::new();
        if let Some(v) = &spec.class_name {
            obj.insert("class".into(), json!(v));
        }
        if let Some(v) = &spec.method_name {
            obj.insert("method".into(), json!(v));
        }
        if let Some(v) = &spec.descriptor {
            obj.insert("desc".into(), json!(v));
        }
        if let Some(v) = spec.code_unit_offset {
            obj.insert("code_unit_offset".into(), json!(v));
        }
        if let Some(v) = spec.file_offset {
            obj.insert("file_offset".into(), json!(v));
        }
        if let Some(v) = &spec.expected_hex {
            obj.insert("expected_hex".into(), json!(v));
        }
        if let Some(v) = &spec.replacement_hex {
            obj.insert("replacement_hex".into(), json!(v));
        }
        if let Some(v) = &spec.description {
            obj.insert("name".into(), json!(v));
        }
        for (k, v) in &spec.extra {
            obj.insert(k.clone(), v.clone());
        }
        normalized_patches.push(Value::Object(obj));
    }

    let before_bytes = std::fs::read(input_path).map_err(|e| ToolError::io(input_path.display(), e))?;
    let before_census = census_dex_buffer(&p.input_path, &p.input_path, &before_bytes);

    let action_str = match p.action {
        DexPatchAction::Inspect => "inspect",
        DexPatchAction::Validate => "validate",
        DexPatchAction::Patch => "patch",
    };

    let mut payload = json!({
        "action": action_str,
        "path": p.input_path,
        "out": output_path.as_ref().map(|o| o.display().to_string()),
        "dry_run": p.dry_run,
        "class": p.class_name,
        "method": p.method_name,
        "desc": p.descriptor,
        "specs": normalized_patches,
    });
    if let (Some(base), Some(Value::Object(extra))) = (payload.as_object_mut(), p.worker_options) {
        for (k, v) in extra {
            base.entry(k).or_insert(v);
        }
    }

    let store_dir = ctx.session.settings.engine_store_dir();
    let managed_env = load_session_managed_env(ctx);
    let outcome = run_python_worker(&PythonWorkerRequest {
        store_dir: &store_dir,
        managed_env: &managed_env,
        workspace_dir: ctx.session.project.as_ref().map(|pr| pr.root.as_path()),
        explicit_python: None,
        only_configured_python: ctx.session.settings.engines.only_configured,
        entry_file: "dex-patch-worker.py",
        files: &[("dexutil.py", DEXUTIL_PY), ("dex-patch-worker.py", DEX_PATCH_WORKER_PY)],
        payload: &payload,
        extra_env: &BTreeMap::new(),
        cwd: None,
        timeout: Duration::from_secs(p.timeout_secs.clamp(5, 600)),
        stdout_cap: DEFAULT_WORKER_STDOUT_CAP,
        cancel: None,
    })?;

    match outcome {
        WorkerOutcome::MissingDependency(info) => Ok(ToolOutput::Value(json!({
            "status": "missing_dependency",
            "dependency": info.dependency,
            "message": info.message,
            "setup_hint": info.setup_hint,
            "action": action_str,
            "dry_run": p.dry_run,
            "before": before_census,
        }))),
        WorkerOutcome::Failed { message, stderr, exit_code } => {
            Err(ToolError::new(ErrorCode::ProgramFailed, format!("dex_patch worker failed (exit {:?}): {message}\n{stderr}", exit_code)))
        }
        WorkerOutcome::Ok { response, duration_ms, .. } => {
            if response.get("ok").and_then(Value::as_bool) == Some(false) {
                let err_msg = response
                    .get("error")
                    .and_then(|e| e.as_str().or_else(|| e.get("message").and_then(Value::as_str)))
                    .unwrap_or("dex_patch worker rejected patch");
                return Err(ToolError::invalid(err_msg));
            }
            let after_census = if p.action == DexPatchAction::Patch && !p.dry_run {
                output_path.as_ref().and_then(|out| {
                    std::fs::read(out).ok().map(|b| {
                        let s = out.display().to_string();
                        census_dex_buffer(&s, &s, &b)
                    })
                })
            } else {
                None
            };
            let result = json!({
                "action": action_str,
                "dry_run": p.dry_run,
                "input_path": p.input_path,
                "output_path": output_path.as_ref().map(|o| o.display().to_string()),
                "duration_ms": duration_ms,
                "before": before_census,
                "after": after_census,
                "worker": response,
            });
            let summary = format!("dex_patch ({action_str}, dry_run={}) finished for {}.", p.dry_run, p.input_path);
            let subject = Subject { kind: "dex".into(), sha256: Some(before_census.sha256.clone()), name: Some(p.input_path.clone()) };
            let ev = EvidenceBuilder::new("dex_patch", subject, Environment::builtin(ctx.session.clean_room()))
                .authority(Authority::OriginalFiles)
                .confidence(Confidence::Observed)
                .result(result)
                .summary(summary)
                .coverage(Coverage::complete(1))
                .build()?;
            Ok(ToolOutput::evidence(ev))
        }
    }
}

// ---------------------------------------------------------------------------
// 4. dex_search
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DexSearchAction {
    Class,
    Method,
    Field,
    Callers,
    Callees,
    FieldUses,
    BatchStrings,
    Info,
}

impl DexSearchAction {
    const fn as_str(self) -> &'static str {
        match self {
            DexSearchAction::Class => "class",
            DexSearchAction::Method => "method",
            DexSearchAction::Field => "field",
            DexSearchAction::Callers => "callers",
            DexSearchAction::Callees => "callees",
            DexSearchAction::FieldUses => "field_uses",
            DexSearchAction::BatchStrings => "batch_strings",
            DexSearchAction::Info => "info",
        }
    }
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DexSearchParams {
    pub action: DexSearchAction,
    /// Path to an `.apk` or `.dex` file (uses active target when omitted).
    #[serde(default)]
    pub apk_path: Option<String>,
    /// Class/method/field/string query parameters forwarded directly to `DexSearchBridge.java`.
    #[serde(default)]
    pub class_name: Option<String>,
    #[serde(default)]
    pub method_name: Option<String>,
    #[serde(default)]
    pub field_name: Option<String>,
    #[serde(default)]
    pub descriptor: Option<String>,
    #[serde(default)]
    pub strings: Vec<String>,
    #[serde(default)]
    pub packages: Vec<String>,
    #[serde(default)]
    pub limit: Option<u32>,
    /// Extra DexKit query options (`using_strings`, `modifiers`, `return_type`, `param_types`, `groups`, etc.).
    #[serde(default)]
    pub query: Option<Value>,
    #[serde(default = "d_timeout_secs")]
    pub timeout_secs: u64,
}

fn dex_search(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DexSearchParams = parse_params(params)?;
    let apk_path = match p.apk_path.as_deref() {
        Some(s) if !s.trim().is_empty() => s.trim().to_string(),
        _ => ctx
            .session
            .active()
            .ok()
            .map(|t| t.target.path.display().to_string())
            .ok_or_else(|| ToolError::invalid("Provide `apk_path` (APK or DEX file) or open an active target first"))?,
    };
    let target = Path::new(&apk_path);
    if !target.is_file() {
        return Err(ToolError::new(ErrorCode::NotFound, format!("Target APK/DEX not found: {}", target.display())));
    }

    let mut payload = json!({
        "action": p.action.as_str(),
        "target": apk_path,
        "class_name": p.class_name,
        "method_name": p.method_name,
        "field_name": p.field_name,
        "descriptor": p.descriptor,
        "strings": p.strings,
        "packages": p.packages,
        "limit": p.limit.unwrap_or(100).clamp(1, 2000),
    });
    if let (Some(base), Some(Value::Object(extra))) = (payload.as_object_mut(), p.query) {
        for (k, v) in extra {
            base.entry(k).or_insert(v);
        }
    }

    let store_dir = ctx.session.settings.engine_store_dir();
    let managed_env = load_session_managed_env(ctx);
    let outcome = run_dex_search_bridge(&DexSearchRequest {
        store_dir: &store_dir,
        managed_env: &managed_env,
        overrides: &ctx.session.settings.engines.tools,
        payload: &payload,
        cwd: ctx.session.project.as_ref().map(|pr| pr.root.as_path()),
        timeout: Duration::from_secs(p.timeout_secs.clamp(5, 600).min(DEFAULT_WORKER_TIMEOUT.as_secs() * 5)),
        stdout_cap: DEFAULT_WORKER_STDOUT_CAP,
        cancel: None,
    })?;

    match outcome {
        WorkerOutcome::MissingDependency(info) => Ok(ToolOutput::Value(missing_dependency_json(&info))),
        WorkerOutcome::Failed { message, stderr, exit_code } => {
            Err(ToolError::new(ErrorCode::ProgramFailed, format!("dex_search bridge failed (exit {:?}): {message}\n{stderr}", exit_code)))
        }
        WorkerOutcome::Ok { response, duration_ms, .. } => {
            if response.get("success").and_then(Value::as_bool) == Some(false) {
                let err_msg = response.get("error").and_then(Value::as_str).unwrap_or("DexSearchBridge returned failure");
                return Err(ToolError::invalid(err_msg));
            }
            let file_sha = std::fs::read(target).map(|b| sha256_hex(&b)).unwrap_or_default();
            let result = json!({
                "action": p.action.as_str(),
                "apk_path": apk_path,
                "duration_ms": duration_ms,
                "result": response,
            });
            let subject = Subject { kind: "apk".into(), sha256: Some(file_sha), name: Some(apk_path.clone()) };
            let ev = EvidenceBuilder::new("dex_search", subject, Environment::builtin(ctx.session.clean_room()))
                .authority(Authority::OutsideService)
                .confidence(Confidence::Observed)
                .result(result)
                .summary(format!("dex_search ({}) completed on {} in {duration_ms}ms.", p.action.as_str(), apk_path))
                .coverage(Coverage::complete(1))
                .build()?;
            Ok(ToolOutput::evidence(ev))
        }
    }
}
