//! Cross-platform mobile/native runtime analyzer (`runtime_analyze`):
//! React Native Hermes (`hbctool` / `hermes-dec`), Unity IL2CPP (`Il2CppDumper`), and
//! Flutter Dart AOT (`Blutter`).
//!
//! Disciplines:
//! - Deep-mode only (excluded from `clean_room.rs`) with honest Effects declarations.
//! - Reuses Craft's shared capability table (`capabilities.rs`) for exact dependency status.
//! - Hermes: checks 8-byte HBC magic + bytecode version (`hbctool`: 59/62/74/76 vs `hermes-dec`: 61..=96).
//! - Unity IL2CPP: verifies binary + `global-metadata.dat` pairing (magic `0xFAB11BAF`), module, and ABI;
//!   rejects missing or invalid `global-metadata.dat` with structured diagnostics.
//! - Flutter Blutter: validates `arm64-v8a` ELF + Dart AOT markers + `libflutter.so` ABI match + Dart SDK
//!   version and compressed-pointers flag; returns `status: "backend_build_required"` whenever a matching
//!   prebuilt backend binary is absent (never silently downloads or compiles Dart SDK sources).

use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_engines::capabilities::{CapabilityProbeContext, ToolAvailability};
use craft_anything_engines::protocol_workers::{
    BlutterBackendResolution, inspect_hermes_bytes, inspect_unity_metadata_bytes, parse_elf_runtime_characteristics, probe_protocol_tool,
    resolve_blutter_prebuilt_backend,
};
use craft_anything_evidence::{AssuranceLevel, Authority, Confidence, Coverage, Environment, EvidenceBuilder, Limitation, Subject, ToolError, sha256_hex};
use craft_anything_formats::zip;
use craft_anything_platform::process::Process;
use craft_anything_platform::runtime_env::{current_process_env, load_managed_env};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MAX_READ_BYTES: u64 = 128 * 1024 * 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 120;
const MAX_TIMEOUT_SECS: u64 = 300;
const ELF_MACHINE_AARCH64: u16 = 183;

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: "runtime_analyze",
        title: "Analyze Hermes, Unity IL2CPP, and Flutter Blutter runtimes",
        summary: "Inspect cross-platform runtime tooling readiness (`status`), detect embedded runtimes in an APK/directory/binary (`inventory`), or route format-specific analysis (`hermes`, `il2cpp`, `flutter`). Verifies Hermes HBC versions, IL2CPP binary + `global-metadata.dat` pairing and ABI, and Flutter Dart VM version/ABI + prebuilt Blutter backend (returns `backend_build_required` when missing rather than compiling Dart SDK silently).",
        beginner: "Detect and analyze React Native Hermes, Unity IL2CPP, or Flutter Dart AOT runtimes inside an app.",
        toolset: Toolset::Android,
        effects: Effects::MUTATES_SESSION
            | Effects::WRITES_FILESYSTEM
            | Effects::LAUNCHES_PROCESS
            | Effects::EXECUTES_FOREIGN_CODE
            | Effects::CARRIES_TARGET_CONTENT,
        requires: Requires::Nothing,
        input_schema: schema_of::<RuntimeAnalyzeParams>,
        run: runtime_analyze,
    }]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeAnalyzeAction {
    Status,
    Inventory,
    Hermes,
    Il2cpp,
    Flutter,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeAnalyzeParams {
    pub action: RuntimeAnalyzeAction,
    /// Path to target binary, `.hbc` bundle, `libapp.so`, `libil2cpp.so`, `.apk`, or extracted directory.
    #[serde(default)]
    pub path: Option<String>,
    /// Explicit path to Unity `global-metadata.dat` (for `il2cpp`).
    #[serde(default)]
    pub metadata_path: Option<String>,
    /// Explicit path to Flutter `libflutter.so` (for `flutter`).
    #[serde(default)]
    pub engine_path: Option<String>,
    /// Optional independent output directory (never overlaps input).
    #[serde(default)]
    pub output_dir: Option<String>,
    /// Execution timeout in seconds (default 120, max 300).
    #[serde(default = "d_timeout")]
    pub timeout: u64,
}

fn d_timeout() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

fn read_bounded_file(path: &Path) -> Result<Vec<u8>, ToolError> {
    let meta = std::fs::metadata(path).map_err(|e| ToolError::io(path.display(), e))?;
    if !meta.is_file() {
        return Err(ToolError::invalid(format!("'{}' is not a regular file", path.display())));
    }
    if meta.len() > MAX_READ_BYTES {
        return Err(ToolError::invalid(format!("'{}' exceeds {MAX_READ_BYTES} byte limit", path.display())));
    }
    std::fs::read(path).map_err(|e| ToolError::io(path.display(), e))
}

fn runtime_analyze(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: RuntimeAnalyzeParams = parse_params(params)?;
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
        RuntimeAnalyzeAction::Status => {
            let hbctool = probe_protocol_tool("hbctool", &probe_ctx)?;
            let hermes_dec = probe_protocol_tool("hermes-dec", &probe_ctx)?;
            let il2cppdumper = probe_protocol_tool("il2cppdumper", &probe_ctx)?;
            let blutter = probe_protocol_tool("blutter", &probe_ctx)?;
            let body = json!({
                "action": "status",
                "status": "ok",
                "runtimes": {
                    "hermes": { "hbctool": hbctool, "hermes_dec": hermes_dec },
                    "il2cpp": { "il2cppdumper": il2cppdumper },
                    "flutter": { "blutter": blutter },
                }
            });
            build_runtime_evidence(ctx, "status", "runtime_toolchain", body, None)
        }

        RuntimeAnalyzeAction::Inventory => {
            let raw_path = p.path.as_deref().ok_or_else(|| ToolError::invalid("inventory requires `path`"))?;
            let path = PathBuf::from(raw_path);
            let mut detected = Vec::new();
            let mut diagnostics = BTreeMap::new();

            if path.is_dir() {
                if let Some(hbc) = find_first_existing(&[path.join("assets").join("index.android.bundle"), path.join("index.android.bundle")]) {
                    let bytes = read_bounded_file(&hbc)?;
                    let info = inspect_hermes_bytes(&bytes);
                    detected.push("react_native_hermes");
                    diagnostics.insert("hermes", json!({ "path": hbc.display().to_string(), "header": info }));
                }
                if let Some(il2) =
                    find_first_existing(&[path.join("lib").join("arm64-v8a").join("libil2cpp.so"), path.join("libil2cpp.so"), path.join("GameAssembly.dll")])
                {
                    let meta = find_first_existing(&[
                        path.join("assets").join("bin").join("Data").join("Managed").join("Metadata").join("global-metadata.dat"),
                        path.join("global-metadata.dat"),
                    ]);
                    detected.push("unity_il2cpp");
                    diagnostics.insert(
                        "il2cpp",
                        json!({
                            "binary_path": il2.display().to_string(),
                            "metadata_path": meta.map(|m| m.display().to_string()),
                        }),
                    );
                }
                if let Some(app_so) = find_first_existing(&[path.join("lib").join("arm64-v8a").join("libapp.so"), path.join("libapp.so")]) {
                    let bytes = read_bounded_file(&app_so)?;
                    let elf = parse_elf_runtime_characteristics(&bytes);
                    detected.push("flutter_dart_aot");
                    diagnostics.insert("flutter", json!({ "app_path": app_so.display().to_string(), "elf": elf }));
                }
            } else {
                let bytes = read_bounded_file(&path)?;
                if zip::looks_like_zip(&bytes) {
                    let archive = zip::parse(&bytes, 100_000).map_err(|e| ToolError::invalid(format!("Invalid APK/ZIP: {e}")))?;
                    let has_flutter = archive.entries.iter().any(|e| e.name.ends_with("/libapp.so") || e.name == "libapp.so");
                    let has_il2cpp = archive.entries.iter().any(|e| e.name.ends_with("/libil2cpp.so") || e.name.ends_with("global-metadata.dat"));
                    let has_rn = archive.entries.iter().any(|e| e.name.ends_with("index.android.bundle") || e.name.ends_with(".hbc"));
                    if has_flutter {
                        detected.push("flutter_dart_aot");
                    }
                    if has_il2cpp {
                        detected.push("unity_il2cpp");
                    }
                    if has_rn {
                        detected.push("react_native_hermes");
                    }
                    diagnostics.insert("archive_entries", json!(archive.entries.len()));
                } else {
                    let hbc = inspect_hermes_bytes(&bytes);
                    let elf = parse_elf_runtime_characteristics(&bytes);
                    let unity = inspect_unity_metadata_bytes(&bytes);
                    if hbc.is_hermes_bytecode || hbc.is_plain_js_bundle {
                        detected.push("react_native_hermes");
                        diagnostics.insert("hermes", json!(hbc));
                    }
                    if elf.is_dart_aot || elf.is_flutter_engine {
                        detected.push("flutter_dart_aot");
                        diagnostics.insert("flutter", json!(elf));
                    }
                    if elf.is_il2cpp_binary || unity.valid {
                        detected.push("unity_il2cpp");
                        diagnostics.insert("il2cpp", json!({ "elf": elf, "metadata": unity }));
                    }
                }
            }

            let body = json!({
                "action": "inventory",
                "status": "ok",
                "path": path.display().to_string(),
                "detected_runtimes": detected,
                "diagnostics": diagnostics,
            });
            build_runtime_evidence(ctx, "inventory", raw_path, body, None)
        }

        RuntimeAnalyzeAction::Hermes => handle_hermes(ctx, &p, &probe_ctx, timeout),
        RuntimeAnalyzeAction::Il2cpp => handle_il2cpp(ctx, &p, &probe_ctx, timeout),
        RuntimeAnalyzeAction::Flutter => handle_flutter(ctx, &p, &probe_ctx, timeout),
    }
}

fn handle_hermes(ctx: &Ctx<'_>, p: &RuntimeAnalyzeParams, probe_ctx: &CapabilityProbeContext<'_>, timeout: Duration) -> Result<ToolOutput, ToolError> {
    let raw_path = p.path.as_deref().ok_or_else(|| ToolError::invalid("hermes analysis requires `path`"))?;
    let path = PathBuf::from(raw_path);
    let bytes = read_bounded_file(&path)?;
    let sha = sha256_hex(&bytes);
    let info = inspect_hermes_bytes(&bytes);

    if !info.is_hermes_bytecode {
        let status = if info.is_plain_js_bundle { "plain_js_bundle" } else { "unsupported" };
        let body = json!({
            "action": "hermes",
            "status": status,
            "runtime": "react_native",
            "path": raw_path,
            "sha256": sha,
            "hermes_header": info,
            "reason": if info.is_plain_js_bundle {
                "Target is a plaintext JavaScript bundle rather than Hermes bytecode (use `js_app_map` / `js_source_locate`)."
            } else {
                "Target does not carry the 8-byte Hermes bytecode magic header."
            }
        });
        return build_runtime_evidence(ctx, "hermes", raw_path, body, Some(sha));
    }

    let ver = info.bytecode_version.unwrap_or(0);
    let hbctool = probe_protocol_tool("hbctool", probe_ctx)?;
    let hermes_dec = probe_protocol_tool("hermes-dec", probe_ctx)?;

    let chosen = if info.supported_by_hbctool && hbctool.availability == ToolAvailability::Ready {
        Some(("hbctool", hbctool.found_path.clone()))
    } else if info.supported_by_hermes_dec && hermes_dec.availability == ToolAvailability::Ready {
        Some(("hermes-dec", hermes_dec.found_path.clone()))
    } else {
        None
    };

    let Some((backend, Some(exe))) = chosen else {
        let unsupported_version = !info.supported_by_hbctool && !info.supported_by_hermes_dec;
        let status = if unsupported_version { "unsupported" } else { "missing_dependency" };
        let body = json!({
            "action": "hermes",
            "status": status,
            "runtime": "react_native",
            "path": raw_path,
            "sha256": sha,
            "hermes_header": info,
            "dependencies": { "hbctool": hbctool, "hermes_dec": hermes_dec },
            "setup_hint": format!("Hermes HBC v{ver} requires `hbctool` (v59/62/74/76) or `hermes-dec` (v61-96); inspect via `setup_capabilities_show`."),
        });
        return build_runtime_evidence(ctx, "hermes", raw_path, body, Some(sha));
    };

    let out_dir = exclusive_output_dir(ctx, p.output_dir.as_deref(), "hermes", &sha)?;
    let c = ctx.cancel.clone();
    let cancel_fn = std::sync::Arc::new(move || c.is_cancelled());
    let out = if backend == "hbctool" {
        Process::new(&exe).args(["disasm"]).arg(&path).arg(out_dir.join("hasm")).timeout(timeout).cancel(cancel_fn).run()?
    } else {
        Process::new(&exe).arg(&path).arg(out_dir.join("disassembly.hasm")).timeout(timeout).cancel(cancel_fn).run()?
    };

    let body = json!({
        "action": "hermes",
        "status": if out.success { "ok" } else { "error" },
        "runtime": "react_native",
        "backend": backend,
        "path": raw_path,
        "sha256": sha,
        "hermes_header": info,
        "output_dir": out_dir.display().to_string(),
        "exit_code": out.code,
        "stderr": out.stderr_text(),
    });
    build_runtime_evidence(ctx, "hermes", raw_path, body, Some(sha))
}

fn handle_il2cpp(ctx: &Ctx<'_>, p: &RuntimeAnalyzeParams, probe_ctx: &CapabilityProbeContext<'_>, timeout: Duration) -> Result<ToolOutput, ToolError> {
    let raw_path = p.path.as_deref().ok_or_else(|| ToolError::invalid("il2cpp analysis requires `path` (libil2cpp.so / GameAssembly.dll)"))?;
    let bin_path = PathBuf::from(raw_path);
    let bin_bytes = read_bounded_file(&bin_path)?;
    let bin_sha = sha256_hex(&bin_bytes);
    let elf = parse_elf_runtime_characteristics(&bin_bytes);
    let is_pe = bin_bytes.len() >= 2 && &bin_bytes[..2] == b"MZ";

    // Resolve `global-metadata.dat` explicitly or adjacent to binary.
    let meta_path = match &p.metadata_path {
        Some(mp) => PathBuf::from(mp),
        None => bin_path.parent().map(|d| d.join("global-metadata.dat")).unwrap_or_else(|| PathBuf::from("global-metadata.dat")),
    };
    if !meta_path.is_file() {
        let body = json!({
            "action": "il2cpp",
            "status": "missing_metadata",
            "runtime": "unity_il2cpp",
            "binary_path": raw_path,
            "binary_sha256": bin_sha,
            "binary_abi": if elf.is_elf { elf.architecture.clone() } else if is_pe { "pe".into() } else { "unknown".into() },
            "expected_metadata_path": meta_path.display().to_string(),
            "error": format!("Unity IL2CPP global-metadata.dat was not found at '{}'. Supply `metadata_path` explicitly.", meta_path.display()),
        });
        return build_runtime_evidence(ctx, "il2cpp", raw_path, body, Some(bin_sha));
    }

    let meta_bytes = read_bounded_file(&meta_path)?;
    let meta_sha = sha256_hex(&meta_bytes);
    let meta_info = inspect_unity_metadata_bytes(&meta_bytes);
    if !meta_info.valid {
        let body = json!({
            "action": "il2cpp",
            "status": "invalid_metadata",
            "runtime": "unity_il2cpp",
            "binary_path": raw_path,
            "binary_sha256": bin_sha,
            "metadata_path": meta_path.display().to_string(),
            "metadata_sha256": meta_sha,
            "metadata": meta_info,
        });
        return build_runtime_evidence(ctx, "il2cpp", raw_path, body, Some(bin_sha));
    }

    let dumper = probe_protocol_tool("il2cppdumper", probe_ctx)?;
    let Some(exe) = dumper.found_path.as_deref().filter(|_| dumper.availability == ToolAvailability::Ready) else {
        let body = json!({
            "action": "il2cpp",
            "status": "missing_dependency",
            "runtime": "unity_il2cpp",
            "binary_path": raw_path,
            "binary_sha256": bin_sha,
            "binary_abi": if elf.is_elf { elf.architecture.clone() } else if is_pe { "pe".into() } else { "unknown".into() },
            "metadata_path": meta_path.display().to_string(),
            "metadata_sha256": meta_sha,
            "metadata": meta_info,
            "dependency": dumper,
            "setup_hint": "Install Il2CppDumper or inspect metadata natively with `game_unity_code_names_show`.",
        });
        return build_runtime_evidence(ctx, "il2cpp", raw_path, body, Some(bin_sha));
    };

    let out_dir = exclusive_output_dir(ctx, p.output_dir.as_deref(), "il2cpp", &bin_sha)?;
    let out = Process::new(exe)
        .arg(&bin_path)
        .arg(&meta_path)
        .arg(&out_dir)
        .timeout(timeout)
        .cancel({
            let c = ctx.cancel.clone();
            std::sync::Arc::new(move || c.is_cancelled())
        })
        .run()?;
    let body = json!({
        "action": "il2cpp",
        "status": if out.success { "ok" } else { "error" },
        "runtime": "unity_il2cpp",
        "binary_path": raw_path,
        "binary_sha256": bin_sha,
        "metadata_path": meta_path.display().to_string(),
        "metadata_sha256": meta_sha,
        "metadata": meta_info,
        "output_dir": out_dir.display().to_string(),
        "exit_code": out.code,
        "stderr": out.stderr_text(),
    });
    build_runtime_evidence(ctx, "il2cpp", raw_path, body, Some(bin_sha))
}

fn handle_flutter(ctx: &Ctx<'_>, p: &RuntimeAnalyzeParams, probe_ctx: &CapabilityProbeContext<'_>, timeout: Duration) -> Result<ToolOutput, ToolError> {
    let raw_path = p.path.as_deref().ok_or_else(|| ToolError::invalid("flutter analysis requires `path` (libapp.so)"))?;
    let app_path = PathBuf::from(raw_path);
    let app_bytes = read_bounded_file(&app_path)?;
    let app_sha = sha256_hex(&app_bytes);
    let app_elf = parse_elf_runtime_characteristics(&app_bytes);

    if !app_elf.is_elf || app_elf.machine != ELF_MACHINE_AARCH64 {
        let body = json!({
            "action": "flutter",
            "status": "unsupported",
            "runtime": "flutter",
            "path": raw_path,
            "sha256": app_sha,
            "elf": app_elf,
            "unsupported_reason": format!("Blutter supports Android arm64-v8a (EM_AARCH64) libapp.so only; detected '{}'.", app_elf.architecture),
        });
        return build_runtime_evidence(ctx, "flutter", raw_path, body, Some(app_sha));
    }

    let engine_path = p.engine_path.as_ref().map(PathBuf::from).or_else(|| app_path.parent().map(|d| d.join("libflutter.so")).filter(|f| f.is_file()));

    let mut dart_version = app_elf.dart_sdk_version.clone();
    let mut snapshot_hash = app_elf.dart_snapshot_hash.clone();
    let mut engine_is_flutter = false;

    if let Some(ep) = &engine_path {
        let eng_bytes = read_bounded_file(ep)?;
        let eng_elf = parse_elf_runtime_characteristics(&eng_bytes);
        if !eng_elf.is_elf || eng_elf.machine != app_elf.machine {
            let body = json!({
                "action": "flutter",
                "status": "unsupported",
                "runtime": "flutter",
                "path": raw_path,
                "engine_path": ep.display().to_string(),
                "unsupported_reason": format!("ABI mismatch between libapp.so ({}) and libflutter.so ({}).", app_elf.architecture, eng_elf.architecture),
            });
            return build_runtime_evidence(ctx, "flutter", raw_path, body, Some(app_sha));
        }
        engine_is_flutter = eng_elf.is_flutter_engine;
        if dart_version.is_none() {
            dart_version = eng_elf.dart_sdk_version;
        }
        if snapshot_hash.is_none() {
            snapshot_hash = eng_elf.dart_snapshot_hash;
        }
    }

    if !app_elf.is_dart_aot && !app_elf.is_flutter_engine && !engine_is_flutter {
        let body = json!({
            "action": "flutter",
            "status": "unsupported",
            "runtime": "flutter",
            "path": raw_path,
            "sha256": app_sha,
            "unsupported_reason": "Binary does not contain Dart AOT snapshot symbols (_kDartVmSnapshotData / _kDartVmSnapshotInstructions) or Flutter engine markers.",
        });
        return build_runtime_evidence(ctx, "flutter", raw_path, body, Some(app_sha));
    }

    let blutter_report = probe_protocol_tool("blutter", probe_ctx)?;
    let resolution = resolve_blutter_prebuilt_backend(&blutter_report, dart_version.as_deref(), app_elf.has_compressed_pointers);

    match resolution {
        BlutterBackendResolution::MissingDependency { message, setup_hint } => {
            let body = json!({
                "action": "flutter",
                "status": "missing_dependency",
                "runtime": "flutter",
                "path": raw_path,
                "sha256": app_sha,
                "dart_version": dart_version,
                "snapshot_hash": snapshot_hash,
                "compressed_pointers": app_elf.has_compressed_pointers,
                "missing_dependency": { "id": "blutter", "message": message, "setup_hint": setup_hint },
            });
            build_runtime_evidence(ctx, "flutter", raw_path, body, Some(app_sha))
        }
        BlutterBackendResolution::BackendBuildRequired { reason, expected_binary, searched_bin_dir, dart_version: dv } => {
            let body = json!({
                "action": "flutter",
                "status": "backend_build_required",
                "runtime": "flutter",
                "path": raw_path,
                "sha256": app_sha,
                "dart_version": dv,
                "snapshot_hash": snapshot_hash,
                "compressed_pointers": app_elf.has_compressed_pointers,
                "expected_binary": expected_binary,
                "searched_bin_dir": searched_bin_dir,
                "reason": reason,
            });
            build_runtime_evidence(ctx, "flutter", raw_path, body, Some(app_sha))
        }
        BlutterBackendResolution::Ready { executable_path, expected_binary, dart_version: dv, compressed_pointers } => {
            let out_dir = exclusive_output_dir(ctx, p.output_dir.as_deref(), "flutter", &app_sha)?;
            let out = Process::new(&executable_path)
                .args(["-i"])
                .arg(&app_path)
                .args(["-o"])
                .arg(&out_dir)
                .timeout(timeout)
                .cancel({
                    let c = ctx.cancel.clone();
                    std::sync::Arc::new(move || c.is_cancelled())
                })
                .run()?;
            let body = json!({
                "action": "flutter",
                "status": if out.success { "ok" } else { "error" },
                "runtime": "flutter",
                "path": raw_path,
                "sha256": app_sha,
                "dart_version": dv,
                "compressed_pointers": compressed_pointers,
                "backend_binary": expected_binary,
                "output_dir": out_dir.display().to_string(),
                "exit_code": out.code,
                "stderr": out.stderr_text(),
            });
            build_runtime_evidence(ctx, "flutter", raw_path, body, Some(app_sha))
        }
    }
}

fn find_first_existing(candidates: &[PathBuf]) -> Option<PathBuf> {
    candidates.iter().find(|p| p.is_file()).cloned()
}

fn exclusive_output_dir(ctx: &Ctx<'_>, explicit: Option<&str>, kind: &str, sha: &str) -> Result<PathBuf, ToolError> {
    let base = match explicit {
        Some(dir) => PathBuf::from(dir),
        None => {
            let root = if let Some(proj) = &ctx.session.project { proj.root.join("artifacts") } else { ctx.session.config_dir().join("artifacts") };
            root.join("runtime_analyze").join(kind)
        }
    };
    let short = sha.get(..12).unwrap_or(sha);
    let out = base.join(format!("{kind}_{short}"));
    std::fs::create_dir_all(&out).map_err(|e| ToolError::io(out.display(), e))?;
    Ok(out)
}

fn build_runtime_evidence(ctx: &Ctx<'_>, action: &str, subject_name: &str, result: Value, sha: Option<String>) -> Result<ToolOutput, ToolError> {
    let status_str = result.get("status").and_then(Value::as_str).unwrap_or("ok").to_string();
    let mut builder = EvidenceBuilder::new(
        "runtime_analyze",
        Subject { kind: "runtime".into(), sha256: sha, name: Some(subject_name.to_string()) },
        Environment::builtin(ctx.session.clean_room()),
    )
    .summary(format!("runtime_analyze({action}) -> {status_str}"))
    .result(result)
    .authority(Authority::OriginalFiles)
    .confidence(Confidence::Observed)
    .assurance_level(AssuranceLevel::StaticCandidate)
    .coverage(Coverage::complete(1));

    if status_str == "backend_build_required" {
        builder = builder.limitation(Limitation::new(
            "backend_build_required",
            "Matching prebuilt Blutter Dart VM backend is absent; automated analysis does not silently compile Dart SDK sources.",
        ));
    }
    Ok(ToolOutput::evidence(builder.build()?))
}
