//! VMProtect dumping (`vmp_dump`) and native devirtualization/lifting (`native_devirtualize`).
//!
//! Safety & engineering contracts:
//! - Both tools are Deep-mode only (excluded from `clean_room.rs`) and declare honest side-effect flags.
//! - `vmp_dump`: strictly requires `observed_oep: true`, validates AMD64 PE32+ headers and RVA bounds,
//!   reports non-Windows x64 hosts as genuinely unsupported (never fakes cross-platform execution), and
//!   explicitly states that memory dumping + IAT reconstruction does NOT equate to virtualized handler
//!   semantic recovery.
//! - `native_devirtualize`: supports `mergen` (requires in-image `start_address` VA; explicitly states
//!   SMC / ARM / 32-bit are unsupported) and `novmp` (requires `vms` entry RVA array; explicitly states
//!   legacy VMProtect 3.0–3.5 x64 scope only). Large `.ll` / VTIL outputs spill to artifact storage and
//!   return compact summaries.

use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_engines::capabilities::CapabilityProbeContext;
use craft_anything_engines::native_workers::{DEFAULT_ARTIFACT_SPILL_BYTES, is_windows_x64_host, probe_native_tool_status, spill_large_text_artifact};
use craft_anything_evidence::{
    Authority, Confidence, Coverage, CoverageStatus, Environment, ErrorCode, EvidenceBuilder, Limitation, Subject, ToolError, sha256_hex,
};
use craft_anything_platform::process::Process;
use craft_anything_platform::runtime_env::{current_process_env, load_managed_env};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MIN_PE64_BYTES: u64 = 512;
const MAX_PE64_BYTES: u64 = 500 * 1024 * 1024;
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020b;

pub const VMP_DUMP_SCOPE_LIMITATION: &str = "VMPDump restores a PE image from process memory and attempts IAT reconstruction to restore static analyzability; dumping and IAT repair do NOT recover virtualized VMProtect handler semantics or prove full deprotection.";
pub const MERGEN_SCOPE_LIMITATIONS: &[&str] = &[
    "Mergen lifts a single native x86_64 function starting at start_address; it does not claim full-binary deprotection or whole-program semantic equivalence.",
    "Self-modifying code (SMC), ARM/AArch64, and 32-bit x86 binaries are NOT supported by Mergen.",
    "Complex control-flow or unrolled loops may require explicit outline_addresses to bound inlining.",
];
pub const NOVMP_SCOPE_LIMITATIONS: &[&str] = &[
    "NoVmp targets legacy VMProtect 3.0-3.5 x64 routines for VTIL lifting only; it does not claim whole-binary unpacking or full functional equivalence.",
    "PE files with stripped relocations have limited compatibility.",
    "Experimental recompilation appends a .novmp section without guaranteeing runtime stability.",
];

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: "vmp_dump",
            title: "VMProtect memory dump & IAT repair (Windows x64)",
            summary: "Check availability or run Windows x64 VMPDump against a live process after OEP has been confirmed. Strictly requires `observed_oep: true`, validates AMD64 PE32+ headers and RVA bounds, honestly reports non-Windows hosts as unsupported, and explicitly distinguishes PE dumping/IAT repair from virtualized semantic recovery.",
            beginner: "Check or run VMPDump (Windows x64 only) after confirming the unpacked Original Entry Point.",
            toolset: Toolset::Native,
            effects: Effects::MUTATES_SESSION | Effects::WRITES_FILESYSTEM | Effects::LAUNCHES_PROCESS | Effects::EXECUTES_FOREIGN_CODE,
            requires: Requires::Nothing,
            input_schema: schema_of::<VmpDumpParams>,
            run: vmp_dump,
        },
        ToolSpec {
            id: "native_devirtualize",
            title: "Native devirtualization & lifting (Mergen / NoVmp)",
            summary: "Check availability or lift virtualized/obfuscated x86_64 PE functions using `mergen` (requires in-image `start_address` VA; no SMC/ARM/32-bit) or `novmp` (requires `vms` entry RVA array; legacy VMProtect 3.0-3.5 x64 only). Spills large LLVM `.ll` / VTIL artifacts to `.cany/artifacts/` and returns compact summaries.",
            beginner: "Lift a VMProtect or obfuscated x86_64 function to LLVM IR (Mergen) or VTIL (NoVmp).",
            toolset: Toolset::Native,
            effects: Effects::MUTATES_SESSION | Effects::WRITES_FILESYSTEM | Effects::LAUNCHES_PROCESS | Effects::EXECUTES_FOREIGN_CODE,
            requires: Requires::Nothing,
            input_schema: schema_of::<NativeDevirtualizeParams>,
            run: native_devirtualize,
        },
    ]
}

// ---------------------------------------------------------------------------
// Shared PE64 & Address Parsing Helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct Pe64Info {
    pub image_base: u64,
    pub size_of_image: u32,
    pub entry_point_rva: u32,
    pub entry_point_va: u64,
    pub num_sections: u16,
    pub characteristics: u16,
    pub relocations_stripped: bool,
}

/// Strictly parse an unsigned 64-bit integer address from decimal or `0x` hex (rejecting negatives/overflow).
pub fn parse_u64_address(raw: &Value, field: &str) -> Result<u64, ToolError> {
    match raw {
        Value::Number(n) => n.as_u64().ok_or_else(|| ToolError::invalid(format!("Field '{field}' must be a non-negative 64-bit unsigned integer"))),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.starts_with('-') {
                return Err(ToolError::invalid(format!("Field '{field}' must be a non-empty unsigned address, got '{trimmed}'")));
            }
            if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16).map_err(|_| ToolError::invalid(format!("Invalid hex address for '{field}': '{trimmed}'")))
            } else if trimmed.chars().any(|c| matches!(c, 'a'..='f' | 'A'..='F')) {
                u64::from_str_radix(trimmed, 16).map_err(|_| ToolError::invalid(format!("Invalid hex address for '{field}': '{trimmed}'")))
            } else {
                trimmed.parse::<u64>().map_err(|_| ToolError::invalid(format!("Invalid integer address for '{field}': '{trimmed}'")))
            }
        }
        _ => Err(ToolError::invalid(format!("Field '{field}' must be an integer or hex address string"))),
    }
}

/// Validate a regular, non-symlink AMD64 PE32+ file on disk (512 B ..= 500 MiB).
pub fn validate_pe64_file(path: &Path) -> Result<Pe64Info, ToolError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| ToolError::io(path.display(), e))?;
    if meta.file_type().is_symlink() {
        return Err(ToolError::invalid(format!("Refusing symlink PE input '{}'", path.display())));
    }
    if !meta.is_file() {
        return Err(ToolError::invalid(format!("PE input '{}' is not a regular file", path.display())));
    }
    let len = meta.len();
    if !(MIN_PE64_BYTES..=MAX_PE64_BYTES).contains(&len) {
        return Err(ToolError::invalid(format!(
            "PE64 input '{}' size ({len} bytes) is outside valid bounds ({MIN_PE64_BYTES}..={MAX_PE64_BYTES} bytes)",
            path.display()
        )));
    }

    let bytes = std::fs::read(path).map_err(|e| ToolError::io(path.display(), e))?;
    validate_pe64_bytes(&bytes, &path.display().to_string())
}

pub fn validate_pe64_bytes(bytes: &[u8], label: &str) -> Result<Pe64Info, ToolError> {
    if bytes.len() < 0x100 || &bytes[0..2] != b"MZ" {
        return Err(ToolError::invalid(format!("'{label}' is not a valid PE file (missing MZ header)")));
    }
    let e_lfanew = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    if e_lfanew < 64 || e_lfanew.checked_add(24).is_none_or(|end| end > bytes.len()) {
        return Err(ToolError::invalid(format!("'{label}' has invalid e_lfanew offset 0x{e_lfanew:x}")));
    }
    if &bytes[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Err(ToolError::invalid(format!("'{label}' is missing PE\\0\\0 signature")));
    }
    let coff = e_lfanew + 4;
    let machine = u16::from_le_bytes([bytes[coff], bytes[coff + 1]]);
    if machine != IMAGE_FILE_MACHINE_AMD64 {
        return Err(ToolError::invalid(format!(
            "'{label}' is not an AMD64 (x86_64) PE binary (machine=0x{machine:04x}; 32-bit x86 and ARM binaries are unsupported here)"
        )));
    }
    let num_sections = u16::from_le_bytes([bytes[coff + 2], bytes[coff + 3]]);
    let opt_size = u16::from_le_bytes([bytes[coff + 16], bytes[coff + 17]]) as usize;
    let characteristics = u16::from_le_bytes([bytes[coff + 18], bytes[coff + 19]]);
    let opt = coff + 20;
    if opt_size < 112 || opt.checked_add(opt_size).is_none_or(|end| end > bytes.len()) {
        return Err(ToolError::invalid(format!("'{label}' optional header is truncated or too small ({opt_size} bytes)")));
    }
    let magic = u16::from_le_bytes([bytes[opt], bytes[opt + 1]]);
    if magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC {
        return Err(ToolError::invalid(format!("'{label}' is not PE32+ (optional header magic=0x{magic:04x}, expected 0x020b)")));
    }
    let entry_point_rva = u32::from_le_bytes([bytes[opt + 16], bytes[opt + 17], bytes[opt + 18], bytes[opt + 19]]);
    let image_base = u64::from_le_bytes([
        bytes[opt + 24],
        bytes[opt + 25],
        bytes[opt + 26],
        bytes[opt + 27],
        bytes[opt + 28],
        bytes[opt + 29],
        bytes[opt + 30],
        bytes[opt + 31],
    ]);
    let size_of_image = u32::from_le_bytes([bytes[opt + 56], bytes[opt + 57], bytes[opt + 58], bytes[opt + 59]]);
    if size_of_image == 0 {
        return Err(ToolError::invalid(format!("'{label}' declares invalid SizeOfImage=0")));
    }
    let entry_point_va =
        image_base.checked_add(u64::from(entry_point_rva)).ok_or_else(|| ToolError::invalid(format!("'{label}' EntryPoint VA overflows u64")))?;
    let relocations_stripped = (characteristics & 0x0001) != 0;

    Ok(Pe64Info { image_base, size_of_image, entry_point_rva, entry_point_va, num_sections, characteristics, relocations_stripped })
}

fn artifact_root_for(ctx: &Ctx<'_>, subdir: &str) -> PathBuf {
    if let Some(proj) = &ctx.session.project { proj.root.join("artifacts").join(subdir) } else { ctx.session.config_dir().join("artifacts").join(subdir) }
}

fn make_probe_ctx<'a>(
    ctx: &'a Ctx<'_>,
    os: &'a str,
    arch: &'a str,
    store_dir: &'a Path,
    managed_env: &'a craft_anything_platform::runtime_env::ManagedEnv,
    process_env: &'a BTreeMap<String, String>,
) -> CapabilityProbeContext<'a> {
    CapabilityProbeContext {
        os,
        arch,
        store_dir,
        overrides: &ctx.session.settings.engines.tools,
        managed_env,
        process_env,
        workspace_dir: ctx.session.project.as_ref().map(|p| p.root.as_path()),
        only_configured: ctx.session.settings.engines.only_configured,
        runtime_observations: BTreeMap::new(),
    }
}

// ---------------------------------------------------------------------------
// 1. vmp_dump
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VmpDumpAction {
    Status,
    Dump,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VmpDumpParams {
    pub action: VmpDumpAction,
    /// Target Windows process ID (required for `dump`; positive u32, live attach only).
    #[serde(default)]
    pub pid: Option<Value>,
    /// Target module path on disk (required for `dump`; must be valid AMD64 PE32+).
    #[serde(default)]
    pub module_path: Option<String>,
    /// Optional loaded module name inside the process (requires `process_image_path` when supplied).
    #[serde(default)]
    pub module: Option<String>,
    /// Host process executable path (required when `module` is explicitly supplied).
    #[serde(default)]
    pub process_image_path: Option<String>,
    /// Optional OEP RVA override (must be an RVA `< SizeOfImage`, not a VA).
    #[serde(default)]
    pub entry_point: Option<Value>,
    /// Disable relocation table patching during dump.
    #[serde(default)]
    pub disable_reloc: bool,
    /// Mandatory confirmation that unpacking is complete and OEP has been empirically observed (`true`).
    #[serde(default)]
    pub observed_oep: Option<bool>,
    /// Optional destination path to publish a copy of the dumped PE artifact.
    #[serde(default)]
    pub output_path: Option<String>,
    /// Timeout in seconds (5..=300, default 60).
    #[serde(default = "d_vmp_dump_timeout")]
    pub timeout: u64,
}

fn d_vmp_dump_timeout() -> u64 {
    60
}

fn vmp_dump(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: VmpDumpParams = parse_params(params)?;
    let host_os = std::env::consts::OS;
    let host_arch = std::env::consts::ARCH;
    let store_dir = ctx.session.settings.engine_store_dir();
    let managed_env = load_managed_env(&ctx.session.config_dir().join(".env")).unwrap_or_default();
    let process_env = current_process_env();
    let probe_ctx = make_probe_ctx(ctx, host_os, host_arch, &store_dir, &managed_env, &process_env);
    let status = probe_native_tool_status("vmpdump", &probe_ctx)?;

    match p.action {
        VmpDumpAction::Status => {
            let body = json!({
                "action": "status",
                "available": status.available,
                "platform": format!("{host_os}/{host_arch}"),
                "supported": status.platform_supported,
                "binary_path": status.binary_path,
                "unsupported_reason": status.reason,
                "setup_hint": "Check `setup_capabilities_show` and `setup_install_plan` (Windows x86_64 host required).",
                "scope_limitation": VMP_DUMP_SCOPE_LIMITATION,
            });
            let ev = EvidenceBuilder::new(
                "vmp_dump",
                Subject { kind: "native".into(), sha256: None, name: Some(("vmpdump").into()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary(format!("VMPDump status on {host_os}/{host_arch}: supported={}, available={}", status.platform_supported, status.available))
            .result(body)
            .authority(Authority::OutsideService)
            .confidence(Confidence::Observed)
            .coverage(Coverage::complete(1))
            .limitation(Limitation::new("scope", VMP_DUMP_SCOPE_LIMITATION))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }
        VmpDumpAction::Dump => {
            // 1. Hard gate: observed_oep MUST be explicitly true.
            if p.observed_oep != Some(true) {
                return Err(ToolError::invalid(
                    "VMPDump requires confirmed empirical evidence that unpacking has reached the Original Entry Point (OEP). Pass `observed_oep: true` only after verifying OEP.",
                )
                .with_remediation("Inspect runtime execution first to confirm OEP, then retry with `observed_oep: true`.")
                .with_details(json!({
                    "reason": "observed_oep_required",
                    "scope_limitation": VMP_DUMP_SCOPE_LIMITATION,
                })));
            }

            // 2. Host platform gate: strictly Windows x64 only (never fabricate cross-platform execution).
            if !is_windows_x64_host(host_os, host_arch) {
                return Err(ToolError::new(
                    ErrorCode::FeatureMissing,
                    format!("VMPDump is strictly Windows x86_64 only (depends on Win32 debug APIs); current host is {host_os}/{host_arch}."),
                )
                .with_remediation(
                    "Run VMPDump on a Windows x86_64 analysis host/VM, or transfer the dumped PE artifact into this workspace for offline analysis.",
                )
                .with_details(json!({
                    "reason": "platform_unsupported",
                    "host_os": host_os,
                    "host_arch": host_arch,
                    "required_platform": "windows/x86_64",
                    "scope_limitation": VMP_DUMP_SCOPE_LIMITATION,
                })));
            }

            // 3. Validate required parameters.
            let pid_raw = p.pid.as_ref().ok_or_else(|| ToolError::invalid("`vmp_dump` action `dump` requires `pid` (positive u32)."))?;
            let pid_u64 = parse_u64_address(pid_raw, "pid")?;
            let pid = u32::try_from(pid_u64)
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| ToolError::invalid(format!("`pid` must be in 1..={} (got {pid_u64})", u32::MAX)))?;

            let module_path_str = p
                .module_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolError::invalid("`vmp_dump` action `dump` requires non-empty `module_path`."))?;
            let module_path = Path::new(module_path_str);
            let pe = validate_pe64_file(module_path)?;

            let module_name = p.module.as_deref().map(str::trim).filter(|s| !s.is_empty());
            if module_name.is_some() && p.process_image_path.as_deref().map(str::trim).filter(|s| !s.is_empty()).is_none() {
                return Err(ToolError::invalid("When `module` is specified, `process_image_path` is also required."));
            }

            let entry_rva = if let Some(ep_raw) = &p.entry_point {
                let ep = parse_u64_address(ep_raw, "entry_point")?;
                if ep >= u64::from(pe.size_of_image) || ep >= pe.image_base {
                    return Err(ToolError::invalid(format!(
                        "`entry_point` must be an RVA below SizeOfImage (0x{:x}) and ImageBase (0x{:x}); got 0x{ep:x}. If you passed a VA, subtract ImageBase first.",
                        pe.size_of_image, pe.image_base
                    )));
                }
                Some(ep as u32)
            } else {
                None
            };

            let Some(bin_str) = status.binary_path else {
                return Err(ToolError::new(ErrorCode::EngineMissing, "VMPDump executable was not found on this Windows x64 host.")
                    .with_remediation("Install VMPDump and configure VMPDUMP_PATH or Settings -> Engines."));
            };

            let timeout = Duration::from_secs(p.timeout.clamp(5, 300));
            let mut args = vec![pid.to_string()];
            if let Some(m) = module_name {
                args.push(format!("-m={m}"));
            }
            if let Some(ep) = entry_rva {
                args.push(format!("-ep=0x{ep:x}"));
            }
            if p.disable_reloc {
                args.push("-r".to_string());
            }

            let out = Process::new(&bin_str)
                .args(&args)
                .timeout(timeout)
                .stdout_cap(1024 * 1024)
                .stderr_cap(1024 * 1024)
                .cancel({
                    let c = ctx.cancel.clone();
                    std::sync::Arc::new(move || c.is_cancelled())
                })
                .label("vmpdump")
                .run()?;

            if !out.success {
                return Err(ToolError::new(ErrorCode::ProgramFailed, format!("VMPDump failed (exit {:?}): {}", out.code, out.end_text().trim())));
            }

            let host_image = Path::new(p.process_image_path.as_deref().unwrap_or(module_path_str));
            let host_dir = host_image.parent().unwrap_or_else(|| Path::new("."));
            let stem = module_path.file_stem().and_then(|s| s.to_str()).unwrap_or("module");
            let ext = module_path.extension().and_then(|s| s.to_str()).map(|e| format!(".{e}")).unwrap_or_default();
            let expected_dump = host_dir.join(format!("{stem}.VMPDump{ext}"));
            let dumped_pe = validate_pe64_file(&expected_dump)?;
            let dumped_bytes = std::fs::read(&expected_dump).map_err(|e| ToolError::io(expected_dump.display(), e))?;
            let dumped_sha = sha256_hex(&dumped_bytes);

            let mut published_artifact = Value::Null;
            if let Some(out_p) = p.output_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let dest = Path::new(out_p);
                if dest.exists() {
                    return Err(ToolError::invalid(format!("Refusing to overwrite existing output_path '{}'", dest.display())));
                }
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| ToolError::io(parent.display(), e))?;
                }
                craft_anything_platform::fs::write_atomic(dest, &dumped_bytes)?;
                published_artifact = json!({
                    "path": dest.display().to_string(),
                    "bytes": dumped_bytes.len(),
                    "sha256": dumped_sha,
                });
            }

            let body = json!({
                "action": "dump",
                "success": true,
                "pid": pid.to_string(),
                "module": module_name,
                "module_path": module_path.display().to_string(),
                "process_image_path": host_image.display().to_string(),
                "dumped_artifact": {
                    "path": expected_dump.display().to_string(),
                    "bytes": dumped_bytes.len(),
                    "sha256": dumped_sha,
                },
                "published_artifact": published_artifact,
                "entry_point_rva": format!("0x{:x}", dumped_pe.entry_point_rva),
                "relocations_disabled": dumped_pe.relocations_stripped,
                "duration_ms": out.duration.as_millis() as u64,
                "exit_code": out.code,
                "scope_limitation": VMP_DUMP_SCOPE_LIMITATION,
            });
            let ev = EvidenceBuilder::new(
                "vmp_dump",
                Subject { kind: "native".into(), sha256: Some(dumped_sha), name: Some(expected_dump.display().to_string()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary(format!(
                "VMPDump captured {} ({} bytes); dumping/IAT repair does not recover virtualized handler semantics.",
                expected_dump.display(),
                dumped_bytes.len()
            ))
            .result(body)
            .authority(Authority::OutsideService)
            .confidence(Confidence::Derived)
            .coverage(Coverage { status: CoverageStatus::Partial, examined: None, total: None, next_offset: None })
            .limitation(Limitation::new("scope", VMP_DUMP_SCOPE_LIMITATION))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }
    }
}

// ---------------------------------------------------------------------------
// 2. native_devirtualize
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DevirtAction {
    Status,
    Lift,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DevirtBackend {
    Mergen,
    Novmp,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativeDevirtualizeParams {
    pub action: DevirtAction,
    /// Devirtualizer backend (`mergen` or `novmp`, required for `lift`).
    #[serde(default)]
    pub backend: Option<DevirtBackend>,
    /// Target AMD64 PE32+ file path (required for `lift`).
    #[serde(default)]
    pub path: Option<String>,
    /// Optional directory where lifted artifacts should be copied.
    #[serde(default)]
    pub output_dir: Option<String>,
    /// Timeout in seconds (10..=600, default 120).
    #[serde(default = "d_devirt_timeout")]
    pub timeout: u64,
    /// Mergen: target function start Virtual Address (`ImageBase <= VA < ImageBase + SizeOfImage`).
    #[serde(default)]
    pub start_address: Option<Value>,
    /// Mergen: optional function outline Virtual Addresses (`VA >= ImageBase`).
    #[serde(default)]
    pub outline_addresses: Vec<Value>,
    /// Mergen: enable verbose debug output.
    #[serde(default)]
    pub enable_debug: bool,
    /// NoVmp: VMProtect 3.0-3.5 entry RVA array (required for `novmp` lift; each RVA `< SizeOfImage`).
    #[serde(default)]
    pub vms: Vec<Value>,
    /// NoVmp: optional PE section name prefixes (<= 8 chars each, no leading `-` or whitespace).
    #[serde(default)]
    pub sections: Vec<String>,
    /// NoVmp: optional image base override.
    #[serde(default)]
    pub image_base: Option<Value>,
    /// NoVmp: skip VTIL optimization pass.
    #[serde(default)]
    pub no_opt: bool,
    /// NoVmp: strip constant obfuscation pass.
    #[serde(default)]
    pub strip_constant_obfuscation: bool,
    /// NoVmp: experimental PE recompilation (`.novmp` section).
    #[serde(default)]
    pub experimental_recompile: bool,
}

fn d_devirt_timeout() -> u64 {
    120
}

fn native_devirtualize(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: NativeDevirtualizeParams = parse_params(params)?;
    let host_os = std::env::consts::OS;
    let host_arch = std::env::consts::ARCH;
    let store_dir = ctx.session.settings.engine_store_dir();
    let managed_env = load_managed_env(&ctx.session.config_dir().join(".env")).unwrap_or_default();
    let process_env = current_process_env();
    let probe_ctx = make_probe_ctx(ctx, host_os, host_arch, &store_dir, &managed_env, &process_env);
    let mergen_status = probe_native_tool_status("mergen", &probe_ctx)?;
    let novmp_status = probe_native_tool_status("novmp", &probe_ctx)?;

    match p.action {
        DevirtAction::Status => {
            let body = json!({
                "action": "status",
                "platform": format!("{host_os}/{host_arch}"),
                "mergen": {
                    "available": mergen_status.available,
                    "supported": mergen_status.platform_supported,
                    "binary_path": mergen_status.binary_path,
                    "unsupported_reason": mergen_status.reason,
                    "scope_limitations": MERGEN_SCOPE_LIMITATIONS,
                },
                "novmp": {
                    "available": novmp_status.available,
                    "supported": novmp_status.platform_supported,
                    "binary_path": novmp_status.binary_path,
                    "unsupported_reason": novmp_status.reason,
                    "scope_limitations": NOVMP_SCOPE_LIMITATIONS,
                },
            });
            let ev = EvidenceBuilder::new(
                "native_devirtualize",
                Subject { kind: "native".into(), sha256: None, name: Some(("native_devirtualize").into()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary(format!(
                "Devirtualizer status on {host_os}/{host_arch}: mergen(available={}), novmp(available={})",
                mergen_status.available, novmp_status.available
            ))
            .result(body)
            .authority(Authority::OutsideService)
            .confidence(Confidence::Observed)
            .coverage(Coverage::complete(1))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }
        DevirtAction::Lift => {
            let backend = p.backend.ok_or_else(|| ToolError::invalid("`native_devirtualize` action `lift` requires `backend` (`mergen` or `novmp`)."))?;
            let path_str = p
                .path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolError::invalid("`native_devirtualize` action `lift` requires non-empty `path`."))?;

            // Validate backend-specific required arguments BEFORE spawning any subprocess.
            match backend {
                DevirtBackend::Mergen => {
                    let start_raw = p.start_address.as_ref().ok_or_else(|| {
                        ToolError::invalid("Mergen backend requires `start_address` (in-image Virtual Address; Mergen lifts a single x86_64 function and does not support SMC, ARM, or 32-bit binaries).")
                    })?;
                    let start_va = parse_u64_address(start_raw, "start_address")?;
                    let pe = validate_pe64_file(Path::new(path_str))?;
                    let img_end = pe.image_base.saturating_add(u64::from(pe.size_of_image));
                    if start_va < pe.image_base || start_va >= img_end {
                        return Err(ToolError::invalid(format!(
                            "Mergen `start_address` (0x{start_va:x}) must be a Virtual Address in [0x{:x}, 0x{img_end:x}). If you passed an RVA, add ImageBase (0x{:x}).",
                            pe.image_base, pe.image_base
                        )));
                    }
                    for (i, ov) in p.outline_addresses.iter().enumerate() {
                        let va = parse_u64_address(ov, &format!("outline_addresses[{i}]"))?;
                        if va < pe.image_base {
                            return Err(ToolError::invalid(format!(
                                "Mergen outline_addresses[{i}] (0x{va:x}) must be a Virtual Address >= ImageBase (0x{:x}).",
                                pe.image_base
                            )));
                        }
                    }

                    if !mergen_status.available {
                        let code = if !is_windows_x64_host(host_os, host_arch) && mergen_status.binary_path.is_none() {
                            ErrorCode::FeatureMissing
                        } else {
                            ErrorCode::EngineMissing
                        };
                        return Err(ToolError::new(
                            code,
                            format!(
                                "Mergen is not available on {host_os}/{host_arch}: {}",
                                mergen_status.reason.as_deref().unwrap_or("binary not installed")
                            ),
                        )
                        .with_remediation("Official Mergen prebuilt binaries target Windows x64; install on Windows x64 or configure a custom host-native build via MERGEN_PATH.")
                        .with_details(json!({
                            "backend": "mergen",
                            "host_os": host_os,
                            "host_arch": host_arch,
                            "scope_limitations": MERGEN_SCOPE_LIMITATIONS,
                        })));
                    }

                    let bin = mergen_status.binary_path.ok_or_else(|| ToolError::new(ErrorCode::EngineMissing, "Mergen binary path unavailable"))?;
                    let stage_dir = artifact_root_for(ctx, "devirtualize").join(format!("mergen-0x{start_va:x}"));
                    std::fs::create_dir_all(&stage_dir).map_err(|e| ToolError::io(stage_dir.display(), e))?;

                    let mut args = vec![path_str.to_string(), format!("0x{start_va:x}")];
                    for ov in &p.outline_addresses {
                        let va = parse_u64_address(ov, "outline_addresses")?;
                        args.push("--outline".to_string());
                        args.push(format!("0x{va:x}"));
                    }
                    if p.enable_debug {
                        args.push("--debug".to_string());
                    }

                    let out = Process::new(&bin)
                        .args(&args)
                        .cwd(&stage_dir)
                        .timeout(Duration::from_secs(p.timeout.clamp(10, 600)))
                        .stdout_cap(1024 * 1024)
                        .stderr_cap(1024 * 1024)
                        .cancel({
                            let c = ctx.cancel.clone();
                            std::sync::Arc::new(move || c.is_cancelled())
                        })
                        .label("mergen")
                        .run()?;
                    if !out.success {
                        return Err(ToolError::new(ErrorCode::ProgramFailed, format!("Mergen exited with {:?}: {}", out.code, out.end_text().trim())));
                    }

                    let opt_ll = stage_dir.join("output.ll");
                    let ll_text = std::fs::read_to_string(&opt_ll)
                        .map_err(|e| ToolError::new(ErrorCode::ProgramFailed, format!("Mergen completed without producing valid output.ll: {e}")))?;
                    let head_check = ll_text.get(..ll_text.len().min(8192)).unwrap_or(&ll_text);
                    if !(head_check.contains("ModuleID") || head_check.contains("source_filename") || head_check.contains("define ")) {
                        return Err(ToolError::new(ErrorCode::ProgramFailed, "Mergen output.ll failed LLVM IR header marker check."));
                    }
                    let spill_dir = p.output_dir.as_deref().map(PathBuf::from).unwrap_or_else(|| stage_dir.clone());
                    let summary = spill_large_text_artifact(&spill_dir, &format!("mergen_0x{start_va:x}.ll"), &ll_text, DEFAULT_ARTIFACT_SPILL_BYTES)?;
                    let body = json!({
                        "action": "lift",
                        "success": true,
                        "backend": "mergen",
                        "input_path": path_str,
                        "start_address": format!("0x{start_va:x}"),
                        "image_base": format!("0x{:x}", pe.image_base),
                        "size_of_image": format!("0x{:x}", pe.size_of_image),
                        "staging_dir": stage_dir.display().to_string(),
                        "llvm_ir_summary": summary,
                        "scope_limitations": MERGEN_SCOPE_LIMITATIONS,
                        "duration_ms": out.duration.as_millis() as u64,
                        "exit_code": out.code,
                    });
                    let ev = EvidenceBuilder::new(
                        "native_devirtualize",
                        Subject { kind: "native".into(), sha256: Some(sha256_hex(ll_text.as_bytes())), name: Some(Path::new(path_str).display().to_string()) },
                        Environment::builtin(ctx.session.clean_room()),
                    )
                    .summary(format!("Mergen lifted 0x{start_va:x} ({} bytes LLVM IR, spilled={})", summary.total_bytes, summary.spilled))
                    .result(body)
                    .authority(Authority::OutsideService)
                    .confidence(Confidence::Derived)
                    .coverage(Coverage { status: CoverageStatus::Partial, examined: None, total: None, next_offset: None })
                    .limitation(Limitation::new("scope", MERGEN_SCOPE_LIMITATIONS[0]))
                    .build()?;
                    Ok(ToolOutput::evidence(ev))
                }
                DevirtBackend::Novmp => {
                    if p.vms.is_empty() {
                        return Err(ToolError::invalid("NoVmp backend requires non-empty `vms` array of VMProtect 3.0-3.5 entry RVAs (e.g. `[\"0x14000\"]`)."));
                    }
                    for sec in &p.sections {
                        let s = sec.trim();
                        if s.is_empty() || s.starts_with('-') || s.chars().count() > 8 || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
                            return Err(ToolError::invalid(format!(
                                "Invalid NoVmp section prefix '{sec}': must be 1..=8 non-control/non-whitespace chars without leading '-'."
                            )));
                        }
                    }
                    let pe = validate_pe64_file(Path::new(path_str))?;
                    let mut parsed_rvas = Vec::with_capacity(p.vms.len());
                    for (i, raw_rva) in p.vms.iter().enumerate() {
                        let rva = parse_u64_address(raw_rva, &format!("vms[{i}]"))?;
                        if rva >= u64::from(pe.size_of_image) || rva >= pe.image_base {
                            return Err(ToolError::invalid(format!(
                                "NoVmp vms[{i}] (0x{rva:x}) must be an RVA below SizeOfImage (0x{:x}) and ImageBase (0x{:x}); if you passed a VA, subtract ImageBase first.",
                                pe.size_of_image, pe.image_base
                            )));
                        }
                        parsed_rvas.push(rva);
                    }
                    let img_base_override = p.image_base.as_ref().map(|v| parse_u64_address(v, "image_base")).transpose()?;

                    if !novmp_status.available {
                        let code = if !is_windows_x64_host(host_os, host_arch) && novmp_status.binary_path.is_none() {
                            ErrorCode::FeatureMissing
                        } else {
                            ErrorCode::EngineMissing
                        };
                        return Err(ToolError::new(
                            code,
                            format!(
                                "NoVmp is not available on {host_os}/{host_arch}: {}",
                                novmp_status.reason.as_deref().unwrap_or("binary not installed")
                            ),
                        )
                        .with_remediation("Official NoVmp prebuilt binaries target Windows x64 (legacy VMProtect 3.0-3.5 x64 only); install on Windows x64 or set NOVMP_PATH.")
                        .with_details(json!({
                            "backend": "novmp",
                            "host_os": host_os,
                            "host_arch": host_arch,
                            "scope_limitations": NOVMP_SCOPE_LIMITATIONS,
                        })));
                    }

                    let bin = novmp_status.binary_path.ok_or_else(|| ToolError::new(ErrorCode::EngineMissing, "NoVmp binary path unavailable"))?;
                    let stage_dir = artifact_root_for(ctx, "devirtualize").join("novmp");
                    std::fs::create_dir_all(&stage_dir).map_err(|e| ToolError::io(stage_dir.display(), e))?;

                    let mut args = vec!["-file".to_string(), path_str.to_string(), "-vms".to_string()];
                    for rva in &parsed_rvas {
                        args.push(format!("0x{rva:x}"));
                    }
                    if !p.sections.is_empty() {
                        args.push("-sections".to_string());
                        for s in &p.sections {
                            args.push(s.trim().to_string());
                        }
                    }
                    if let Some(base) = img_base_override {
                        args.push("-base".to_string());
                        args.push(format!("0x{base:x}"));
                    }
                    if p.no_opt {
                        args.push("-noopt".to_string());
                    }
                    if p.strip_constant_obfuscation {
                        args.push("-strip".to_string());
                    }
                    if p.experimental_recompile {
                        args.push("-experimental-recompile".to_string());
                    }

                    let out = Process::new(&bin)
                        .args(&args)
                        .cwd(&stage_dir)
                        .timeout(Duration::from_secs(p.timeout.clamp(10, 600)))
                        .stdout_cap(1024 * 1024)
                        .stderr_cap(1024 * 1024)
                        .cancel({
                            let c = ctx.cancel.clone();
                            std::sync::Arc::new(move || c.is_cancelled())
                        })
                        .label("novmp")
                        .run()?;
                    if !out.success {
                        return Err(ToolError::new(ErrorCode::ProgramFailed, format!("NoVmp exited with {:?}: {}", out.code, out.end_text().trim())));
                    }

                    // Collect produced VTIL artifacts from `<stage_dir>/vms/` and spill summaries if huge.
                    let vms_dir = stage_dir.join("vms");
                    let mut artifacts = Vec::new();
                    if let Ok(entries) = std::fs::read_dir(&vms_dir) {
                        for entry in entries.flatten() {
                            let ep = entry.path();
                            if ep.extension().and_then(|e| e.to_str()) == Some("vtil")
                                && let Ok(data) = std::fs::read(&ep)
                                && data.len() > 16
                            {
                                artifacts.push(json!({
                                    "path": ep.display().to_string(),
                                    "name": ep.file_name().and_then(|n| n.to_str()).unwrap_or_default(),
                                    "bytes": data.len(),
                                    "sha256": sha256_hex(&data),
                                }));
                            }
                        }
                    }
                    if artifacts.is_empty() {
                        return Err(ToolError::new(ErrorCode::ProgramFailed, "NoVmp exited 0 but produced no valid VTIL artifacts in vms/."));
                    }

                    let body = json!({
                        "action": "lift",
                        "success": true,
                        "backend": "novmp",
                        "input_path": path_str,
                        "vms": parsed_rvas.iter().map(|r| format!("0x{r:x}")).collect::<Vec<_>>(),
                        "image_base": format!("0x{:x}", pe.image_base),
                        "size_of_image": format!("0x{:x}", pe.size_of_image),
                        "staging_dir": stage_dir.display().to_string(),
                        "artifacts": artifacts,
                        "scope_limitations": NOVMP_SCOPE_LIMITATIONS,
                        "duration_ms": out.duration.as_millis() as u64,
                        "exit_code": out.code,
                    });
                    let ev = EvidenceBuilder::new(
                        "native_devirtualize",
                        Subject { kind: "native".into(), sha256: Some(sha256_hex(path_str.as_bytes())), name: Some(Path::new(path_str).display().to_string()) },
                        Environment::builtin(ctx.session.clean_room()),
                    )
                    .summary(format!("NoVmp lifted {} VTIL artifact(s) for {} requested VM entry RVA(s).", artifacts.len(), parsed_rvas.len()))
                    .result(body)
                    .authority(Authority::OutsideService)
                    .confidence(Confidence::Derived)
                    .coverage(Coverage { status: CoverageStatus::Partial, examined: None, total: None, next_offset: None })
                    .limitation(Limitation::new("scope", NOVMP_SCOPE_LIMITATIONS[0]))
                    .build()?;
                    Ok(ToolOutput::evidence(ev))
                }
            }
        }
    }
}
