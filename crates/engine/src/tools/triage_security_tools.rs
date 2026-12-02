//! Universal static triage, security secret/misconfiguration scanning, pure-Rust crash dump
//! inspection, and read-only Windows host observation tools (L4):
//! - `triage` (Clean Room): multi-dimensional format, SHA-256, chunked Shannon entropy, section/import
//!   risk signals, Skill matching, and next-step tool routing.
//! - `security_scan` (Clean Room): offline secret, weak crypto, dangerous permission, and insecure
//!   config scanner with mandatory secret redaction (never writes raw secrets to output/logs).
//! - `crashdump_inspect` (Clean Room): native Windows Minidump (`MDMP`) + Linux ELF Core (`ET_CORE`).
//! - `windows_observe` (Deep Mode): read-only Windows host observation with honest non-Windows fallback.

use super::android_reverse_tools::shannon_entropy;
use super::static_input;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_engines::crashdump::parse_crashdump;
use craft_anything_engines::windows_host::{WindowsHostAction, observe_windows_host};
use craft_anything_evidence::{
    AssuranceLevel, Authority, Confidence, Coverage, Environment, EvidenceBuilder, Limitation, Location, Subject, ToolError, sha256_hex,
};
use craft_anything_formats::{parse_binary, zip};
use regex::{Regex, RegexBuilder};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const MAX_TRIAGE_BYTES: u64 = 256 * 1024 * 1024;
const DEFAULT_CHUNK_SIZE: usize = 4_096;
const DEFAULT_MAX_CHUNKS: usize = 64;
const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;

const DEFAULT_SCAN_MAX_FILES: usize = 200;
const HARD_SCAN_MAX_FILES: usize = 2_000;
const DEFAULT_SCAN_MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const HARD_SCAN_MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_SCAN_FINDINGS: usize = 500;
const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", ".venv", "__pycache__"];

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: "triage",
            title: "Multi-dimensional offline static triage",
            summary: "Run one-shot offline static triage on the active target or a specified file path: detects format (ELF/PE/Mach-O/APK/DEX/ZIP/WASM/JS/Minidump/text), computes SHA-256, size, and chunked Shannon entropy, summarizes sections/architecture/imports/exports and high-risk signals, and returns matched Skills and next-step Craft tools.",
            beginner: "Quickly identify a file's format, entropy, architecture, risk signals, and best next analysis tools.",
            toolset: Toolset::Core,
            effects: Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
            requires: Requires::Nothing,
            input_schema: schema_of::<UniversalTriageParams>,
            run: triage,
        },
        ToolSpec {
            id: "security_scan",
            title: "Offline security & secret scanner (mandatory redaction)",
            summary: "Scan a file, directory tree, active target, or extracted string list for hardcoded API keys/credentials/private key headers, weak cryptography/hardcoded IVs, dangerous Android/Web permissions or debug flags, and insecure configuration. Strictly redacts all matched secrets before emitting output.",
            beginner: "Scan files or extracted strings for leaked credentials, weak crypto, and unsafe configuration.",
            toolset: Toolset::Core,
            effects: Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
            requires: Requires::Nothing,
            input_schema: schema_of::<SecurityScanParams>,
            run: security_scan,
        },
        ToolSpec {
            id: "crashdump_inspect",
            title: "Windows Minidump & Linux ELF Core dump inspector",
            summary: "Pure-Rust offline parser for Windows Minidump (`MDMP`: SystemInfo, ModuleList, ThreadList, ExceptionStream, registers) and Linux ELF Core Dump (`ET_CORE`, `PT_NOTE`: `NT_PRSTATUS`, `NT_PRPSINFO`, `NT_FILE`, signal, mapped files, registers).",
            beginner: "Inspect a Windows `.dmp` Minidump or Linux ELF core dump to find the crash address, signal/exception, modules, and registers.",
            toolset: Toolset::Formats,
            effects: Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
            requires: Requires::Nothing,
            input_schema: schema_of::<CrashdumpInspectParams>,
            run: crashdump_inspect,
        },
        ToolSpec {
            id: "windows_observe",
            title: "Read-only Windows host process/module/window observer",
            summary: "Observe running processes, loaded modules, or top-level windows on a Windows host (`status`, `processes`, `modules`, `windows`). On non-Windows hosts (macOS/Linux), explicitly returns `supported: false` with host metadata and offline analysis alternatives (`crashdump_inspect`, `triage`, `vmp_dump`).",
            beginner: "Inspect running processes, modules, or windows on a Windows machine (returns offline alternatives on macOS/Linux).",
            toolset: Toolset::Runtime,
            effects: Effects::MUTATES_SESSION | Effects::LAUNCHES_PROCESS,
            requires: Requires::Nothing,
            input_schema: schema_of::<WindowsObserveParams>,
            run: windows_observe,
        },
    ]
}

// ============================================================================
// 1. triage (Clean Room multi-dimensional static triage)
// ============================================================================

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UniversalTriageParams {
    /// Absolute path to target file (defaults to active open target).
    #[serde(default)]
    pub path: Option<String>,
    /// Byte chunk size for windowed Shannon entropy calculation (256..=65536, default 4096).
    #[serde(default)]
    pub chunk_size: Option<usize>,
    /// Maximum entropy chunks returned in profile (1..=512, default 64).
    #[serde(default)]
    pub max_chunks: Option<usize>,
}

fn detect_format(bytes: &[u8], name: &str) -> &'static str {
    if bytes.starts_with(b"MDMP") {
        return "minidump";
    }
    if bytes.starts_with(b"\x7fELF") {
        return "elf";
    }
    if bytes.starts_with(b"MZ")
        && bytes.len() >= 64
        && let Some(off_bytes) = bytes.get(60..64)
    {
        let pe_off = u32::from_le_bytes([off_bytes[0], off_bytes[1], off_bytes[2], off_bytes[3]]) as usize;
        if bytes.get(pe_off..pe_off + 4) == Some(b"PE\0\0") {
            return "pe";
        }
    }
    if bytes.len() >= 4 {
        let m = &bytes[..4];
        if matches!(m, b"\xcf\xfa\xed\xfe" | b"\xce\xfa\xed\xfe" | b"\xfe\xed\xfa\xcf" | b"\xfe\xed\xfa\xce") {
            return "macho";
        }
        if matches!(m, b"\xca\xfe\xba\xbe" | b"\xbe\xba\xfe\xca") {
            return "macho_fat";
        }
    }
    if bytes.starts_with(b"\x00asm") {
        return "wasm";
    }
    if bytes.starts_with(b"dex\n") {
        return "dex";
    }
    if zip::looks_like_zip(bytes) {
        if craft_anything_formats::zip_has_entry(bytes, "AndroidManifest.xml") || name.to_ascii_lowercase().ends_with(".apk") {
            return "apk";
        }
        return "zip";
    }

    let lower = name.to_ascii_lowercase();
    let sample = &bytes[..bytes.len().min(4096)];
    let is_text = !sample.contains(&0) && std::str::from_utf8(sample).is_ok();
    if is_text {
        let trimmed = std::str::from_utf8(sample).unwrap_or("").trim_start();
        if lower.ends_with(".js")
            || lower.ends_with(".mjs")
            || lower.ends_with(".cjs")
            || trimmed.starts_with("function ")
            || trimmed.starts_with("import ")
            || trimmed.starts_with("const ")
        {
            return "js";
        }
        if lower.ends_with(".json") || trimmed.starts_with('{') || trimmed.starts_with('[') {
            return "json";
        }
        if lower.ends_with(".xml") || trimmed.starts_with("<?xml") || trimmed.starts_with('<') {
            return "xml";
        }
        return "text";
    }
    "binary"
}

const SUSPICIOUS_PACKER_SECTIONS: &[&str] = &[".vmp0", ".vmp1", ".upx", "upx0", "upx1", ".themida", ".aspack", ".packed", ".enigma"];
const HIGH_RISK_APIS: &[&str] = &[
    "VirtualAlloc",
    "VirtualProtect",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtUnmapViewOfSection",
    "IsDebuggerPresent",
    "ptrace",
    "dlopen",
    "dlsym",
    "mprotect",
];

fn triage(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: UniversalTriageParams = parse_params(params)?;
    let input = static_input::load(ctx, p.path.as_deref(), MAX_TRIAGE_BYTES)?;
    let bytes: &[u8] = &input.bytes;

    let format = detect_format(bytes, &input.name);
    let sha256 = sha256_hex(bytes);
    let overall_entropy = shannon_entropy(&bytes[..bytes.len().min(4 * 1024 * 1024)]);

    let chunk_size = p.chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE).clamp(256, 65_536);
    let max_chunks = p.max_chunks.unwrap_or(DEFAULT_MAX_CHUNKS).clamp(1, 512);
    let mut chunks = Vec::new();
    let mut high_entropy_chunks = 0usize;
    let total_chunks = bytes.len().div_ceil(chunk_size);
    let stride = (total_chunks / max_chunks).max(1);

    for (idx, chunk) in bytes.chunks(chunk_size).enumerate() {
        let ent = shannon_entropy(chunk);
        if ent >= HIGH_ENTROPY_THRESHOLD {
            high_entropy_chunks += 1;
        }
        if idx % stride == 0 && chunks.len() < max_chunks {
            chunks.push(json!({
                "offset": format!("{:#x}", idx.saturating_mul(chunk_size)),
                "length": chunk.len(),
                "entropy": ent,
                "high_entropy": ent >= HIGH_ENTROPY_THRESHOLD,
            }));
        }
    }

    let mut high_risk_signals: Vec<String> = Vec::new();
    let packing_signal = overall_entropy >= HIGH_ENTROPY_THRESHOLD || (total_chunks > 0 && high_entropy_chunks * 3 >= total_chunks);
    if packing_signal {
        high_risk_signals.push(format!(
            "High entropy detected (overall={overall_entropy:.3}, {high_entropy_chunks}/{total_chunks} chunks >= {HIGH_ENTROPY_THRESHOLD}): possible packing or encryption."
        ));
    }

    let mut native_summary = Value::Null;
    let mut has_vmp_section = false;
    if matches!(format, "elf" | "pe" | "macho" | "macho_fat")
        && let Ok(bin) = parse_binary(bytes)
    {
        let mut rwx_sections = Vec::new();
        let mut high_ent_sections = Vec::new();
        let mut packer_sections = Vec::new();
        let sections_json: Vec<Value> = bin
            .sections
            .iter()
            .take(64)
            .map(|sec| {
                let name_lower = sec.name.to_ascii_lowercase();
                if sec.read && sec.write && sec.exec {
                    rwx_sections.push(sec.name.clone());
                }
                if sec.entropy.is_some_and(|e| f64::from(e) >= HIGH_ENTROPY_THRESHOLD) {
                    high_ent_sections.push(sec.name.clone());
                }
                if SUSPICIOUS_PACKER_SECTIONS.iter().any(|p| name_lower.contains(p)) {
                    if name_lower.contains("vmp") {
                        has_vmp_section = true;
                    }
                    packer_sections.push(sec.name.clone());
                }
                json!({
                    "name": sec.name,
                    "addr": format!("{:#x}", sec.addr),
                    "size": sec.size,
                    "rwx": format!("{}{}{}", if sec.read { "r" } else { "-" }, if sec.write { "w" } else { "-" }, if sec.exec { "x" } else { "-" }),
                    "entropy": sec.entropy,
                })
            })
            .collect();

        if !rwx_sections.is_empty() {
            high_risk_signals.push(format!("Writable+Executable (RWX) section(s): {}", rwx_sections.join(", ")));
        }
        if !packer_sections.is_empty() {
            high_risk_signals.push(format!("Packer/protector section name(s): {}", packer_sections.join(", ")));
        }
        if !high_ent_sections.is_empty() {
            high_risk_signals.push(format!("High-entropy section(s): {}", high_ent_sections.join(", ")));
        }

        let flagged_imports: Vec<String> =
            bin.imports.iter().filter(|imp| HIGH_RISK_APIS.iter().any(|api| imp.name.eq_ignore_ascii_case(api))).map(|imp| imp.name.clone()).take(24).collect();
        if !flagged_imports.is_empty() {
            high_risk_signals.push(format!("High-risk imported API(s): {}", flagged_imports.join(", ")));
        }

        native_summary = json!({
            "format": bin.format,
            "arch": bin.arch.name(),
            "bits": bin.bits,
            "little_endian": bin.little_endian,
            "entry": bin.entry.map(|a| format!("{a:#x}")),
            "section_count": bin.sections.len(),
            "import_count": bin.imports.len(),
            "export_count": bin.exports.len(),
            "symbol_count": bin.symbols.len(),
            "stripped": bin.symbols.is_empty(),
            "flagged_imports": flagged_imports,
            "sections": sections_json,
        });
    }

    // Skill & next-tool routing
    let mut skills: Vec<&'static str> = vec!["reverse-lab"];
    let mut next_tools: Vec<Value> = Vec::new();
    match format {
        "apk" | "dex" => {
            skills.push("android-reverse");
            next_tools.push(json!({ "tool": "droidasc", "why": "Fingerprint packers, anti-Frida, root checks, and obfuscation" }));
            next_tools.push(json!({ "tool": "android_package_inspect", "why": "Inspect manifest, deep links, network config, and static JNI exports" }));
            next_tools.push(json!({ "tool": "android_native_workflow", "why": "Plan a G0–G4 native reverse workflow" }));
            next_tools.push(json!({ "tool": "security_scan", "why": "Scan for hardcoded secrets and weak cryptography" }));
        }
        "pe" => {
            skills.push("windows-reverse");
            if has_vmp_section || packing_signal {
                skills.push("vmp-reverse");
                next_tools.push(json!({ "tool": "vmp_dump", "why": "Evaluate VMProtect dumping (Windows x64 after OEP confirmation)" }));
            }
            next_tools.push(json!({ "tool": "core_target_triage", "why": "Inspect full PE header and mitigation details" }));
            next_tools.push(json!({ "tool": "security_scan", "why": "Scan strings for secrets and insecure crypto patterns" }));
            next_tools.push(json!({ "tool": "capability_capa_inspect", "why": "Run behavioral capability detection" }));
        }
        "elf" => {
            skills.push("native-binary-reverse");
            next_tools.push(json!({ "tool": "elf_lief_inspect", "why": "Inspect constructors, dynamic tables, relocations, and VA mappings" }));
            next_tools.push(json!({ "tool": "droidasc", "why": "Check JNI_OnLoad and anti-analysis signatures if Android .so" }));
            next_tools.push(json!({ "tool": "security_scan", "why": "Scan for embedded credentials and weak crypto" }));
        }
        "macho" | "macho_fat" => {
            skills.push("native-binary-reverse");
            next_tools.push(json!({ "tool": "core_target_triage", "why": "Inspect Mach-O slices and load commands" }));
            next_tools.push(json!({ "tool": "security_scan", "why": "Scan strings for hardcoded keys or unsafe configs" }));
        }
        "minidump" => {
            skills.push("windows-reverse");
            next_tools.push(json!({ "tool": "crashdump_inspect", "why": "Extract exception code, crash address, registers, threads, and modules" }));
        }
        "js" | "json" => {
            skills.push("web-protocol-reverse");
            next_tools.push(json!({ "tool": "js_hook_preset", "why": "Generate JS hooks for runtime inspection" }));
            next_tools.push(json!({ "tool": "security_scan", "why": "Scan JS/JSON for secrets and unsafe TLS/CORS settings" }));
        }
        _ => {
            next_tools.push(json!({ "tool": "security_scan", "why": "Scan file for hardcoded credentials and risky configurations" }));
            next_tools.push(json!({ "tool": "core_target_triage", "why": "Run core format inspection" }));
        }
    }

    let summary = format!(
        "Triaged {} as {} ({} bytes, sha256={}..., entropy={:.3}, {} risk signal(s)); matched skills: {}.",
        input.name,
        format,
        bytes.len(),
        &sha256[..12],
        overall_entropy,
        high_risk_signals.len(),
        skills.join(", ")
    );

    let ev = static_input::builder(ctx, "triage", input.subject, json!({ "path": p.path }))
        .result(json!({
            "format": format,
            "sha256": sha256,
            "size_bytes": bytes.len(),
            "entropy": {
                "overall": overall_entropy,
                "chunk_size": chunk_size,
                "total_chunks": total_chunks,
                "high_entropy_chunks": high_entropy_chunks,
                "packing_or_encryption_signal": packing_signal,
                "chunks": chunks,
            },
            "native_summary": native_summary,
            "high_risk_signals": high_risk_signals,
            "matched_skills": skills,
            "next_tools": next_tools,
        }))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .assurance_level(AssuranceLevel::StaticCandidate)
        .target_content(true)
        .coverage(Coverage::complete(bytes.len() as u64))
        .build()?;
    Ok(ToolOutput::Evidence(Box::new(ev)))
}

// ============================================================================
// 2. security_scan (Clean Room offline scanner with MANDATORY redaction)
// ============================================================================

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScanSeverity {
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl ScanSeverity {
    const fn as_str(self) -> &'static str {
        match self {
            ScanSeverity::Critical => "critical",
            ScanSeverity::High => "high",
            ScanSeverity::Medium => "medium",
            ScanSeverity::Low => "low",
            ScanSeverity::Info => "info",
        }
    }
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecurityScanParams {
    /// Absolute path to a file or directory to scan (defaults to active target if `strings` is omitted).
    #[serde(default)]
    pub path: Option<String>,
    /// Pre-extracted strings to scan directly (in addition to or instead of `path`).
    #[serde(default)]
    pub strings: Vec<String>,
    /// Maximum files walked when scanning a directory (default 200, max 2000).
    #[serde(default)]
    pub max_files: Option<usize>,
    /// Maximum size of any single scanned file in bytes (default 4 MiB, max 32 MiB).
    #[serde(default)]
    pub max_file_bytes: Option<u64>,
    /// Minimum severity threshold (`info`, `low`, `medium`, `high`, `critical`).
    #[serde(default)]
    pub min_severity: ScanSeverity,
}

#[derive(Debug, Clone, Serialize)]
struct SecurityFinding {
    rule_id: &'static str,
    category: &'static str,
    severity: ScanSeverity,
    title: &'static str,
    file: String,
    offset: usize,
    line: usize,
    redacted_match: String,
    remediation: &'static str,
}

struct ScanRule {
    id: &'static str,
    category: &'static str,
    severity: ScanSeverity,
    title: &'static str,
    regex: Regex,
    always_redact: bool,
    remediation: &'static str,
}

/// Mandatory secret redaction: NEVER exposes full matched credential or private key text.
pub(crate) fn redact_secret_match(raw: &str) -> String {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if count <= 10 {
        return format!("[REDACTED:{count}]");
    }
    let prefix: String = trimmed.chars().take(4).collect();
    let suffix: String = trimmed.chars().skip(count.saturating_sub(2)).collect();
    format!("{prefix}...<redacted:{count}>...{suffix}")
}

fn compile_rules() -> Result<Vec<ScanRule>, ToolError> {
    // Patterns are written cleanly without embedding any real credentials or PEM blocks.
    let specs: &[(&str, &str, ScanSeverity, &str, &str, bool, &str)] = &[
        (
            "secret_pem_private_key",
            "hardcoded_secret",
            ScanSeverity::Critical,
            "PEM private key block header",
            r"-----BEGIN [A-Z ]{0,24}PRIVATE KEY-----",
            true,
            "Remove embedded private keys from binaries/sources and rotate the compromised key material.",
        ),
        (
            "secret_aws_access_key",
            "hardcoded_secret",
            ScanSeverity::Critical,
            "AWS Access Key ID pattern",
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            true,
            "Revoke and rotate the AWS access key; use short-lived IAM credentials instead.",
        ),
        (
            "secret_provider_api_token",
            "hardcoded_secret",
            ScanSeverity::Critical,
            "Cloud/SaaS API token pattern",
            r"\b(?:ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|sk_live_[A-Za-z0-9]{16,}|xox[bp]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,})\b",
            true,
            "Rotate the exposed API token immediately and inject secrets via environment or vault.",
        ),
        (
            "secret_generic_assignment",
            "hardcoded_secret",
            ScanSeverity::High,
            "Hardcoded credential/secret assignment",
            r#"(?i)\b(?:api_?key|client_?secret|access_?token|private_?key|secret_?key|password|passwd)\b\s*[:=]\s*["'][^"'\r\n]{8,}["']"#,
            true,
            "Move hardcoded secrets out of code/config into managed runtime secret storage.",
        ),
        (
            "crypto_ecb_or_weak_cipher",
            "weak_crypto",
            ScanSeverity::High,
            "Weak cipher or ECB mode usage",
            r#"(?i)\b(?:AES/ECB|DES/ECB|DESede|RC4|Blowfish|Cipher\.getInstance\s*\(\s*["'](?:DES|RC4|AES/ECB))"#,
            false,
            "Replace ECB/DES/RC4 with authenticated encryption such as AES-GCM or ChaCha20-Poly1305.",
        ),
        (
            "crypto_hardcoded_iv",
            "weak_crypto",
            ScanSeverity::High,
            "Hardcoded static initialization vector (IV)",
            r#"(?i)(?:IvParameterSpec\s*\(\s*["'][^"']+["']|\b(?:static_?iv|aes_?iv|cipher_?iv)\b\s*[:=]\s*["'][0-9a-zA-Z+/=_-]{8,}["'])"#,
            true,
            "Generate a fresh cryptographically random IV/nonce per encryption operation.",
        ),
        (
            "crypto_weak_hash",
            "weak_crypto",
            ScanSeverity::Medium,
            "Weak hash algorithm (MD5/SHA-1)",
            r#"(?i)(?:MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']|\b(?:hashlib\.md5|hashlib\.sha1|createHash\s*\(\s*["'](?:md5|sha1)["']))"#,
            false,
            "Use SHA-256/SHA-3 for integrity or Argon2id/scrypt/bcrypt for passwords.",
        ),
        (
            "android_debuggable_or_cleartext",
            "dangerous_permission_or_flag",
            ScanSeverity::High,
            "Android debuggable or cleartext traffic enabled",
            r#"(?i)android:(?:debuggable|usesCleartextTraffic)\s*=\s*["']true["']"#,
            false,
            "Disable android:debuggable and android:usesCleartextTraffic in release builds.",
        ),
        (
            "android_dangerous_permission",
            "dangerous_permission_or_flag",
            ScanSeverity::Medium,
            "High-privilege Android permission declared",
            r"android\.permission\.(?:READ_SMS|RECEIVE_SMS|SEND_SMS|SYSTEM_ALERT_WINDOW|REQUEST_INSTALL_PACKAGES|WRITE_SETTINGS|READ_CALL_LOG)",
            false,
            "Verify least-privilege justification for sensitive Android permissions.",
        ),
        (
            "web_tls_disabled",
            "insecure_config",
            ScanSeverity::High,
            "TLS certificate verification disabled",
            r#"(?i)(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|verify\s*=\s*False)"#,
            false,
            "Restore strict TLS certificate verification.",
        ),
        (
            "web_cors_wildcard",
            "insecure_config",
            ScanSeverity::Medium,
            "Permissive wildcard CORS header",
            r#"(?i)Access-Control-Allow-Origin\s*[:=]\s*['"]?\*"#,
            false,
            "Restrict CORS origins to explicit trusted domains, especially when credentials are used.",
        ),
        (
            "config_debug_enabled",
            "insecure_config",
            ScanSeverity::Low,
            "Debug mode flag enabled in configuration",
            r#"(?i)\b(?:DEBUG|APP_DEBUG)\b\s*[:=]\s*(?:true|1|["']true["'])"#,
            false,
            "Ensure debug flags are disabled in production deployments.",
        ),
    ];

    let mut rules = Vec::with_capacity(specs.len());
    for (id, category, severity, title, pat, always_redact, remediation) in specs {
        let regex =
            RegexBuilder::new(pat).size_limit(256 * 1024).build().map_err(|e| ToolError::internal(format!("Failed to compile security rule {id}: {e}")))?;
        rules.push(ScanRule { id, category, severity: *severity, title, regex, always_redact: *always_redact, remediation });
    }
    Ok(rules)
}

fn scan_text(text: &str, file_label: &str, rules: &[ScanRule], min_sev: ScanSeverity, out: &mut Vec<SecurityFinding>) {
    for rule in rules {
        if rule.severity < min_sev {
            continue;
        }
        for m in rule.regex.find_iter(text) {
            if out.len() >= MAX_SCAN_FINDINGS {
                return;
            }
            let offset = m.start();
            let line = text[..offset].bytes().filter(|&b| b == b'\n').count() + 1;
            let raw = m.as_str();
            let redacted_match = if rule.always_redact || rule.category == "hardcoded_secret" {
                redact_secret_match(raw)
            } else {
                let trimmed = raw.trim();
                if trimmed.len() > 80 { format!("{}...", &trimmed[..80]) } else { trimmed.to_string() }
            };
            out.push(SecurityFinding {
                rule_id: rule.id,
                category: rule.category,
                severity: rule.severity,
                title: rule.title,
                file: file_label.to_string(),
                offset,
                line,
                redacted_match,
                remediation: rule.remediation,
            });
        }
    }
}

fn collect_scan_files(root: &Path, max_files: usize, out: &mut Vec<PathBuf>) -> Result<(), ToolError> {
    let meta = std::fs::symlink_metadata(root).map_err(|e| ToolError::io(root.display(), e))?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_file() {
        out.push(root.to_path_buf());
        return Ok(());
    }
    if !meta.is_dir() {
        return Ok(());
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if out.len() >= max_files {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            if out.len() >= max_files {
                break;
            }
            let Ok(m) = std::fs::symlink_metadata(&p) else { continue };
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_dir() {
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if !SKIP_DIRS.contains(&name) {
                    stack.push(p);
                }
            } else if m.is_file() {
                out.push(p);
            }
        }
    }
    Ok(())
}

fn security_scan(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SecurityScanParams = parse_params(params)?;
    let rules = compile_rules()?;
    let max_files = p.max_files.unwrap_or(DEFAULT_SCAN_MAX_FILES).clamp(1, HARD_SCAN_MAX_FILES);
    let max_file_bytes = p.max_file_bytes.unwrap_or(DEFAULT_SCAN_MAX_FILE_BYTES).clamp(1024, HARD_SCAN_MAX_FILE_BYTES);

    let mut findings: Vec<SecurityFinding> = Vec::new();
    let mut files_scanned = 0usize;
    let mut files_skipped = 0usize;

    // 1. Scan supplied pre-extracted strings if provided
    for (idx, s) in p.strings.iter().enumerate() {
        scan_text(s, &format!("<strings[{idx}]>"), &rules, p.min_severity, &mut findings);
    }

    // 2. Scan path (or active target when no strings were provided)
    let target_path: Option<PathBuf> = match p.path.as_deref() {
        Some(raw) => {
            let pb = PathBuf::from(raw);
            if !pb.is_absolute() {
                return Err(ToolError::invalid(format!("Scan path '{raw}' must be absolute")));
            }
            Some(pb)
        }
        None if p.strings.is_empty() => Some(ctx.session.active()?.target.path.clone()),
        None => None,
    };

    if let Some(root) = &target_path {
        let mut files = Vec::new();
        collect_scan_files(root, max_files, &mut files)?;
        for file in files {
            let Ok(meta) = std::fs::metadata(&file) else {
                files_skipped += 1;
                continue;
            };
            if meta.len() > max_file_bytes {
                files_skipped += 1;
                continue;
            }
            let Ok(raw) = std::fs::read(&file) else {
                files_skipped += 1;
                continue;
            };
            files_scanned += 1;
            let text = String::from_utf8_lossy(&raw);
            let label = file.display().to_string();
            scan_text(&text, &label, &rules, p.min_severity, &mut findings);
            if findings.len() >= MAX_SCAN_FINDINGS {
                break;
            }
        }
    }

    // Sort strictly by severity descending, then file & offset
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.file.cmp(&b.file)).then_with(|| a.offset.cmp(&b.offset)));

    let mut severity_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for sev in [ScanSeverity::Critical, ScanSeverity::High, ScanSeverity::Medium, ScanSeverity::Low, ScanSeverity::Info] {
        severity_counts.insert(sev.as_str(), 0);
    }
    for f in &findings {
        *severity_counts.entry(f.severity.as_str()).or_default() += 1;
    }

    let locations: Vec<Location> = findings
        .iter()
        .take(32)
        .map(|f| Location::new("file_offset", format!("{}:{}", f.file, f.offset)).with_label(format!("[{}] {}", f.severity.as_str(), f.rule_id)))
        .collect();

    let subject = Subject {
        kind: "security_scan".into(),
        sha256: None,
        name: Some(target_path.as_ref().and_then(|p| p.file_name().and_then(|n| n.to_str())).unwrap_or("security_scan").to_string()),
    };

    let summary = format!(
        "Security scan finished ({files_scanned} file(s), {} string(s)): {} finding(s) (critical={}, high={}, medium={}, low={}, info={}); all secret values redacted.",
        p.strings.len(),
        findings.len(),
        severity_counts.get("critical").copied().unwrap_or(0),
        severity_counts.get("high").copied().unwrap_or(0),
        severity_counts.get("medium").copied().unwrap_or(0),
        severity_counts.get("low").copied().unwrap_or(0),
        severity_counts.get("info").copied().unwrap_or(0),
    );

    let ev = EvidenceBuilder::new("security_scan", subject, Environment::builtin(ctx.session.clean_room()))
        .params(json!({ "path": p.path, "strings_count": p.strings.len(), "min_severity": p.min_severity }))
        .result(json!({
            "files_scanned": files_scanned,
            "files_skipped": files_skipped,
            "strings_scanned": p.strings.len(),
            "finding_count": findings.len(),
            "redaction_enforced": true,
            "severity_counts": severity_counts,
            "findings": findings,
        }))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .assurance_level(AssuranceLevel::StaticCandidate)
        .locations(locations)
        .target_content(true)
        .coverage(Coverage::complete((files_scanned + p.strings.len()) as u64))
        .build()?;
    Ok(ToolOutput::Evidence(Box::new(ev)))
}

// ============================================================================
// 3. crashdump_inspect (Clean Room Windows Minidump & Linux ELF Core)
// ============================================================================

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CrashdumpInspectParams {
    /// Absolute path to a Windows `.dmp` Minidump or Linux ELF core dump (defaults to active target).
    #[serde(default)]
    pub path: Option<String>,
    /// Maximum modules / mapped files to return (default 100, max 2000).
    #[serde(default)]
    pub max_modules: Option<usize>,
    /// Maximum threads to return (default 64, max 512).
    #[serde(default)]
    pub max_threads: Option<usize>,
}

fn crashdump_inspect(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: CrashdumpInspectParams = parse_params(params)?;
    let input = static_input::load(ctx, p.path.as_deref(), MAX_TRIAGE_BYTES)?;
    let max_modules = p.max_modules.unwrap_or(100);
    let max_threads = p.max_threads.unwrap_or(64);
    let parsed = parse_crashdump(&input.bytes, max_modules, max_threads)?;

    let mut locations = Vec::new();
    if let Some(exc) = &parsed.exception
        && let Some(addr) = &exc.address
    {
        locations.push(Location::new("address", addr.clone()).with_label(format!("crash: {}", exc.name)));
    }
    if let Some(first_mod) = parsed.modules.first() {
        locations.push(Location::new("module", first_mod.name.clone()).with_label(first_mod.base_address.clone()));
    }

    let exc_summary = parsed
        .exception
        .as_ref()
        .map(|e| format!("{} ({}) at {}", e.name, e.code_hex, e.address.as_deref().unwrap_or("unknown")))
        .unwrap_or_else(|| "no exception/signal record".into());
    let summary = format!(
        "Parsed {} ({}, proc={}): {}; {} module(s), {} thread(s).",
        parsed.format,
        parsed.architecture,
        parsed.process_name.as_deref().unwrap_or("unknown"),
        exc_summary,
        parsed.total_modules,
        parsed.total_threads
    );

    let mut builder = static_input::builder(ctx, "crashdump_inspect", input.subject, json!({ "path": p.path }))
        .result(serde_json::to_value(&parsed).map_err(|e| ToolError::internal(e.to_string()))?)
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .assurance_level(AssuranceLevel::StaticCandidate)
        .locations(locations)
        .target_content(true)
        .coverage(Coverage::complete(input.bytes.len() as u64));
    for lim in &parsed.limitations {
        builder = builder.limitation(Limitation::new("crashdump_parse_limit", lim.clone()));
    }
    Ok(ToolOutput::Evidence(Box::new(builder.build()?)))
}

// ============================================================================
// 4. windows_observe (Deep Mode read-only Windows host observation)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WindowsObserveActionParam {
    Status,
    Processes,
    Modules,
    Windows,
}

impl From<WindowsObserveActionParam> for WindowsHostAction {
    fn from(v: WindowsObserveActionParam) -> Self {
        match v {
            WindowsObserveActionParam::Status => WindowsHostAction::Status,
            WindowsObserveActionParam::Processes => WindowsHostAction::Processes,
            WindowsObserveActionParam::Modules => WindowsHostAction::Modules,
            WindowsObserveActionParam::Windows => WindowsHostAction::Windows,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WindowsObserveParams {
    pub action: WindowsObserveActionParam,
    /// Target process ID (required for `modules` on Windows).
    #[serde(default)]
    pub pid: Option<u32>,
    /// Optional case-insensitive substring filter applied to observed items.
    #[serde(default)]
    pub filter: Option<String>,
    /// Maximum returned entries (default 100, max 500).
    #[serde(default)]
    pub limit: Option<usize>,
    /// Execution timeout in seconds (default 15, max 60).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

fn windows_observe(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: WindowsObserveParams = parse_params(params)?;
    let obs = observe_windows_host(p.action.into(), p.pid, p.filter.as_deref(), p.limit.unwrap_or(100), p.timeout_secs.unwrap_or(15))?;
    let subject = Subject { kind: "host_observation".into(), name: Some("windows_host".into()), sha256: None };

    let mut builder = EvidenceBuilder::new("windows_observe", subject, Environment::builtin(ctx.session.clean_room()))
        .params(json!({ "action": p.action, "pid": p.pid, "filter": p.filter }))
        .result(serde_json::to_value(&obs).map_err(|e| ToolError::internal(e.to_string()))?)
        .summary(obs.message.clone())
        .confidence(Confidence::Observed)
        .authority(Authority::OurRun)
        .coverage(Coverage::complete(1));

    if !obs.supported {
        builder = builder.limitation(Limitation::new(
            "unsupported_host_os",
            format!("Host is {}/{}; live Windows observation requires Windows.", obs.host_os, obs.host_arch),
        ));
    }

    Ok(ToolOutput::Evidence(Box::new(builder.build()?)))
}
