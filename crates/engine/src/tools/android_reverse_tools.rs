//! Android protection fingerprinting, Android native G0–G4 workflow orchestration,
//! and standardized dynamic reverse-engineering evidence ingestion (L4):
//! - `droidasc` (Clean Room): read-only offline static APK/DEX/SO protection & packer fingerprinting.
//! - `android_native_workflow` (Deep Mode): G0–G4 orchestration across APK -> DEX -> SO -> JNI -> Frida/Unidbg.
//! - `reverse_dynamic_evidence` (Deep Mode): normalizes dynamic traces/hooks/memory samples into
//!   session `Evidence` with checked `u64` RVA/VA conversion, `ExecutionBinding`, and workflow linkage.

use super::android_inspect_tools::{extract_defined_visible_elf_exports, inspect_manifest_node, match_static_jni_methods, parse_xml_bytes};
use super::static_input;
use crate::runtime_sessions::{DynamicEventInput, DynamicEventKind, DynamicEventSource, RuntimeSessionRegistry};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use crate::workflow::contracts::{AcceptanceCriterionInput, AssuranceLevelSpec, Gate, WorkflowStepInput, WorkflowStepStatus};
use crate::workflow::{CreateWorkflowInput, RecordStepOutcomeInput, create_workflow, list_workflows, load_workflow, record_step_outcome, save_workflow};
use craft_anything_evidence::{
    AssuranceLevel, Authority, Confidence, Coverage, Environment, ErrorCode, EvidenceBuilder, ExecutionBinding, ExecutionObservationWindow, Limitation,
    Location, Subject, ToolError, sha256_hex,
};
use craft_anything_formats::{dex, zip};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;

const MAX_APK_BYTES: u64 = 256 * 1024 * 1024;
const MAX_MEMBER_READ_BYTES: u64 = 32 * 1024 * 1024;
const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: "droidasc",
            title: "Offline Android packer & protection fingerprinter",
            summary: "Multi-dimensional read-only static fingerprinting of APK/ZIP/DEX/ELF binaries for commercial/custom Android packers, stub Application classes, anti-debug/anti-Frida/root/SSL-pinning indicators, obfuscation, and high-entropy regions, returning structured evidence-backed findings and a recommended analysis tool route.",
            beginner: "Detect Android packers, obfuscation, anti-Frida, root checks, and JNI protections offline.",
            toolset: Toolset::Android,
            effects: Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
            requires: Requires::Nothing,
            input_schema: schema_of::<DroidascParams>,
            run: droidasc,
        },
        ToolSpec {
            id: "android_native_workflow",
            title: "Android native G0–G4 workflow orchestrator",
            summary: "Plan, inspect, and advance G0–G4 Android native reverse-engineering workflows (`plan`, `advance`, `status`) linking APK, DEX, native `.so` libraries, JNI exports, and existing session evidence without silently executing high-risk dynamic hooks.",
            beginner: "Create or track a step-by-step G0–G4 Android native reverse-engineering workflow.",
            toolset: Toolset::Android,
            effects: Effects::MUTATES_SESSION,
            requires: Requires::Nothing,
            input_schema: schema_of::<AndroidNativeWorkflowParams>,
            run: android_native_workflow,
        },
        ToolSpec {
            id: "reverse_dynamic_evidence",
            title: "Dynamic reverse-engineering evidence normalizer & binder",
            summary: "Normalize dynamic hook, JNI trace, instruction trace, or memory sampling observations into standardized session `Evidence` records with checked unsigned 64-bit RVA/static-VA mapping, `ExecutionBinding`, `AssuranceLevel`, and optional workflow step / runtime session linkage.",
            beginner: "Record a dynamic hook, trace, or runtime memory observation into the session evidence ledger.",
            toolset: Toolset::Runtime,
            effects: Effects::MUTATES_SESSION | Effects::CARRIES_TARGET_CONTENT,
            requires: Requires::Nothing,
            input_schema: schema_of::<ReverseDynamicEvidenceParams>,
            run: reverse_dynamic_evidence,
        },
    ]
}

// ============================================================================
// Shared math & helper utilities
// ============================================================================

pub(crate) fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[usize::from(b)] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0f64;
    for c in counts {
        if c > 0 {
            let p = (c as f64) / len;
            ent -= p * p.log2();
        }
    }
    (ent * 1000.0).round() / 1000.0
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

fn parse_u64_hex_or_dec(raw: &str) -> Result<u64, ToolError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ToolError::invalid("Address value cannot be empty"));
    }
    if let Some(hex_str) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        u64::from_str_radix(hex_str, 16).map_err(|_| ToolError::invalid(format!("Invalid hex address '{raw}'")))
    } else {
        trimmed.parse::<u64>().map_err(|_| ToolError::invalid(format!("Invalid decimal/hex address '{raw}' (use 0x prefix for hex)")))
    }
}

// ============================================================================
// 1. droidasc (Clean Room static APK/DEX/SO protection fingerprinter)
// ============================================================================

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DroidascParams {
    /// Absolute path to an `.apk`, `.zip`, `.dex`, or `.so` file (defaults to active target).
    #[serde(default)]
    pub path: Option<String>,
    /// Include full matched indicator list (`complete`) or compact summary (`summary`).
    #[serde(default)]
    pub detail: super::Detail,
}

#[derive(Debug, Clone, Serialize)]
struct ProtectionFinding {
    category: &'static str,
    name: String,
    confidence_score: u8,
    evidence: String,
    location: String,
}

struct PackerSignature {
    vendor: &'static str,
    patterns: &'static [&'static str],
    recommended_tools: &'static [&'static str],
}

const PACKER_SIGNATURES: &[PackerSignature] = &[
    PackerSignature {
        vendor: "360_qihoo_jiagu",
        patterns: &["libjiagu.so", "libjiagu_a64.so", "libjiagu_x86.so", "libjiagu_art.so", "assets/libjiagu"],
        recommended_tools: &["dex_unpack", "so_dump_repair", "frida_jni_register"],
    },
    PackerSignature {
        vendor: "tencent_legu",
        patterns: &["libshella-", "libshellx-", "libtup.so", "libexec.so", "assets/tosversion", "assets/0OO00l111l1l", "assets/mix.dex"],
        recommended_tools: &["dex_unpack", "so_dump_repair", "unidbg_emulate"],
    },
    PackerSignature {
        vendor: "bangcle_secneo",
        patterns: &["libsecexe.so", "libsecmain.so", "libDexHelper.so", "libDexHelper-x86.so", "assets/bangcleclasses.jar"],
        recommended_tools: &["dex_unpack", "so_dump_repair", "frida_jni_register"],
    },
    PackerSignature {
        vendor: "ijiami",
        patterns: &["libexecmain.so", "assets/ijiami.dat", "assets/ijm_lib/", "libijmdetect"],
        recommended_tools: &["dex_unpack", "so_dump_repair"],
    },
    PackerSignature {
        vendor: "baidu_protect",
        patterns: &["libbaiduprotect.so", "assets/baiduprotect.jar"],
        recommended_tools: &["dex_unpack", "so_dump_repair"],
    },
    PackerSignature {
        vendor: "alibaba_jaq",
        patterns: &["libsgmain.so", "libmobisec.so", "libaliutils.so", "libdemolish.so"],
        recommended_tools: &["so_dump_repair", "unidbg_emulate", "frida_jni_register"],
    },
    PackerSignature { vendor: "naga_protect", patterns: &["libddog.so", "libfdog.so", "libedog.so"], recommended_tools: &["dex_unpack", "so_dump_repair"] },
    PackerSignature { vendor: "netease_nesec", patterns: &["libnesec.so", "assets/data.db"], recommended_tools: &["dex_unpack", "so_dump_repair"] },
];

const STUB_APP_NAMES: &[&str] = &["StubApp", "ProxyApplication", "ShellApplication", "WrapperProxyApplication", "SecShell", "StubApplication", "AppWrapper"];

const INDICATOR_GROUPS: &[(&str, &str, &[&str])] = &[
    ("anti_frida", "Frida instrumentation detection", &["frida-server", "gum-js-loop", "gmain", "re.frida.server", "linjector", "LIBFRIDA"]),
    ("anti_debug", "Anti-debugging checks", &["TracerPid", "/proc/self/status", "ptrace", "PTRACE_TRACEME", "JDWP", "android_os_Debug"]),
    ("root_detection", "Root / Magisk / Xposed checks", &["/system/xbin/su", "Superuser.apk", "magisk", "XposedBridge", "de.robv.android.xposed"]),
    ("ssl_pinning", "Certificate / SSL pinning", &["CertificatePinner", "checkServerTrusted", "X509TrustManager", "SSL_CTX_set_verify", "pin-set"]),
    ("jni_crypto", "JNI / native cryptography markers", &["JNI_OnLoad", "RegisterNatives", "EVP_EncryptInit", "AES_set_encrypt_key", "HMAC_Init"]),
];

fn scan_buffer_indicators(buf: &[u8], location: &str, findings: &mut Vec<ProtectionFinding>) {
    let sample = &buf[..buf.len().min(4 * 1024 * 1024)];
    for (category, label, needles) in INDICATOR_GROUPS {
        let mut hits = Vec::new();
        for needle in *needles {
            if contains_ascii_ci(sample, needle.as_bytes()) {
                hits.push(*needle);
            }
        }
        if !hits.is_empty() {
            let score = (60usize + hits.len().saturating_mul(10)).min(95) as u8;
            findings.push(ProtectionFinding {
                category,
                name: (*label).to_string(),
                confidence_score: score,
                evidence: format!("Matched indicator(s): {}", hits.join(", ")),
                location: location.to_string(),
            });
        }
    }
}

fn droidasc(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DroidascParams = parse_params(params)?;
    let input = static_input::load(ctx, p.path.as_deref(), MAX_APK_BYTES)?;
    let bytes: &[u8] = &input.bytes;

    let mut findings: Vec<ProtectionFinding> = Vec::new();
    let mut recommended_tools: BTreeSet<&'static str> = BTreeSet::new();
    let mut detected_packers: BTreeSet<String> = BTreeSet::new();
    let mut native_libs: Vec<String> = Vec::new();
    let mut dex_count = 0usize;
    let mut high_entropy_entries: Vec<Value> = Vec::new();
    let mut manifest_application: Option<String> = None;
    let mut target_kind_str = "binary";

    if zip::looks_like_zip(bytes) {
        target_kind_str = "apk_or_zip";
        let archive = zip::parse(bytes, 8_192).map_err(|e| ToolError::invalid(format!("Failed to parse APK/ZIP container: {e}")))?;

        for entry in &archive.entries {
            let name_lower = entry.name.to_ascii_lowercase();
            if name_lower.ends_with(".dex") {
                dex_count += 1;
            }
            if name_lower.starts_with("lib/") && name_lower.ends_with(".so") {
                native_libs.push(entry.name.clone());
            }

            // Packer filename/path signature match
            for sig in PACKER_SIGNATURES {
                if sig.patterns.iter().any(|pat| name_lower.contains(&pat.to_ascii_lowercase())) {
                    detected_packers.insert(sig.vendor.to_string());
                    for t in sig.recommended_tools {
                        recommended_tools.insert(t);
                    }
                    findings.push(ProtectionFinding {
                        category: "packer",
                        name: format!("Packer signature: {}", sig.vendor),
                        confidence_score: 92,
                        evidence: format!("Archive entry '{}' matches {} signature", entry.name, sig.vendor),
                        location: entry.name.clone(),
                    });
                }
            }

            // Inspect AndroidManifest.xml (binary AXML or plaintext XML)
            if entry.name == "AndroidManifest.xml"
                && let Ok(manifest_bytes) = zip::read_entry(bytes, entry, MAX_MEMBER_READ_BYTES)
                && let Ok((xml_node, _encoding)) = parse_xml_bytes(&manifest_bytes)
                && let Ok(manifest) = inspect_manifest_node(&xml_node)
                && let Some(app_name) = manifest.application.name.clone()
            {
                manifest_application = Some(app_name.clone());
                if STUB_APP_NAMES.iter().any(|stub| app_name.contains(stub)) {
                    findings.push(ProtectionFinding {
                        category: "packer",
                        name: "Stub Application entry class".into(),
                        confidence_score: 88,
                        evidence: format!("AndroidManifest application android:name='{app_name}' matches packer stub pattern"),
                        location: "AndroidManifest.xml".into(),
                    });
                    recommended_tools.insert("dex_unpack");
                }
            }

            // Inspect DEX, .so, and suspicious asset payloads for indicators and entropy
            let should_scan = name_lower.ends_with(".dex")
                || (name_lower.starts_with("lib/") && name_lower.ends_with(".so"))
                || (name_lower.starts_with("assets/") && entry.uncompressed_size > 1024 && entry.uncompressed_size <= MAX_MEMBER_READ_BYTES);
            if should_scan && let Ok(member_bytes) = zip::read_entry(bytes, entry, MAX_MEMBER_READ_BYTES) {
                let ent = shannon_entropy(&member_bytes[..member_bytes.len().min(1024 * 1024)]);
                if ent >= HIGH_ENTROPY_THRESHOLD {
                    high_entropy_entries.push(json!({ "entry": entry.name, "entropy": ent, "size": member_bytes.len() }));
                    findings.push(ProtectionFinding {
                        category: "high_entropy",
                        name: "High-entropy embedded payload".into(),
                        confidence_score: 75,
                        evidence: format!("Shannon entropy {ent:.3} >= {HIGH_ENTROPY_THRESHOLD} (possible encryption/packing)"),
                        location: entry.name.clone(),
                    });
                }
                scan_buffer_indicators(&member_bytes, &entry.name, &mut findings);

                // Obfuscation heuristic on DEX class names
                if name_lower.ends_with(".dex")
                    && let Ok(parsed_dex) = dex::parse(&member_bytes)
                {
                    let total_cls = parsed_dex.classes.len();
                    let short_cls = parsed_dex
                        .classes
                        .iter()
                        .filter(|c| {
                            let desc = parsed_dex.type_desc(c.class_idx);
                            let simple = desc.trim_start_matches('L').trim_end_matches(';').rsplit('/').next().unwrap_or("");
                            !simple.is_empty() && simple.len() <= 2
                        })
                        .count();
                    if total_cls >= 5 && short_cls * 2 >= total_cls {
                        findings.push(ProtectionFinding {
                            category: "obfuscation",
                            name: "Short-identifier DEX obfuscation".into(),
                            confidence_score: 78,
                            evidence: format!("{short_cls}/{total_cls} classes have <=2-char names"),
                            location: entry.name.clone(),
                        });
                    }
                }
            }
        }
    } else if bytes.starts_with(b"dex\n") {
        target_kind_str = "dex";
        dex_count = 1;
        let ent = shannon_entropy(bytes);
        if ent >= HIGH_ENTROPY_THRESHOLD {
            findings.push(ProtectionFinding {
                category: "high_entropy",
                name: "High-entropy DEX image".into(),
                confidence_score: 72,
                evidence: format!("Shannon entropy {ent:.3}"),
                location: input.name.clone(),
            });
        }
        scan_buffer_indicators(bytes, &input.name, &mut findings);
    } else if bytes.starts_with(b"\x7fELF") {
        target_kind_str = "elf_so";
        native_libs.push(input.name.clone());
        let ent = shannon_entropy(bytes);
        if ent >= HIGH_ENTROPY_THRESHOLD {
            findings.push(ProtectionFinding {
                category: "high_entropy",
                name: "High-entropy native .so binary".into(),
                confidence_score: 80,
                evidence: format!("Shannon entropy {ent:.3} >= {HIGH_ENTROPY_THRESHOLD}"),
                location: input.name.clone(),
            });
            recommended_tools.insert("so_dump_repair");
        }
        let exports = extract_defined_visible_elf_exports(bytes);
        if exports.contains_key("JNI_OnLoad") {
            findings.push(ProtectionFinding {
                category: "jni_crypto",
                name: "Dynamic JNI_OnLoad entry detected".into(),
                confidence_score: 85,
                evidence: format!("ELF defines JNI_OnLoad with {} total visible dynamic export(s)", exports.len()),
                location: input.name.clone(),
            });
            recommended_tools.insert("frida_jni_register");
            recommended_tools.insert("unidbg_emulate");
        }
        scan_buffer_indicators(bytes, &input.name, &mut findings);
    } else {
        scan_buffer_indicators(bytes, &input.name, &mut findings);
    }

    // Build recommended route based on findings
    if findings.iter().any(|f| f.category == "packer") {
        recommended_tools.insert("dex_unpack");
        recommended_tools.insert("so_dump_repair");
    }
    if findings.iter().any(|f| f.category == "anti_frida" || f.category == "anti_debug" || f.category == "jni_crypto") {
        recommended_tools.insert("frida_jni_register");
        recommended_tools.insert("unidbg_emulate");
    }
    if !native_libs.is_empty() {
        recommended_tools.insert("android_native_workflow");
    }
    recommended_tools.insert("android_package_inspect");

    let route: Vec<&'static str> = recommended_tools.into_iter().collect();
    let risk_level = if !detected_packers.is_empty() {
        "packed_or_hardened"
    } else if findings.len() >= 2 {
        "protected"
    } else if !findings.is_empty() {
        "light_signals"
    } else {
        "no_known_packer_detected"
    };

    let summary = format!(
        "DroidASC scanned {} ({}, {} bytes): {} finding(s), {} packer match(es), {} native lib(s); profile={}.",
        input.name,
        target_kind_str,
        bytes.len(),
        findings.len(),
        detected_packers.len(),
        native_libs.len(),
        risk_level
    );

    let result = json!({
        "target_kind": target_kind_str,
        "sha256": sha256_hex(bytes),
        "size_bytes": bytes.len(),
        "protection_profile": risk_level,
        "detected_packers": detected_packers.into_iter().collect::<Vec<_>>(),
        "manifest_application": manifest_application,
        "dex_count": dex_count,
        "native_libraries": native_libs,
        "high_entropy_entries": high_entropy_entries,
        "finding_count": findings.len(),
        "findings": findings,
        "recommended_route": route,
    });

    let ev = static_input::builder(ctx, "droidasc", input.subject, json!({ "path": p.path }))
        .result(result)
        .summary(summary)
        .confidence(if findings.is_empty() { Confidence::Inferred } else { Confidence::Observed })
        .authority(Authority::OriginalFiles)
        .assurance_level(AssuranceLevel::StaticCandidate)
        .limitation(Limitation::new(
            "static_fingerprint_only",
            "DroidASC evaluates static container/DEX/ELF signatures and entropy; absence of a known signature does not prove the target is unprotected.",
        ))
        .target_content(true)
        .coverage(Coverage::complete(bytes.len() as u64))
        .build()?;
    super::detailed(ctx, ev, p.detail, json!({ "finding_count": findings.len(), "protection_profile": risk_level }))
}

// ============================================================================
// 2. android_native_workflow (Deep Mode G0–G4 orchestrator)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AndroidWorkflowAction {
    Plan,
    Advance,
    Status,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AndroidNativeWorkflowParams {
    pub action: AndroidWorkflowAction,
    /// Existing workflow ID (optional for `plan`/`status`, required for `advance`).
    #[serde(default)]
    pub workflow_id: Option<String>,
    /// Optional absolute path to target `.apk` or `.so` (defaults to active target when planning).
    #[serde(default)]
    pub path: Option<String>,
    /// Optional preferred ABI (e.g. `arm64-v8a`, `armeabi-v7a`).
    #[serde(default)]
    pub target_abi: Option<String>,
    /// Optional focus native library name (e.g. `libcrypto.so`).
    #[serde(default)]
    pub target_library: Option<String>,
    /// Optional focus JNI symbol or method name.
    #[serde(default)]
    pub target_symbol: Option<String>,
    /// Step ID to record/update during `advance`.
    #[serde(default)]
    pub step_id: Option<String>,
    /// Outcome status for `advance` (`pending`, `running`, `completed`, `failed`, `skipped`).
    #[serde(default)]
    pub step_status: Option<WorkflowStepStatus>,
    /// Supporting evidence IDs for `advance`.
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    /// Optional operator notes for the step outcome.
    #[serde(default)]
    pub notes: Option<String>,
}

fn collect_android_static_inventory(path: Option<&Path>) -> (Vec<Value>, Vec<Value>, Option<String>) {
    let Some(path) = path else {
        return (Vec::new(), Vec::new(), None);
    };
    let Ok(bytes) = std::fs::read(path) else {
        return (Vec::new(), Vec::new(), None);
    };
    let sha = sha256_hex(&bytes);
    let mut libs = Vec::new();
    let mut jni_candidates = Vec::new();

    if zip::looks_like_zip(&bytes)
        && let Ok(archive) = zip::parse(&bytes, 8_192)
    {
        let mut dex_buffers = Vec::new();
        let mut so_entries = Vec::new();
        for entry in &archive.entries {
            if entry.name.ends_with(".dex")
                && let Ok(buf) = zip::read_entry(&bytes, entry, MAX_MEMBER_READ_BYTES)
            {
                dex_buffers.push(buf);
            } else if entry.name.starts_with("lib/")
                && entry.name.ends_with(".so")
                && let Ok(buf) = zip::read_entry(&bytes, entry, MAX_MEMBER_READ_BYTES)
            {
                let parts: Vec<&str> = entry.name.split('/').collect();
                let abi = parts.get(1).copied().unwrap_or("unknown").to_string();
                let fname = parts.last().copied().unwrap_or(&entry.name).to_string();
                let exports = extract_defined_visible_elf_exports(&buf);
                let jni_exports: Vec<String> = exports.keys().filter(|k| k.starts_with("Java_") || *k == "JNI_OnLoad").cloned().collect();
                libs.push(json!({
                    "entry": entry.name,
                    "abi": abi,
                    "library": fname,
                    "export_count": exports.len(),
                    "has_jni_onload": exports.contains_key("JNI_OnLoad"),
                    "jni_exports": jni_exports,
                }));
                so_entries.push((abi, fname, buf));
            }
        }
        let bindings = match_static_jni_methods(&dex_buffers, &so_entries);
        for b in bindings.into_iter().take(64) {
            if let Ok(v) = serde_json::to_value(b) {
                jni_candidates.push(v);
            }
        }
    } else if bytes.starts_with(b"\x7fELF") {
        let exports = extract_defined_visible_elf_exports(&bytes);
        let jni_exports: Vec<String> = exports.keys().filter(|k| k.starts_with("Java_") || *k == "JNI_OnLoad").cloned().collect();
        let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("target.so").to_string();
        libs.push(json!({
            "entry": fname,
            "abi": "standalone_elf",
            "library": fname,
            "export_count": exports.len(),
            "has_jni_onload": exports.contains_key("JNI_OnLoad"),
            "jni_exports": jni_exports,
        }));
    }

    (libs, jni_candidates, Some(sha))
}

fn next_step_recommendations(wf: &crate::workflow::contracts::WorkflowRecord, target_path: Option<&str>, target_lib: Option<&str>) -> Vec<Value> {
    let mut recs = Vec::new();
    for step in &wf.steps {
        if matches!(step.status, WorkflowStepStatus::Pending | WorkflowStepStatus::Running | WorkflowStepStatus::Failed) {
            let requires_explicit_approval = step.gate == Gate::G3 || step.tool == "frida_jni_register";
            let suggested_params = match step.tool.as_str() {
                "droidasc" => json!({ "path": target_path }),
                "android_package_inspect" => json!({ "path": target_path }),
                "elf_lief_inspect" => json!({ "action": "query", "path": target_lib.or(target_path) }),
                "unidbg_emulate" => json!({ "action": "status" }),
                "frida_jni_register" => json!({ "action": "status" }),
                "reverse_dynamic_evidence" => json!({
                    "kind": "jni_trace",
                    "summary": "Record verified JNI / native runtime observation",
                    "workflow_id": wf.id,
                    "step_id": step.id,
                }),
                _ => step.params_summary.clone(),
            };
            recs.push(json!({
                "step_id": step.id,
                "gate": step.gate,
                "status": step.status,
                "tool": step.tool,
                "suggested_params": suggested_params,
                "requires_explicit_approval": requires_explicit_approval,
                "risk_note": if requires_explicit_approval {
                    "G3 dynamic instrumentation / live Frida hooks are NEVER executed silently; confirm device scope and operator consent first."
                } else {
                    "Safe static or evidence-bookkeeping step."
                },
            }));
        }
    }
    recs
}

fn android_native_workflow(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: AndroidNativeWorkflowParams = parse_params(params)?;
    let env = Environment::builtin(ctx.session.clean_room());
    let subject = Subject { kind: "workflow".into(), name: Some(p.workflow_id.clone().unwrap_or_else(|| "android_native_workflow".into())), sha256: None };

    // Collect related evidence already present in the session ledger
    let related_evidence_ids: Vec<String> = ctx
        .session
        .ledger()
        .filter(|e| {
            matches!(
                e.operation.as_str(),
                "droidasc"
                    | "android_package_inspect"
                    | "dex_search"
                    | "dex_unpack"
                    | "so_dump_repair"
                    | "frida_jni_register"
                    | "unidbg_emulate"
                    | "reverse_dynamic_evidence"
            )
        })
        .take(32)
        .map(|e| e.id.clone())
        .collect();

    match p.action {
        AndroidWorkflowAction::Plan => {
            let resolved_path: Option<String> = p.path.clone().or_else(|| ctx.session.active().ok().map(|t| t.target.path.display().to_string()));
            let path_obj = resolved_path.as_deref().map(Path::new);
            let (native_libs, jni_candidates, sha256) = collect_android_static_inventory(path_obj);

            let focus_lib =
                p.target_library.clone().or_else(|| native_libs.first().and_then(|v| v.get("library").and_then(Value::as_str)).map(ToString::to_string));
            let subject_label = focus_lib.clone().or_else(|| resolved_path.clone()).unwrap_or_else(|| "android_native_target".into());

            let steps = vec![
                WorkflowStepInput {
                    id: "g0_container_triage".into(),
                    title: "G0: APK/DEX/SO container & packer fingerprinting".into(),
                    tool: "droidasc".into(),
                    gate: Gate::G0,
                    params_summary: json!({ "path": resolved_path }),
                    max_attempts: 3,
                    is_delivery_step: false,
                    delivery_scope: None,
                },
                WorkflowStepInput {
                    id: "g1_manifest_and_jni_map".into(),
                    title: "G1: Manifest semantics & static JNI export mapping".into(),
                    tool: "android_package_inspect".into(),
                    gate: Gate::G1,
                    params_summary: json!({ "path": resolved_path }),
                    max_attempts: 3,
                    is_delivery_step: false,
                    delivery_scope: None,
                },
                WorkflowStepInput {
                    id: "g2_native_so_static".into(),
                    title: "G2: Native ELF/.so static structure & JNI_OnLoad analysis".into(),
                    tool: "elf_lief_inspect".into(),
                    gate: Gate::G2,
                    params_summary: json!({ "library": focus_lib, "abi": p.target_abi, "symbol": p.target_symbol }),
                    max_attempts: 3,
                    is_delivery_step: false,
                    delivery_scope: None,
                },
                WorkflowStepInput {
                    id: "g3_dynamic_jni_verify".into(),
                    title: "G3: Controlled Unidbg emulation or approved Frida JNI observation".into(),
                    tool: "unidbg_emulate".into(),
                    gate: Gate::G3,
                    params_summary: json!({ "library": focus_lib, "symbol": p.target_symbol, "fallback": "frida_jni_register" }),
                    max_attempts: 3,
                    is_delivery_step: false,
                    delivery_scope: None,
                },
                WorkflowStepInput {
                    id: "g4_evidence_reconciliation".into(),
                    title: "G4: Bind dynamic observations to static RVA & sign off".into(),
                    tool: "reverse_dynamic_evidence".into(),
                    gate: Gate::G4,
                    params_summary: json!({ "library": focus_lib }),
                    max_attempts: 3,
                    is_delivery_step: true,
                    delivery_scope: None,
                },
            ];

            let acceptance_criteria = vec![
                AcceptanceCriterionInput {
                    id: "ac_g0_protection_profile".into(),
                    step_id: "g0_container_triage".into(),
                    title: "Static protection & packer profile recorded".into(),
                    subject: subject_label.clone(),
                    required_evidence_types: vec!["droidasc".into()],
                    min_assurance: Some(AssuranceLevelSpec::StaticCandidate),
                    status: None,
                },
                AcceptanceCriterionInput {
                    id: "ac_g1_jni_inventory".into(),
                    step_id: "g1_manifest_and_jni_map".into(),
                    title: "Manifest & static JNI exports mapped".into(),
                    subject: subject_label.clone(),
                    required_evidence_types: vec!["android_package_inspect".into()],
                    min_assurance: Some(AssuranceLevelSpec::StaticCandidate),
                    status: None,
                },
                AcceptanceCriterionInput {
                    id: "ac_g3_dynamic_binding".into(),
                    step_id: "g3_dynamic_jni_verify".into(),
                    title: "Dynamic JNI call or Unidbg emulation observed".into(),
                    subject: subject_label.clone(),
                    required_evidence_types: vec!["reverse_dynamic_evidence".into()],
                    min_assurance: Some(AssuranceLevelSpec::DynamicCallObservation),
                    status: None,
                },
            ];

            let wf = create_workflow(
                ctx.session,
                CreateWorkflowInput {
                    id: p.workflow_id.clone(),
                    title: format!("Android Native Workflow: {subject_label}"),
                    target_path: resolved_path.clone(),
                    target_sha256: sha256,
                    target_format: Some("android_native".into()),
                    steps,
                    acceptance_criteria,
                    target_device_constraints: None,
                    dependencies: Vec::new(),
                },
            )?;

            let recommendations = next_step_recommendations(&wf, resolved_path.as_deref(), focus_lib.as_deref());
            let summary = format!(
                "Created Android native G0–G4 workflow '{}' ({} native lib(s), {} JNI candidate(s), {} existing evidence link(s)).",
                wf.id,
                native_libs.len(),
                jni_candidates.len(),
                related_evidence_ids.len()
            );
            let ev = EvidenceBuilder::new("android_native_workflow", subject, env)
                .params(json!({ "action": "plan", "path": resolved_path, "target_library": focus_lib }))
                .result(json!({
                    "action": "plan",
                    "workflow_id": wf.id,
                    "current_gate": wf.current_gate,
                    "workflow": wf,
                    "native_libraries": native_libs,
                    "jni_candidates": jni_candidates,
                    "existing_evidence_ids": related_evidence_ids,
                    "next_step_suggestions": recommendations,
                    "auto_executed_dynamic_hooks": false,
                }))
                .summary(summary)
                .confidence(Confidence::Observed)
                .authority(Authority::Reasoning)
                .coverage(Coverage::complete(wf.steps.len() as u64))
                .build()?;
            Ok(ToolOutput::Evidence(Box::new(ev)))
        }
        AndroidWorkflowAction::Advance => {
            let wf_id = p
                .workflow_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolError::invalid("android_native_workflow(action: \"advance\") requires `workflow_id`"))?;
            let step_id = p
                .step_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolError::invalid("android_native_workflow(action: \"advance\") requires `step_id`"))?;
            let step_status = p.step_status.unwrap_or(WorkflowStepStatus::Completed);

            let (wf, cascade) = record_step_outcome(
                ctx.session,
                RecordStepOutcomeInput {
                    workflow_id: wf_id.to_string(),
                    step_id: step_id.to_string(),
                    status: step_status,
                    outputs: p.notes.as_ref().map(|n| json!({ "notes": n })),
                    evidence_ids: p.evidence_ids.clone(),
                    artifact_refs: Vec::new(),
                    knowledge_refs: Vec::new(),
                    runtime_session_ids: Vec::new(),
                    error: None,
                    delivery_mode: None,
                    extra_dependencies: Vec::new(),
                },
            )?;

            let recommendations = next_step_recommendations(&wf, wf.target_path.as_deref(), p.target_library.as_deref());
            let summary = format!("Advanced Android native workflow '{}' step '{}' -> {:?}; current_gate={:?}.", wf.id, step_id, step_status, wf.current_gate);
            let ev = EvidenceBuilder::new("android_native_workflow", subject, env)
                .params(json!({ "action": "advance", "workflow_id": wf_id, "step_id": step_id, "step_status": step_status }))
                .result(json!({
                    "action": "advance",
                    "workflow_id": wf.id,
                    "current_gate": wf.current_gate,
                    "workflow": wf,
                    "refutation_cascade": cascade,
                    "next_step_suggestions": recommendations,
                    "auto_executed_dynamic_hooks": false,
                }))
                .summary(summary)
                .confidence(Confidence::Observed)
                .authority(Authority::Reasoning)
                .coverage(Coverage::complete(1))
                .build()?;
            Ok(ToolOutput::Evidence(Box::new(ev)))
        }
        AndroidWorkflowAction::Status => {
            if let Some(wf_id) = p.workflow_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let wf = load_workflow(ctx.session, wf_id)?;
                let recommendations = next_step_recommendations(&wf, wf.target_path.as_deref(), p.target_library.as_deref());
                let completed = wf.steps.iter().filter(|s| s.status == WorkflowStepStatus::Completed).count();
                let summary = format!("Android native workflow '{}': gate={:?}, {}/{} steps completed.", wf.id, wf.current_gate, completed, wf.steps.len());
                let ev = EvidenceBuilder::new("android_native_workflow", subject, env)
                    .params(json!({ "action": "status", "workflow_id": wf_id }))
                    .result(json!({
                        "action": "status",
                        "workflow_id": wf.id,
                        "current_gate": wf.current_gate,
                        "completed_steps": completed,
                        "total_steps": wf.steps.len(),
                        "workflow": wf,
                        "existing_evidence_ids": related_evidence_ids,
                        "next_step_suggestions": recommendations,
                    }))
                    .summary(summary)
                    .confidence(Confidence::Observed)
                    .authority(Authority::Reasoning)
                    .coverage(Coverage::complete(wf.steps.len() as u64))
                    .build()?;
                Ok(ToolOutput::Evidence(Box::new(ev)))
            } else {
                let workflows = list_workflows(ctx.session)?;
                let summaries: Vec<Value> = workflows
                    .iter()
                    .map(|wf| {
                        let done = wf.steps.iter().filter(|s| s.status == WorkflowStepStatus::Completed).count();
                        json!({
                            "workflow_id": wf.id,
                            "title": wf.title,
                            "status": wf.status,
                            "current_gate": wf.current_gate,
                            "completed_steps": done,
                            "total_steps": wf.steps.len(),
                        })
                    })
                    .collect();
                let ev = EvidenceBuilder::new("android_native_workflow", subject, env)
                    .params(json!({ "action": "status" }))
                    .result(json!({
                        "action": "status",
                        "workflow_count": workflows.len(),
                        "workflows": summaries,
                        "existing_evidence_ids": related_evidence_ids,
                    }))
                    .summary(format!("Found {} workflow(s) and {} related Android evidence record(s).", workflows.len(), related_evidence_ids.len()))
                    .confidence(Confidence::Observed)
                    .authority(Authority::Reasoning)
                    .coverage(Coverage::complete(workflows.len() as u64))
                    .build()?;
                Ok(ToolOutput::Evidence(Box::new(ev)))
            }
        }
    }
}

// ============================================================================
// 3. reverse_dynamic_evidence (Deep Mode standardized dynamic evidence binder)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DynamicEvidenceKind {
    Hook,
    JniTrace,
    InstructionTrace,
    MemorySample,
    NetworkTrace,
    Custom,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReverseDynamicEvidenceParams {
    /// Category of dynamic observation (`hook`, `jni_trace`, `instruction_trace`, `memory_sample`, `network_trace`, `custom`).
    pub kind: DynamicEvidenceKind,
    /// Concise factual summary of the observed runtime behavior.
    pub summary: String,
    /// Module or library name (e.g. `libnative.so`, `app.exe`).
    #[serde(default)]
    pub module: Option<String>,
    /// Runtime base address of `module` in hex (`0x...`) or decimal.
    #[serde(default)]
    pub module_base: Option<String>,
    /// Observed runtime virtual address in hex (`0x...`) or decimal.
    #[serde(default)]
    pub runtime_va: Option<String>,
    /// Explicit module-relative RVA in hex (`0x...`) or decimal.
    #[serde(default)]
    pub rva: Option<String>,
    /// Static image base address for static VA computation (defaults to `0x0`).
    #[serde(default)]
    pub static_base: Option<String>,
    /// Optional symbol name (e.g. `Java_com_example_Sign_hash`).
    #[serde(default)]
    pub symbol: Option<String>,
    /// Optional shorthand locator (`libfoo.so+0x1234`, `0x401000`, or symbol name).
    #[serde(default)]
    pub locator: Option<String>,
    /// Structured dynamic payload (arguments, return value, registers, hex bytes, etc.).
    #[serde(default)]
    pub payload: Value,
    /// Assurance tier (defaults to `dynamic_call_observation`).
    #[serde(default)]
    pub assurance_level: Option<AssuranceLevelSpec>,
    /// Sample SHA-256 (falls back to active target SHA-256 when available).
    #[serde(default)]
    pub artifact_sha256: Option<String>,
    /// Target device/runtime ABI (e.g. `arm64-v8a`, `x86_64`).
    #[serde(default)]
    pub device_abi: Option<String>,
    /// Target operating system (e.g. `android-14`, `windows-11`, `linux`).
    #[serde(default)]
    pub os: Option<String>,
    /// Observed target process ID.
    #[serde(default)]
    pub pid: Option<u32>,
    /// Observation window start timestamp (ISO-8601).
    #[serde(default)]
    pub started_at: Option<String>,
    /// Observation window end timestamp (ISO-8601).
    #[serde(default)]
    pub ended_at: Option<String>,
    /// Optional runtime session ID to mirror this observation as a `UniversalDynamicEvent`.
    #[serde(default)]
    pub runtime_session_id: Option<String>,
    /// Optional workflow ID to link the created evidence ID into.
    #[serde(default)]
    pub workflow_id: Option<String>,
    /// Optional workflow step ID (required when `workflow_id` is supplied).
    #[serde(default)]
    pub step_id: Option<String>,
    /// Canonical observation subject for workflow acceptance matching.
    #[serde(default)]
    pub observation_subject: Option<String>,
    /// Existing evidence IDs this dynamic observation builds on or corroborates.
    #[serde(default)]
    pub links: Vec<String>,
}

fn parse_locator_expression(locator: &str) -> (Option<String>, Option<u64>, Option<String>) {
    let trimmed = locator.trim();
    if let Some((mod_part, off_part)) = trimmed.split_once('+') {
        let m = mod_part.trim();
        let o = off_part.trim();
        if !m.is_empty()
            && let Ok(rva) = parse_u64_hex_or_dec(o)
        {
            return (Some(m.to_string()), Some(rva), None);
        }
    }
    if let Ok(addr) = parse_u64_hex_or_dec(trimmed) {
        return (None, Some(addr), None);
    }
    if !trimmed.is_empty() {
        return (None, None, Some(trimmed.to_string()));
    }
    (None, None, None)
}

fn reverse_dynamic_evidence(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ReverseDynamicEvidenceParams = parse_params(params)?;
    let summary_text = p.summary.trim();
    if summary_text.is_empty() {
        return Err(ToolError::invalid("reverse_dynamic_evidence requires a non-empty `summary`"));
    }

    let (loc_module, loc_rva, loc_symbol) = p.locator.as_deref().map(parse_locator_expression).unwrap_or((None, None, None));
    let module = p.module.clone().or(loc_module);
    let symbol = p.symbol.clone().or(loc_symbol);

    let module_base = match p.module_base.as_deref() {
        Some(s) => Some(parse_u64_hex_or_dec(s)?),
        None => None,
    };
    let runtime_va = match p.runtime_va.as_deref() {
        Some(s) => Some(parse_u64_hex_or_dec(s)?),
        None => None,
    };
    let explicit_rva = match p.rva.as_deref() {
        Some(s) => Some(parse_u64_hex_or_dec(s)?),
        None => loc_rva,
    };
    let static_base = match p.static_base.as_deref() {
        Some(s) => Some(parse_u64_hex_or_dec(s)?),
        None => None,
    };

    // Checked u64 subtraction for runtime_va - module_base -> rva
    let computed_rva = match (runtime_va, module_base) {
        (Some(va), Some(base)) => {
            let diff = va.checked_sub(base).ok_or_else(|| {
                ToolError::invalid(format!("runtime_va ({va:#x}) is less than module_base ({base:#x}); unsigned RVA subtraction underflowed"))
            })?;
            if let Some(given) = explicit_rva
                && given != diff
            {
                return Err(ToolError::invalid(format!("Conflicting RVA: runtime_va - module_base = {diff:#x}, but explicit rva = {given:#x}")));
            }
            Some(diff)
        }
        (Some(_), None) if explicit_rva.is_none() => None,
        _ => explicit_rva,
    };

    // Checked u64 addition for static_base + rva -> static_va
    let static_va = match (static_base, computed_rva) {
        (Some(base), Some(rva)) => {
            Some(base.checked_add(rva).ok_or_else(|| ToolError::invalid(format!("static_base ({base:#x}) + rva ({rva:#x}) overflowed u64")))?)
        }
        (None, Some(rva)) => Some(rva),
        _ => None,
    };

    // Resolve sample SHA-256 and subject
    let active_target = ctx.session.active().ok().map(|t| t.target.clone());
    let artifact_sha256 = p.artifact_sha256.clone().or_else(|| active_target.as_ref().map(|t| t.sha256.clone()));
    let subject = Subject {
        kind: "dynamic_observation".into(),
        sha256: artifact_sha256.clone(),
        name: Some(module.clone().or_else(|| active_target.as_ref().map(|t| t.name.clone())).unwrap_or_else(|| "dynamic_observation".into())),
    };

    let window = if p.started_at.is_some() || p.ended_at.is_some() {
        Some(ExecutionObservationWindow { started_at: p.started_at.clone(), ended_at: p.ended_at.clone() })
    } else {
        None
    };
    let binding = ExecutionBinding { artifact_sha256: artifact_sha256.clone(), device_abi: p.device_abi.clone(), os: p.os.clone(), pid: p.pid, window };
    let assurance: AssuranceLevel = p.assurance_level.unwrap_or(AssuranceLevelSpec::DynamicCallObservation).into();

    let mut locations = Vec::new();
    if let Some(sva) = static_va {
        let mut loc = Location::address(sva);
        if let Some(m) = &module {
            loc = loc.with_label(format!("{m}+0x{:x}", computed_rva.unwrap_or(sva)));
        }
        locations.push(loc);
    }
    if let (Some(m), Some(rva)) = (&module, computed_rva) {
        locations.push(Location::new("module_rva", format!("{m}+{rva:#x}")));
    }
    if let Some(sym) = &symbol {
        locations.push(Location::new("symbol", sym.clone()));
    }

    // Validate workflow target before writing evidence so errors remain clean
    if p.workflow_id.is_some() && p.step_id.as_deref().map(str::trim).filter(|s| !s.is_empty()).is_none() {
        return Err(ToolError::invalid("`step_id` is required when `workflow_id` is specified"));
    }
    if let (Some(wf_id), Some(step_id)) = (p.workflow_id.as_deref(), p.step_id.as_deref()) {
        let wf = load_workflow(ctx.session, wf_id)?;
        if !wf.steps.iter().any(|s| s.id == step_id) {
            return Err(ToolError::new(ErrorCode::NotFound, format!("Workflow '{wf_id}' has no step '{step_id}'")));
        }
    }

    let sanitized_payload = crate::runtime_sessions::sanitize_value(&p.payload, 0);
    let coordinates = json!({
        "coordinate_provenance": "caller_supplied_dynamic_observation",
        "module": module,
        "module_base": module_base.map(|v| format!("{v:#x}")),
        "runtime_va": runtime_va.map(|v| format!("{v:#x}")),
        "rva": computed_rva.map(|v| format!("{v:#x}")),
        "static_base": static_base.map(|v| format!("{v:#x}")),
        "static_va": static_va.map(|v| format!("{v:#x}")),
        "symbol": symbol,
    });

    let mut builder = EvidenceBuilder::new("reverse_dynamic_evidence", subject, Environment::builtin(ctx.session.clean_room()))
        .params(json!({
            "kind": p.kind,
            "module": module,
            "symbol": symbol,
            "workflow_id": p.workflow_id,
            "step_id": p.step_id,
        }))
        .result(json!({
            "kind": p.kind,
            "summary": summary_text,
            "coordinates": coordinates,
            "assurance_level": assurance,
            "execution_binding": binding,
            "payload": sanitized_payload,
            "workflow_linked": p.workflow_id.is_some(),
            "workflow_id": p.workflow_id,
            "step_id": p.step_id,
            "runtime_session_id": p.runtime_session_id,
        }))
        .summary(summary_text)
        .confidence(Confidence::Observed)
        .authority(Authority::OurRun)
        .assurance_level(assurance)
        .execution_binding(binding)
        .locations(locations)
        .target_content(true)
        .limitation(Limitation::new(
            "caller_supplied_coordinates",
            "Runtime addresses and module bases are caller-supplied dynamic observations mapped via checked u64 arithmetic, not independently verified file offsets.",
        ))
        .coverage(Coverage::complete(1));

    if let Some(obs_subj) = p.observation_subject.as_deref() {
        builder = builder.observation_subject(obs_subj);
    } else if let Some(m) = &module {
        builder = builder.observation_subject(m.clone());
    }
    for link in &p.links {
        builder = builder.link(link.clone());
    }

    let ev = builder.build()?;
    let ev_id = ev.id.clone();

    // Persist immediately into session ledger so workflow references can resolve it right away.
    ctx.session.record(ev.clone())?;

    // Optional workflow step linkage
    if let (Some(wf_id), Some(step_id)) = (p.workflow_id.as_deref(), p.step_id.as_deref()) {
        let mut wf = load_workflow(ctx.session, wf_id)?;
        if let Some(step) = wf.steps.iter_mut().find(|s| s.id == step_id)
            && !step.evidence_ids.contains(&ev_id)
        {
            step.evidence_ids.push(ev_id.clone());
        }
        let _ = save_workflow(ctx.session, wf)?;
    }

    // Optional runtime session event mirror
    if let Some(rt_sid) = p.runtime_session_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let dyn_kind = match p.kind {
            DynamicEvidenceKind::NetworkTrace => DynamicEventKind::Network,
            DynamicEvidenceKind::Hook | DynamicEvidenceKind::JniTrace | DynamicEvidenceKind::InstructionTrace => DynamicEventKind::Trace,
            DynamicEvidenceKind::MemorySample | DynamicEvidenceKind::Custom => DynamicEventKind::Custom,
        };
        let _ = RuntimeSessionRegistry::push_events(
            ctx.session,
            rt_sid,
            vec![DynamicEventInput {
                source: DynamicEventSource::Custom,
                kind: dyn_kind,
                channel: Some("reverse_dynamic_evidence".into()),
                target: module.clone().or(symbol.clone()),
                payload: Some(json!({
                    "evidence_id": ev_id,
                    "kind": p.kind,
                    "coordinates": coordinates,
                })),
                raw: None,
                metadata: None,
            }],
            None,
        )?;
    }

    Ok(ToolOutput::Evidence(Box::new(ev)))
}
