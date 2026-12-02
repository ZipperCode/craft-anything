//! Kaitai Struct binary/protocol format inspection, validation, and multi-sample diffing
//! (`format_kaitai_inspect`).
//!
//! Disciplines:
//! - Deep-mode only (excluded from `clean_room.rs`) with honest side-effect declarations.
//! - Rejects symlinks, non-regular files, and oversized `.ksy` or sample inputs before launching
//!   any external tool.
//! - Reuses `capabilities.rs` and the embedded `format-inspect-worker.py` in L3
//!   (`craft_anything_engines::protocol_workers`), returning structured `missing_dependency`
//!   diagnostics when `ksc` or Python `kaitaistruct` is absent.
//! - Keeps all Kaitai field findings strictly at `AssuranceLevel::StaticCandidate` with explicit
//!   coverage ratios and trailing/truncation limitations.

use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_analysis::protocol_diff::{KaitaiFieldRecord, KaitaiSampleParsed, diff_kaitai_samples};
use craft_anything_engines::capabilities::{CapabilityProbeContext, ToolAvailability};
use craft_anything_engines::protocol_workers::{
    KaitaiWorkerRequest, MAX_KSY_BYTES, ProtocolWorkerOutcome, probe_protocol_tool, run_kaitai_parse_worker, validate_ksy_source,
};
use craft_anything_evidence::{
    AssuranceLevel, Authority, Confidence, Coverage, CoverageStatus, Environment, ErrorCode, EvidenceBuilder, Limitation, Subject, ToolError, sha256_hex,
};
use craft_anything_platform::runtime_env::{current_process_env, load_managed_env};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

const DEFAULT_MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;
const HARD_MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_MAX_DEPTH: usize = 16;
const HARD_MAX_DEPTH: usize = 64;
const DEFAULT_MAX_FIELDS: usize = 2000;
const HARD_MAX_FIELDS: usize = 20_000;
const DEFAULT_MAX_OUTPUT_BYTES: usize = 1024 * 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 30;
const MAX_TIMEOUT_SECS: u64 = 120;

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: "format_kaitai_inspect",
        title: "Inspect, validate, and diff binary samples with Kaitai Struct (.ksy)",
        summary: "Inspect Kaitai dependency readiness (`status`), statically validate `.ksy` definitions (`validate_schema`), parse/validate binary samples with `.ksy` (`parse`/`validate`), or diff parsed fields across multiple samples (`diff`). Enforces non-symlink regular file checks, bounded budgets, structured missing-dependency diagnostics, coverage ratios, trailing/truncation limitations, and `static_candidate` evidence status.",
        beginner: "Parse or compare binary samples using a Kaitai Struct (.ksy) format definition.",
        toolset: Toolset::Formats,
        effects: Effects::MUTATES_SESSION | Effects::LAUNCHES_PROCESS | Effects::CARRIES_TARGET_CONTENT,
        requires: Requires::Nothing,
        input_schema: schema_of::<FormatKaitaiInspectParams>,
        run: format_kaitai_inspect,
    }]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FormatKaitaiAction {
    Status,
    ValidateSchema,
    Parse,
    Validate,
    Diff,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KaitaiFieldAssertionInput {
    /// Dot-separated field path (e.g. `header.version` or `entries[0].length`).
    pub path: String,
    /// Assertion operator: `exists`, `eq`, or `type`.
    pub op: String,
    /// Expected JSON value (required for `eq` and `type`).
    #[serde(default)]
    pub expected: Option<Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OfflineParsedSampleInput {
    pub sample_label: String,
    pub sample_size: usize,
    pub consumed_bytes: usize,
    #[serde(default)]
    pub trailing_bytes: usize,
    #[serde(default)]
    pub truncated: bool,
    pub fields: Vec<KaitaiFieldInput>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KaitaiFieldInput {
    pub path: String,
    #[serde(rename = "type")]
    pub field_type: String,
    pub value: Value,
    #[serde(default)]
    pub start: Option<usize>,
    #[serde(default)]
    pub end: Option<usize>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FormatKaitaiInspectParams {
    pub action: FormatKaitaiAction,
    /// Path to a `.ksy` Kaitai Struct definition file (required for `validate_schema`, `parse`, `validate`, and file-backed `diff`).
    #[serde(default)]
    pub ksy_path: Option<String>,
    /// Binary sample file paths to parse, validate, or diff (regular non-symlink files).
    #[serde(default)]
    pub sample_paths: Vec<String>,
    /// Optional explicit field assertions checked against parsed sample fields (`validate` action).
    #[serde(default)]
    pub assertions: Vec<KaitaiFieldAssertionInput>,
    /// Optional pre-parsed samples for offline multi-sample field diffing (`diff` action).
    #[serde(default)]
    pub parsed_samples: Vec<OfflineParsedSampleInput>,
    /// Maximum input bytes per sample (default 4 MiB, hard cap 16 MiB).
    #[serde(default = "d_max_input_bytes")]
    pub max_input_bytes: usize,
    /// Maximum struct traversal depth (default 16, hard cap 64).
    #[serde(default = "d_max_depth")]
    pub max_depth: usize,
    /// Maximum fields extracted per sample (default 2000, hard cap 20000).
    #[serde(default = "d_max_fields")]
    pub max_fields: usize,
    /// Execution timeout in seconds (default 30, max 120).
    #[serde(default = "d_timeout")]
    pub timeout: u64,
}

fn d_max_input_bytes() -> usize {
    DEFAULT_MAX_INPUT_BYTES
}
fn d_max_depth() -> usize {
    DEFAULT_MAX_DEPTH
}
fn d_max_fields() -> usize {
    DEFAULT_MAX_FIELDS
}
fn d_timeout() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

/// Validate a file path strictly: must exist, must be a regular file, must NOT be a symlink, and must fit `max_bytes`.
fn validate_regular_non_symlink_file(raw_path: &str, label: &str, max_bytes: usize) -> Result<PathBuf, ToolError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(ToolError::invalid(format!("{label} path cannot be empty")));
    }
    if trimmed.contains("://") {
        return Err(ToolError::invalid(format!("{label} must be a local file path, not a URI: '{trimmed}'")));
    }
    let path = PathBuf::from(trimmed);
    let meta = std::fs::symlink_metadata(&path)
        .map_err(|e| ToolError::new(ErrorCode::NotFound, format!("{label} '{}' could not be inspected: {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(ToolError::invalid(format!("{label} '{}' must not be a symbolic link", path.display())));
    }
    if !meta.file_type().is_file() {
        return Err(ToolError::invalid(format!("{label} '{}' must be a regular file", path.display())));
    }
    if meta.len() > max_bytes as u64 {
        return Err(ToolError::invalid(format!("{label} '{}' size ({} bytes) exceeds limit ({max_bytes} bytes)", path.display(), meta.len())));
    }
    Ok(path)
}

fn format_kaitai_inspect(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: FormatKaitaiInspectParams = parse_params(params)?;
    let max_input_bytes = p.max_input_bytes.clamp(1, HARD_MAX_INPUT_BYTES);
    let max_depth = p.max_depth.clamp(1, HARD_MAX_DEPTH);
    let max_fields = p.max_fields.clamp(1, HARD_MAX_FIELDS);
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
        FormatKaitaiAction::Status => {
            let ksc = probe_protocol_tool("kaitaistruct", &probe_ctx)?;
            let py = probe_protocol_tool("python", &probe_ctx)?;
            let java = probe_protocol_tool("java", &probe_ctx)?;
            let ready = ksc.availability == ToolAvailability::Ready && py.availability == ToolAvailability::Ready;
            let body = json!({
                "action": "status",
                "status": if ready { "ready" } else { "missing_dependency" },
                "assurance_level": AssuranceLevel::StaticCandidate,
                "dependencies": {
                    "kaitaistruct": ksc,
                    "python": py,
                    "java": java,
                },
                "setup_hint": "Install kaitai-struct-compiler (`ksc`) and Python `kaitaistruct` in Craft Anything's isolated venv; inspect via `setup_capabilities_show`.",
            });
            let ev = EvidenceBuilder::new(
                "format_kaitai_inspect",
                Subject { kind: "format".into(), sha256: None, name: Some("kaitaistruct".into()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary(if ready { "Kaitai Struct toolchain is ready" } else { "Kaitai Struct toolchain has missing dependencies" })
            .result(body)
            .authority(Authority::OutsideService)
            .confidence(Confidence::Observed)
            .assurance_level(AssuranceLevel::StaticCandidate)
            .coverage(Coverage::complete(1))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }

        FormatKaitaiAction::ValidateSchema => {
            let raw_ksy = p.ksy_path.as_deref().ok_or_else(|| ToolError::invalid("validate_schema requires `ksy_path`"))?;
            let ksy_path = validate_regular_non_symlink_file(raw_ksy, "ksy_path", MAX_KSY_BYTES)?;
            let ksy_text = std::fs::read_to_string(&ksy_path).map_err(|e| ToolError::io(ksy_path.display(), e))?;
            let meta = validate_ksy_source(&ksy_text, &ksy_path.display().to_string())?;

            let body = json!({
                "action": "validate_schema",
                "status": "ok",
                "ksy_path": ksy_path.display().to_string(),
                "meta": meta,
                "assurance_level": AssuranceLevel::StaticCandidate,
            });
            let ev = EvidenceBuilder::new(
                "format_kaitai_inspect",
                Subject { kind: "format".into(), sha256: Some(meta.sha256.clone()), name: Some(meta.id.clone()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary(format!("Validated Kaitai schema '{}' (class {})", meta.id, meta.entry_class))
            .result(body)
            .authority(Authority::OriginalFiles)
            .confidence(Confidence::Observed)
            .assurance_level(AssuranceLevel::StaticCandidate)
            .coverage(Coverage::complete(1))
            .limitation(Limitation::new(
                "static_schema_check_only",
                "Static KSY validation checks structure and processor safety only; parsing real samples requires `ksc` + Python `kaitaistruct`.",
            ))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }

        FormatKaitaiAction::Diff if !p.parsed_samples.is_empty() => {
            if p.parsed_samples.len() < 2 {
                return Err(ToolError::invalid("diff with `parsed_samples` requires at least 2 samples"));
            }
            let samples: Vec<KaitaiSampleParsed> = p
                .parsed_samples
                .iter()
                .map(|s| KaitaiSampleParsed {
                    sample_label: s.sample_label.clone(),
                    sample_size: s.sample_size,
                    consumed_bytes: s.consumed_bytes,
                    trailing_bytes: s.trailing_bytes,
                    truncated: s.truncated,
                    fields: s
                        .fields
                        .iter()
                        .map(|f| KaitaiFieldRecord {
                            path: f.path.clone(),
                            field_type: f.field_type.clone(),
                            value: f.value.clone(),
                            start: f.start,
                            end: f.end,
                        })
                        .collect(),
                })
                .collect();

            let mut pairwise = Vec::new();
            let baseline = &samples[0];
            for cand in &samples[1..] {
                pairwise.push(diff_kaitai_samples(baseline, cand));
            }
            let any_truncated = samples.iter().any(|s| s.truncated);
            let any_trailing = samples.iter().any(|s| s.trailing_bytes > 0);
            let coverage_status = if any_truncated || any_trailing { CoverageStatus::Partial } else { CoverageStatus::Complete };

            let mut builder = EvidenceBuilder::new(
                "format_kaitai_inspect",
                Subject { kind: "format".into(), sha256: None, name: Some(baseline.sample_label.clone()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary(format!("Diffed {} parsed Kaitai samples against '{}'", samples.len() - 1, baseline.sample_label))
            .result(json!({
                "action": "diff",
                "status": "ok",
                "assurance_level": AssuranceLevel::StaticCandidate,
                "sample_count": samples.len(),
                "pairwise_diffs": pairwise,
            }))
            .authority(Authority::OriginalFiles)
            .confidence(Confidence::Derived)
            .assurance_level(AssuranceLevel::StaticCandidate)
            .coverage(Coverage { status: coverage_status, examined: Some(samples.len() as u64), total: Some(samples.len() as u64), next_offset: None })
            .limitation(Limitation::new(
                "static_candidate_only",
                "Kaitai multi-sample field diff produces static candidate structural differences; semantic field roles require independent verification.",
            ));
            if any_trailing {
                builder = builder.limitation(Limitation::new(
                    "trailing_unparsed_bytes",
                    "One or more samples have trailing unparsed bytes outside the Kaitai schema coverage.",
                ));
            }
            if any_truncated {
                builder = builder.limitation(Limitation::new(
                    "truncated_field_list",
                    "One or more samples were truncated at field/depth/output limits; unseen fields were not diffed.",
                ));
            }
            Ok(ToolOutput::evidence(builder.build()?))
        }

        FormatKaitaiAction::Parse | FormatKaitaiAction::Validate | FormatKaitaiAction::Diff => {
            let raw_ksy = p.ksy_path.as_deref().ok_or_else(|| ToolError::invalid("This action requires `ksy_path`"))?;
            let ksy_path = validate_regular_non_symlink_file(raw_ksy, "ksy_path", MAX_KSY_BYTES)?;
            if p.sample_paths.is_empty() {
                return Err(ToolError::invalid("This action requires at least one entry in `sample_paths`"));
            }
            if p.action == FormatKaitaiAction::Diff && p.sample_paths.len() < 2 {
                return Err(ToolError::invalid("diff requires at least 2 entries in `sample_paths` (or `parsed_samples`)"));
            }
            let mut validated_samples = Vec::with_capacity(p.sample_paths.len());
            for raw_sp in &p.sample_paths {
                validated_samples.push(validate_regular_non_symlink_file(raw_sp, "sample_path", max_input_bytes)?);
            }

            let ksy_text = std::fs::read_to_string(&ksy_path).map_err(|e| ToolError::io(ksy_path.display(), e))?;
            let ksy_meta = validate_ksy_source(&ksy_text, &ksy_path.display().to_string())?;

            let req = KaitaiWorkerRequest {
                store_dir: &store_dir,
                managed_env: &managed_env,
                probe_ctx: &probe_ctx,
                ksy_path: &ksy_path,
                ksy_meta: &ksy_meta,
                sample_paths: &validated_samples,
                max_input_bytes,
                max_depth,
                max_fields,
                max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
                timeout,
                cancel: Some({
                    let c = ctx.cancel.clone();
                    std::sync::Arc::new(move || c.is_cancelled())
                }),
            };

            match run_kaitai_parse_worker(&req)? {
                ProtocolWorkerOutcome::MissingDependency(dep) => {
                    let ev = EvidenceBuilder::new(
                        "format_kaitai_inspect",
                        Subject { kind: "format".into(), sha256: Some(ksy_meta.sha256.clone()), name: Some(ksy_meta.id.clone()) },
                        Environment::builtin(ctx.session.clean_room()),
                    )
                    .summary(format!("Kaitai parsing skipped: missing dependency '{}'", dep.dependency))
                    .result(json!({
                        "action": p.action,
                        "status": "missing_dependency",
                        "assurance_level": AssuranceLevel::StaticCandidate,
                        "ksy_meta": ksy_meta,
                        "missing_dependency": dep,
                    }))
                    .authority(Authority::OutsideService)
                    .confidence(Confidence::Observed)
                    .assurance_level(AssuranceLevel::StaticCandidate)
                    .coverage(Coverage { status: CoverageStatus::Unknown, examined: Some(0), total: None, next_offset: None })
                    .limitation(Limitation::new("missing_dependency", dep.message.clone()))
                    .build()?;
                    Ok(ToolOutput::evidence(ev))
                }
                ProtocolWorkerOutcome::Failed { message, stderr, exit_code } => {
                    Err(ToolError::new(ErrorCode::ProgramFailed, format!("Kaitai format inspection failed: {message}"))
                        .with_details(json!({ "stderr": stderr, "exit_code": exit_code })))
                }
                ProtocolWorkerOutcome::Ok { response, stderr, duration_ms, stdout_truncated } => {
                    let parsed_list = extract_parsed_samples(&response);
                    let assertions_out = if p.action == FormatKaitaiAction::Validate { Some(evaluate_assertions(&parsed_list, &p.assertions)) } else { None };
                    let pairwise_diffs = if p.action == FormatKaitaiAction::Diff && parsed_list.len() >= 2 {
                        let base = &parsed_list[0];
                        Some(parsed_list[1..].iter().map(|c| diff_kaitai_samples(base, c)).collect::<Vec<_>>())
                    } else {
                        None
                    };

                    let any_trailing = parsed_list.iter().any(|s| s.trailing_bytes > 0);
                    let any_truncated = stdout_truncated || parsed_list.iter().any(|s| s.truncated);
                    let coverage_ratios: Vec<Value> = parsed_list
                        .iter()
                        .map(|s| {
                            let ratio = if s.sample_size == 0 { 1.0 } else { (s.consumed_bytes.min(s.sample_size) as f64) / (s.sample_size as f64) };
                            json!({
                                "sample": s.sample_label,
                                "sample_size": s.sample_size,
                                "consumed_bytes": s.consumed_bytes,
                                "trailing_bytes": s.trailing_bytes,
                                "coverage_ratio": ratio,
                                "truncated": s.truncated,
                            })
                        })
                        .collect();

                    let mut builder = EvidenceBuilder::new(
                        "format_kaitai_inspect",
                        Subject { kind: "format".into(), sha256: Some(ksy_meta.sha256.clone()), name: Some(ksy_meta.id.clone()) },
                        Environment::builtin(ctx.session.clean_room()),
                    )
                    .summary(format!("Kaitai '{}' parsed {} sample(s) in {duration_ms}ms", ksy_meta.id, validated_samples.len()))
                    .result(json!({
                        "action": p.action,
                        "status": "ok",
                        "assurance_level": AssuranceLevel::StaticCandidate,
                        "ksy_meta": ksy_meta,
                        "duration_ms": duration_ms,
                        "coverage": coverage_ratios,
                        "worker_response": response,
                        "assertions": assertions_out,
                        "pairwise_diffs": pairwise_diffs,
                        "stderr": stderr,
                    }))
                    .authority(Authority::OriginalFiles)
                    .confidence(Confidence::Derived)
                    .assurance_level(AssuranceLevel::StaticCandidate)
                    .coverage(Coverage {
                        status: if any_trailing || any_truncated { CoverageStatus::Partial } else { CoverageStatus::Complete },
                        examined: Some(validated_samples.len() as u64),
                        total: Some(validated_samples.len() as u64),
                        next_offset: None,
                    })
                    .limitation(Limitation::new(
                        "static_candidate_only",
                        "Kaitai Struct parsing produces static candidate field interpretations; protocol semantics require separate runtime verification.",
                    ));

                    if any_trailing {
                        builder = builder.limitation(Limitation::new(
                            "trailing_unparsed_bytes",
                            "One or more samples retained unparsed trailing bytes not covered by the .ksy schema.",
                        ));
                    }
                    if any_truncated {
                        builder = builder
                            .limitation(Limitation::new("truncated_output", "Field traversal or worker output hit configured bounds; results are partial."));
                    }
                    let _ = sha256_hex(ksy_text.as_bytes());
                    Ok(ToolOutput::evidence(builder.build()?))
                }
            }
        }
    }
}

fn extract_parsed_samples(worker_resp: &Value) -> Vec<KaitaiSampleParsed> {
    let Some(arr) = worker_resp.get("results").and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .map(|item| {
            let label = item.get("sample_path").and_then(Value::as_str).unwrap_or("sample").to_string();
            let sample_size = item.get("sample_size").and_then(Value::as_u64).unwrap_or(0) as usize;
            let consumed_bytes = item.get("consumed_bytes").and_then(Value::as_u64).unwrap_or(0) as usize;
            let trailing_bytes = item.get("trailing_bytes").and_then(Value::as_u64).unwrap_or(0) as usize;
            let truncated = item.get("truncated").and_then(Value::as_bool).unwrap_or(false);
            let fields = item
                .get("fields")
                .and_then(Value::as_array)
                .map(|fs| {
                    fs.iter()
                        .filter_map(|f| {
                            Some(KaitaiFieldRecord {
                                path: f.get("path")?.as_str()?.to_string(),
                                field_type: f.get("type")?.as_str()?.to_string(),
                                value: f.get("value").cloned().unwrap_or(Value::Null),
                                start: f.get("start").and_then(Value::as_u64).map(|v| v as usize),
                                end: f.get("end").and_then(Value::as_u64).map(|v| v as usize),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            KaitaiSampleParsed { sample_label: label, sample_size, consumed_bytes, trailing_bytes, truncated, fields }
        })
        .collect()
}

fn evaluate_assertions(samples: &[KaitaiSampleParsed], assertions: &[KaitaiFieldAssertionInput]) -> Vec<Value> {
    let mut out = Vec::new();
    for sample in samples {
        let map: BTreeMap<&str, &KaitaiFieldRecord> = sample.fields.iter().map(|f| (f.path.as_str(), f)).collect();
        let mut results = Vec::new();
        for a in assertions {
            let found = map.get(a.path.as_str());
            let passed = match a.op.as_str() {
                "exists" => found.is_some(),
                "eq" => found.is_some_and(|f| a.expected.as_ref().is_some_and(|exp| &f.value == exp)),
                "type" => found.is_some_and(|f| a.expected.as_ref().and_then(Value::as_str) == Some(f.field_type.as_str())),
                _ => false,
            };
            results.push(json!({
                "path": a.path,
                "op": a.op,
                "expected": a.expected,
                "actual": found.map(|f| &f.value),
                "passed": passed,
            }));
        }
        out.push(json!({
            "sample": sample.sample_label,
            "all_passed": results.iter().all(|r| r["passed"].as_bool() == Some(true)),
            "results": results,
        }));
    }
    out
}

/// Expose file validation helper for tests if needed.
pub fn validate_ksy_path_for_test(path: &Path) -> Result<PathBuf, ToolError> {
    validate_regular_non_symlink_file(&path.display().to_string(), "ksy_path", MAX_KSY_BYTES)
}
