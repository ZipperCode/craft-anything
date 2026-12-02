//! Origin-allowlisted HTTP replay (`network_replay`) and multi-step protocol sequence modeling,
//! correlation extraction, state-machine validation, and replay (`protocol_sequence`).
//!
//! Security & epistemic invariants:
//! - Deep-mode only (excluded from `clean_room.rs`) with honest `ACCESSES_NETWORK` Effects.
//! - Exact origin allowlist (`allowed_origins`) strictly enforced on baseline, all variants, every
//!   protocol step, and EVERY manual redirect hop — cross-origin redirects are blocked immediately.
//! - Credentials accepted ONLY via environment variable names (`auth_header_env`, `header_env_map`)
//!   or protected credential file reference (`credential_file`). Plaintext secrets in sensitive
//!   request headers are rejected, and all resolved secrets are scrubbed from logs, evidence, and
//!   summaries.
//! - Full pre-validation of baseline + all variants happens BEFORE sending any HTTP request.
//! - Response bodies are strictly bounded; any truncated response body comparison MUST return
//!   `ComparisonTruthValue::Unknown` (never false-equal on matching truncated prefixes).

use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_analysis::protocol_diff::{
    BodyCompleteness, BodySnapshotMeta, ComparisonTruthValue, CorrelationSourceKind, ProtocolCorrelationRule, ProtocolOrderedMessage, ProtocolTransitionModel,
    ProtocolTransitionRule, assert_url_origin_allowed, compare_response_bodies, extract_step_correlations, is_sensitive_header, parse_json_pointer,
    redact_headers, redact_secret_text, resolve_redirect_url, substitute_template_vars, validate_allowed_origins, validate_protocol_transitions,
};
use craft_anything_engines::protocol_workers::{HttpReplaySpec, execute_http_replay};
use craft_anything_evidence::{AssuranceLevel, Authority, Confidence, Coverage, CoverageStatus, Environment, EvidenceBuilder, Limitation, Subject, ToolError};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

const ALLOWED_METHODS: &[&str] = &["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];
const DEFAULT_MAX_RESPONSE_BYTES: usize = 256 * 1024;
const HARD_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 20;
const MAX_TIMEOUT_SECS: u64 = 120;
const MAX_VARIANTS: usize = 10;
const MAX_SEQUENCE_STEPS: usize = 32;

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: "network_replay",
            title: "Origin-allowlisted HTTP replay & differential response comparison",
            summary: "Replay a baseline HTTP request and optional variants (`replay`) or compare captured responses offline (`compare`). Enforces exact `allowed_origins`, full pre-validation before any request is sent, credential binding strictly by env var or protected credential file (redacted in all outputs), manual redirect control blocking cross-origin jumps, bounded response bodies, and `Unknown` diff results whenever response bodies are truncated.",
            beginner: "Safely replay an HTTP request and variants against allowlisted origins and diff responses.",
            toolset: Toolset::Browser,
            effects: Effects::MUTATES_SESSION | Effects::ACCESSES_NETWORK | Effects::CARRIES_TARGET_CONTENT,
            requires: Requires::Nothing,
            input_schema: schema_of::<NetworkReplayParams>,
            run: network_replay,
        },
        ToolSpec {
            id: "protocol_sequence",
            title: "Multi-step protocol state machine modeling, correlation extraction & replay",
            summary: "Model multi-step protocol flows (`model`), execute sequential HTTP replay with step-to-step variable extraction/substitution (`replay`), or validate ordered messages against an explicit finite state machine (`validate_transitions`). Enforces exact `allowed_origins` and credential redaction on every step.",
            beginner: "Model, validate, or replay a multi-step protocol sequence with variable correlation between steps.",
            toolset: Toolset::Browser,
            effects: Effects::MUTATES_SESSION | Effects::ACCESSES_NETWORK | Effects::CARRIES_TARGET_CONTENT,
            requires: Requires::Nothing,
            input_schema: schema_of::<ProtocolSequenceParams>,
            run: protocol_sequence,
        },
    ]
}

// ============================================================================
// 1. network_replay
// ============================================================================

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NetworkReplayAction {
    #[default]
    Replay,
    Compare,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReplayRequestInput {
    #[serde(default)]
    pub name: Option<String>,
    pub url: String,
    #[serde(default = "d_get")]
    pub method: String,
    /// Non-sensitive headers ONLY. Sensitive headers (Authorization/Cookie/X-Api-Key/Token/Secret)
    /// MUST be passed via `auth_header_env`, `header_env_map`, or `credential_file`.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
    /// Environment variable name holding the `Authorization` header value.
    #[serde(default)]
    pub auth_header_env: Option<String>,
    /// Map of header name -> environment variable name holding secret header values.
    #[serde(default)]
    pub header_env_map: BTreeMap<String, String>,
    /// Path to a protected JSON file mapping header names to credential values (never echoed).
    #[serde(default)]
    pub credential_file: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OfflineBodySnapshotInput {
    pub completeness: BodyCompletenessSchema,
    pub size_bytes: usize,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub content_encoding: Option<String>,
    #[serde(default)]
    pub body_utf8: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BodyCompletenessSchema {
    Complete,
    Empty,
    Truncated,
    Missing,
}

impl From<BodyCompletenessSchema> for BodyCompleteness {
    fn from(v: BodyCompletenessSchema) -> Self {
        match v {
            BodyCompletenessSchema::Complete => BodyCompleteness::Complete,
            BodyCompletenessSchema::Empty => BodyCompleteness::Empty,
            BodyCompletenessSchema::Truncated => BodyCompleteness::Truncated,
            BodyCompletenessSchema::Missing => BodyCompleteness::Missing,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkReplayParams {
    #[serde(default)]
    pub action: NetworkReplayAction,
    /// Mandatory exact origin allowlist for `replay` (e.g. `["https://api.example.com"]`).
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    #[serde(default)]
    pub baseline_request: Option<ReplayRequestInput>,
    #[serde(default)]
    pub variant_requests: Vec<ReplayRequestInput>,
    /// Follow redirects ONLY when the target stays inside `allowed_origins` (default false: manual inspection).
    #[serde(default)]
    pub follow_same_origin_redirects: bool,
    #[serde(default = "d_max_redirects")]
    pub max_redirects: usize,
    #[serde(default = "d_max_response_bytes")]
    pub max_response_bytes: usize,
    /// RFC 6901 JSON Pointers to ignore in normalized body diffs (e.g. `["/timestamp", "/nonce"]`).
    #[serde(default)]
    pub ignore_json_pointers: Vec<String>,
    #[serde(default = "d_timeout")]
    pub timeout: u64,
    // Offline compare inputs (`action: "compare"`)
    #[serde(default)]
    pub left_body: Option<OfflineBodySnapshotInput>,
    #[serde(default)]
    pub right_body: Option<OfflineBodySnapshotInput>,
}

fn d_get() -> String {
    "GET".into()
}
fn d_max_redirects() -> usize {
    5
}
fn d_max_response_bytes() -> usize {
    DEFAULT_MAX_RESPONSE_BYTES
}
fn d_timeout() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

struct PreparedRequest {
    name: String,
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    resolved_secrets: Vec<String>,
}

fn validate_and_prepare_request(req: &ReplayRequestInput, default_name: &str, allowed_origins: &[String]) -> Result<PreparedRequest, ToolError> {
    let name = req.name.clone().unwrap_or_else(|| default_name.to_string());
    let method = req.method.trim().to_ascii_uppercase();
    if !ALLOWED_METHODS.contains(&method.as_str()) {
        return Err(ToolError::invalid(format!("Request '{name}' uses unsupported HTTP method '{}'", req.method)));
    }
    let _ = assert_url_origin_allowed(&req.url, allowed_origins, &format!("request '{name}'"))?;

    let mut headers = Vec::new();
    let mut resolved_secrets = Vec::new();

    // Reject plaintext secrets placed directly into sensitive headers.
    for (k, v) in &req.headers {
        if is_sensitive_header(k) {
            return Err(ToolError::invalid(format!(
                "Request '{name}' must not pass plaintext secret in sensitive header '{k}'; supply credentials via `auth_header_env`, `header_env_map`, or `credential_file`."
            )));
        }
        headers.push((k.clone(), v.clone()));
    }

    if let Some(env_name) = req.auth_header_env.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        validate_env_var_name(env_name)?;
        let val = std::env::var(env_name)
            .map_err(|_| ToolError::invalid(format!("Credential environment variable '{env_name}' referenced by `auth_header_env` is not set")))?;
        resolved_secrets.push(val.clone());
        headers.push(("Authorization".to_string(), val));
    }

    for (hdr, env_name) in &req.header_env_map {
        let env_trimmed = env_name.trim();
        validate_env_var_name(env_trimmed)?;
        let val = std::env::var(env_trimmed)
            .map_err(|_| ToolError::invalid(format!("Credential environment variable '{env_trimmed}' for header '{hdr}' is not set")))?;
        resolved_secrets.push(val.clone());
        headers.push((hdr.clone(), val));
    }

    if let Some(cred_path) = req.credential_file.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let map = load_protected_credential_file(Path::new(cred_path))?;
        for (hdr, val) in map {
            resolved_secrets.push(val.clone());
            headers.push((hdr, val));
        }
    }

    Ok(PreparedRequest { name, method, url: req.url.clone(), headers, body: req.body.as_ref().map(|s| s.as_bytes().to_vec()), resolved_secrets })
}

fn validate_env_var_name(name: &str) -> Result<(), ToolError> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(ToolError::invalid(format!("Invalid environment variable name '{name}'")));
    }
    Ok(())
}

fn load_protected_credential_file(path: &Path) -> Result<BTreeMap<String, String>, ToolError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| ToolError::io(path.display(), e))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(ToolError::invalid("credential_file must be a regular non-symlink file"));
    }
    if meta.len() > 64 * 1024 {
        return Err(ToolError::invalid("credential_file exceeds 64 KiB limit"));
    }
    let text = std::fs::read_to_string(path).map_err(|e| ToolError::io(path.display(), e))?;
    let parsed: BTreeMap<String, String> =
        serde_json::from_str(&text).map_err(|_| ToolError::invalid("credential_file must be a JSON object mapping header names to string values"))?;
    Ok(parsed)
}

fn network_replay(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: NetworkReplayParams = parse_params(params)?;
    for ptr in &p.ignore_json_pointers {
        let _ = parse_json_pointer(ptr)?;
    }

    if p.action == NetworkReplayAction::Compare {
        let left = p.left_body.as_ref().ok_or_else(|| ToolError::invalid("compare requires `left_body`"))?;
        let right = p.right_body.as_ref().ok_or_else(|| ToolError::invalid("compare requires `right_body`"))?;
        let left_meta = BodySnapshotMeta {
            completeness: left.completeness.into(),
            size_bytes: left.size_bytes,
            sha256: left.sha256.clone(),
            content_encoding: left.content_encoding.clone(),
        };
        let right_meta = BodySnapshotMeta {
            completeness: right.completeness.into(),
            size_bytes: right.size_bytes,
            sha256: right.sha256.clone(),
            content_encoding: right.content_encoding.clone(),
        };
        let cmp = compare_response_bodies(
            &left_meta,
            left.body_utf8.as_deref().map(str::as_bytes),
            &right_meta,
            right.body_utf8.as_deref().map(str::as_bytes),
            &p.ignore_json_pointers,
            50,
        );
        let ev = EvidenceBuilder::new(
            "network_replay",
            Subject { kind: "http_compare".into(), sha256: None, name: Some("offline_compare".into()) },
            Environment::builtin(ctx.session.clean_room()),
        )
        .summary(format!("Response body compare: raw_equal={:?}, normalized_equal={:?}", cmp.raw_equal, cmp.normalized_equal))
        .result(json!({ "action": "compare", "comparison": cmp }))
        .authority(Authority::OriginalFiles)
        .confidence(Confidence::Derived)
        .assurance_level(AssuranceLevel::StaticCandidate)
        .coverage(Coverage::complete(2))
        .build()?;
        return Ok(ToolOutput::evidence(ev));
    }

    // Active replay path:
    // 1. Strict exact origin allowlist.
    let allowed_origins = validate_allowed_origins(&p.allowed_origins)?;
    let baseline_in = p.baseline_request.as_ref().ok_or_else(|| ToolError::invalid("replay requires `baseline_request`"))?;
    if p.variant_requests.len() > MAX_VARIANTS {
        return Err(ToolError::invalid(format!("At most {MAX_VARIANTS} variant_requests are allowed")));
    }

    // 2. Full pre-validation of baseline AND ALL variants BEFORE sending any HTTP traffic!
    let baseline = validate_and_prepare_request(baseline_in, "baseline", &allowed_origins)?;
    let mut variants = Vec::with_capacity(p.variant_requests.len());
    for (idx, v) in p.variant_requests.iter().enumerate() {
        variants.push(validate_and_prepare_request(v, &format!("variant_{}", idx + 1), &allowed_origins)?);
    }

    let mut all_secrets = baseline.resolved_secrets.clone();
    for v in &variants {
        all_secrets.extend(v.resolved_secrets.iter().cloned());
    }

    let max_response_bytes = p.max_response_bytes.clamp(1, HARD_MAX_RESPONSE_BYTES);
    let timeout = Duration::from_secs(p.timeout.clamp(1, MAX_TIMEOUT_SECS));

    let origin_check = |u: &str, allowed: &[String]| assert_url_origin_allowed(u, allowed, "http_replay").map(|_| ());
    let base_res = execute_http_replay(
        &HttpReplaySpec {
            method: baseline.method.clone(),
            url: baseline.url.clone(),
            headers: baseline.headers.clone(),
            body: baseline.body.clone(),
            allowed_origins: allowed_origins.clone(),
            follow_same_origin_redirects: p.follow_same_origin_redirects,
            max_redirects: p.max_redirects,
            max_response_bytes,
            timeout,
        },
        &origin_check,
        &resolve_redirect_url,
    )
    .map_err(|e| scrub_tool_error(e, &all_secrets))?;

    let base_completeness = completeness_of(&base_res);
    let base_meta = BodySnapshotMeta {
        completeness: base_completeness,
        size_bytes: base_res.body_size_bytes,
        sha256: base_res.body_sha256.clone(),
        content_encoding: find_header(&base_res.headers, "content-encoding"),
    };

    let mut variant_reports = Vec::with_capacity(variants.len());
    let mut any_truncated = base_res.body_truncated;

    for v in &variants {
        let v_res = execute_http_replay(
            &HttpReplaySpec {
                method: v.method.clone(),
                url: v.url.clone(),
                headers: v.headers.clone(),
                body: v.body.clone(),
                allowed_origins: allowed_origins.clone(),
                follow_same_origin_redirects: p.follow_same_origin_redirects,
                max_redirects: p.max_redirects,
                max_response_bytes,
                timeout,
            },
            &origin_check,
            &resolve_redirect_url,
        )
        .map_err(|e| scrub_tool_error(e, &all_secrets))?;

        if v_res.body_truncated {
            any_truncated = true;
        }
        let v_meta = BodySnapshotMeta {
            completeness: completeness_of(&v_res),
            size_bytes: v_res.body_size_bytes,
            sha256: v_res.body_sha256.clone(),
            content_encoding: find_header(&v_res.headers, "content-encoding"),
        };
        let body_diff = compare_response_bodies(&base_meta, Some(&base_res.body_bytes), &v_meta, Some(&v_res.body_bytes), &p.ignore_json_pointers, 50);
        variant_reports.push(json!({
            "name": v.name,
            "request_method": v.method,
            "request_url": redact_secret_text(&v.url, &all_secrets),
            "request_headers": redact_headers(&v.headers, &all_secrets),
            "status": v_res.status,
            "status_changed": v_res.status != base_res.status,
            "final_url": redact_secret_text(&v_res.final_url, &all_secrets),
            "redirect_chain": v_res.redirect_chain.iter().map(|u| redact_secret_text(u, &all_secrets)).collect::<Vec<_>>(),
            "response_headers": redact_headers(&v_res.headers, &all_secrets),
            "body_size_bytes": v_res.body_size_bytes,
            "body_truncated": v_res.body_truncated,
            "body_preview": redact_secret_text(&String::from_utf8_lossy(&v_res.body_bytes[..v_res.body_bytes.len().min(1024)]), &all_secrets),
            "diff_against_baseline": body_diff,
            "duration_ms": v_res.duration_ms,
        }));
    }

    let mut builder = EvidenceBuilder::new(
        "network_replay",
        Subject { kind: "http_endpoint".into(), sha256: None, name: Some(redact_secret_text(&baseline.url, &all_secrets)) },
        Environment::builtin(ctx.session.clean_room()),
    )
    .summary(format!(
        "network_replay {} {} -> HTTP {} (+{} variants)",
        baseline.method,
        redact_secret_text(&baseline.url, &all_secrets),
        base_res.status,
        variant_reports.len()
    ))
    .result(json!({
        "action": "replay",
        "allowed_origins": allowed_origins,
        "baseline": {
            "name": baseline.name,
            "request_method": baseline.method,
            "request_url": redact_secret_text(&baseline.url, &all_secrets),
            "request_headers": redact_headers(&baseline.headers, &all_secrets),
            "status": base_res.status,
            "final_url": redact_secret_text(&base_res.final_url, &all_secrets),
            "redirect_chain": base_res.redirect_chain.iter().map(|u| redact_secret_text(u, &all_secrets)).collect::<Vec<_>>(),
            "response_headers": redact_headers(&base_res.headers, &all_secrets),
            "body_size_bytes": base_res.body_size_bytes,
            "body_truncated": base_res.body_truncated,
            "body_completeness": base_completeness,
            "body_sha256": base_res.body_sha256,
            "body_preview": redact_secret_text(&String::from_utf8_lossy(&base_res.body_bytes[..base_res.body_bytes.len().min(1024)]), &all_secrets),
            "duration_ms": base_res.duration_ms,
        },
        "variants": variant_reports,
        "credentials_redacted": true,
    }))
    .authority(Authority::OurRun)
    .confidence(Confidence::Observed)
    .assurance_level(AssuranceLevel::DynamicCallObservation)
    .coverage(Coverage {
        status: if any_truncated { CoverageStatus::Partial } else { CoverageStatus::Complete },
        examined: Some((1 + variants.len()) as u64),
        total: Some((1 + variants.len()) as u64),
        next_offset: None,
    });

    if any_truncated {
        builder = builder.limitation(Limitation::new(
            "response_body_truncated",
            format!("One or more response bodies exceeded max_response_bytes ({max_response_bytes}); truncated body comparisons report Unknown."),
        ));
    }
    Ok(ToolOutput::evidence(builder.build()?))
}

fn completeness_of(res: &craft_anything_engines::protocol_workers::HttpReplayResult) -> BodyCompleteness {
    if res.body_truncated {
        BodyCompleteness::Truncated
    } else if res.body_size_bytes == 0 {
        BodyCompleteness::Empty
    } else {
        BodyCompleteness::Complete
    }
}

fn find_header(headers: &[(String, String)], name: &str) -> Option<String> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone())
}

fn scrub_tool_error(mut err: ToolError, secrets: &[String]) -> ToolError {
    err.message = redact_secret_text(&err.message, secrets);
    err
}

// ============================================================================
// 2. protocol_sequence
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolSequenceAction {
    Model,
    Replay,
    ValidateTransitions,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SequenceExtractRuleInput {
    pub var_name: String,
    /// `"json_pointer"` or `"header"`.
    pub source: String,
    pub selector: String,
    #[serde(default)]
    pub sensitive: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProtocolStepInput {
    pub step_id: String,
    pub url: String,
    #[serde(default = "d_get")]
    pub method: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub extract: Vec<SequenceExtractRuleInput>,
    /// Optional recorded response headers for offline `model` action.
    #[serde(default)]
    pub recorded_response_headers: BTreeMap<String, String>,
    /// Optional recorded JSON response body for offline `model` action.
    #[serde(default)]
    pub recorded_response_json: Option<Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TransitionRuleInput {
    pub from: String,
    pub message_type: String,
    #[serde(default)]
    pub direction: Option<String>,
    pub to: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TransitionModelInput {
    pub initial_state: String,
    pub transitions: Vec<TransitionRuleInput>,
    #[serde(default)]
    pub accepting_states: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OrderedMessageInput {
    pub session_id: String,
    pub message_type: String,
    #[serde(default)]
    pub direction: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProtocolSequenceParams {
    pub action: ProtocolSequenceAction,
    /// Mandatory exact origin allowlist for `model` and `replay`.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    #[serde(default)]
    pub steps: Vec<ProtocolStepInput>,
    #[serde(default)]
    pub initial_vars: BTreeMap<String, String>,
    #[serde(default)]
    pub follow_same_origin_redirects: bool,
    #[serde(default = "d_max_response_bytes")]
    pub max_response_bytes: usize,
    #[serde(default = "d_timeout")]
    pub timeout: u64,
    // State machine validation inputs (`validate_transitions`)
    #[serde(default)]
    pub model: Option<TransitionModelInput>,
    #[serde(default)]
    pub messages: Vec<OrderedMessageInput>,
}

fn convert_rules(rules: &[SequenceExtractRuleInput]) -> Result<Vec<ProtocolCorrelationRule>, ToolError> {
    rules
        .iter()
        .map(|r| {
            let source = match r.source.trim().to_ascii_lowercase().as_str() {
                "json_pointer" => CorrelationSourceKind::JsonPointer,
                "header" => CorrelationSourceKind::Header,
                other => return Err(ToolError::invalid(format!("Unknown extract source '{other}' (expected 'json_pointer' or 'header')"))),
            };
            Ok(ProtocolCorrelationRule { var_name: r.var_name.clone(), source, selector: r.selector.clone(), sensitive: r.sensitive })
        })
        .collect()
}

fn protocol_sequence(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ProtocolSequenceParams = parse_params(params)?;

    match p.action {
        ProtocolSequenceAction::ValidateTransitions => {
            let m = p.model.as_ref().ok_or_else(|| ToolError::invalid("validate_transitions requires `model`"))?;
            let model = ProtocolTransitionModel {
                initial_state: m.initial_state.clone(),
                transitions: m
                    .transitions
                    .iter()
                    .map(|t| ProtocolTransitionRule {
                        from: t.from.clone(),
                        message_type: t.message_type.clone(),
                        direction: t.direction.clone(),
                        to: t.to.clone(),
                    })
                    .collect(),
                accepting_states: m.accepting_states.clone(),
            };
            let msgs: Vec<ProtocolOrderedMessage> = p
                .messages
                .iter()
                .map(|msg| ProtocolOrderedMessage {
                    session_id: msg.session_id.clone(),
                    message_type: msg.message_type.clone(),
                    direction: msg.direction.clone(),
                })
                .collect();
            let validation = validate_protocol_transitions(&msgs, &model)?;
            let ev = EvidenceBuilder::new(
                "protocol_sequence",
                Subject { kind: "protocol_fsm".into(), sha256: None, name: Some(model.initial_state.clone()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary(format!("Protocol FSM validation: valid={} ({} session(s))", validation.valid, validation.sessions.len()))
            .result(json!({ "action": "validate_transitions", "validation": validation }))
            .authority(Authority::OriginalFiles)
            .confidence(Confidence::Derived)
            .assurance_level(AssuranceLevel::StaticCandidate)
            .coverage(Coverage::complete(msgs.len() as u64))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }

        ProtocolSequenceAction::Model | ProtocolSequenceAction::Replay => {
            let allowed_origins = validate_allowed_origins(&p.allowed_origins)?;
            if p.steps.is_empty() || p.steps.len() > MAX_SEQUENCE_STEPS {
                return Err(ToolError::invalid(format!("protocol_sequence requires 1..={MAX_SEQUENCE_STEPS} steps")));
            }

            // Pre-validate every step's method, static origin (when URL has no origin template),
            // and reject plaintext credentials in non-template sensitive headers.
            for step in &p.steps {
                let method = step.method.trim().to_ascii_uppercase();
                if !ALLOWED_METHODS.contains(&method.as_str()) {
                    return Err(ToolError::invalid(format!("Step '{}' uses unsupported HTTP method '{}'", step.step_id, step.method)));
                }
                if !step.url.contains("{{") {
                    let _ = assert_url_origin_allowed(&step.url, &allowed_origins, &format!("step '{}'", step.step_id))?;
                }
                for (hk, hv) in &step.headers {
                    if is_sensitive_header(hk) && !hv.contains("{{") {
                        return Err(ToolError::invalid(format!(
                            "Step '{}' header '{hk}' cannot embed plaintext secrets directly; bind from an extracted variable (`{{{{var}}}}`) instead.",
                            step.step_id
                        )));
                    }
                }
            }

            let mut vars = p.initial_vars.clone();
            let mut secrets: Vec<String> = Vec::new();
            for (k, v) in &vars {
                if is_sensitive_header(k) {
                    secrets.push(v.clone());
                }
            }
            let mut step_records = Vec::with_capacity(p.steps.len());
            let mut edges = Vec::new();
            let mut producer_of: BTreeMap<String, String> = BTreeMap::new();
            let max_response_bytes = p.max_response_bytes.clamp(1, HARD_MAX_RESPONSE_BYTES);
            let timeout = Duration::from_secs(p.timeout.clamp(1, MAX_TIMEOUT_SECS));

            for step in &p.steps {
                let (resolved_url, url_vars) = substitute_template_vars(&step.url, &vars)?;
                let _ = assert_url_origin_allowed(&resolved_url, &allowed_origins, &format!("step '{}'", step.step_id))?;

                let mut used_vars = url_vars;
                let mut resolved_headers = Vec::new();
                for (hk, hv) in &step.headers {
                    let (rv, hv_vars) = substitute_template_vars(hv, &vars)?;
                    for u in hv_vars {
                        if !used_vars.contains(&u) {
                            used_vars.push(u);
                        }
                    }
                    resolved_headers.push((hk.clone(), rv));
                }
                let resolved_body = match &step.body {
                    Some(b) => {
                        let (rb, bv) = substitute_template_vars(b, &vars)?;
                        for u in bv {
                            if !used_vars.contains(&u) {
                                used_vars.push(u);
                            }
                        }
                        Some(rb)
                    }
                    None => None,
                };

                for u in &used_vars {
                    if let Some(from_step) = producer_of.get(u) {
                        edges.push(json!({ "from_step": from_step, "to_step": step.step_id, "var_name": u }));
                    }
                }

                let rules = convert_rules(&step.extract)?;
                let (status_opt, resp_headers, resp_json, body_truncated) = if p.action == ProtocolSequenceAction::Model {
                    let hdrs: Vec<(String, String)> = step.recorded_response_headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                    (None, hdrs, step.recorded_response_json.clone(), false)
                } else {
                    let origin_check = |u: &str, allowed: &[String]| assert_url_origin_allowed(u, allowed, &step.step_id).map(|_| ());
                    let res = execute_http_replay(
                        &HttpReplaySpec {
                            method: step.method.to_ascii_uppercase(),
                            url: resolved_url.clone(),
                            headers: resolved_headers.clone(),
                            body: resolved_body.as_ref().map(|s| s.as_bytes().to_vec()),
                            allowed_origins: allowed_origins.clone(),
                            follow_same_origin_redirects: p.follow_same_origin_redirects,
                            max_redirects: 5,
                            max_response_bytes,
                            timeout,
                        },
                        &origin_check,
                        &resolve_redirect_url,
                    )
                    .map_err(|e| scrub_tool_error(e, &secrets))?;
                    let parsed_json =
                        if res.body_truncated { None } else { std::str::from_utf8(&res.body_bytes).ok().and_then(|s| serde_json::from_str::<Value>(s).ok()) };
                    (Some(res.status), res.headers, parsed_json, res.body_truncated)
                };

                let (new_bindings, extracted_records) = extract_step_correlations(&step.step_id, &rules, &resp_headers, resp_json.as_ref())?;
                for rec in &extracted_records {
                    if rec.sensitive
                        && let Some(raw_val) = new_bindings.get(&rec.var_name)
                    {
                        secrets.push(raw_val.clone());
                    }
                    producer_of.insert(rec.var_name.clone(), step.step_id.clone());
                }
                vars.extend(new_bindings);

                step_records.push(json!({
                    "step_id": step.step_id,
                    "method": step.method.to_ascii_uppercase(),
                    "url": redact_secret_text(&resolved_url, &secrets),
                    "request_headers": redact_headers(&resolved_headers, &secrets),
                    "consumed_vars": used_vars,
                    "http_status": status_opt,
                    "response_headers": redact_headers(&resp_headers, &secrets),
                    "body_truncated": body_truncated,
                    "extracted": extracted_records,
                }));
            }

            let ev = EvidenceBuilder::new(
                "protocol_sequence",
                Subject { kind: "protocol_sequence".into(), sha256: None, name: Some(format!("{}_steps", p.steps.len())) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary(format!("protocol_sequence({:?}) processed {} step(s) with {} dependency edge(s)", p.action, step_records.len(), edges.len()))
            .result(json!({
                "action": p.action,
                "allowed_origins": allowed_origins,
                "steps": step_records,
                "dependency_edges": edges,
                "credentials_redacted": true,
            }))
            .authority(if p.action == ProtocolSequenceAction::Replay { Authority::OurRun } else { Authority::OriginalFiles })
            .confidence(if p.action == ProtocolSequenceAction::Replay { Confidence::Observed } else { Confidence::Derived })
            .assurance_level(if p.action == ProtocolSequenceAction::Replay { AssuranceLevel::DynamicCallObservation } else { AssuranceLevel::StaticCandidate })
            .coverage(Coverage::complete(step_records.len() as u64))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }
    }
}

/// Helper re-export to verify truth value enum in tests.
pub const fn is_unknown_comparison(v: ComparisonTruthValue) -> bool {
    matches!(v, ComparisonTruthValue::Unknown)
}
