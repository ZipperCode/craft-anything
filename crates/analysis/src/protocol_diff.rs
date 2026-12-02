//! Pure, WASM-safe protocol comparison, origin allowlist validation, credential redaction,
//! Kaitai multi-sample field diffing, protocol sequence correlation/framing/FSM validation,
//! and finite-vector algorithm differential verification.
//!
//! Zero filesystem, network, or process dependencies — compiles cleanly for `wasm32-unknown-unknown`.

use craft_anything_evidence::{ErrorCode, ToolError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Explicit epistemic boundary for algorithm differential verification.
pub const ALGORITHM_FINITE_DOMAIN_NOTICE: &str = "Differential verification holds ONLY on the tested finite input vectors; it does NOT establish whole-domain mathematical equivalence across untested inputs.";

/// Sensitive HTTP header name fragments that MUST be redacted from logs, evidence, and diffs.
const SENSITIVE_HEADER_FRAGMENTS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "apikey",
    "api-key",
    "x-auth-token",
    "token",
    "secret",
    "password",
    "session",
];

// ============================================================================
// 1. Exact Origin Allowlist & Manual Redirect URL Resolution
// ============================================================================

/// Canonical HTTP(S) origin (`scheme://host` or `scheme://host:port` for non-default ports).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CanonicalOrigin {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub origin: String,
}

/// Parse an `http://` or `https://` URL or origin string and extract its exact canonical origin.
///
/// Rejects non-HTTP(S) schemes, userinfo (`user:pass@`), wildcards, missing hosts, and invalid ports.
pub fn parse_exact_origin(raw: &str) -> Result<CanonicalOrigin, ToolError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ToolError::invalid("URL or origin cannot be empty"));
    }
    let (scheme_raw, rest) =
        trimmed.split_once("://").ok_or_else(|| ToolError::invalid(format!("Invalid URL or origin '{trimmed}': missing 'http://' or 'https://' scheme")))?;

    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(ToolError::invalid(format!("Only http:// and https:// schemes are allowed, got '{scheme_raw}'")));
    }

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err(ToolError::invalid(format!("Missing host in URL/origin '{trimmed}'")));
    }
    if authority.contains('@') {
        return Err(ToolError::invalid("URL/origin must not embed userinfo ('user:pass@')"));
    }
    if authority.contains('*') || authority.chars().any(char::is_whitespace) {
        return Err(ToolError::invalid(format!("Wildcard or whitespace is forbidden in origin '{trimmed}'")));
    }

    let default_port: u16 = if scheme == "https" { 443 } else { 80 };
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        // IPv6 literal: [::1] or [::1]:8080
        let close = after_open.find(']').ok_or_else(|| ToolError::invalid(format!("Unclosed IPv6 bracket in '{trimmed}'")))?;
        let ipv6 = &after_open[..close];
        if ipv6.is_empty() {
            return Err(ToolError::invalid(format!("Empty IPv6 host in '{trimmed}'")));
        }
        let tail = &after_open[close + 1..];
        let port = if tail.is_empty() {
            default_port
        } else if let Some(port_str) = tail.strip_prefix(':') {
            parse_port_str(port_str, trimmed)?
        } else {
            return Err(ToolError::invalid(format!("Unexpected characters after IPv6 host in '{trimmed}'")));
        };
        (format!("[{}]", ipv6.to_ascii_lowercase()), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.is_empty() {
            return Err(ToolError::invalid(format!("Empty host in '{trimmed}'")));
        }
        (h.to_ascii_lowercase(), parse_port_str(p, trimmed)?)
    } else {
        (authority.to_ascii_lowercase(), default_port)
    };

    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(ToolError::invalid(format!("Invalid host '{host}' in '{trimmed}'")));
    }

    let origin = if port == default_port { format!("{scheme}://{host}") } else { format!("{scheme}://{host}:{port}") };
    Ok(CanonicalOrigin { scheme, host, port, origin })
}

fn parse_port_str(port_str: &str, raw: &str) -> Result<u16, ToolError> {
    if port_str.is_empty() || !port_str.chars().all(|c| c.is_ascii_digit()) {
        return Err(ToolError::invalid(format!("Invalid port '{port_str}' in '{raw}'")));
    }
    let port: u16 = port_str.parse().map_err(|_| ToolError::invalid(format!("Port out of range in '{raw}'")))?;
    if port == 0 {
        return Err(ToolError::invalid(format!("Port 0 is not valid in '{raw}'")));
    }
    Ok(port)
}

/// Validate and deduplicate a mandatory non-empty `allowed_origins` list.
/// Each entry must be a pure origin (no non-root path/query/fragment allowed to prevent false precision).
pub fn validate_allowed_origins(raw_origins: &[String]) -> Result<Vec<String>, ToolError> {
    if raw_origins.is_empty() {
        return Err(ToolError::invalid("allowed_origins is required and must contain at least one http(s) origin (e.g. ['https://api.example.com'])"));
    }
    let mut seen = BTreeSet::new();
    let mut normalized = Vec::with_capacity(raw_origins.len());
    for raw in raw_origins {
        let trimmed = raw.trim();
        let parsed = parse_exact_origin(trimmed)?;
        // Reject paths/queries/fragments beyond optional trailing '/' on allowlist entries.
        let after_scheme = trimmed.split_once("://").map(|(_, r)| r).unwrap_or("");
        if let Some(idx) = after_scheme.find(['/', '?', '#']) {
            let suffix = &after_scheme[idx..];
            if suffix != "/" {
                return Err(ToolError::invalid(format!(
                    "allowed_origins entry '{raw}' must specify an exact origin without path, query, or fragment (use '{}')",
                    parsed.origin
                )));
            }
        }
        if seen.insert(parsed.origin.clone()) {
            normalized.push(parsed.origin);
        }
    }
    Ok(normalized)
}

/// Check that `url` resolves to an exact origin present in `allowed_origins`.
pub fn assert_url_origin_allowed(url: &str, allowed_origins: &[String], label: &str) -> Result<CanonicalOrigin, ToolError> {
    let parsed = parse_exact_origin(url)?;
    if !allowed_origins.iter().any(|allowed| allowed == &parsed.origin) {
        return Err(ToolError::new(ErrorCode::BadInput, format!("{label} origin '{}' is outside allowed_origins ({:?})", parsed.origin, allowed_origins))
            .with_remediation("Add the exact target origin to `allowed_origins` only if it is explicitly authorized."));
    }
    Ok(parsed)
}

/// Resolve an HTTP `Location` redirect header against `base_url` without external URL crates.
pub fn resolve_redirect_url(base_url: &str, location: &str) -> Result<String, ToolError> {
    let loc = location.trim();
    if loc.is_empty() {
        return Err(ToolError::invalid("Empty redirect Location header"));
    }
    let base_origin = parse_exact_origin(base_url)?;
    if loc.starts_with("http://") || loc.starts_with("https://") || loc.starts_with("HTTP://") || loc.starts_with("HTTPS://") {
        let _ = parse_exact_origin(loc)?;
        return Ok(loc.to_string());
    }
    if let Some(rest) = loc.strip_prefix("//") {
        let resolved = format!("{}:{}", base_origin.scheme, format_args!("//{rest}"));
        let _ = parse_exact_origin(&resolved)?;
        return Ok(resolved);
    }
    if loc.contains("://") {
        return Err(ToolError::invalid(format!("Redirect target uses unsupported scheme: '{loc}'")));
    }
    if loc.starts_with('/') {
        return Ok(format!("{}{loc}", base_origin.origin));
    }
    // Relative path against base_url path directory
    let after_scheme = base_url.split_once("://").map(|(_, r)| r).unwrap_or("");
    let path_start = after_scheme.find('/').map(|i| &after_scheme[i..]).unwrap_or("/");
    let path_only = path_start.split(['?', '#']).next().unwrap_or("/");
    let dir = match path_only.rfind('/') {
        Some(pos) => &path_only[..=pos],
        None => "/",
    };
    Ok(format!("{}{dir}{loc}", base_origin.origin))
}

// ============================================================================
// 2. Credential Detection & Secret Redaction
// ============================================================================

/// Returns true if an HTTP header name is considered credential/secret-bearing.
pub fn is_sensitive_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    SENSITIVE_HEADER_FRAGMENTS.iter().any(|frag| lower.contains(frag))
}

/// Scrub every non-empty secret value from `text`, replacing occurrences with `[REDACTED]`.
pub fn redact_secret_text(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if secret.len() >= 4 {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    out
}

/// Redact sensitive header values and scrub known resolved secret values from all header values.
pub fn redact_headers(headers: &[(String, String)], secrets: &[String]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| if is_sensitive_header(k) { (k.clone(), "[REDACTED]".to_string()) } else { (k.clone(), redact_secret_text(v, secrets)) })
        .collect()
}

// ============================================================================
// 3. Tri-State Response Body Comparison & RFC 6901 JSON Pointer Diffs
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComparisonTruthValue {
    True,
    False,
    Unknown,
    NotApplicable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyCompleteness {
    Complete,
    Empty,
    Truncated,
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BodySnapshotMeta {
    pub completeness: BodyCompleteness,
    pub size_bytes: usize,
    pub sha256: Option<String>,
    pub content_encoding: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonFieldDiffEntry {
    pub pointer: String,
    pub kind: String,
    pub left_preview: Option<String>,
    pub right_preview: Option<String>,
    pub ignored: bool,
    pub matched_ignore_pointer: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BodyComparisonResult {
    pub raw_equal: ComparisonTruthValue,
    pub normalized_equal: ComparisonTruthValue,
    pub raw_json_equal: ComparisonTruthValue,
    pub left_completeness: BodyCompleteness,
    pub right_completeness: BodyCompleteness,
    pub left_size_bytes: usize,
    pub right_size_bytes: usize,
    pub length_delta: i64,
    pub comparison_reason: Option<String>,
    pub applied_ignore_pointers: Vec<String>,
    pub field_diffs: Vec<JsonFieldDiffEntry>,
    pub ignored_diffs: Vec<JsonFieldDiffEntry>,
    pub total_raw_diffs: usize,
    pub total_unignored_diffs: usize,
    pub total_ignored_diffs: usize,
    pub diffs_truncated: bool,
}

/// Parse an RFC 6901 JSON Pointer (`""` for root, or `"/a/b/0"`).
pub fn parse_json_pointer(pointer: &str) -> Result<Vec<String>, ToolError> {
    if pointer.is_empty() {
        return Ok(Vec::new());
    }
    if !pointer.starts_with('/') {
        return Err(ToolError::invalid(format!("Invalid RFC 6901 JSON Pointer '{pointer}': must be empty or start with '/'")));
    }
    let mut tokens = Vec::new();
    for raw in pointer[1..].split('/') {
        let mut unescaped = String::with_capacity(raw.len());
        let mut chars = raw.chars();
        while let Some(ch) = chars.next() {
            if ch == '~' {
                match chars.next() {
                    Some('0') => unescaped.push('~'),
                    Some('1') => unescaped.push('/'),
                    _ => return Err(ToolError::invalid(format!("Invalid escape sequence in JSON Pointer '{pointer}'"))),
                }
            } else {
                unescaped.push(ch);
            }
        }
        tokens.push(unescaped);
    }
    Ok(tokens)
}

fn escape_pointer_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

/// Resolve an RFC 6901 JSON Pointer against a JSON value.
pub fn resolve_json_pointer<'a>(root: &'a Value, pointer: &str) -> Result<Option<&'a Value>, ToolError> {
    let tokens = parse_json_pointer(pointer)?;
    let mut cur = root;
    for tok in tokens {
        match cur {
            Value::Object(map) => match map.get(&tok) {
                Some(next) => cur = next,
                None => return Ok(None),
            },
            Value::Array(arr) => {
                let Ok(idx) = tok.parse::<usize>() else {
                    return Ok(None);
                };
                match arr.get(idx) {
                    Some(next) => cur = next,
                    None => return Ok(None),
                }
            }
            _ => return Ok(None),
        }
    }
    Ok(Some(cur))
}

fn matching_ignore_pointer<'a>(pointer: &str, ignores: &'a [String]) -> Option<&'a str> {
    for ig in ignores {
        if ig.is_empty() || pointer == ig.as_str() {
            return Some(ig.as_str());
        }
        if pointer.starts_with(ig.as_str()) && pointer.as_bytes().get(ig.len()) == Some(&b'/') {
            return Some(ig.as_str());
        }
    }
    None
}

fn preview_json(v: &Value) -> String {
    let s = serde_json::to_string(v).unwrap_or_else(|_| "<unserializable>".to_string());
    if s.chars().count() > 160 {
        let mut cut: String = s.chars().take(157).collect();
        cut.push_str("...");
        cut
    } else {
        s
    }
}

fn collect_json_diffs(left: &Value, right: &Value, pointer: &str, ignores: &[String], out: &mut Vec<JsonFieldDiffEntry>) {
    if left == right {
        return;
    }
    let matched_ignore = matching_ignore_pointer(pointer, ignores).map(ToString::to_string);
    match (left, right) {
        (Value::Object(lmap), Value::Object(rmap)) => {
            let mut keys = BTreeSet::new();
            for k in lmap.keys() {
                keys.insert(k.as_str());
            }
            for k in rmap.keys() {
                keys.insert(k.as_str());
            }
            for k in keys {
                let child_ptr = format!("{pointer}/{}", escape_pointer_token(k));
                match (lmap.get(k), rmap.get(k)) {
                    (Some(lv), Some(rv)) => collect_json_diffs(lv, rv, &child_ptr, ignores, out),
                    (Some(lv), None) => {
                        let ig = matching_ignore_pointer(&child_ptr, ignores).map(ToString::to_string);
                        out.push(JsonFieldDiffEntry {
                            pointer: child_ptr,
                            kind: "removed".into(),
                            left_preview: Some(preview_json(lv)),
                            right_preview: None,
                            ignored: ig.is_some(),
                            matched_ignore_pointer: ig,
                        });
                    }
                    (None, Some(rv)) => {
                        let ig = matching_ignore_pointer(&child_ptr, ignores).map(ToString::to_string);
                        out.push(JsonFieldDiffEntry {
                            pointer: child_ptr,
                            kind: "added".into(),
                            left_preview: None,
                            right_preview: Some(preview_json(rv)),
                            ignored: ig.is_some(),
                            matched_ignore_pointer: ig,
                        });
                    }
                    (None, None) => {}
                }
            }
        }
        (Value::Array(larr), Value::Array(rarr)) => {
            let max_len = larr.len().max(rarr.len());
            for i in 0..max_len {
                let child_ptr = format!("{pointer}/{i}");
                match (larr.get(i), rarr.get(i)) {
                    (Some(lv), Some(rv)) => collect_json_diffs(lv, rv, &child_ptr, ignores, out),
                    (Some(lv), None) => {
                        let ig = matching_ignore_pointer(&child_ptr, ignores).map(ToString::to_string);
                        out.push(JsonFieldDiffEntry {
                            pointer: child_ptr,
                            kind: "removed".into(),
                            left_preview: Some(preview_json(lv)),
                            right_preview: None,
                            ignored: ig.is_some(),
                            matched_ignore_pointer: ig,
                        });
                    }
                    (None, Some(rv)) => {
                        let ig = matching_ignore_pointer(&child_ptr, ignores).map(ToString::to_string);
                        out.push(JsonFieldDiffEntry {
                            pointer: child_ptr,
                            kind: "added".into(),
                            left_preview: None,
                            right_preview: Some(preview_json(rv)),
                            ignored: ig.is_some(),
                            matched_ignore_pointer: ig,
                        });
                    }
                    (None, None) => {}
                }
            }
        }
        _ => {
            out.push(JsonFieldDiffEntry {
                pointer: pointer.to_string(),
                kind: "changed".into(),
                left_preview: Some(preview_json(left)),
                right_preview: Some(preview_json(right)),
                ignored: matched_ignore.is_some(),
                matched_ignore_pointer: matched_ignore,
            });
        }
    }
}

/// Compare two HTTP response bodies with strict truncation safety.
///
/// INVARIANT: If either body is `Truncated` or `Missing`, BOTH `raw_equal` and `normalized_equal`
/// MUST return `ComparisonTruthValue::Unknown` — never mistaking matching truncated prefixes for equality.
pub fn compare_response_bodies(
    left_meta: &BodySnapshotMeta,
    left_bytes: Option<&[u8]>,
    right_meta: &BodySnapshotMeta,
    right_bytes: Option<&[u8]>,
    ignore_json_pointers: &[String],
    max_diff_entries: usize,
) -> BodyComparisonResult {
    let length_delta = (right_meta.size_bytes as i64).saturating_sub(left_meta.size_bytes as i64);
    let make_simple = |raw_equal: ComparisonTruthValue,
                       normalized_equal: ComparisonTruthValue,
                       raw_json_equal: ComparisonTruthValue,
                       reason: Option<String>| BodyComparisonResult {
        raw_equal,
        normalized_equal,
        raw_json_equal,
        left_completeness: left_meta.completeness,
        right_completeness: right_meta.completeness,
        left_size_bytes: left_meta.size_bytes,
        right_size_bytes: right_meta.size_bytes,
        length_delta,
        comparison_reason: reason,
        applied_ignore_pointers: ignore_json_pointers.to_vec(),
        field_diffs: Vec::new(),
        ignored_diffs: Vec::new(),
        total_raw_diffs: 0,
        total_unignored_diffs: 0,
        total_ignored_diffs: 0,
        diffs_truncated: false,
    };

    if matches!(left_meta.completeness, BodyCompleteness::Truncated | BodyCompleteness::Missing)
        || matches!(right_meta.completeness, BodyCompleteness::Truncated | BodyCompleteness::Missing)
    {
        return make_simple(
            ComparisonTruthValue::Unknown,
            ComparisonTruthValue::Unknown,
            ComparisonTruthValue::Unknown,
            Some(format!("incomplete_body (left={:?}, right={:?})", left_meta.completeness, right_meta.completeness)),
        );
    }

    if left_meta.completeness == BodyCompleteness::Empty
        && right_meta.completeness == BodyCompleteness::Empty
        && left_meta.size_bytes == 0
        && right_meta.size_bytes == 0
    {
        return make_simple(
            ComparisonTruthValue::NotApplicable,
            ComparisonTruthValue::NotApplicable,
            ComparisonTruthValue::NotApplicable,
            Some("no_body".into()),
        );
    }

    if left_meta.completeness == BodyCompleteness::Empty
        || right_meta.completeness == BodyCompleteness::Empty
        || left_meta.size_bytes == 0
        || right_meta.size_bytes == 0
    {
        return make_simple(
            ComparisonTruthValue::False,
            ComparisonTruthValue::NotApplicable,
            ComparisonTruthValue::NotApplicable,
            Some("empty_vs_non_empty".into()),
        );
    }

    let left_ce = normalize_encoding(left_meta.content_encoding.as_deref());
    let right_ce = normalize_encoding(right_meta.content_encoding.as_deref());
    if left_ce != right_ce {
        return make_simple(
            ComparisonTruthValue::Unknown,
            ComparisonTruthValue::Unknown,
            ComparisonTruthValue::Unknown,
            Some(format!("content_encoding_mismatch (left='{left_ce}', right='{right_ce}')")),
        );
    }

    let raw_equal = if let (Some(ls), Some(rs)) = (&left_meta.sha256, &right_meta.sha256) {
        if ls.eq_ignore_ascii_case(rs) { ComparisonTruthValue::True } else { ComparisonTruthValue::False }
    } else if let (Some(lb), Some(rb)) = (left_bytes, right_bytes) {
        if lb == rb { ComparisonTruthValue::True } else { ComparisonTruthValue::False }
    } else {
        ComparisonTruthValue::Unknown
    };

    if !left_ce.is_empty() {
        return make_simple(raw_equal, ComparisonTruthValue::Unknown, ComparisonTruthValue::Unknown, Some(format!("compressed_raw_bytes ({left_ce})")));
    }

    let left_json = left_bytes.and_then(|b| std::str::from_utf8(b).ok()).and_then(|s| serde_json::from_str::<Value>(s).ok());
    let right_json = right_bytes.and_then(|b| std::str::from_utf8(b).ok()).and_then(|s| serde_json::from_str::<Value>(s).ok());
    let (Some(lj), Some(rj)) = (left_json, right_json) else {
        return make_simple(raw_equal, ComparisonTruthValue::NotApplicable, ComparisonTruthValue::NotApplicable, Some("non_json_body".into()));
    };

    let mut all_diffs = Vec::new();
    collect_json_diffs(&lj, &rj, "", ignore_json_pointers, &mut all_diffs);
    let total_raw_diffs = all_diffs.len();
    let mut unignored = Vec::new();
    let mut ignored = Vec::new();
    for d in all_diffs {
        if d.ignored {
            ignored.push(d);
        } else {
            unignored.push(d);
        }
    }
    let total_unignored_diffs = unignored.len();
    let total_ignored_diffs = ignored.len();
    let cap = max_diff_entries.max(1);
    let diffs_truncated = unignored.len() > cap || ignored.len() > cap;
    unignored.truncate(cap);
    ignored.truncate(cap);

    BodyComparisonResult {
        raw_equal,
        normalized_equal: if total_unignored_diffs == 0 { ComparisonTruthValue::True } else { ComparisonTruthValue::False },
        raw_json_equal: if total_raw_diffs == 0 { ComparisonTruthValue::True } else { ComparisonTruthValue::False },
        left_completeness: left_meta.completeness,
        right_completeness: right_meta.completeness,
        left_size_bytes: left_meta.size_bytes,
        right_size_bytes: right_meta.size_bytes,
        length_delta,
        comparison_reason: None,
        applied_ignore_pointers: ignore_json_pointers.to_vec(),
        field_diffs: unignored,
        ignored_diffs: ignored,
        total_raw_diffs,
        total_unignored_diffs,
        total_ignored_diffs,
        diffs_truncated,
    }
}

fn normalize_encoding(raw: Option<&str>) -> String {
    let lower = raw.unwrap_or("").trim().to_ascii_lowercase();
    if lower == "identity" || lower == "none" { String::new() } else { lower }
}

// ============================================================================
// 4. Algorithm Finite-Vector Differential Verification Core
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlgorithmVectorCategory {
    Boundary,
    Random,
    CapturedPayload,
}

impl AlgorithmVectorCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            AlgorithmVectorCategory::Boundary => "boundary",
            AlgorithmVectorCategory::Random => "random",
            AlgorithmVectorCategory::CapturedPayload => "captured_payload",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlgorithmVerificationMode {
    FiniteVectors,
    DifferentialReplay,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlgorithmSampleObservation {
    pub exit_code: i32,
    pub stdout_hex: String,
    pub stderr_text: String,
    #[serde(default)]
    pub side_effects: BTreeMap<String, String>,
    #[serde(default)]
    pub timed_out: bool,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlgorithmVectorPair {
    pub id: String,
    pub category: AlgorithmVectorCategory,
    pub input_preview: String,
    pub oracle: AlgorithmSampleObservation,
    pub candidate: AlgorithmSampleObservation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlgorithmSideEffectDiff {
    pub key: String,
    pub oracle: Option<String>,
    pub candidate: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlgorithmVectorOutcome {
    pub id: String,
    pub category: AlgorithmVectorCategory,
    pub input_preview: String,
    pub matched: bool,
    pub exit_code_match: bool,
    pub stdout_match: bool,
    pub stderr_match: bool,
    pub side_effects_match: bool,
    pub first_diff_byte: Option<usize>,
    pub oracle_exit_code: i32,
    pub candidate_exit_code: i32,
    pub oracle_stdout_len: usize,
    pub candidate_stdout_len: usize,
    pub side_effect_diffs: Vec<AlgorithmSideEffectDiff>,
    pub failure_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlgorithmDiffReport {
    pub verification_mode: AlgorithmVerificationMode,
    pub total_vectors: usize,
    pub matched_vectors: usize,
    pub mismatched_vectors: usize,
    pub match_ratio: f64,
    pub all_matched: bool,
    pub category_coverage: BTreeMap<String, usize>,
    pub outcomes: Vec<AlgorithmVectorOutcome>,
    pub epistemic_scope: String,
    pub proves_whole_domain_equivalence: bool,
}

fn decode_hex_bytes(hex_str: &str) -> Result<Vec<u8>, ToolError> {
    let clean: String = hex_str.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err(ToolError::invalid(format!("Invalid hex string length ({}): must be even", clean.len())));
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let pair = std::str::from_utf8(&bytes[i..i + 2]).map_err(|_| ToolError::invalid("Non-ASCII character in hex string"))?;
        let val = u8::from_str_radix(pair, 16).map_err(|_| ToolError::invalid(format!("Invalid hex byte '{pair}'")))?;
        out.push(val);
    }
    Ok(out)
}

fn first_byte_difference(a: &[u8], b: &[u8]) -> Option<usize> {
    let min_len = a.len().min(b.len());
    for i in 0..min_len {
        if a[i] != b[i] {
            return Some(i);
        }
    }
    if a.len() != b.len() { Some(min_len) } else { None }
}

/// Compare oracle vs candidate observations across a finite set of test vectors.
///
/// Explicitly bounds claims to the tested finite vectors (`proves_whole_domain_equivalence: false`).
pub fn verify_algorithm_vectors(
    mode: AlgorithmVerificationMode,
    vectors: &[AlgorithmVectorPair],
    compare_stderr: bool,
) -> Result<AlgorithmDiffReport, ToolError> {
    if vectors.is_empty() {
        return Err(ToolError::invalid("algorithm_verify requires at least one test vector"));
    }
    let mut category_coverage: BTreeMap<String, usize> = BTreeMap::new();
    let mut outcomes = Vec::with_capacity(vectors.len());
    let mut matched_vectors = 0usize;

    for v in vectors {
        *category_coverage.entry(v.category.as_str().to_string()).or_insert(0) += 1;
        let oracle_bytes = decode_hex_bytes(&v.oracle.stdout_hex)?;
        let candidate_bytes = decode_hex_bytes(&v.candidate.stdout_hex)?;

        let exit_code_match = v.oracle.exit_code == v.candidate.exit_code;
        let first_diff_byte = first_byte_difference(&oracle_bytes, &candidate_bytes);
        let stdout_match = first_diff_byte.is_none();
        let stderr_match = !compare_stderr || v.oracle.stderr_text == v.candidate.stderr_text;

        let mut side_effect_diffs = Vec::new();
        let mut keys = BTreeSet::new();
        for k in v.oracle.side_effects.keys() {
            keys.insert(k.as_str());
        }
        for k in v.candidate.side_effects.keys() {
            keys.insert(k.as_str());
        }
        for k in keys {
            let ov = v.oracle.side_effects.get(k).cloned();
            let cv = v.candidate.side_effects.get(k).cloned();
            if ov != cv {
                side_effect_diffs.push(AlgorithmSideEffectDiff { key: k.to_string(), oracle: ov, candidate: cv });
            }
        }
        let side_effects_match = side_effect_diffs.is_empty();

        let incomplete = v.oracle.timed_out || v.candidate.timed_out || v.oracle.truncated || v.candidate.truncated;
        let matched = !incomplete && exit_code_match && stdout_match && stderr_match && side_effects_match;
        if matched {
            matched_vectors += 1;
        }

        let failure_reason = if matched {
            None
        } else if v.oracle.timed_out || v.candidate.timed_out {
            Some("execution_timed_out".into())
        } else if v.oracle.truncated || v.candidate.truncated {
            Some("output_truncated_cannot_prove_equality".into())
        } else if !exit_code_match {
            Some(format!("exit_code_mismatch (oracle={}, candidate={})", v.oracle.exit_code, v.candidate.exit_code))
        } else if let Some(offset) = first_diff_byte {
            Some(format!("stdout_mismatch at byte offset {offset} (oracle_len={}, candidate_len={})", oracle_bytes.len(), candidate_bytes.len()))
        } else if !stderr_match {
            Some("stderr_mismatch".into())
        } else {
            Some(format!("side_effect_mismatch ({} differing keys)", side_effect_diffs.len()))
        };

        outcomes.push(AlgorithmVectorOutcome {
            id: v.id.clone(),
            category: v.category,
            input_preview: v.input_preview.clone(),
            matched,
            exit_code_match,
            stdout_match,
            stderr_match,
            side_effects_match,
            first_diff_byte,
            oracle_exit_code: v.oracle.exit_code,
            candidate_exit_code: v.candidate.exit_code,
            oracle_stdout_len: oracle_bytes.len(),
            candidate_stdout_len: candidate_bytes.len(),
            side_effect_diffs,
            failure_reason,
        });
    }

    let total_vectors = vectors.len();
    let mismatched_vectors = total_vectors - matched_vectors;
    let match_ratio = matched_vectors as f64 / total_vectors as f64;
    Ok(AlgorithmDiffReport {
        verification_mode: mode,
        total_vectors,
        matched_vectors,
        mismatched_vectors,
        match_ratio,
        all_matched: mismatched_vectors == 0,
        category_coverage,
        outcomes,
        epistemic_scope: ALGORITHM_FINITE_DOMAIN_NOTICE.to_string(),
        proves_whole_domain_equivalence: false,
    })
}

// ============================================================================
// 5. Protocol Sequence Correlation, State Machine Validation & Binary Framing
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationSourceKind {
    JsonPointer,
    Header,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolCorrelationRule {
    pub var_name: String,
    pub source: CorrelationSourceKind,
    /// RFC 6901 JSON Pointer (when `source == JsonPointer`) or HTTP header name (when `source == Header`).
    pub selector: String,
    #[serde(default)]
    pub sensitive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedCorrelation {
    pub var_name: String,
    pub from_step: String,
    pub source: CorrelationSourceKind,
    pub selector: String,
    pub sensitive: bool,
    pub preview: String,
}

/// Extract correlation variables from a step's headers and optional JSON response body.
/// Returns `(raw_bindings, redacted_records)` so secrets stay out of evidence summaries while
/// still usable in-memory for the next step.
pub fn extract_step_correlations(
    step_id: &str,
    rules: &[ProtocolCorrelationRule],
    response_headers: &[(String, String)],
    response_json: Option<&Value>,
) -> Result<(BTreeMap<String, String>, Vec<ExtractedCorrelation>), ToolError> {
    let mut bindings = BTreeMap::new();
    let mut records = Vec::new();
    for rule in rules {
        let name = rule.var_name.trim();
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(ToolError::invalid(format!("Invalid correlation variable name '{}'", rule.var_name)));
        }
        let extracted = match rule.source {
            CorrelationSourceKind::Header => response_headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(&rule.selector)).map(|(_, v)| v.clone()),
            CorrelationSourceKind::JsonPointer => match response_json {
                Some(doc) => resolve_json_pointer(doc, &rule.selector)?.map(json_scalar_to_string),
                None => None,
            },
        };
        if let Some(val) = extracted {
            let is_sensitive = rule.sensitive || is_sensitive_header(&rule.selector) || is_sensitive_header(name);
            let preview = if is_sensitive {
                "[REDACTED]".to_string()
            } else if val.chars().count() > 80 {
                let mut s: String = val.chars().take(77).collect();
                s.push_str("...");
                s
            } else {
                val.clone()
            };
            bindings.insert(name.to_string(), val);
            records.push(ExtractedCorrelation {
                var_name: name.to_string(),
                from_step: step_id.to_string(),
                source: rule.source.clone(),
                selector: rule.selector.clone(),
                sensitive: is_sensitive,
                preview,
            });
        }
    }
    Ok((bindings, records))
}

fn json_scalar_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_string(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

/// Substitute `{{var_name}}` placeholders using extracted step bindings.
/// Fails explicitly if a referenced placeholder is unbound (never silently sends literal `{{...}}`).
pub fn substitute_template_vars(template: &str, bindings: &BTreeMap<String, String>) -> Result<(String, Vec<String>), ToolError> {
    let mut out = String::with_capacity(template.len());
    let mut used = Vec::new();
    let mut rest = template;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 2..];
        let Some(close) = after_open.find("}}") else {
            return Err(ToolError::invalid(format!("Unclosed template placeholder in '{template}'")));
        };
        let var_name = after_open[..close].trim();
        let val = bindings
            .get(var_name)
            .ok_or_else(|| ToolError::invalid(format!("Unresolved protocol_sequence variable '{{{{{var_name}}}}}' (not extracted by any earlier step)")))?;
        out.push_str(val);
        if !used.iter().any(|u| u == var_name) {
            used.push(var_name.to_string());
        }
        rest = &after_open[close + 2..];
    }
    out.push_str(rest);
    Ok((out, used))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolTransitionRule {
    pub from: String,
    pub message_type: String,
    #[serde(default)]
    pub direction: Option<String>,
    pub to: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolTransitionModel {
    pub initial_state: String,
    pub transitions: Vec<ProtocolTransitionRule>,
    #[serde(default)]
    pub accepting_states: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolOrderedMessage {
    pub session_id: String,
    pub message_type: String,
    #[serde(default)]
    pub direction: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolTransitionIssue {
    pub session_id: String,
    pub message_index: usize,
    pub state: String,
    pub message_type: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolSessionTrace {
    pub session_id: String,
    pub final_state: String,
    pub accepted: bool,
    pub valid: bool,
    pub transitions_applied: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolTransitionValidation {
    pub valid: bool,
    pub sessions: Vec<ProtocolSessionTrace>,
    pub issues: Vec<ProtocolTransitionIssue>,
}

/// Strictly validate ordered protocol messages against an explicit transition model.
/// Never guesses transitions or performs implicit error recovery.
pub fn validate_protocol_transitions(messages: &[ProtocolOrderedMessage], model: &ProtocolTransitionModel) -> Result<ProtocolTransitionValidation, ToolError> {
    if model.initial_state.trim().is_empty() {
        return Err(ToolError::invalid("ProtocolTransitionModel requires non-empty initial_state"));
    }
    if model.transitions.is_empty() {
        return Err(ToolError::invalid("ProtocolTransitionModel requires at least one transition"));
    }
    let mut by_session: BTreeMap<&str, Vec<(usize, &ProtocolOrderedMessage)>> = BTreeMap::new();
    for (idx, msg) in messages.iter().enumerate() {
        by_session.entry(msg.session_id.as_str()).or_default().push((idx, msg));
    }

    let mut sessions = Vec::new();
    let mut issues = Vec::new();

    for (sid, msgs) in by_session {
        let mut state = model.initial_state.clone();
        let mut session_valid = true;
        let mut applied = 0usize;
        for (idx, msg) in msgs {
            let matched: Vec<&ProtocolTransitionRule> = model
                .transitions
                .iter()
                .filter(|t| {
                    t.from == state
                        && t.message_type == msg.message_type
                        && match &t.direction {
                            Some(dir) => msg.direction.as_deref() == Some(dir.as_str()),
                            None => true,
                        }
                })
                .collect();

            match matched.as_slice() {
                [only] => {
                    state = only.to.clone();
                    applied += 1;
                }
                [] => {
                    session_valid = false;
                    issues.push(ProtocolTransitionIssue {
                        session_id: sid.to_string(),
                        message_index: idx,
                        state: state.clone(),
                        message_type: msg.message_type.clone(),
                        reason: format!("No transition from state '{state}' on message '{}'", msg.message_type),
                    });
                }
                _ => {
                    session_valid = false;
                    issues.push(ProtocolTransitionIssue {
                        session_id: sid.to_string(),
                        message_index: idx,
                        state: state.clone(),
                        message_type: msg.message_type.clone(),
                        reason: format!("Ambiguous transitions from state '{state}' on message '{}'", msg.message_type),
                    });
                }
            }
        }
        let accepted = model.accepting_states.is_empty() || model.accepting_states.iter().any(|s| s == &state);
        if !accepted {
            session_valid = false;
            issues.push(ProtocolTransitionIssue {
                session_id: sid.to_string(),
                message_index: messages.len(),
                state: state.clone(),
                message_type: "<end_of_session>".into(),
                reason: format!("Final state '{state}' is not in accepting_states {:?}", model.accepting_states),
            });
        }
        sessions.push(ProtocolSessionTrace { session_id: sid.to_string(), final_state: state, accepted, valid: session_valid, transitions_applied: applied });
    }

    Ok(ProtocolTransitionValidation { valid: issues.is_empty(), sessions, issues })
}

// ============================================================================
// 6. Kaitai Multi-Sample Field Diffing & Coverage
// ============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KaitaiFieldRecord {
    pub path: String,
    #[serde(rename = "type")]
    pub field_type: String,
    pub value: Value,
    #[serde(default)]
    pub start: Option<usize>,
    #[serde(default)]
    pub end: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KaitaiSampleParsed {
    pub sample_label: String,
    pub sample_size: usize,
    pub consumed_bytes: usize,
    pub trailing_bytes: usize,
    pub truncated: bool,
    pub fields: Vec<KaitaiFieldRecord>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KaitaiFieldDiffEntry {
    pub path: String,
    pub kind: String,
    pub left_value: Option<Value>,
    pub right_value: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KaitaiMultiSampleDiff {
    pub baseline_label: String,
    pub candidate_label: String,
    pub baseline_coverage_ratio: f64,
    pub candidate_coverage_ratio: f64,
    pub matched_fields: usize,
    pub differing_fields: usize,
    pub diffs: Vec<KaitaiFieldDiffEntry>,
    pub limitations: Vec<String>,
}

/// Compare parsed Kaitai field lists across two samples and compute byte coverage + limitations.
pub fn diff_kaitai_samples(baseline: &KaitaiSampleParsed, candidate: &KaitaiSampleParsed) -> KaitaiMultiSampleDiff {
    let base_map: BTreeMap<&str, &KaitaiFieldRecord> = baseline.fields.iter().map(|f| (f.path.as_str(), f)).collect();
    let cand_map: BTreeMap<&str, &KaitaiFieldRecord> = candidate.fields.iter().map(|f| (f.path.as_str(), f)).collect();

    let mut all_paths = BTreeSet::new();
    for k in base_map.keys() {
        all_paths.insert(*k);
    }
    for k in cand_map.keys() {
        all_paths.insert(*k);
    }

    let mut diffs = Vec::new();
    let mut matched_fields = 0usize;

    for path in all_paths {
        match (base_map.get(path), cand_map.get(path)) {
            (Some(l), Some(r)) => {
                if l.value == r.value && l.field_type == r.field_type {
                    matched_fields += 1;
                } else {
                    diffs.push(KaitaiFieldDiffEntry {
                        path: path.to_string(),
                        kind: "changed".into(),
                        left_value: Some(l.value.clone()),
                        right_value: Some(r.value.clone()),
                    });
                }
            }
            (Some(l), None) => {
                diffs.push(KaitaiFieldDiffEntry { path: path.to_string(), kind: "removed".into(), left_value: Some(l.value.clone()), right_value: None })
            }
            (None, Some(r)) => {
                diffs.push(KaitaiFieldDiffEntry { path: path.to_string(), kind: "added".into(), left_value: None, right_value: Some(r.value.clone()) })
            }
            (None, None) => {}
        }
    }

    let mut limitations = Vec::new();
    if baseline.trailing_bytes > 0 {
        limitations.push(format!("Baseline sample '{}' has {} unparsed trailing bytes.", baseline.sample_label, baseline.trailing_bytes));
    }
    if candidate.trailing_bytes > 0 {
        limitations.push(format!("Candidate sample '{}' has {} unparsed trailing bytes.", candidate.sample_label, candidate.trailing_bytes));
    }
    if baseline.truncated || candidate.truncated {
        limitations.push("One or more samples hit field/depth/output truncation limits; unseen fields were not compared.".into());
    }
    limitations.push(
        "Kaitai schema parsing yields static candidate field structures only; semantic protocol meaning requires separate runtime or spec verification.".into(),
    );

    let baseline_coverage_ratio =
        if baseline.sample_size == 0 { 1.0 } else { (baseline.consumed_bytes.min(baseline.sample_size) as f64) / (baseline.sample_size as f64) };
    let candidate_coverage_ratio =
        if candidate.sample_size == 0 { 1.0 } else { (candidate.consumed_bytes.min(candidate.sample_size) as f64) / (candidate.sample_size as f64) };

    KaitaiMultiSampleDiff {
        baseline_label: baseline.sample_label.clone(),
        candidate_label: candidate.sample_label.clone(),
        baseline_coverage_ratio,
        candidate_coverage_ratio,
        matched_fields,
        differing_fields: diffs.len(),
        diffs,
        limitations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exact_origin_allowlist_and_redirect_resolution() {
        let allowed = validate_allowed_origins(&["https://API.Example.com:443".into(), "http://127.0.0.1:8080/".into()]).unwrap();
        assert_eq!(allowed, vec!["https://api.example.com", "http://127.0.0.1:8080"]);

        assert!(assert_url_origin_allowed("https://api.example.com/v1/login", &allowed, "baseline").is_ok());
        assert!(assert_url_origin_allowed("https://api.example.com:8443/v1/login", &allowed, "baseline").is_err());
        assert!(assert_url_origin_allowed("https://evil.example.com/v1/login", &allowed, "baseline").is_err());
        assert!(validate_allowed_origins(&["https://api.example.com/v1".into()]).is_err());

        let rel = resolve_redirect_url("http://127.0.0.1:8080/api/start", "/api/next").unwrap();
        assert_eq!(rel, "http://127.0.0.1:8080/api/next");
        assert!(assert_url_origin_allowed(&rel, &allowed, "redirect").is_ok());

        let cross = resolve_redirect_url("http://127.0.0.1:8080/api/start", "https://attacker.invalid/steal").unwrap();
        assert!(assert_url_origin_allowed(&cross, &allowed, "redirect").is_err());
    }

    #[test]
    fn truncated_body_comparison_returns_unknown() {
        let left_meta = BodySnapshotMeta { completeness: BodyCompleteness::Truncated, size_bytes: 16, sha256: None, content_encoding: None };
        let right_meta = BodySnapshotMeta { completeness: BodyCompleteness::Truncated, size_bytes: 16, sha256: None, content_encoding: None };
        let res = compare_response_bodies(&left_meta, Some(br#"{"ok":true,"a":1}"#), &right_meta, Some(br#"{"ok":true,"a":1}"#), &[], 50);
        assert_eq!(res.raw_equal, ComparisonTruthValue::Unknown);
        assert_eq!(res.normalized_equal, ComparisonTruthValue::Unknown);
    }

    #[test]
    fn algorithm_vectors_detect_single_mismatch_and_bound_scope() {
        let pairs = vec![
            AlgorithmVectorPair {
                id: "vec_boundary_0".into(),
                category: AlgorithmVectorCategory::Boundary,
                input_preview: "00".into(),
                oracle: AlgorithmSampleObservation {
                    exit_code: 0,
                    stdout_hex: "deadbeef".into(),
                    stderr_text: String::new(),
                    side_effects: BTreeMap::new(),
                    timed_out: false,
                    truncated: false,
                },
                candidate: AlgorithmSampleObservation {
                    exit_code: 0,
                    stdout_hex: "deadbeef".into(),
                    stderr_text: String::new(),
                    side_effects: BTreeMap::new(),
                    timed_out: false,
                    truncated: false,
                },
            },
            AlgorithmVectorPair {
                id: "vec_random_1".into(),
                category: AlgorithmVectorCategory::Random,
                input_preview: "a1b2".into(),
                oracle: AlgorithmSampleObservation {
                    exit_code: 0,
                    stdout_hex: "01020304".into(),
                    stderr_text: String::new(),
                    side_effects: BTreeMap::new(),
                    timed_out: false,
                    truncated: false,
                },
                candidate: AlgorithmSampleObservation {
                    exit_code: 0,
                    stdout_hex: "0102ff04".into(),
                    stderr_text: String::new(),
                    side_effects: BTreeMap::new(),
                    timed_out: false,
                    truncated: false,
                },
            },
        ];
        let report = verify_algorithm_vectors(AlgorithmVerificationMode::FiniteVectors, &pairs, false).unwrap();
        assert!(!report.all_matched);
        assert_eq!(report.matched_vectors, 1);
        assert_eq!(report.mismatched_vectors, 1);
        assert_eq!(report.outcomes[1].first_diff_byte, Some(2));
        assert!(!report.proves_whole_domain_equivalence);
    }

    #[test]
    fn protocol_sequence_correlation_and_redaction() {
        let rules = vec![
            ProtocolCorrelationRule { var_name: "nonce".into(), source: CorrelationSourceKind::JsonPointer, selector: "/data/nonce".into(), sensitive: false },
            ProtocolCorrelationRule {
                var_name: "session_token".into(),
                source: CorrelationSourceKind::JsonPointer,
                selector: "/data/token".into(),
                sensitive: true,
            },
        ];
        let body = json!({"data": {"nonce": "n-42", "token": "super-secret-value-999"}});
        let (bindings, records) = extract_step_correlations("step1", &rules, &[], Some(&body)).unwrap();
        assert_eq!(bindings.get("nonce").map(String::as_str), Some("n-42"));
        assert_eq!(bindings.get("session_token").map(String::as_str), Some("super-secret-value-999"));
        assert_eq!(records[1].preview, "[REDACTED]");

        let (resolved, used) = substitute_template_vars("https://api.example.com/step2?n={{nonce}}", &bindings).unwrap();
        assert_eq!(resolved, "https://api.example.com/step2?n=n-42");
        assert_eq!(used, vec!["nonce"]);
    }
}
