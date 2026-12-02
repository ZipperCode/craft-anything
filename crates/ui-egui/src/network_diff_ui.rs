//! Protocol replay / sequence differential view & Algorithm differential verification matrix.
//!
//! Renders real structured JSON results from:
//! - `network_replay` (replay baseline vs variant side-by-side diffs & offline body compare)
//! - `protocol_sequence` (multi-step correlation timeline, dependency edges & FSM validation)
//! - `runtime_captures_compare` (terminal / exit / events / filesystem capture diffs)
//! - `algorithm_verify` (finite-vector verification metrics, epistemic boundary notice & counterexample table)

use crate::i18n::{tr, trf};
use crate::theme::{self, Tokens};
use crate::{CraftApp, icons, widgets};
use craft_anything_engine::evidence::Evidence;
use egui::{Color32, RichText, Stroke, Ui};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Sensitive key fragments that must never be displayed unredacted in protocol diffs.
const SENSITIVE_KEY_FRAGMENTS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "apikey",
    "api-key",
    "api_key",
    "x-auth-token",
    "token",
    "secret",
    "password",
    "passwd",
    "session",
];

/// Signature / integrity-related field fragments highlighted distinctly in protocol diffs.
const SIGNATURE_KEY_FRAGMENTS: &[&str] = &["sign", "sig", "hmac", "nonce", "timestamp", "digest", "checksum", "mac"];

/// UI state owned by `CraftApp` for the Network Diff & Algorithm Verification views.
#[derive(Debug, Clone, Default)]
pub struct NetworkDiffState {
    pub selected_evidence_id: Option<String>,
    pub selected_variant_idx: usize,
    pub failures_only: bool,
    pub show_ignored_diffs: bool,
}

/// Diff classification for a single header, query parameter, or JSON field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffChangeKind {
    Added,
    Removed,
    Modified,
    Unchanged,
}

impl DiffChangeKind {
    pub const fn symbol(self) -> &'static str {
        match self {
            DiffChangeKind::Added => "+",
            DiffChangeKind::Removed => "-",
            DiffChangeKind::Modified => "~",
            DiffChangeKind::Unchanged => "=",
        }
    }

    pub fn color(self, t: &Tokens) -> Color32 {
        match self {
            DiffChangeKind::Added => t.success,
            DiffChangeKind::Removed => t.danger,
            DiffChangeKind::Modified => t.warning,
            DiffChangeKind::Unchanged => t.text_dim,
        }
    }
}

/// One diffed key/value pair across baseline and variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvDiffRow {
    pub key: String,
    pub left: Option<String>,
    pub right: Option<String>,
    pub kind: DiffChangeKind,
    pub is_signature: bool,
    pub redacted: bool,
}

/// Returns true when `operation` is handled by `network_diff_ui`.
pub fn is_protocol_or_algorithm_operation(op: &str) -> bool {
    matches!(op, "network_replay" | "protocol_sequence" | "runtime_captures_compare" | "algorithm_verify")
}

/// Returns true when `operation` belongs in the Network diff center view.
pub fn is_network_diff_operation(op: &str) -> bool {
    matches!(op, "network_replay" | "protocol_sequence" | "runtime_captures_compare")
}

/// Defense-in-depth redaction check for header/query keys.
pub fn is_sensitive_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    SENSITIVE_KEY_FRAGMENTS.iter().any(|frag| lower.contains(frag))
}

/// Whether a header/query/body field is signature-related.
pub fn is_signature_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    SIGNATURE_KEY_FRAGMENTS.iter().any(|frag| lower.contains(frag))
}

fn sanitize_field_value(key: &str, value: &str) -> (String, bool) {
    if is_sensitive_key(key) {
        if value.contains("[REDACTED]") || value.contains("<redacted:") { (value.to_string(), true) } else { ("[REDACTED]".to_string(), true) }
    } else {
        (value.to_string(), false)
    }
}

/// Extract header pairs from either `[["K", "V"], ...]` or `{"K": "V"}` JSON representations.
pub fn extract_headers(v: Option<&Value>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(v) = v else { return map };
    match v {
        Value::Array(arr) => {
            for item in arr {
                if let Some(pair) = item.as_array()
                    && pair.len() >= 2
                    && let (Some(k), Some(val)) = (pair[0].as_str(), pair[1].as_str())
                {
                    map.insert(k.to_string(), val.to_string());
                } else if let Some(obj) = item.as_object()
                    && let (Some(k), Some(val)) = (obj.get("name").or_else(|| obj.get("key")).and_then(Value::as_str), obj.get("value").and_then(Value::as_str))
                {
                    map.insert(k.to_string(), val.to_string());
                }
            }
        }
        Value::Object(obj) => {
            for (k, val) in obj {
                let s = match val {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                map.insert(k.clone(), s);
            }
        }
        _ => {}
    }
    map
}

/// Extract query string parameters from a URL into a deterministic sorted map.
pub fn extract_query_params(url: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some((_, query_part)) = url.split_once('?') else { return map };
    let query = query_part.split('#').next().unwrap_or(query_part);
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(k.to_string(), v.to_string());
    }
    map
}

/// Compute a structured side-by-side diff of two key-value maps, enforcing redaction on sensitive keys.
pub fn diff_kv_maps(left: &BTreeMap<String, String>, right: &BTreeMap<String, String>) -> Vec<KvDiffRow> {
    let mut all_keys = BTreeSet::new();
    for k in left.keys() {
        all_keys.insert(k.as_str());
    }
    for k in right.keys() {
        all_keys.insert(k.as_str());
    }
    let mut rows = Vec::with_capacity(all_keys.len());
    for k in all_keys {
        let is_sig = is_signature_key(k);
        match (left.get(k), right.get(k)) {
            (Some(l), Some(r)) => {
                let (ls, l_red) = sanitize_field_value(k, l);
                let (rs, r_red) = sanitize_field_value(k, r);
                let kind = if l == r { DiffChangeKind::Unchanged } else { DiffChangeKind::Modified };
                rows.push(KvDiffRow { key: k.to_string(), left: Some(ls), right: Some(rs), kind, is_signature: is_sig, redacted: l_red || r_red });
            }
            (Some(l), None) => {
                let (ls, l_red) = sanitize_field_value(k, l);
                rows.push(KvDiffRow { key: k.to_string(), left: Some(ls), right: None, kind: DiffChangeKind::Removed, is_signature: is_sig, redacted: l_red });
            }
            (None, Some(r)) => {
                let (rs, r_red) = sanitize_field_value(k, r);
                rows.push(KvDiffRow { key: k.to_string(), left: None, right: Some(rs), kind: DiffChangeKind::Added, is_signature: is_sig, redacted: r_red });
            }
            (None, None) => {}
        }
    }
    // Sort changed & signature-related entries first for faster reverse-engineering triage.
    rows.sort_by_key(|r| (r.kind == DiffChangeKind::Unchanged, !r.is_signature, r.key.clone()));
    rows
}

/// Parsed algorithm verification summary for UI rendering and assertions.
#[derive(Debug, Clone, PartialEq)]
pub struct AlgorithmVerifySummary {
    pub verification_mode: String,
    pub total_vectors: usize,
    pub matched_vectors: usize,
    pub mismatched_vectors: usize,
    pub match_ratio: f64,
    pub all_matched: bool,
    pub proves_whole_domain_equivalence: bool,
    pub epistemic_scope: String,
    pub epistemic_limits: Vec<String>,
    pub category_coverage: Vec<(String, usize)>,
    pub outcomes: Vec<AlgorithmOutcomeRow>,
}

/// One parsed vector outcome row from `algorithm_verify`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmOutcomeRow {
    pub id: String,
    pub category: String,
    pub input_preview: String,
    pub matched: bool,
    pub oracle_exit_code: i64,
    pub candidate_exit_code: i64,
    pub oracle_stdout_len: usize,
    pub candidate_stdout_len: usize,
    pub first_diff_byte: Option<usize>,
    pub failure_reason: Option<String>,
    pub side_effect_diffs: Vec<(String, Option<String>, Option<String>)>,
}

/// Extract a typed `AlgorithmVerifySummary` from real `algorithm_verify` evidence JSON.
pub fn parse_algorithm_verify(ev: &Evidence) -> Option<AlgorithmVerifySummary> {
    if ev.operation != "algorithm_verify" {
        return None;
    }
    let report = ev.result.get("report").or(Some(&ev.result))?;
    let total_vectors = report.get("total_vectors").and_then(Value::as_u64)? as usize;
    let matched_vectors = report.get("matched_vectors").and_then(Value::as_u64).unwrap_or(0) as usize;
    let mismatched_vectors = report.get("mismatched_vectors").and_then(Value::as_u64).unwrap_or(total_vectors.saturating_sub(matched_vectors) as u64) as usize;
    let match_ratio = report
        .get("match_ratio")
        .and_then(Value::as_f64)
        .unwrap_or_else(|| if total_vectors == 0 { 0.0 } else { matched_vectors as f64 / total_vectors as f64 });
    let all_matched = report.get("all_matched").and_then(Value::as_bool).unwrap_or(mismatched_vectors == 0);
    let verification_mode = report.get("verification_mode").and_then(Value::as_str).unwrap_or("finite_vectors").to_string();
    let proves_whole_domain_equivalence = report.get("proves_whole_domain_equivalence").and_then(Value::as_bool).unwrap_or(false);
    let epistemic_scope = report
        .get("epistemic_scope")
        .and_then(Value::as_str)
        .unwrap_or("Differential verification holds ONLY on the tested finite input vectors; it does NOT establish whole-domain mathematical equivalence.")
        .to_string();

    let mut epistemic_limits = Vec::new();
    if let Some(arr) = ev.result.get("epistemic_limits").or_else(|| report.get("epistemic_limits")).and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str()
                && !s.trim().is_empty()
            {
                epistemic_limits.push(s.trim().to_string());
            }
        }
    }
    for lim in &ev.limitations {
        if !lim.message.trim().is_empty() && !epistemic_limits.iter().any(|existing| existing == &lim.message) && lim.message != epistemic_scope {
            epistemic_limits.push(lim.message.clone());
        }
    }

    let mut category_coverage = Vec::new();
    if let Some(cov_map) = report.get("category_coverage").or_else(|| ev.result.get("coverage")).and_then(Value::as_object) {
        for (k, v) in cov_map {
            if let Some(n) = v.as_u64() {
                category_coverage.push((k.clone(), n as usize));
            }
        }
    }

    let mut outcomes = Vec::new();
    if let Some(arr) = report.get("outcomes").and_then(Value::as_array) {
        for item in arr {
            let Some(obj) = item.as_object() else { continue };
            let id = obj.get("id").and_then(Value::as_str).unwrap_or("vector").to_string();
            let category = obj.get("category").and_then(Value::as_str).unwrap_or("boundary").to_string();
            let input_preview = obj.get("input_preview").and_then(Value::as_str).unwrap_or("").to_string();
            let matched = obj.get("matched").and_then(Value::as_bool).unwrap_or(false);
            let oracle_exit_code = obj.get("oracle_exit_code").and_then(Value::as_i64).unwrap_or(0);
            let candidate_exit_code = obj.get("candidate_exit_code").and_then(Value::as_i64).unwrap_or(0);
            let oracle_stdout_len = obj.get("oracle_stdout_len").and_then(Value::as_u64).unwrap_or(0) as usize;
            let candidate_stdout_len = obj.get("candidate_stdout_len").and_then(Value::as_u64).unwrap_or(0) as usize;
            let first_diff_byte = obj.get("first_diff_byte").and_then(Value::as_u64).map(|v| v as usize);
            let failure_reason = obj.get("failure_reason").and_then(Value::as_str).map(str::to_string);
            let side_effect_diffs = obj
                .get("side_effect_diffs")
                .and_then(Value::as_array)
                .map(|diffs| {
                    diffs
                        .iter()
                        .filter_map(|d| {
                            let key = d.get("key")?.as_str()?.to_string();
                            let o = d.get("oracle").and_then(Value::as_str).map(str::to_string);
                            let c = d.get("candidate").and_then(Value::as_str).map(str::to_string);
                            Some((key, o, c))
                        })
                        .collect()
                })
                .unwrap_or_default();
            outcomes.push(AlgorithmOutcomeRow {
                id,
                category,
                input_preview,
                matched,
                oracle_exit_code,
                candidate_exit_code,
                oracle_stdout_len,
                candidate_stdout_len,
                first_diff_byte,
                failure_reason,
                side_effect_diffs,
            });
        }
    }
    // Sort counterexamples (failed vectors) to the top by default, preserving deterministic order.
    outcomes.sort_by_key(|o| o.matched);

    Some(AlgorithmVerifySummary {
        verification_mode,
        total_vectors,
        matched_vectors,
        mismatched_vectors,
        match_ratio,
        all_matched,
        proves_whole_domain_equivalence,
        epistemic_scope,
        epistemic_limits,
        category_coverage,
        outcomes,
    })
}

/// Show the Network tab protocol replay / sequence / capture diff workspace.
///
/// Returns `true` when at least one protocol diff record was rendered (so `workbench.rs` knows
/// whether to show the fallback generic view).
pub fn show_network_tab(app: &mut CraftApp, ui: &mut Ui) -> bool {
    let t = Tokens::get(ui.ctx());
    let records: Vec<Evidence> = app.view.ledger.iter().filter(|e| is_network_diff_operation(&e.operation)).cloned().collect();
    if records.is_empty() {
        return false;
    }

    let selected_id =
        app.network_diff.selected_evidence_id.as_ref().filter(|id| records.iter().any(|r| &r.id == *id)).cloned().unwrap_or_else(|| records[0].id.clone());

    let mut open_tool: Option<&'static str> = None;
    ui.horizontal_wrapped(|ui| {
        icons::show(ui, "network", theme::icon::SM, t.accent);
        ui.label(theme::label_text(&tr("Protocol replay & diff"), theme::CAPTION).color(t.text));
        widgets::pill(ui, &records.len().to_string(), t.text_dim, t.raised);
        if records.len() > 1 {
            let current_label =
                records.iter().find(|r| r.id == selected_id).map(|r| format!("{} · {}", r.operation, r.id)).unwrap_or_else(|| selected_id.clone());
            widgets::combo(ui, widgets::dropdown("net-diff-select"), 280.0, &current_label, |ui| {
                for r in &records {
                    let lbl = format!("{} · {}", r.operation, r.id);
                    if ui.selectable_label(r.id == selected_id, lbl).clicked() {
                        app.network_diff.selected_evidence_id = Some(r.id.clone());
                        app.network_diff.selected_variant_idx = 0;
                    }
                }
            });
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if widgets::secondary(ui, Some("refresh-cw"), "Run network replay").clicked() {
                open_tool = Some("network_replay");
            }
            if widgets::secondary(ui, Some("workflow"), "Run protocol sequence").clicked() {
                open_tool = Some("protocol_sequence");
            }
        });
    });
    ui.add_space(theme::space::SM);

    if let Some(ev) = records.iter().find(|r| r.id == selected_id) {
        egui::ScrollArea::vertical().id_salt("network-diff-scroll").auto_shrink([false, false]).show(ui, |ui| {
            show_evidence_diff_view(ui, ev, &mut app.network_diff);
        });
    }

    if let Some(tool_id) = open_tool {
        app.open_toolbox_tool(tool_id);
    }
    true
}

/// Render the structured diff or verification matrix for a single evidence record (`Result` or `Network` tab).
pub fn show_evidence_diff_view(ui: &mut Ui, ev: &Evidence, state: &mut NetworkDiffState) -> bool {
    let t = Tokens::get(ui.ctx());
    match ev.operation.as_str() {
        "network_replay" => {
            render_network_replay(ui, &t, ev, state);
            true
        }
        "protocol_sequence" => {
            render_protocol_sequence(ui, &t, ev);
            true
        }
        "runtime_captures_compare" => {
            render_runtime_captures_compare(ui, &t, ev);
            true
        }
        "algorithm_verify" => {
            render_algorithm_verify(ui, &t, ev, state);
            true
        }
        _ => false,
    }
}

fn render_diff_badge(ui: &mut Ui, kind: DiffChangeKind, t: &Tokens) {
    let col = kind.color(t);
    widgets::pill(ui, kind.symbol(), col, t.raised);
}

fn render_network_replay(ui: &mut Ui, t: &Tokens, ev: &Evidence, state: &mut NetworkDiffState) {
    let action = ev.result.get("action").and_then(Value::as_str).unwrap_or("replay");

    // Offline compare action (`network_replay` with `action: "compare"`)
    if action == "compare" {
        if let Some(cmp) = ev.result.get("comparison") {
            render_body_comparison_card(ui, t, cmp, state);
        }
        return;
    }

    let Some(baseline) = ev.result.get("baseline") else {
        ui.label(RichText::new(tr("No baseline replay payload present.")).color(t.text_dim));
        return;
    };
    let variants = ev.result.get("variants").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);

    // Header badge bar: credentials redaction guarantee + allowed origins + variant selector.
    widgets::panel(t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            icons::show(ui, "shield-check", theme::icon::SM, t.success);
            widgets::pill(ui, &tr("Credentials redacted"), t.success, t.raised);
            if let Some(origins) = ev.result.get("allowed_origins").and_then(Value::as_array) {
                for o in origins.iter().filter_map(Value::as_str).take(4) {
                    widgets::pill(ui, o, t.accent_ink, t.raised);
                }
            }
            if !variants.is_empty() {
                let idx = state.selected_variant_idx.min(variants.len().saturating_sub(1));
                let v_name = variants[idx].get("name").and_then(Value::as_str).unwrap_or("variant");
                widgets::combo(ui, widgets::dropdown("replay-variant-select"), 220.0, v_name, |ui| {
                    for (i, v) in variants.iter().enumerate() {
                        let name = v.get("name").and_then(Value::as_str).unwrap_or("variant");
                        let status = v.get("status").and_then(Value::as_u64).unwrap_or(0);
                        if ui.selectable_label(i == idx, format!("{name} (HTTP {status})")).clicked() {
                            state.selected_variant_idx = i;
                        }
                    }
                });
            }
        });
    });

    ui.add_space(theme::space::SM);

    let variant = variants.get(state.selected_variant_idx.min(variants.len().saturating_sub(1)));

    // Side-by-side summary card: Baseline vs Variant (Status, Latency, Method/URL, Body size).
    let base_status = baseline.get("status").and_then(Value::as_u64).unwrap_or(0);
    let base_ms = baseline.get("duration_ms").and_then(Value::as_u64).unwrap_or(0);
    let base_method = baseline.get("request_method").and_then(Value::as_str).unwrap_or("GET");
    let base_url = baseline.get("request_url").and_then(Value::as_str).unwrap_or("");
    let base_size = baseline.get("body_size_bytes").and_then(Value::as_u64).unwrap_or(0);

    widgets::panel(t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(theme::label_text(&tr("Baseline vs Replay comparison"), theme::CAPTION).color(t.text));
        ui.add_space(theme::space::XS);
        ui.columns(2, |cols| {
            // Left: Baseline
            cols[0].group(|ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    widgets::pill(ui, &tr("Baseline"), t.accent_ink, t.raised);
                    widgets::pill(ui, &format!("HTTP {base_status}"), t.text, t.raised);
                    widgets::pill(ui, &format!("{base_ms} ms"), t.text_dim, t.raised);
                    widgets::pill(ui, &format!("{base_size} B"), t.text_dim, t.raised);
                });
                ui.add(egui::Label::new(RichText::new(format!("{base_method} {base_url}")).font(theme::mono(theme::TINY)).color(t.text_dim)).wrap());
            });
            // Right: Selected Variant
            cols[1].group(|ui| {
                ui.set_width(ui.available_width());
                if let Some(v) = variant {
                    let v_status = v.get("status").and_then(Value::as_u64).unwrap_or(0);
                    let v_ms = v.get("duration_ms").and_then(Value::as_u64).unwrap_or(0);
                    let v_method = v.get("request_method").and_then(Value::as_str).unwrap_or("GET");
                    let v_url = v.get("request_url").and_then(Value::as_str).unwrap_or("");
                    let v_size = v.get("body_size_bytes").and_then(Value::as_u64).unwrap_or(0);
                    let status_changed = v_status != base_status;
                    let delta_ms = (v_ms as i64) - (base_ms as i64);
                    ui.horizontal_wrapped(|ui| {
                        widgets::pill(ui, v.get("name").and_then(Value::as_str).unwrap_or("Variant"), t.accent_ink, t.raised);
                        if status_changed {
                            render_diff_badge(ui, DiffChangeKind::Modified, t);
                        }
                        widgets::pill(ui, &format!("HTTP {v_status}"), if status_changed { t.warning } else { t.success }, t.raised);
                        let delta_str = if delta_ms >= 0 { format!("{v_ms} ms (+{delta_ms} ms)") } else { format!("{v_ms} ms ({delta_ms} ms)") };
                        widgets::pill(ui, &delta_str, if delta_ms.abs() > 100 { t.warning } else { t.text_dim }, t.raised);
                        widgets::pill(ui, &format!("{v_size} B"), t.text_dim, t.raised);
                    });
                    ui.add(egui::Label::new(RichText::new(format!("{v_method} {v_url}")).font(theme::mono(theme::TINY)).color(t.text_dim)).wrap());
                } else {
                    ui.label(RichText::new(tr("No replay variant recorded (baseline only).")).color(t.text_dim).size(theme::CAPTION));
                }
            });
        });
    });

    if let Some(v) = variant {
        // Query parameters diff
        let left_q = extract_query_params(base_url);
        let right_q = extract_query_params(v.get("request_url").and_then(Value::as_str).unwrap_or(""));
        if !left_q.is_empty() || !right_q.is_empty() {
            ui.add_space(theme::space::SM);
            render_kv_diff_section(ui, t, "query", &tr("Query parameters"), &diff_kv_maps(&left_q, &right_q));
        }

        // Request headers diff
        let left_rh = extract_headers(baseline.get("request_headers"));
        let right_rh = extract_headers(v.get("request_headers"));
        if !left_rh.is_empty() || !right_rh.is_empty() {
            ui.add_space(theme::space::SM);
            render_kv_diff_section(ui, t, "req-headers", &tr("Request headers"), &diff_kv_maps(&left_rh, &right_rh));
        }

        // Response headers diff
        let left_sh = extract_headers(baseline.get("response_headers"));
        let right_sh = extract_headers(v.get("response_headers"));
        if !left_sh.is_empty() || !right_sh.is_empty() {
            ui.add_space(theme::space::SM);
            render_kv_diff_section(ui, t, "resp-headers", &tr("Response headers"), &diff_kv_maps(&left_sh, &right_sh));
        }

        // Body diff card
        if let Some(diff) = v.get("diff_against_baseline") {
            ui.add_space(theme::space::SM);
            render_body_comparison_card(ui, t, diff, state);
        }

        // Side-by-side body previews
        let left_prev = baseline.get("body_preview").and_then(Value::as_str).unwrap_or("");
        let right_prev = v.get("body_preview").and_then(Value::as_str).unwrap_or("");
        if !left_prev.is_empty() || !right_prev.is_empty() {
            ui.add_space(theme::space::SM);
            widgets::panel(t).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(theme::label_text(&tr("Response body preview"), theme::CAPTION).color(t.text));
                ui.add_space(theme::space::XS);
                ui.columns(2, |cols| {
                    egui::Frame::new().fill(t.code_bg).corner_radius(t.r_sm()).inner_margin(theme::pad::TIGHT).show(&mut cols[0], |ui| {
                        ui.label(RichText::new(tr("Baseline")).color(t.text_faint).size(theme::TINY));
                        ui.add(egui::Label::new(RichText::new(left_prev).font(theme::mono(theme::TINY)).color(t.text)).wrap());
                    });
                    egui::Frame::new().fill(t.code_bg).corner_radius(t.r_sm()).inner_margin(theme::pad::TIGHT).show(&mut cols[1], |ui| {
                        ui.label(RichText::new(tr("Replay")).color(t.text_faint).size(theme::TINY));
                        ui.add(egui::Label::new(RichText::new(right_prev).font(theme::mono(theme::TINY)).color(t.text)).wrap());
                    });
                });
            });
        }
    }
}

fn render_kv_diff_section(ui: &mut Ui, t: &Tokens, id_key: &str, title: &str, rows: &[KvDiffRow]) {
    let changed = rows.iter().filter(|r| r.kind != DiffChangeKind::Unchanged).count();
    widgets::panel(t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.label(theme::label_text(title, theme::CAPTION).color(t.text));
            widgets::pill(ui, &trf("{n} changed", &[("n", &changed.to_string())]), if changed > 0 { t.warning } else { t.text_dim }, t.raised);
        });
        ui.add_space(theme::space::XS);
        egui::Grid::new(format!("kv-diff-{id_key}")).num_columns(4).spacing([8.0, 4.0]).striped(true).show(ui, |ui| {
            ui.label(RichText::new(tr("Change")).color(t.text_faint).size(theme::TINY));
            ui.label(RichText::new(tr("Field")).color(t.text_faint).size(theme::TINY));
            ui.label(RichText::new(tr("Baseline")).color(t.text_faint).size(theme::TINY));
            ui.label(RichText::new(tr("Replay")).color(t.text_faint).size(theme::TINY));
            ui.end_row();

            for r in rows {
                render_diff_badge(ui, r.kind, t);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&r.key).font(theme::mono(theme::TINY)).color(if r.is_signature { t.accent_ink } else { t.text }));
                    if r.is_signature {
                        widgets::pill(ui, &tr("Signature"), t.accent_ink, t.accent_soft);
                    }
                    if r.redacted {
                        widgets::pill(ui, &tr("Redacted"), t.success, t.raised);
                    }
                });
                ui.add(
                    egui::Label::new(
                        RichText::new(r.left.as_deref().unwrap_or("—")).font(theme::mono(theme::TINY)).color(if r.kind == DiffChangeKind::Removed {
                            t.danger
                        } else {
                            t.text_dim
                        }),
                    )
                    .wrap(),
                );
                ui.add(egui::Label::new(RichText::new(r.right.as_deref().unwrap_or("—")).font(theme::mono(theme::TINY)).color(r.kind.color(t))).wrap());
                ui.end_row();
            }
        });
    });
}

fn truth_color(val: &str, t: &Tokens) -> Color32 {
    match val {
        "true" => t.success,
        "false" => t.danger,
        "unknown" => t.warning,
        _ => t.text_dim,
    }
}

fn render_body_comparison_card(ui: &mut Ui, t: &Tokens, cmp: &Value, state: &mut NetworkDiffState) {
    let raw_eq = cmp.get("raw_equal").and_then(Value::as_str).unwrap_or("unknown");
    let norm_eq = cmp.get("normalized_equal").and_then(Value::as_str).unwrap_or("unknown");
    let left_comp = cmp.get("left_completeness").and_then(Value::as_str).unwrap_or("unknown");
    let right_comp = cmp.get("right_completeness").and_then(Value::as_str).unwrap_or("unknown");
    let length_delta = cmp.get("length_delta").and_then(Value::as_i64).unwrap_or(0);
    let reason = cmp.get("comparison_reason").and_then(Value::as_str);

    widgets::panel(t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.label(theme::label_text(&tr("Body diff"), theme::CAPTION).color(t.text));
            widgets::pill(ui, &format!("raw_equal: {raw_eq}"), truth_color(raw_eq, t), t.raised);
            widgets::pill(ui, &format!("normalized_equal: {norm_eq}"), truth_color(norm_eq, t), t.raised);
            widgets::pill(ui, &format!("Δbytes: {length_delta:+}"), if length_delta == 0 { t.text_dim } else { t.warning }, t.raised);
            widgets::pill(ui, &format!("{left_comp} / {right_comp}"), t.text_dim, t.raised);
        });
        if let Some(reason) = reason {
            ui.add_space(theme::space::XS);
            ui.horizontal(|ui| {
                icons::show(ui, "triangle-alert", theme::icon::SM, t.warning);
                ui.add(egui::Label::new(RichText::new(reason).color(t.warning).size(theme::CAPTION)).wrap());
            });
        }

        let diffs = cmp.get("field_diffs").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
        if !diffs.is_empty() {
            ui.add_space(theme::space::XS);
            render_json_field_diffs(ui, t, "body-field-diffs", diffs);
        }

        let ignored = cmp.get("ignored_diffs").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
        if !ignored.is_empty() {
            ui.add_space(theme::space::XS);
            widgets::toggle(ui, &mut state.show_ignored_diffs, "Show ignored JSON pointer diffs");
            if state.show_ignored_diffs {
                render_json_field_diffs(ui, t, "body-ignored-diffs", ignored);
            }
        }
    });
}

fn render_json_field_diffs(ui: &mut Ui, t: &Tokens, id_salt: &str, diffs: &[Value]) {
    egui::Grid::new(id_salt).num_columns(4).spacing([8.0, 4.0]).striped(true).show(ui, |ui| {
        ui.label(RichText::new(tr("Change")).color(t.text_faint).size(theme::TINY));
        ui.label(RichText::new(tr("JSON pointer")).color(t.text_faint).size(theme::TINY));
        ui.label(RichText::new(tr("Baseline")).color(t.text_faint).size(theme::TINY));
        ui.label(RichText::new(tr("Replay")).color(t.text_faint).size(theme::TINY));
        ui.end_row();
        for d in diffs {
            let ptr = d.get("pointer").and_then(Value::as_str).unwrap_or("/");
            let kind_str = d.get("kind").and_then(Value::as_str).unwrap_or("changed");
            let kind = match kind_str {
                "added" => DiffChangeKind::Added,
                "removed" => DiffChangeKind::Removed,
                _ => DiffChangeKind::Modified,
            };
            let lp_raw = d.get("left_preview").and_then(Value::as_str).unwrap_or("—");
            let rp_raw = d.get("right_preview").and_then(Value::as_str).unwrap_or("—");
            let (lp, _) = sanitize_field_value(ptr, lp_raw);
            let (rp, _) = sanitize_field_value(ptr, rp_raw);
            render_diff_badge(ui, kind, t);
            ui.label(RichText::new(ptr).font(theme::mono(theme::TINY)).color(if is_signature_key(ptr) { t.accent_ink } else { t.text }));
            ui.add(egui::Label::new(RichText::new(lp).font(theme::mono(theme::TINY)).color(t.text_dim)).wrap());
            ui.add(egui::Label::new(RichText::new(rp).font(theme::mono(theme::TINY)).color(kind.color(t))).wrap());
            ui.end_row();
        }
    });
}

fn render_protocol_sequence(ui: &mut Ui, t: &Tokens, ev: &Evidence) {
    let action = ev.result.get("action").and_then(Value::as_str).unwrap_or("model");
    if action == "validate_transitions" {
        if let Some(val) = ev.result.get("validation") {
            let valid = val.get("valid").and_then(Value::as_bool).unwrap_or(false);
            widgets::panel(t).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    icons::show(ui, if valid { "check" } else { "triangle-alert" }, theme::icon::SM, if valid { t.success } else { t.danger });
                    ui.label(theme::label_text(&tr("Protocol FSM validation"), theme::CAPTION).color(t.text));
                    let validity_label = if valid { tr("Valid") } else { tr("Invalid") };
                    widgets::pill(ui, &validity_label, if valid { t.success } else { t.danger }, t.raised);
                });
                if let Some(sessions) = val.get("sessions").and_then(Value::as_array) {
                    ui.add_space(theme::space::XS);
                    for s in sessions {
                        let sid = s.get("session_id").and_then(Value::as_str).unwrap_or("session");
                        let fstate = s.get("final_state").and_then(Value::as_str).unwrap_or("?");
                        let ok = s.get("valid").and_then(Value::as_bool).unwrap_or(false);
                        let applied = s.get("transitions_applied").and_then(Value::as_u64).unwrap_or(0);
                        ui.horizontal_wrapped(|ui| {
                            widgets::pill(ui, if ok { "✓" } else { "✗" }, if ok { t.success } else { t.danger }, t.raised);
                            ui.label(RichText::new(sid).font(theme::mono(theme::CODE)));
                            ui.label(RichText::new(format!("→ {fstate} ({applied})")).color(t.text_dim).size(theme::CAPTION));
                        });
                    }
                }
                if let Some(issues) = val.get("issues").and_then(Value::as_array)
                    && !issues.is_empty()
                {
                    ui.add_space(theme::space::XS);
                    for iss in issues {
                        let reason = iss.get("reason").and_then(Value::as_str).unwrap_or("");
                        ui.label(RichText::new(format!("• {reason}")).color(t.danger).size(theme::CAPTION));
                    }
                }
            });
        }
        return;
    }

    let steps = ev.result.get("steps").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    let edges = ev.result.get("dependency_edges").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);

    widgets::panel(t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            icons::show(ui, "workflow", theme::icon::SM, t.accent);
            ui.label(theme::label_text(&tr("Protocol sequence"), theme::CAPTION).color(t.text));
            widgets::pill(ui, action, t.accent_ink, t.raised);
            widgets::pill(ui, &trf("{n} step(s)", &[("n", &steps.len().to_string())]), t.text_dim, t.raised);
            widgets::pill(ui, &trf("{n} dependency edge(s)", &[("n", &edges.len().to_string())]), t.text_dim, t.raised);
            widgets::pill(ui, &tr("Credentials redacted"), t.success, t.raised);
        });
        if !edges.is_empty() {
            ui.add_space(theme::space::XS);
            for edge in edges {
                let from = edge.get("from_step").and_then(Value::as_str).unwrap_or("?");
                let to = edge.get("to_step").and_then(Value::as_str).unwrap_or("?");
                let var = edge.get("var_name").and_then(Value::as_str).unwrap_or("?");
                ui.label(RichText::new(format!("{from}  --[{var}]-->  {to}")).font(theme::mono(theme::TINY)).color(t.accent_ink));
            }
        }
    });

    for step in steps {
        ui.add_space(theme::space::XS);
        let step_id = step.get("step_id").and_then(Value::as_str).unwrap_or("step");
        let method = step.get("method").and_then(Value::as_str).unwrap_or("GET");
        let url = step.get("url").and_then(Value::as_str).unwrap_or("");
        let status = step.get("http_status").and_then(Value::as_u64);
        widgets::panel(t).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                widgets::pill(ui, step_id, t.accent_ink, t.raised);
                widgets::pill(ui, method, t.text, t.raised);
                if let Some(code) = status {
                    widgets::pill(ui, &format!("HTTP {code}"), if code < 400 { t.success } else { t.warning }, t.raised);
                }
                ui.add(egui::Label::new(RichText::new(url).font(theme::mono(theme::TINY)).color(t.text_dim)).wrap());
            });
            if let Some(extracted) = step.get("extracted").and_then(Value::as_array)
                && !extracted.is_empty()
            {
                ui.add_space(theme::space::XS);
                for ex in extracted {
                    let var = ex.get("var_name").and_then(Value::as_str).unwrap_or("var");
                    let selector = ex.get("selector").and_then(Value::as_str).unwrap_or("");
                    let sensitive = ex.get("sensitive").and_then(Value::as_bool).unwrap_or(false) || is_sensitive_key(var);
                    let raw_prev = ex.get("preview").and_then(Value::as_str).unwrap_or("");
                    let preview = if sensitive { "[REDACTED]" } else { raw_prev };
                    ui.horizontal_wrapped(|ui| {
                        render_diff_badge(ui, DiffChangeKind::Added, t);
                        ui.label(RichText::new(format!("{var} ({selector}) = {preview}")).font(theme::mono(theme::TINY)).color(t.text));
                    });
                }
            }
        });
    }
}

fn render_runtime_captures_compare(ui: &mut Ui, t: &Tokens, ev: &Evidence) {
    let overall = ev.result.get("overall").and_then(Value::as_str).unwrap_or("unknown");
    let dims = ev.result.get("dimensions").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);

    widgets::panel(t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            icons::show(ui, "network", theme::icon::SM, t.accent);
            ui.label(theme::label_text(&tr("Runtime captures comparison"), theme::CAPTION).color(t.text));
            let col = match overall {
                "unchanged" => t.success,
                "changed" => t.warning,
                _ => t.text_dim,
            };
            widgets::pill(ui, overall, col, t.raised);
        });
    });

    for dim in dims {
        ui.add_space(theme::space::XS);
        let name = dim.get("dimension").and_then(Value::as_str).unwrap_or("dimension");
        let status = dim.get("status").and_then(Value::as_str).unwrap_or("unknown");
        let kind = match status {
            "added" => DiffChangeKind::Added,
            "removed" => DiffChangeKind::Removed,
            "changed" => DiffChangeKind::Modified,
            _ => DiffChangeKind::Unchanged,
        };
        widgets::panel(t).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                render_diff_badge(ui, kind, t);
                ui.label(RichText::new(name).font(theme::semibold(theme::CAPTION)).color(t.text));
                widgets::pill(ui, status, kind.color(t), t.raised);
            });
            if let Some(detail) = dim.get("detail") {
                if let (Some(only_l), Some(only_r)) = (detail.get("only_left").and_then(Value::as_array), detail.get("only_right").and_then(Value::as_array)) {
                    ui.columns(2, |cols| {
                        cols[0].group(|ui| {
                            ui.label(RichText::new(tr("Left capture")).color(t.text_faint).size(theme::TINY));
                            for line in only_l.iter().take(40) {
                                let ln = line.get("line").and_then(Value::as_u64).unwrap_or(0);
                                let txt = line.get("text").and_then(Value::as_str).unwrap_or("");
                                ui.label(RichText::new(format!("- {ln}: {txt}")).font(theme::mono(theme::TINY)).color(t.danger));
                            }
                        });
                        cols[1].group(|ui| {
                            ui.label(RichText::new(tr("Right capture")).color(t.text_faint).size(theme::TINY));
                            for line in only_r.iter().take(40) {
                                let ln = line.get("line").and_then(Value::as_u64).unwrap_or(0);
                                let txt = line.get("text").and_then(Value::as_str).unwrap_or("");
                                ui.label(RichText::new(format!("+ {ln}: {txt}")).font(theme::mono(theme::TINY)).color(t.success));
                            }
                        });
                    });
                } else {
                    ui.label(RichText::new(detail.to_string()).font(theme::mono(theme::TINY)).color(t.text_dim));
                }
            }
        });
    }
}

fn render_algorithm_verify(ui: &mut Ui, t: &Tokens, ev: &Evidence, state: &mut NetworkDiffState) {
    let Some(summary) = parse_algorithm_verify(ev) else {
        ui.label(RichText::new(tr("Algorithm verification report payload is missing.")).color(t.text_dim));
        return;
    };

    // 1. Summary metric strip.
    let pct = summary.match_ratio * 100.0;
    widgets::panel(t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            icons::show(ui, "shield-check", theme::icon::SM, if summary.all_matched { t.success } else { t.warning });
            ui.label(theme::label_text(&tr("Algorithm differential verification"), theme::CAPTION).color(t.text));
            widgets::pill(ui, &summary.verification_mode, t.accent_ink, t.raised);
        });
        ui.add_space(theme::space::XS);
        ui.horizontal_wrapped(|ui| {
            widgets::pill(ui, &trf("Total: {n}", &[("n", &summary.total_vectors.to_string())]), t.text, t.raised);
            widgets::pill(ui, &trf("Passed: {n}", &[("n", &summary.matched_vectors.to_string())]), t.success, t.raised);
            widgets::pill(
                ui,
                &trf("Failed: {n}", &[("n", &summary.mismatched_vectors.to_string())]),
                if summary.mismatched_vectors > 0 { t.danger } else { t.text_dim },
                t.raised,
            );
            widgets::pill(ui, &trf("Match rate: {pct}%", &[("pct", &format!("{pct:.1}"))]), if summary.all_matched { t.success } else { t.warning }, t.raised);
            for (cat, count) in &summary.category_coverage {
                widgets::pill(ui, &format!("{cat}: {count}"), t.text_dim, t.raised);
            }
        });
    });

    ui.add_space(theme::space::SM);

    // 2. Prominent finite-vector epistemic boundary & non-whole-domain proof notice banner.
    egui::Frame::new().fill(theme::mix(t.card, t.warning, 0.14)).stroke(Stroke::new(1.0, t.warning)).corner_radius(t.r()).inner_margin(theme::pad::CARD).show(
        ui,
        |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_top(|ui| {
                icons::show(ui, "triangle-alert", theme::icon::MD, t.warning);
                ui.vertical(|ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(tr("Finite-vector scope — not a whole-domain proof")).font(theme::semibold(theme::CAPTION)).color(t.warning));
                        widgets::pill(
                            ui,
                            if summary.proves_whole_domain_equivalence { "whole_domain=true" } else { "proves_whole_domain_equivalence=false" },
                            t.warning,
                            t.card,
                        );
                    });
                    ui.add(egui::Label::new(RichText::new(&summary.epistemic_scope).color(t.text).size(theme::CAPTION)).wrap());
                    for lim in &summary.epistemic_limits {
                        ui.add(egui::Label::new(RichText::new(format!("• {lim}")).color(t.text_dim).size(theme::TINY)).wrap());
                    }
                });
            });
        },
    );

    ui.add_space(theme::space::SM);

    // 3. Vector matrix controls & structured table (counterexamples pinned at top).
    ui.horizontal_wrapped(|ui| {
        ui.label(theme::label_text(&tr("Test vector matrix"), theme::CAPTION).color(t.text));
        widgets::toggle(ui, &mut state.failures_only, "Show failures only");
    });
    ui.add_space(theme::space::XS);

    let visible: Vec<&AlgorithmOutcomeRow> = summary.outcomes.iter().filter(|o| !state.failures_only || !o.matched).collect();
    if visible.is_empty() {
        ui.label(RichText::new(tr("No vectors match the current filter.")).color(t.text_dim).size(theme::CAPTION));
        return;
    }

    widgets::panel(t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        egui::Grid::new("algo-verify-matrix").num_columns(5).spacing([10.0, 6.0]).striped(true).show(ui, |ui| {
            ui.label(RichText::new(tr("Status")).color(t.text_faint).size(theme::TINY));
            ui.label(RichText::new(tr("Vector")).color(t.text_faint).size(theme::TINY));
            ui.label(RichText::new(tr("Input vector")).color(t.text_faint).size(theme::TINY));
            ui.label(RichText::new(tr("Expected (Oracle)")).color(t.text_faint).size(theme::TINY));
            ui.label(RichText::new(tr("Actual (Candidate)")).color(t.text_faint).size(theme::TINY));
            ui.end_row();

            for row in visible {
                ui.horizontal(|ui| {
                    if row.matched {
                        icons::show(ui, "check", theme::icon::SM, t.success);
                        widgets::pill(ui, &tr("Pass"), t.success, t.raised);
                    } else {
                        icons::show(ui, "x", theme::icon::SM, t.danger);
                        widgets::pill(ui, &tr("Counterexample"), t.danger, theme::mix(t.raised, t.danger, 0.2));
                    }
                });

                ui.vertical(|ui| {
                    ui.label(RichText::new(&row.id).font(theme::mono(theme::CODE)).color(if row.matched { t.text } else { t.danger }));
                    ui.label(RichText::new(&row.category).color(t.text_faint).size(theme::TINY));
                });

                ui.add(
                    egui::Label::new(RichText::new(if row.input_preview.is_empty() { "—" } else { &row.input_preview }).font(theme::mono(theme::TINY))).wrap(),
                );

                ui.label(
                    RichText::new(format!("exit={} · {} B", row.oracle_exit_code, row.oracle_stdout_len)).font(theme::mono(theme::TINY)).color(t.text_dim),
                );

                ui.vertical(|ui| {
                    let mut actual = format!("exit={} · {} B", row.candidate_exit_code, row.candidate_stdout_len);
                    if let Some(off) = row.first_diff_byte {
                        actual.push_str(&format!(" · diff@0x{off:x}"));
                    }
                    ui.label(RichText::new(actual).font(theme::mono(theme::TINY)).color(if row.matched { t.success } else { t.danger }));
                    if let Some(reason) = &row.failure_reason {
                        ui.add(egui::Label::new(RichText::new(reason).color(t.danger).size(theme::TINY)).wrap());
                    }
                    for (k, o, c) in &row.side_effect_diffs {
                        ui.label(
                            RichText::new(format!("{k}: {} -> {}", o.as_deref().unwrap_or("∅"), c.as_deref().unwrap_or("∅")))
                                .font(theme::mono(theme::TINY))
                                .color(t.warning),
                        );
                    }
                });
                ui.end_row();
            }
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_engine::evidence::{Confidence, Environment, EvidenceBuilder, Limitation, Subject};
    use serde_json::json;

    #[test]
    fn kv_diff_redacts_sensitive_keys_and_marks_signature_fields() {
        let left = BTreeMap::from([
            ("Authorization".into(), "Bearer super-secret-token-123".into()),
            ("X-Signature".into(), "aaa111".into()),
            ("X-Old".into(), "1".into()),
        ]);
        let right =
            BTreeMap::from([("Authorization".into(), "Bearer other-secret-456".into()), ("X-Signature".into(), "bbb222".into()), ("X-New".into(), "2".into())]);
        let rows = diff_kv_maps(&left, &right);
        let auth = rows.iter().find(|r| r.key == "Authorization").expect("auth");
        assert_eq!(auth.left.as_deref(), Some("[REDACTED]"));
        assert_eq!(auth.right.as_deref(), Some("[REDACTED]"));
        assert!(auth.redacted);

        let sig = rows.iter().find(|r| r.key == "X-Signature").expect("sig");
        assert!(sig.is_signature);
        assert_eq!(sig.kind, DiffChangeKind::Modified);

        let removed = rows.iter().find(|r| r.key == "X-Old").expect("removed");
        assert_eq!(removed.kind, DiffChangeKind::Removed);

        let added = rows.iter().find(|r| r.key == "X-New").expect("added");
        assert_eq!(added.kind, DiffChangeKind::Added);
    }

    #[test]
    fn algorithm_verify_parser_pins_counterexamples_first_and_keeps_epistemic_limits() {
        let ev = EvidenceBuilder::new("algorithm_verify", Subject { kind: "algorithm".into(), sha256: None, name: Some("CompareVectors".into()) }, Environment::builtin(false))
            .summary("1/2 matched")
            .confidence(Confidence::Derived)
            .limitation(Limitation::new("finite_input_domain_only", "Tested on finite vectors only."))
            .result(json!({
                "action": "compare_vectors",
                "report": {
                    "verification_mode": "finite_vectors",
                    "total_vectors": 2,
                    "matched_vectors": 1,
                    "mismatched_vectors": 1,
                    "match_ratio": 0.5,
                    "all_matched": false,
                    "category_coverage": { "boundary": 1, "random": 1 },
                    "epistemic_scope": "Finite vectors only; does not prove whole-domain equivalence.",
                    "proves_whole_domain_equivalence": false,
                    "outcomes": [
                        { "id": "v_ok", "category": "boundary", "input_preview": "00", "matched": true, "oracle_exit_code": 0, "candidate_exit_code": 0, "oracle_stdout_len": 4, "candidate_stdout_len": 4 },
                        { "id": "v_bad", "category": "random", "input_preview": "ff", "matched": false, "oracle_exit_code": 0, "candidate_exit_code": 0, "oracle_stdout_len": 4, "candidate_stdout_len": 4, "first_diff_byte": 2, "failure_reason": "stdout byte mismatch at offset 2" }
                    ]
                }
            }))
            .build()
            .unwrap();
        let parsed = parse_algorithm_verify(&ev).expect("parsed");
        assert!(!parsed.proves_whole_domain_equivalence);
        assert_eq!(parsed.outcomes[0].id, "v_bad", "counterexample must sort first");
        assert!(!parsed.outcomes[0].matched);
        assert_eq!(parsed.outcomes[0].first_diff_byte, Some(2));
        assert_eq!(parsed.outcomes[1].id, "v_ok");
    }
}
