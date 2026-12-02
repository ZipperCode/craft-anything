//! Specialized reverse-engineering report card renderers for the Workbench center `Result` tab.
//!
//! Renders structured, high-signal cards directly from real engine JSON outputs for:
//! 1. `capability_capa_inspect`: grouped by MITRE ATT&CK / MBC with match counts & clickable disassembly addresses
//! 2. `triage`: target profile card, per-chunk Shannon entropy bar chart + packing alert, risk signals, matched Skills & one-click next-tool launch buttons
//! 3. `security_scan`: severity-grouped statistics & collapsible finding lists with strict redaction
//! 4. `droidasc`: Android hardening/packer fingerprint, confidence badges, anti-analysis findings & one-click unpack/analysis tool launch buttons
//!
//! Also delegates protocol/algorithm verification results (`network_replay`, `protocol_sequence`,
//! `runtime_captures_compare`, `algorithm_verify`) to [`crate::network_diff_ui`] and always
//! provides a toggle to inspect the raw JSON tree.

use crate::evidence_ui::{self, ParsedLocator};
use crate::i18n::{tr, trf};
use crate::state::CenterTab;
use crate::theme::{self, Tokens};
use crate::{CraftApp, icons, network_diff_ui, widgets};
use craft_anything_engine::evidence::Evidence;
use egui::{Color32, RichText, Sense, Stroke, Ui, Vec2};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// UI state owned by `CraftApp` for the Result view specialized report cards.
#[derive(Debug, Clone, Default)]
pub struct ReportCardsState {
    pub show_raw_json: bool,
}

/// Action triggered by an interactive control inside a specialized report card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportCardAction {
    LaunchTool(String),
    JumpToLocator { locator: ParsedLocator, tab: CenterTab },
    OpenSpilledArtifact(PathBuf),
}

/// Returns true when `operation` has a dedicated structured renderer in the Result tab.
pub fn has_specialized_card(operation: &str) -> bool {
    matches!(operation, "capability_capa_inspect" | "triage" | "security_scan" | "droidasc") || network_diff_ui::is_protocol_or_algorithm_operation(operation)
}

/// Parsed MITRE ATT&CK / MBC capability group from `capability_capa_inspect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapaRuleItem {
    pub rule_name: String,
    pub namespace: String,
    pub description: Option<String>,
    pub match_count: usize,
    pub addresses: Vec<String>,
}

/// Grouped capability report extracted from real `capability_capa_inspect` JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapaGroupedReport {
    pub mitre_attack: BTreeMap<String, Vec<CapaRuleItem>>,
    pub mbc: BTreeMap<String, Vec<CapaRuleItem>>,
    pub other: BTreeMap<String, Vec<CapaRuleItem>>,
    pub total_rules: usize,
    pub total_matches: usize,
    pub spilled_path: Option<PathBuf>,
}

fn format_capa_tag(entry: &Value, is_attack: bool) -> Option<String> {
    if let Some(s) = entry.as_str() {
        let trimmed = s.trim();
        return (!trimmed.is_empty()).then(|| trimmed.to_string());
    }
    let obj = entry.as_object()?;
    let id = obj.get("id").and_then(Value::as_str).unwrap_or("");
    if let Some(parts) = obj.get("parts").and_then(Value::as_array) {
        let joined: Vec<&str> = parts.iter().filter_map(Value::as_str).collect();
        if !joined.is_empty() {
            let text = joined.join(" :: ");
            return Some(if id.is_empty() { text } else { format!("{text} [{id}]") });
        }
    }
    let primary = if is_attack { obj.get("tactic").and_then(Value::as_str) } else { obj.get("objective").and_then(Value::as_str) };
    let secondary = if is_attack { obj.get("technique").and_then(Value::as_str) } else { obj.get("behavior").and_then(Value::as_str) };
    match (primary, secondary) {
        (Some(p), Some(s)) if !id.is_empty() => Some(format!("{p} :: {s} [{id}]")),
        (Some(p), Some(s)) => Some(format!("{p} :: {s}")),
        (Some(p), None) => Some(p.to_string()),
        (None, Some(s)) => Some(s.to_string()),
        _ => (!id.is_empty()).then(|| id.to_string()),
    }
}

fn extract_capa_match_address(addr_val: &Value) -> Option<String> {
    match addr_val {
        Value::String(s) if !s.trim().is_empty() && s != "no address" => Some(s.trim().to_string()),
        Value::Number(n) => n.as_u64().map(|v| format!("0x{v:x}")),
        Value::Object(obj) => {
            if obj.get("kind").and_then(Value::as_str) == Some("no_address") {
                return None;
            }
            if let Some(hex) = obj.get("hex").or_else(|| obj.get("formatted")).and_then(Value::as_str)
                && !hex.trim().is_empty()
            {
                return Some(hex.trim().to_string());
            }
            match obj.get("value")? {
                Value::Number(n) => n.as_u64().map(|v| format!("0x{v:x}")),
                Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Extract grouped MITRE ATT&CK / MBC capability rules from `capability_capa_inspect` evidence.
pub fn parse_capa_report(ev: &Evidence) -> Option<CapaGroupedReport> {
    if ev.operation != "capability_capa_inspect" {
        return None;
    }
    let spilled_path = ev
        .result
        .get("artifact_summary")
        .filter(|a| a.get("spilled").and_then(Value::as_bool) == Some(true))
        .and_then(|a| a.get("artifact_path").or_else(|| a.get("path")).and_then(Value::as_str))
        .map(PathBuf::from);

    let doc = ev.result.get("result").filter(|v| v.is_object()).unwrap_or(&ev.result);
    let rules_arr = doc.get("rules").and_then(Value::as_array);

    let mut mitre_attack: BTreeMap<String, Vec<CapaRuleItem>> = BTreeMap::new();
    let mut mbc: BTreeMap<String, Vec<CapaRuleItem>> = BTreeMap::new();
    let mut other: BTreeMap<String, Vec<CapaRuleItem>> = BTreeMap::new();
    let mut total_rules = 0usize;
    let mut total_matches = 0usize;

    if let Some(arr) = rules_arr {
        for r in arr {
            let Some(obj) = r.as_object() else { continue };
            let rule_name = obj.get("rule_name").or_else(|| obj.get("rule_key")).and_then(Value::as_str).unwrap_or("rule").to_string();
            let namespace = obj.get("namespace").and_then(Value::as_str).unwrap_or("general").to_string();
            let description = obj.get("description").and_then(Value::as_str).map(str::to_string);
            let matches_arr = obj.get("matches").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
            let match_count = obj.get("match_count").and_then(Value::as_u64).map(|n| n as usize).unwrap_or(matches_arr.len());

            let mut addresses = Vec::new();
            for m in matches_arr {
                if let Some(a) = m.get("address").and_then(extract_capa_match_address)
                    && !addresses.contains(&a)
                {
                    addresses.push(a);
                }
            }
            let item = CapaRuleItem { rule_name, namespace: namespace.clone(), description, match_count, addresses };
            total_rules += 1;
            total_matches += match_count;

            let mut grouped = false;
            if let Some(att) = obj.get("attack").and_then(Value::as_array) {
                for entry in att {
                    if let Some(tag) = format_capa_tag(entry, true) {
                        mitre_attack.entry(tag).or_default().push(item.clone());
                        grouped = true;
                    }
                }
            }
            if let Some(mbc_arr) = obj.get("mbc").and_then(Value::as_array) {
                for entry in mbc_arr {
                    if let Some(tag) = format_capa_tag(entry, false) {
                        mbc.entry(tag).or_default().push(item.clone());
                        grouped = true;
                    }
                }
            }
            if !grouped {
                other.entry(namespace).or_default().push(item);
            }
        }
    }

    Some(CapaGroupedReport { mitre_attack, mbc, other, total_rules, total_matches, spilled_path })
}

/// Render the Result body for an evidence record: if a specialized reverse-engineering card exists,
/// show it first with a toggle button to switch to/from the raw JSON tree.
///
/// Returns `true` if a specialized card (or its raw-JSON toggle) handled rendering.
pub fn show_result_body(app: &mut CraftApp, ui: &mut Ui, ev: &Evidence, t: &Tokens) -> bool {
    if !has_specialized_card(&ev.operation) {
        return false;
    }

    let mut action: Option<ReportCardAction> = None;

    ui.horizontal_wrapped(|ui| {
        widgets::pill(ui, &tr(if app.report_cards.show_raw_json { "Raw JSON" } else { "Structured report" }), t.accent_ink, t.raised);
        if widgets::secondary(ui, Some("braces"), if app.report_cards.show_raw_json { "Show structured card" } else { "Show raw JSON" }).clicked() {
            app.report_cards.show_raw_json = !app.report_cards.show_raw_json;
        }
    });
    ui.add_space(theme::space::SM);

    if app.report_cards.show_raw_json {
        evidence_ui::json_tree(ui, "result", &ev.result, 0);
        return true;
    }

    if network_diff_ui::is_protocol_or_algorithm_operation(&ev.operation) {
        network_diff_ui::show_evidence_diff_view(ui, ev, &mut app.network_diff);
        return true;
    }

    match ev.operation.as_str() {
        "capability_capa_inspect" => render_capa_card(ui, t, ev, &mut action),
        "triage" => render_triage_card(ui, t, ev, &mut action),
        "security_scan" => render_security_scan_card(ui, t, ev, &mut action),
        "droidasc" => render_droidasc_card(ui, t, ev, &mut action),
        _ => {}
    }

    if let Some(act) = action {
        match act {
            ReportCardAction::LaunchTool(tool_id) => app.open_toolbox_tool(&tool_id),
            ReportCardAction::JumpToLocator { locator, tab } => app.jump_to_locator(locator, tab),
            ReportCardAction::OpenSpilledArtifact(path) => app.open_artifact_preview(path, ev.operation.clone()),
        }
    }
    true
}

// ============================================================================
// 1. capability_capa_inspect
// ============================================================================

fn render_capa_card(ui: &mut Ui, t: &Tokens, ev: &Evidence, action: &mut Option<ReportCardAction>) {
    let Some(report) = parse_capa_report(ev) else { return };

    widgets::panel(t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            icons::show(ui, "radar", theme::icon::SM, t.accent);
            ui.label(theme::label_text(&tr("Capability analysis (capa)"), theme::CAPTION).color(t.text));
            widgets::pill(ui, &trf("{n} rules", &[("n", &report.total_rules.to_string())]), t.accent_ink, t.raised);
            widgets::pill(ui, &trf("{n} matches", &[("n", &report.total_matches.to_string())]), t.text_dim, t.raised);
            widgets::pill(ui, &tr("Static candidate"), t.warning, t.raised);
        });
        if let Some(lim) = ev.result.get("limitation").and_then(Value::as_str) {
            ui.add_space(theme::space::XS);
            ui.add(egui::Label::new(RichText::new(lim).color(t.text_dim).size(theme::TINY)).wrap());
        }
        if let Some(path) = &report.spilled_path {
            ui.add_space(theme::space::XS);
            if widgets::secondary(ui, Some("file-code"), "Open spilled capa report").clicked() {
                *action = Some(ReportCardAction::OpenSpilledArtifact(path.clone()));
            }
        }
        if ev.result.get("action").and_then(Value::as_str) == Some("status")
            && let Some(capa_obj) = ev.result.get("capa")
        {
            let avail = capa_obj.get("available").and_then(Value::as_bool).unwrap_or(false);
            let reason = capa_obj.get("reason").and_then(Value::as_str).unwrap_or("");
            ui.add_space(theme::space::XS);
            ui.horizontal_wrapped(|ui| {
                let status_label = if avail { tr("Ready") } else { tr("Missing dependency") };
                widgets::pill(ui, &status_label, if avail { t.success } else { t.warning }, t.raised);
                if !reason.is_empty() {
                    ui.label(RichText::new(reason).color(t.text_dim).size(theme::CAPTION));
                }
            });
        }
    });

    render_capa_group_section(
        ui,
        t,
        CapaGroupMeta { id_key: "mitre", heading: &tr("MITRE ATT&CK"), icon: "shield", accent: t.danger },
        &report.mitre_attack,
        action,
    );
    render_capa_group_section(
        ui,
        t,
        CapaGroupMeta { id_key: "mbc", heading: &tr("Malware Behavior Catalog (MBC)"), icon: "radar", accent: t.warning },
        &report.mbc,
        action,
    );
    render_capa_group_section(
        ui,
        t,
        CapaGroupMeta { id_key: "other", heading: &tr("Other capabilities"), icon: "layers", accent: t.accent_ink },
        &report.other,
        action,
    );
}

struct CapaGroupMeta<'a> {
    id_key: &'a str,
    heading: &'a str,
    icon: &'a str,
    accent: Color32,
}

fn render_capa_group_section(
    ui: &mut Ui,
    t: &Tokens,
    meta: CapaGroupMeta<'_>,
    groups: &BTreeMap<String, Vec<CapaRuleItem>>,
    action: &mut Option<ReportCardAction>,
) {
    if groups.is_empty() {
        return;
    }
    let CapaGroupMeta { id_key, heading, icon: icon_name, accent } = meta;
    ui.add_space(theme::space::SM);
    widgets::panel(t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            icons::show(ui, icon_name, theme::icon::SM, accent);
            ui.label(theme::label_text(heading, theme::CAPTION).color(t.text));
            widgets::pill(ui, &groups.len().to_string(), accent, t.raised);
        });
        ui.add_space(theme::space::XS);

        for (cat, rules) in groups {
            egui::CollapsingHeader::new(RichText::new(format!("{cat} ({})", rules.len())).font(theme::medium(theme::CAPTION)).color(t.text))
                .id_salt(("capa-grp", id_key, cat))
                .default_open(true)
                .show(ui, |ui| {
                    for rule in rules {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(&rule.rule_name).font(theme::semibold(theme::CAPTION)).color(t.text));
                            widgets::pill(ui, &trf("{n} match(es)", &[("n", &rule.match_count.to_string())]), accent, t.raised);
                            ui.label(RichText::new(&rule.namespace).font(theme::mono(theme::TINY)).color(t.text_faint));
                        });
                        if let Some(desc) = &rule.description
                            && !desc.is_empty()
                        {
                            ui.add(egui::Label::new(RichText::new(desc).color(t.text_dim).size(theme::TINY)).wrap());
                        }
                        if !rule.addresses.is_empty() {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new(tr("Addresses:")).color(t.text_faint).size(theme::TINY));
                                for addr in rule.addresses.iter().take(16) {
                                    let btn = ui.add(
                                        egui::Button::new(RichText::new(addr).font(theme::mono(theme::TINY)).color(t.accent_ink))
                                            .fill(t.accent_soft)
                                            .corner_radius(t.r_sm()),
                                    );
                                    if btn.clicked()
                                        && let Some(loc) = evidence_ui::parse_locator("address", addr)
                                    {
                                        *action = Some(ReportCardAction::JumpToLocator { locator: loc, tab: CenterTab::Disassembly });
                                    }
                                }
                            });
                        }
                        ui.add_space(theme::space::XXS);
                    }
                });
        }
    });
}

// ============================================================================
// 2. triage
// ============================================================================

fn render_triage_card(ui: &mut Ui, t: &Tokens, ev: &Evidence, action: &mut Option<ReportCardAction>) {
    let format = ev.result.get("format").and_then(Value::as_str).unwrap_or("unknown");
    let sha256 = ev.result.get("sha256").and_then(Value::as_str).unwrap_or("");
    let size_bytes = ev.result.get("size_bytes").and_then(Value::as_u64).unwrap_or(0) as usize;
    let entropy = ev.result.get("entropy");
    let overall_ent = entropy.and_then(|e| e.get("overall")).and_then(Value::as_f64).unwrap_or(0.0);
    let packing_signal = entropy.and_then(|e| e.get("packing_or_encryption_signal")).and_then(Value::as_bool).unwrap_or(false);
    let high_chunks = entropy.and_then(|e| e.get("high_entropy_chunks")).and_then(Value::as_u64).unwrap_or(0);
    let total_chunks = entropy.and_then(|e| e.get("total_chunks")).and_then(Value::as_u64).unwrap_or(0);
    let chunks = entropy.and_then(|e| e.get("chunks")).and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);

    // Target profile overview card
    widgets::panel(t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            icons::show(ui, "scan-search", theme::icon::SM, t.accent);
            ui.label(theme::label_text(&tr("Target triage profile"), theme::CAPTION).color(t.text));
            widgets::pill(ui, &format.to_ascii_uppercase(), t.accent_ink, t.raised);
            widgets::pill(ui, &crate::human_bytes(size_bytes), t.text_dim, t.raised);
            if packing_signal {
                icons::show(ui, "triangle-alert", theme::icon::SM, t.danger);
                widgets::pill(ui, &tr("Packing / encryption alert"), t.danger, theme::mix(t.raised, t.danger, 0.2));
            }
        });
        if !sha256.is_empty() {
            ui.add_space(theme::space::XXS);
            ui.label(RichText::new(format!("SHA-256: {sha256}")).font(theme::mono(theme::TINY)).color(t.text_dim));
        }

        // Overall Shannon entropy progress bar (0..8 bits/byte)
        ui.add_space(theme::space::SM);
        let ent_frac = (overall_ent as f32 / 8.0).clamp(0.0, 1.0);
        let ent_col = if overall_ent >= 7.0 {
            t.danger
        } else if overall_ent >= 5.5 {
            t.warning
        } else {
            t.success
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(tr("Shannon entropy")).color(t.text_dim).size(theme::CAPTION));
            ui.label(RichText::new(format!("{overall_ent:.3} / 8.000")).font(theme::mono(theme::CODE)).color(ent_col));
            if total_chunks > 0 {
                widgets::pill(
                    ui,
                    &trf("{high}/{total} high-entropy chunks", &[("high", &high_chunks.to_string()), ("total", &total_chunks.to_string())]),
                    ent_col,
                    t.raised,
                );
            }
        });
        ui.add(widgets::ProgressBar::new(Some(ent_frac)).size(Vec2::new(ui.available_width().min(420.0), 10.0)).color(ent_col));

        // Per-chunk Shannon entropy bar chart
        if !chunks.is_empty() {
            ui.add_space(theme::space::XS);
            ui.label(RichText::new(tr("Chunk entropy distribution")).color(t.text_faint).size(theme::TINY));
            let bar_h = 44.0;
            let bar_w = ui.available_width().min(560.0);
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(bar_w, bar_h), Sense::hover());
            let painter = ui.painter();
            painter.rect_filled(rect, t.radius_sm, t.code_bg);
            let n = chunks.len().min(64);
            let step = rect.width() / (n as f32).max(1.0);
            for (idx, c) in chunks.iter().take(n).enumerate() {
                let e_val = c.get("entropy").and_then(Value::as_f64).unwrap_or(0.0);
                let h = ((e_val as f32 / 8.0).clamp(0.05, 1.0)) * (rect.height() - 4.0);
                let col = if e_val >= 7.0 {
                    t.danger
                } else if e_val >= 5.5 {
                    t.warning
                } else {
                    t.success
                };
                let x0 = rect.left() + idx as f32 * step + 1.0;
                let x1 = (rect.left() + (idx + 1) as f32 * step - 1.0).max(x0 + 1.0);
                let bar_rect = egui::Rect::from_min_max(egui::pos2(x0, rect.bottom() - 2.0 - h), egui::pos2(x1, rect.bottom() - 2.0));
                painter.rect_filled(bar_rect, 2.0, col);
            }
            resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Image, true, tr("Chunk entropy distribution")));
        }

        // Native binary summary if present
        if let Some(nat) = ev.result.get("native_summary").and_then(Value::as_object)
            && !nat.is_empty()
        {
            ui.add_space(theme::space::SM);
            ui.horizontal_wrapped(|ui| {
                if let Some(arch) = nat.get("arch").and_then(Value::as_str) {
                    widgets::pill(ui, arch, t.accent_ink, t.raised);
                }
                if let Some(bits) = nat.get("bits").and_then(Value::as_u64) {
                    widgets::pill(ui, &format!("{bits}-bit"), t.text_dim, t.raised);
                }
                if let Some(entry) = nat.get("entry").and_then(Value::as_str) {
                    widgets::pill(ui, &format!("entry {entry}"), t.text_dim, t.raised);
                }
                if let Some(sc) = nat.get("section_count").and_then(Value::as_u64) {
                    widgets::pill(ui, &trf("{n} sections", &[("n", &sc.to_string())]), t.text_dim, t.raised);
                }
                if nat.get("stripped").and_then(Value::as_bool) == Some(true) {
                    widgets::pill(ui, &tr("Stripped"), t.warning, t.raised);
                }
            });
        }
    });

    // Risk signals
    if let Some(signals) = ev.result.get("high_risk_signals").and_then(Value::as_array)
        && !signals.is_empty()
    {
        ui.add_space(theme::space::SM);
        widgets::panel(t).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                icons::show(ui, "triangle-alert", theme::icon::SM, t.warning);
                ui.label(theme::label_text(&tr("Risk signals"), theme::CAPTION).color(t.text));
                widgets::pill(ui, &signals.len().to_string(), t.warning, t.raised);
            });
            ui.add_space(theme::space::XS);
            for sig in signals.iter().filter_map(Value::as_str) {
                ui.horizontal_wrapped(|ui| {
                    icons::show(ui, "triangle-alert", theme::icon::SM, t.warning);
                    ui.add(egui::Label::new(RichText::new(sig).color(t.text).size(theme::CAPTION)).wrap());
                });
            }
        });
    }

    // Matched skills
    if let Some(skills) = ev.result.get("matched_skills").and_then(Value::as_array)
        && !skills.is_empty()
    {
        ui.add_space(theme::space::SM);
        widgets::panel(t).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                icons::show(ui, "sparkles", theme::icon::SM, t.accent);
                ui.label(theme::label_text(&tr("Recommended skills"), theme::CAPTION).color(t.text));
                for sk in skills.iter().filter_map(Value::as_str) {
                    widgets::pill(ui, sk, t.accent_ink, t.accent_soft);
                }
            });
        });
    }

    // Recommended next tools (one-click launch into schema_form!)
    if let Some(next_tools) = ev.result.get("next_tools").and_then(Value::as_array)
        && !next_tools.is_empty()
    {
        ui.add_space(theme::space::SM);
        widgets::panel(t).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                icons::show(ui, "wrench", theme::icon::SM, t.accent);
                ui.label(theme::label_text(&tr("Recommended next tools"), theme::CAPTION).color(t.text));
            });
            ui.add_space(theme::space::XS);
            for item in next_tools {
                let Some(tool_id) = item.get("tool").and_then(Value::as_str) else { continue };
                let why = item.get("why").and_then(Value::as_str).unwrap_or("");
                ui.horizontal_wrapped(|ui| {
                    let btn = widgets::primary_icon(ui, Some("play"), tool_id, true);
                    if btn.clicked() {
                        *action = Some(ReportCardAction::LaunchTool(tool_id.to_string()));
                    }
                    if !why.is_empty() {
                        ui.add(egui::Label::new(RichText::new(why).color(t.text_dim).size(theme::CAPTION)).wrap());
                    }
                });
                ui.add_space(theme::space::XXS);
            }
        });
    }
}

// ============================================================================
// 3. security_scan
// ============================================================================

fn severity_style(sev: &str, t: &Tokens) -> (&'static str, Color32) {
    match sev {
        "critical" => ("triangle-alert", t.danger),
        "high" => ("shield", t.danger),
        "medium" => ("triangle-alert", t.warning),
        "low" => ("info", t.accent_ink),
        _ => ("info", t.text_dim),
    }
}

fn render_security_scan_card(ui: &mut Ui, t: &Tokens, ev: &Evidence, action: &mut Option<ReportCardAction>) {
    let files_scanned = ev.result.get("files_scanned").and_then(Value::as_u64).unwrap_or(0);
    let strings_scanned = ev.result.get("strings_scanned").and_then(Value::as_u64).unwrap_or(0);
    let finding_count = ev.result.get("finding_count").and_then(Value::as_u64).unwrap_or(0);
    let sev_counts = ev.result.get("severity_counts").and_then(Value::as_object);
    let findings = ev.result.get("findings").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);

    widgets::panel(t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            icons::show(ui, "shield", theme::icon::SM, if finding_count > 0 { t.warning } else { t.success });
            ui.label(theme::label_text(&tr("Security & secret scan"), theme::CAPTION).color(t.text));
            widgets::pill(ui, &trf("{n} findings", &[("n", &finding_count.to_string())]), if finding_count > 0 { t.warning } else { t.success }, t.raised);
            widgets::pill(ui, &tr("Secrets redacted"), t.success, t.raised);
            ui.label(
                RichText::new(trf("{f} file(s), {s} string(s)", &[("f", &files_scanned.to_string()), ("s", &strings_scanned.to_string())]))
                    .color(t.text_faint)
                    .size(theme::TINY),
            );
        });
        ui.add_space(theme::space::XS);
        ui.horizontal_wrapped(|ui| {
            for sev in ["critical", "high", "medium", "low", "info"] {
                let count = sev_counts.and_then(|m| m.get(sev)).and_then(Value::as_u64).unwrap_or(0);
                let (icon_name, col) = severity_style(sev, t);
                let active_col = if count > 0 { col } else { t.text_faint };
                icons::show(ui, icon_name, theme::icon::SM, active_col);
                widgets::pill(ui, &format!("{sev}: {count}"), active_col, t.raised);
            }
        });
    });

    if findings.is_empty() {
        ui.add_space(theme::space::SM);
        ui.label(RichText::new(tr("No security findings above the configured severity threshold.")).color(t.success).size(theme::CAPTION));
        return;
    }

    // Group findings strictly in descending severity order.
    let mut by_sev: BTreeMap<&'static str, Vec<&Value>> = BTreeMap::new();
    for f in findings {
        let sev = match f.get("severity").and_then(Value::as_str).unwrap_or("info") {
            "critical" => "critical",
            "high" => "high",
            "medium" => "medium",
            "low" => "low",
            _ => "info",
        };
        by_sev.entry(sev).or_default().push(f);
    }

    for sev in ["critical", "high", "medium", "low", "info"] {
        let Some(group) = by_sev.get(sev) else { continue };
        let (icon_name, col) = severity_style(sev, t);
        ui.add_space(theme::space::SM);
        widgets::panel(t).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let header = RichText::new(format!("{} ({})", sev.to_ascii_uppercase(), group.len())).font(theme::semibold(theme::CAPTION)).color(col);
            egui::CollapsingHeader::new(header).id_salt(("sec-scan-sev", sev)).default_open(matches!(sev, "critical" | "high" | "medium")).show(ui, |ui| {
                for item in group {
                    let title = item.get("title").and_then(Value::as_str).unwrap_or("Finding");
                    let rule_id = item.get("rule_id").and_then(Value::as_str).unwrap_or("");
                    let category = item.get("category").and_then(Value::as_str).unwrap_or("");
                    let file = item.get("file").and_then(Value::as_str).unwrap_or("");
                    let offset = item.get("offset").and_then(Value::as_u64);
                    let line = item.get("line").and_then(Value::as_u64);
                    // Strictly read `redacted_match` only — never display raw secrets.
                    let snippet = item.get("redacted_match").and_then(Value::as_str).unwrap_or("[REDACTED]");
                    let remediation = item.get("remediation").and_then(Value::as_str).unwrap_or("");

                    egui::Frame::new()
                        .fill(t.raised)
                        .stroke(Stroke::new(1.0, t.card_border))
                        .corner_radius(t.r_sm())
                        .inner_margin(theme::pad::FIELD_COMPACT)
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal_wrapped(|ui| {
                                icons::show(ui, icon_name, theme::icon::SM, col);
                                ui.label(RichText::new(title).font(theme::semibold(theme::CAPTION)).color(t.text));
                                if !rule_id.is_empty() {
                                    widgets::pill(ui, rule_id, t.text_dim, t.card);
                                }
                                if !category.is_empty() {
                                    widgets::pill(ui, category, col, t.card);
                                }
                            });
                            ui.horizontal_wrapped(|ui| {
                                let loc_text = match (line, offset) {
                                    (Some(ln), Some(off)) => format!("{file}:{ln} (offset:0x{off:x})"),
                                    (None, Some(off)) => format!("{file} (offset:0x{off:x})"),
                                    _ => file.to_string(),
                                };
                                ui.label(RichText::new(loc_text).font(theme::mono(theme::TINY)).color(t.text_dim));
                                if let Some(off) = offset
                                    && widgets::secondary(ui, Some("binary"), "Inspect in Hex").clicked()
                                    && let Some(loc) = evidence_ui::parse_locator("file_offset", &format!("offset:0x{off:x}"))
                                {
                                    *action = Some(ReportCardAction::JumpToLocator { locator: loc, tab: CenterTab::Hex });
                                }
                            });
                            ui.label(RichText::new(snippet).font(theme::mono(theme::TINY)).color(t.accent_ink));
                            if !remediation.is_empty() {
                                ui.add(egui::Label::new(RichText::new(remediation).color(t.text_dim).size(theme::TINY)).wrap());
                            }
                        });
                    ui.add_space(theme::space::XXS);
                }
            });
        });
    }
}

// ============================================================================
// 4. droidasc
// ============================================================================

fn render_droidasc_card(ui: &mut Ui, t: &Tokens, ev: &Evidence, action: &mut Option<ReportCardAction>) {
    let profile = ev.result.get("protection_profile").and_then(Value::as_str).unwrap_or("unknown");
    let target_kind = ev.result.get("target_kind").and_then(Value::as_str).unwrap_or("android");
    let dex_count = ev.result.get("dex_count").and_then(Value::as_u64).unwrap_or(0);
    let packers = ev.result.get("detected_packers").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    let native_libs = ev.result.get("native_libraries").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    let manifest_app = ev.result.get("manifest_application").and_then(Value::as_str);
    let findings = ev.result.get("findings").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    let route = ev.result.get("recommended_route").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);

    let profile_col = match profile {
        "packed_or_hardened" => t.danger,
        "protected" => t.warning,
        "light_signals" => t.accent_ink,
        _ => t.success,
    };

    // Fingerprint overview card
    widgets::panel(t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            icons::show(ui, "smartphone", theme::icon::SM, profile_col);
            ui.label(theme::label_text(&tr("Android hardening fingerprint (DroidASC)"), theme::CAPTION).color(t.text));
            widgets::pill(ui, profile, profile_col, t.raised);
            widgets::pill(ui, target_kind, t.text_dim, t.raised);
            widgets::pill(ui, &trf("{n} DEX", &[("n", &dex_count.to_string())]), t.text_dim, t.raised);
            widgets::pill(ui, &trf("{n} native libs", &[("n", &native_libs.len().to_string())]), t.text_dim, t.raised);
        });
        if let Some(app_cls) = manifest_app
            && !app_cls.is_empty()
        {
            ui.add_space(theme::space::XXS);
            ui.label(RichText::new(format!("Application: {app_cls}")).font(theme::mono(theme::TINY)).color(t.text_dim));
        }
        if !packers.is_empty() {
            ui.add_space(theme::space::XS);
            ui.horizontal_wrapped(|ui| {
                icons::show(ui, "shield", theme::icon::SM, t.danger);
                ui.label(RichText::new(tr("Detected packers:")).color(t.danger).size(theme::CAPTION));
                for p in packers.iter().filter_map(Value::as_str) {
                    widgets::pill(ui, p, t.danger, theme::mix(t.raised, t.danger, 0.2));
                }
            });
        }
    });

    // Protection features (anti-debug / anti-Frida / Root / SSL-Pinning / Packer / JNI crypto)
    if !findings.is_empty() {
        ui.add_space(theme::space::SM);
        widgets::panel(t).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                icons::show(ui, "shield-check", theme::icon::SM, t.accent);
                ui.label(theme::label_text(&tr("Detected protection indicators"), theme::CAPTION).color(t.text));
                widgets::pill(ui, &findings.len().to_string(), t.warning, t.raised);
            });
            ui.add_space(theme::space::XS);
            for f in findings {
                let category = f.get("category").and_then(Value::as_str).unwrap_or("indicator");
                let name = f.get("name").and_then(Value::as_str).unwrap_or("Protection signal");
                let score = f.get("confidence_score").and_then(Value::as_u64).unwrap_or(0);
                let evidence_txt = f.get("evidence").and_then(Value::as_str).unwrap_or("");
                let location = f.get("location").and_then(Value::as_str).unwrap_or("");
                let cat_col = match category {
                    "packer" | "anti_frida" | "anti_debug" => t.danger,
                    "root_detection" | "ssl_pinning" | "jni_crypto" => t.warning,
                    _ => t.accent_ink,
                };
                egui::Frame::new().fill(t.raised).stroke(Stroke::new(1.0, t.card_border)).corner_radius(t.r_sm()).inner_margin(theme::pad::FIELD_COMPACT).show(
                    ui,
                    |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            widgets::pill(ui, category, cat_col, t.card);
                            ui.label(RichText::new(name).font(theme::semibold(theme::CAPTION)).color(t.text));
                            widgets::pill(ui, &format!("{score}%"), if score >= 80 { t.success } else { t.warning }, t.card);
                        });
                        if !evidence_txt.is_empty() {
                            ui.add(egui::Label::new(RichText::new(evidence_txt).color(t.text_dim).size(theme::TINY)).wrap());
                        }
                        if !location.is_empty() {
                            ui.label(RichText::new(location).font(theme::mono(theme::TINY)).color(t.text_faint));
                        }
                    },
                );
                ui.add_space(theme::space::XXS);
            }
        });
    }

    // One-click unpack / analysis route buttons
    if !route.is_empty() {
        ui.add_space(theme::space::SM);
        widgets::panel(t).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                icons::show(ui, "wrench", theme::icon::SM, t.accent);
                ui.label(theme::label_text(&tr("Recommended unpack & analysis tools"), theme::CAPTION).color(t.text));
            });
            ui.add_space(theme::space::XS);
            ui.horizontal_wrapped(|ui| {
                for tool_id in route.iter().filter_map(Value::as_str) {
                    if widgets::primary_icon(ui, Some("play"), tool_id, true).clicked() {
                        *action = Some(ReportCardAction::LaunchTool(tool_id.to_string()));
                    }
                }
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_engine::evidence::{Confidence, Environment, EvidenceBuilder, Subject};
    use serde_json::json;

    #[test]
    fn parses_capa_mitre_attack_and_mbc_groups_with_addresses() {
        let ev = EvidenceBuilder::new(
            "capability_capa_inspect",
            Subject { kind: "native".into(), sha256: None, name: Some("sample.elf".into()) },
            Environment::builtin(false),
        )
        .summary("capa report")
        .confidence(Confidence::Derived)
        .result(json!({
            "backend": "capa",
            "evidence_role": "static_candidate",
            "is_execution_proof": false,
            "result": {
                "rules": [
                    {
                        "rule_name": "encrypt data using AES",
                        "namespace": "data-manipulation/encryption/aes",
                        "description": "AES S-Box detected",
                        "attack": [{ "tactic": "Impact", "technique": "Data Encrypted for Impact", "id": "T1486" }],
                        "mbc": [{ "objective": "Cryptography", "behavior": "Encrypt Data", "id": "C0027" }],
                        "match_count": 2,
                        "matches": [
                            { "address": { "kind": "absolute", "value": 4198400 } },
                            { "address": { "kind": "absolute", "hex": "0x401200" } }
                        ]
                    }
                ]
            }
        }))
        .build()
        .unwrap();
        let parsed = parse_capa_report(&ev).expect("capa report");
        assert_eq!(parsed.total_rules, 1);
        assert_eq!(parsed.total_matches, 2);
        assert!(parsed.mitre_attack.keys().any(|k| k.contains("T1486")));
        assert!(parsed.mbc.keys().any(|k| k.contains("C0027")));
        let first_rule = &parsed.mitre_attack.values().next().unwrap()[0];
        assert_eq!(first_rule.addresses, vec!["0x401000".to_string(), "0x401200".to_string()]);
    }
}
