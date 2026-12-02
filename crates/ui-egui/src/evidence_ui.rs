//! Evidence: proof cards ("Show me the proof"), a pretty JSON viewer and compact ledger rows.

use crate::i18n::{tr, trf};
use crate::state::CenterTab;
use crate::theme::{self, Tokens, confidence_color};
use crate::{icons, widgets};
use craft_anything_engine::evidence::{
    AssuranceLevel, Authority, CoverageStatus, Evidence, ExecutionBinding, NegativeSearchScope, QuantitativeRatio, resolve_invalidated_ids,
};
use egui::{Margin, RichText, Ui};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
/// Parsed reverse-engineering locator extracted from an evidence location string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLocator {
    pub raw: String,
    pub module: Option<String>,
    pub rva: Option<u64>,
    pub static_va: Option<u64>,
    pub file_offset: Option<u64>,
}

impl ParsedLocator {
    /// Primary address formatted as `0x...` for disassembly/decompiler tools.
    pub fn primary_address(&self) -> Option<String> {
        self.static_va.or(self.rva).or(self.file_offset).map(|v| format!("0x{v:x}"))
    }

    /// Preferred numeric offset for Hex view navigation.
    pub fn hex_offset(&self) -> Option<u64> {
        self.file_offset.or(self.rva).or(self.static_va)
    }
}

/// Interactive action triggered from an evidence proof card or ledger row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceAction {
    JumpToLocator { locator: ParsedLocator, tab: CenterTab },
    SelectEvidence(String),
    RefuteAndCascade(String),
}

/// One structured node in an evidence record's multi-step inference / derivation tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferenceNode {
    pub evidence_id: Option<String>,
    pub title: String,
    pub summary: String,
    pub basis: Vec<String>,
    pub limitations: Vec<String>,
    pub invalidated_by: Option<String>,
    pub children: Vec<InferenceNode>,
}

fn authority_label(a: Authority) -> &'static str {
    match a {
        Authority::OriginalFiles => "Original files",
        Authority::OurRun => "Our run",
        Authority::EarlierRecord => "Earlier record",
        Authority::OutsideService => "Outside service",
        Authority::Reasoning => "Reasoning",
    }
}

/// Build a collapsible multi-step inference chain tree for `root` from its linked evidence
/// lineage (`root.links` resolved against `ledger`) and any explicit `result["inference_chain"]`
/// nodes. Guards against cycles and bounds recursion depth.
pub fn build_inference_chain(root: &Evidence, ledger: &[Evidence]) -> Vec<InferenceNode> {
    const MAX_DEPTH: usize = 8;
    let by_id: BTreeMap<&str, &Evidence> = ledger.iter().map(|e| (e.id.as_str(), e)).collect();
    let invalidated = resolve_invalidated_ids(ledger.iter());
    let mut visited = BTreeSet::new();
    visited.insert(root.id.as_str());

    let mut nodes = Vec::new();
    if let Some(arr) = root.result.get("inference_chain").and_then(Value::as_array) {
        for item in arr.iter().take(64) {
            if let Some(node) = parse_result_inference_node(item, 0, MAX_DEPTH) {
                nodes.push(node);
            }
        }
    }
    for link_id in &root.links {
        nodes.push(build_link_node(link_id, &by_id, &invalidated, &mut visited, 1, MAX_DEPTH));
    }
    nodes
}

fn parse_result_inference_node(v: &Value, depth: usize, max_depth: usize) -> Option<InferenceNode> {
    let obj = v.as_object()?;
    let title = obj
        .get("title")
        .or_else(|| obj.get("step"))
        .or_else(|| obj.get("claim"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Inference step")
        .to_string();
    let summary = obj.get("summary").or_else(|| obj.get("detail")).or_else(|| obj.get("conclusion")).and_then(Value::as_str).unwrap_or("").to_string();
    let evidence_id = obj.get("evidence_id").and_then(Value::as_str).map(str::to_string);
    let mut basis = Vec::new();
    if let Some(b) = obj.get("basis").and_then(Value::as_str)
        && !b.trim().is_empty()
    {
        basis.push(b.trim().to_string());
    } else if let Some(arr) = obj.get("basis").and_then(Value::as_array) {
        for b in arr.iter().filter_map(Value::as_str).take(12) {
            if !b.trim().is_empty() {
                basis.push(b.trim().to_string());
            }
        }
    }
    if let Some(arr) = obj.get("evidence_ids").and_then(Value::as_array) {
        for id in arr.iter().filter_map(Value::as_str).take(12) {
            basis.push(id.to_string());
        }
    }
    let limitations: Vec<String> = obj
        .get("limitations")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).map(str::to_string).take(12).collect())
        .unwrap_or_default();
    let children = if depth < max_depth {
        obj.get("children")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().take(32).filter_map(|c| parse_result_inference_node(c, depth + 1, max_depth)).collect())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    Some(InferenceNode { evidence_id, title, summary, basis, limitations, invalidated_by: None, children })
}

fn build_link_node<'a>(
    link_id: &'a str,
    by_id: &BTreeMap<&'a str, &'a Evidence>,
    invalidated: &BTreeMap<String, String>,
    visited: &mut BTreeSet<&'a str>,
    depth: usize,
    max_depth: usize,
) -> InferenceNode {
    if !visited.insert(link_id) {
        return InferenceNode {
            evidence_id: Some(link_id.to_string()),
            title: tr("Cyclic evidence link"),
            summary: link_id.to_string(),
            basis: Vec::new(),
            limitations: Vec::new(),
            invalidated_by: invalidated.get(link_id).cloned(),
            children: Vec::new(),
        };
    }
    let node = match by_id.get(link_id).copied() {
        Some(ev) => {
            let mut basis = vec![tr(ev.confidence.plain_label()), tr(authority_label(ev.authority))];
            if let Some(lvl) = ev.assurance_level {
                let label = match lvl {
                    AssuranceLevel::StaticCandidate => "Static candidate",
                    AssuranceLevel::DynamicCallObservation => "Dynamic call observation",
                    AssuranceLevel::AlgorithmRecovery => "Algorithm recovery",
                    AssuranceLevel::IndependentReproduction => "Independent reproduction",
                };
                basis.push(tr(label));
            }
            let children = if depth < max_depth {
                ev.links.iter().map(|child| build_link_node(child, by_id, invalidated, visited, depth + 1, max_depth)).collect()
            } else {
                Vec::new()
            };
            InferenceNode {
                evidence_id: Some(ev.id.clone()),
                title: nice_operation(&ev.operation),
                summary: ev.summary.clone(),
                basis,
                limitations: ev.limitations.iter().map(|l| l.message.clone()).collect(),
                invalidated_by: invalidated.get(&ev.id).cloned(),
                children,
            }
        }
        None => InferenceNode {
            evidence_id: Some(link_id.to_string()),
            title: tr("Linked evidence"),
            summary: link_id.to_string(),
            basis: Vec::new(),
            limitations: Vec::new(),
            invalidated_by: invalidated.get(link_id).cloned(),
            children: Vec::new(),
        },
    };
    visited.remove(link_id);
    node
}
fn parse_hex_token(s: &str) -> Option<u64> {
    let trimmed = s.trim().trim_matches(|c: char| matches!(c, ',' | ';' | ')' | ']' | '}'));
    let hex = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X"))?;
    if hex.is_empty() {
        return None;
    }
    let digits: String = hex.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
    if digits.is_empty() { None } else { u64::from_str_radix(&digits, 16).ok() }
}

/// Parse static addresses (`0x401000`, `static:0x401000`), module-relative RVAs (`libfoo.so+0x1234`),
/// combined mappings (`libfoo.so+0x1234 -> static:0x401234`), or file offsets (`offset:0x80`).
pub fn parse_locator(kind: &str, value: &str) -> Option<ParsedLocator> {
    let raw = value.trim();
    if raw.is_empty() {
        return None;
    }
    let mut module = None;
    let mut rva = None;
    let mut static_va = None;
    let mut file_offset = None;

    // Combined form: `<module>+0x<RVA> -> static:0x<VA>` (or `→`)
    let parts: Vec<&str> = raw.split("->").flat_map(|p| p.split('→')).map(str::trim).collect();
    for part in parts {
        if let Some(rest) = part.strip_prefix("static:").or_else(|| part.strip_prefix("va:"))
            && let Some(va) = parse_hex_token(rest)
        {
            static_va = Some(va);
            continue;
        }
        if let Some(rest) = part.strip_prefix("offset:").or_else(|| part.strip_prefix("file:"))
            && let Some(off) = parse_hex_token(rest)
        {
            file_offset = Some(off);
            continue;
        }
        if let Some((m, rhs)) = part.split_once('+')
            && let Some(off) = parse_hex_token(rhs)
        {
            let m = m.trim();
            if !m.is_empty() {
                module = Some(m.to_string());
            }
            rva = Some(off);
            continue;
        }
        if let Some(addr) = parse_hex_token(part) {
            let k = kind.to_ascii_lowercase();
            if k.contains("offset") || k.contains("byte") || k.contains("hex") {
                file_offset.get_or_insert(addr);
            } else {
                static_va.get_or_insert(addr);
            }
            continue;
        }
        // Fallback: scan whitespace-separated tokens for `0x...`
        for tok in part.split_whitespace() {
            if let Some(rest) = tok.strip_prefix("static:") {
                if let Some(va) = parse_hex_token(rest) {
                    static_va = Some(va);
                }
            } else if let Some((m, rhs)) = tok.split_once('+') {
                if let Some(off) = parse_hex_token(rhs) {
                    if !m.is_empty() {
                        module.get_or_insert_with(|| m.to_string());
                    }
                    rva.get_or_insert(off);
                }
            } else if let Some(addr) = parse_hex_token(tok) {
                let k = kind.to_ascii_lowercase();
                if k.contains("offset") || k.contains("byte") || k.contains("hex") {
                    file_offset.get_or_insert(addr);
                } else {
                    static_va.get_or_insert(addr);
                }
            }
        }
    }

    if static_va.is_none() && rva.is_none() && file_offset.is_none() {
        return None;
    }
    Some(ParsedLocator { raw: raw.to_string(), module, rva, static_va, file_offset })
}

/// Accessible icon + text + colour for an `AssuranceLevel`.
pub fn assurance_meta(level: AssuranceLevel, t: &Tokens) -> (&'static str, &'static str, egui::Color32) {
    match level {
        AssuranceLevel::StaticCandidate => ("search", "Static candidate", t.text_dim),
        AssuranceLevel::DynamicCallObservation => ("activity", "Dynamic call observation", t.accent_ink),
        AssuranceLevel::AlgorithmRecovery => ("cpu", "Algorithm recovery", t.warning),
        AssuranceLevel::IndependentReproduction => ("shield-check", "Independent reproduction", t.success),
    }
}

fn badge_chip(ui: &mut Ui, icon: &str, label: &str, fg: egui::Color32, t: &Tokens) {
    egui::Frame::new().fill(t.raised).corner_radius(t.r_sm()).inner_margin(theme::pad::CHIP).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = theme::space::XS;
            icons::show(ui, icon, theme::icon::SM, fg);
            ui.label(RichText::new(tr(label)).size(theme::TINY).color(fg));
        });
    });
}

/// A proof card: summary + confidence up top, the details behind an expander.
pub fn proof_card(ui: &mut Ui, e: &Evidence, dense: bool, open: bool) {
    let _ = proof_card_with_actions(ui, e, dense, open, None);
}

/// Interactive proof card that also renders AssuranceLevel, ExecutionBinding, refutations/links,
/// and clickable address locators that jump into Disassembly / Pseudo-C / Hex.
pub fn proof_card_with_actions(ui: &mut Ui, e: &Evidence, dense: bool, open: bool, invalidated_by: Option<&str>) -> Option<EvidenceAction> {
    proof_card_with_ledger(ui, e, &[], dense, open, invalidated_by)
}

/// Interactive proof card with full ledger context for collapsible `InferenceChain` tree rendering
/// and one-click "Refute & cascade" workflow invalidation.
pub fn proof_card_with_ledger(ui: &mut Ui, e: &Evidence, ledger: &[Evidence], dense: bool, open: bool, invalidated_by: Option<&str>) -> Option<EvidenceAction> {
    let mut action = None;
    let t = Tokens::get(ui.ctx());
    let col = confidence_color(Some(e.confidence));
    let frame = egui::Frame::new().fill(t.card).stroke(egui::Stroke::new(1.0, t.card_border)).corner_radius(t.r_lg()).inner_margin(Margin::same(if dense {
        10
    } else {
        14
    }));
    frame.show(ui, |ui| {
        ui.set_width(ui.available_width());
        // A thin confidence stripe on the left edge.
        let r = ui.max_rect();
        ui.painter().rect_filled(egui::Rect::from_min_max(egui::pos2(r.left() - 8.0, r.top() + 2.0), egui::pos2(r.left() - 5.0, r.bottom() - 2.0)), 2.0, col);
        ui.horizontal_wrapped(|ui| {
            widgets::confidence_badge(ui, Some(e.confidence));
            if let Some(level) = e.assurance_level {
                let (icon, label, col) = assurance_meta(level, &t);
                badge_chip(ui, icon, label, col, &t);
            }
            if let Some(by) = invalidated_by {
                let short = by.get(..14).unwrap_or(by);
                badge_chip(ui, "triangle-alert", "Invalidated", t.danger, &t);
                if widgets::link_text(ui, RichText::new(trf("by {id}", &[("id", short)])).font(theme::mono(theme::TINY))).clicked() {
                    action = Some(EvidenceAction::SelectEvidence(by.to_string()));
                }
            }
            ui.label(RichText::new(nice_operation(&e.operation)).font(theme::medium(theme::CAPTION)).color(t.text_dim));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if e.environment.clean_room {
                    widgets::pill(ui, "Clean room", t.success, t.raised).on_hover_text(tr("Made without looking inside the original."));
                } else {
                    widgets::pill(ui, &e.environment.engine, t.accent_ink, t.accent_soft);
                }
            });
        });
        ui.add_space(theme::space::XS);
        if !e.summary.is_empty() {
            ui.label(RichText::new(&e.summary).size(if dense { theme::SMALL } else { theme::BODY }));
        }
        let id = ui.id().with(("proof", &e.id));
        egui::CollapsingHeader::new(RichText::new(tr("Show me the proof")).color(t.accent_ink).font(theme::medium(theme::SMALL)))
            .id_salt(id)
            .default_open(open)
            .icon(widgets::disclosure_icon)
            .show(ui, |ui| {
                if let Some(a) = details(ui, e, ledger, &t) {
                    action = Some(a);
                }
            });
    });
    action
}

fn details(ui: &mut Ui, e: &Evidence, ledger: &[Evidence], t: &Tokens) -> Option<EvidenceAction> {
    let mut action = None;
    ui.horizontal_wrapped(|ui| {
        if widgets::secondary(ui, Some("triangle-alert"), "Refute & cascade").clicked() {
            action = Some(EvidenceAction::RefuteAndCascade(e.id.clone()));
        }
    });
    ui.add_space(theme::space::XS);
    if let Some(binding) = &e.execution_binding {
        render_execution_binding(ui, binding, t);
        ui.add_space(theme::space::SM);
    }
    if let Some(ratio) = &e.quantitative_ratio {
        render_quantitative_ratio(ui, ratio, t);
        ui.add_space(theme::space::SM);
    }
    if let Some(scope) = &e.negative_search_scope {
        render_negative_scope(ui, scope, t);
        ui.add_space(theme::space::SM);
    }
    if !e.invalidates_conclusions.is_empty() {
        widgets::caption(ui, "Refutes / invalidates evidence");
        ui.horizontal_wrapped(|ui| {
            for id in &e.invalidates_conclusions {
                let short = id.get(..18).unwrap_or(id);
                if widgets::link_text(ui, RichText::new(format!("! {short}")).font(theme::mono(theme::CAPTION)).color(t.danger)).clicked() {
                    action = Some(EvidenceAction::SelectEvidence(id.clone()));
                }
            }
        });
        ui.add_space(theme::space::SM);
    }
    let chain = build_inference_chain(e, ledger);
    if !chain.is_empty() {
        egui::CollapsingHeader::new(
            RichText::new(trf("Inference chain ({n})", &[("n", &chain.len().to_string())])).font(theme::medium(theme::CAPTION)).color(t.accent_ink),
        )
        .id_salt(("inference-chain", &e.id))
        .default_open(true)
        .icon(widgets::disclosure_icon)
        .show(ui, |ui| {
            for (idx, node) in chain.iter().enumerate() {
                if let Some(a) = render_inference_node(ui, node, idx, 0, t) {
                    action = Some(a);
                }
            }
        });
        ui.add_space(theme::space::SM);
    }
    if !e.links.is_empty() {
        widgets::caption(ui, "Linked evidence");
        ui.horizontal_wrapped(|ui| {
            for id in &e.links {
                let short = id.get(..18).unwrap_or(id);
                if widgets::link_text(ui, RichText::new(short).font(theme::mono(theme::CAPTION))).clicked() {
                    action = Some(EvidenceAction::SelectEvidence(id.clone()));
                }
            }
        });
        ui.add_space(theme::space::SM);
    }
    if !e.locations.is_empty() {
        widgets::caption(ui, "Where we found it");
        ui.horizontal_wrapped(|ui| {
            for l in e.locations.iter().take(40) {
                let text = match &l.label {
                    Some(lbl) => format!("{lbl}  {}", l.value),
                    None => l.value.clone(),
                };
                if let Some(loc) = parse_locator(&l.kind, &l.value) {
                    let preferred = if loc.static_va.is_some() || loc.rva.is_some() { CenterTab::Disassembly } else { CenterTab::Hex };
                    let resp = ui
                        .add(
                            egui::Button::new(RichText::new(&text).font(theme::mono(theme::CAPTION)).color(t.accent_ink))
                                .fill(t.raised)
                                .corner_radius(t.r_sm()),
                        )
                        .on_hover_text(tr("Click to jump in Workbench; right-click to choose Disassembly, Pseudo-C or Hex"));
                    if resp.clicked() {
                        action = Some(EvidenceAction::JumpToLocator { locator: loc.clone(), tab: preferred });
                    }
                    resp.context_menu(|ui| {
                        if ui.button(tr("Open in Disassembly")).clicked() {
                            action = Some(EvidenceAction::JumpToLocator { locator: loc.clone(), tab: CenterTab::Disassembly });
                            ui.close();
                        }
                        if ui.button(tr("Open in Pseudo-C")).clicked() {
                            action = Some(EvidenceAction::JumpToLocator { locator: loc.clone(), tab: CenterTab::PseudoC });
                            ui.close();
                        }
                        if ui.button(tr("Open in Hex")).clicked() {
                            action = Some(EvidenceAction::JumpToLocator { locator: loc.clone(), tab: CenterTab::Hex });
                            ui.close();
                        }
                    });
                } else {
                    egui::Frame::new().fill(t.raised).corner_radius(t.r_sm()).inner_margin(theme::pad::CHIP).show(ui, |ui| {
                        ui.label(RichText::new(text).font(theme::mono(theme::CAPTION)).color(t.text)).on_hover_text(&l.kind);
                    });
                }
            }
            if e.locations.len() > 40 {
                ui.label(RichText::new(format!("+{}", e.locations.len() - 40)).color(t.text_faint));
            }
        });
        ui.add_space(theme::space::SM);
    }
    if !e.limitations.is_empty() {
        widgets::caption(ui, "What we couldn't check");
        for l in &e.limitations {
            ui.horizontal(|ui| {
                icons::show(ui, "info", theme::icon::SM, t.warning);
                ui.add(egui::Label::new(RichText::new(&l.message).color(t.text_dim)).wrap());
            });
        }
        ui.add_space(theme::space::SM);
    }
    ui.horizontal_wrapped(|ui| {
        let cov = match e.coverage.status {
            CoverageStatus::Complete => tr("Looked at everything"),
            CoverageStatus::Partial => match (e.coverage.examined, e.coverage.total) {
                (Some(a), Some(b)) => crate::i18n::trf("Looked at {a} of {b}", &[("a", &a.to_string()), ("b", &b.to_string())]),
                _ => tr("Looked at part of it"),
            },
            CoverageStatus::Unknown => tr("Coverage unknown"),
        };
        widgets::pill(ui, &cov, t.text_dim, t.raised);
        widgets::pill(ui, &format!("{} · {}", e.environment.engine, e.environment.host), t.text_faint, t.raised);
        let short = e.id.get(..18).unwrap_or(&e.id).to_string();
        if ui
            .add(egui::Button::new(RichText::new(format!("{short}…")).font(theme::mono(theme::CAPTION)).color(t.text_faint)).frame(false))
            .on_hover_text(tr("Copy the evidence id"))
            .clicked()
        {
            ui.ctx().copy_text(e.id.clone());
        }
    });
    ui.add_space(theme::space::SM);
    if let Some(code) = crate::workbench::code_text(&e.result) {
        widgets::caption(ui, "The code");
        egui::Frame::new().fill(t.code_bg).corner_radius(t.r()).inner_margin(theme::pad::PANEL).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(truncate(code, 4000)).font(theme::mono(theme::CAPTION)).color(t.text));
        });
        ui.add_space(theme::space::SM);
    }
    egui::CollapsingHeader::new(RichText::new(tr("The raw result")).color(t.text_dim).size(theme::CAPTION))
        .id_salt(("raw", &e.id))
        .default_open(false)
        .icon(widgets::disclosure_icon)
        .show(ui, |ui| {
            egui::Frame::new().fill(t.code_bg).corner_radius(t.r()).inner_margin(theme::pad::TIGHT).show(ui, |ui| {
                ui.set_width(ui.available_width());
                json_tree(ui, "result", &e.result, 0);
            });
        });
    action
}

fn render_inference_node(ui: &mut Ui, node: &InferenceNode, idx: usize, depth: usize, t: &Tokens) -> Option<EvidenceAction> {
    let mut action = None;
    ui.push_id((depth, idx, &node.title, &node.evidence_id), |ui| {
        egui::Frame::new().fill(t.raised).stroke(egui::Stroke::new(1.0, t.card_border)).corner_radius(t.r_sm()).inner_margin(theme::pad::FIELD_COMPACT).show(
            ui,
            |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    icons::show(
                        ui,
                        if node.invalidated_by.is_some() { "triangle-alert" } else { "list-tree" },
                        theme::icon::SM,
                        if node.invalidated_by.is_some() { t.danger } else { t.accent_ink },
                    );
                    ui.label(RichText::new(&node.title).font(theme::semibold(theme::CAPTION)).color(t.text));
                    for b in &node.basis {
                        widgets::pill(ui, b, t.text_dim, t.card);
                    }
                    if node.invalidated_by.is_some() {
                        badge_chip(ui, "triangle-alert", "Invalidated", t.danger, t);
                    }
                    if let Some(id) = &node.evidence_id {
                        let short = id.get(..14).unwrap_or(id);
                        if widgets::link_text(ui, RichText::new(short).font(theme::mono(theme::TINY))).clicked() {
                            action = Some(EvidenceAction::SelectEvidence(id.clone()));
                        }
                    }
                });
                if !node.summary.is_empty() {
                    ui.add(egui::Label::new(RichText::new(&node.summary).size(theme::CAPTION).color(t.text_dim)).wrap());
                }
                for lim in &node.limitations {
                    ui.horizontal_top(|ui| {
                        icons::show(ui, "info", theme::icon::SM, t.warning);
                        ui.add(egui::Label::new(RichText::new(lim).size(theme::TINY).color(t.warning)).wrap());
                    });
                }
                if !node.children.is_empty() {
                    egui::CollapsingHeader::new(
                        RichText::new(trf("Derived from ({n})", &[("n", &node.children.len().to_string())])).size(theme::TINY).color(t.accent_ink),
                    )
                    .id_salt(("inf-children", depth, idx))
                    .default_open(depth < 2)
                    .icon(widgets::disclosure_icon)
                    .show(ui, |ui| {
                        for (c_idx, child) in node.children.iter().enumerate() {
                            if let Some(a) = render_inference_node(ui, child, c_idx, depth + 1, t) {
                                action = Some(a);
                            }
                        }
                    });
                }
            },
        );
        ui.add_space(theme::space::XXS);
    });
    action
}

fn render_execution_binding(ui: &mut Ui, b: &ExecutionBinding, t: &Tokens) {
    widgets::caption(ui, "Execution binding");
    egui::Frame::new().fill(t.raised).corner_radius(t.r_sm()).inner_margin(theme::pad::FIELD_COMPACT).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            if let Some(os) = &b.os {
                widgets::pill(ui, os, t.accent_ink, t.card);
            }
            if let Some(abi) = &b.device_abi {
                widgets::pill(ui, abi, t.text_dim, t.card);
            }
            if let Some(pid) = b.pid {
                widgets::pill(ui, &format!("PID {pid}"), t.text_dim, t.card);
            }
        });
        if let Some(sha) = &b.artifact_sha256 {
            ui.label(RichText::new(format!("SHA-256: {}", sha.get(..16).unwrap_or(sha))).font(theme::mono(theme::TINY)).color(t.text_faint));
        }
        if let Some(win) = &b.window {
            let start = win.started_at.as_deref().unwrap_or("start");
            let end = win.ended_at.as_deref().unwrap_or("active");
            ui.label(RichText::new(format!("{start} -> {end}")).font(theme::mono(theme::TINY)).color(t.text_faint));
        }
    });
}

fn render_quantitative_ratio(ui: &mut Ui, r: &QuantitativeRatio, t: &Tokens) {
    let pct = r.ratio() * 100.0;
    ui.horizontal_wrapped(|ui| {
        let unit = r.unit_description.as_deref().unwrap_or("Verified units");
        badge_chip(ui, "gauge", unit, t.accent_ink, t);
        ui.label(RichText::new(format!("{}/{} ({pct:.1}%)", r.verified_units, r.total_required_units)).font(theme::mono(theme::CAPTION)).color(t.text));
    });
}

fn render_negative_scope(ui: &mut Ui, s: &NegativeSearchScope, t: &Tokens) {
    widgets::caption(ui, "Negative search scope");
    ui.add(egui::Label::new(RichText::new(format!("{} · {}", s.search_target, s.query)).font(theme::mono(theme::TINY)).color(t.text_dim)).wrap());
    if let Some(boundary) = &s.scope_boundary {
        ui.add(
            egui::Label::new(RichText::new(trf("Scope boundary: {boundary}", &[("boundary", boundary)])).size(theme::TINY).color(if s.is_exhaustive {
                t.success
            } else {
                t.warning
            }))
            .wrap(),
        );
    }
}

/// `native_strings_browse` → "Native strings browse".
pub fn nice_operation(op: &str) -> String {
    let s = op.replace(['_', '.'], " ");
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

const MAX_CHILDREN: usize = 200;
const MAX_DEPTH: usize = 24;

/// A collapsible, capped JSON tree in monospace.
pub fn json_tree(ui: &mut Ui, key: &str, v: &Value, depth: usize) {
    let t = Tokens::get(ui.ctx());
    let key_text = RichText::new(key).font(theme::mono(theme::CODE)).color(t.accent_ink);
    if depth > MAX_DEPTH {
        ui.label(RichText::new("…").color(t.text_faint));
        return;
    }
    match v {
        Value::Object(m) => {
            egui::CollapsingHeader::new(key_text.clone().append_text(format!("  {{{}}}", m.len()), &t))
                .id_salt(ui.id().with((key, depth)))
                .default_open(depth < 2)
                .icon(widgets::disclosure_icon)
                .show(ui, |ui| {
                    for (k, v) in m.iter().take(MAX_CHILDREN) {
                        json_tree(ui, k, v, depth + 1);
                    }
                    if m.len() > MAX_CHILDREN {
                        ui.label(RichText::new(crate::i18n::trf("… {n} more", &[("n", &(m.len() - MAX_CHILDREN).to_string())])).color(t.text_faint));
                    }
                });
        }
        Value::Array(a) => {
            egui::CollapsingHeader::new(key_text.append_text(format!("  [{}]", a.len()), &t))
                .id_salt(ui.id().with((key, depth)))
                .default_open(depth < 1 && a.len() <= 20)
                .icon(widgets::disclosure_icon)
                .show(ui, |ui| {
                    for (i, v) in a.iter().take(MAX_CHILDREN).enumerate() {
                        json_tree(ui, &i.to_string(), v, depth + 1);
                    }
                    if a.len() > MAX_CHILDREN {
                        ui.label(RichText::new(crate::i18n::trf("… {n} more", &[("n", &(a.len() - MAX_CHILDREN).to_string())])).color(t.text_faint));
                    }
                });
        }
        leaf => {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = theme::space::XS;
                ui.label(RichText::new(format!("{key}:")).font(theme::mono(theme::CODE)).color(t.accent_ink));
                let (text, col) = match leaf {
                    Value::String(s) => (format!("\"{}\"", truncate(s, 400)), t.text),
                    Value::Null => ("null".into(), t.text_faint),
                    Value::Bool(b) => (b.to_string(), theme::WORKED_OUT),
                    other => (other.to_string(), theme::SEEN_IT),
                };
                ui.add(egui::Label::new(RichText::new(text).font(theme::mono(theme::CODE)).color(col)).wrap());
            });
        }
    }
}

trait AppendText {
    fn append_text(self, s: String, t: &Tokens) -> egui::WidgetText;
}

impl AppendText for RichText {
    fn append_text(self, s: String, t: &Tokens) -> egui::WidgetText {
        let mut job = egui::text::LayoutJob::default();
        job.append(self.text(), 0.0, egui::TextFormat { font_id: theme::mono(theme::CODE), color: t.accent_ink, ..Default::default() });
        job.append(&s, 0.0, egui::TextFormat { font_id: theme::mono(theme::CODE), color: t.text_faint, ..Default::default() });
        job.into()
    }
}

pub fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max { s.to_string() } else { s.chars().take(max).collect::<String>() + "…" }
}

/// A compact ledger row; returns true when clicked.
pub fn ledger_row(ui: &mut Ui, e: &Evidence, selected: bool) -> bool {
    ledger_row_with_status(ui, e, selected, None)
}

/// Compact ledger row showing AssuranceLevel, ExecutionBinding tag, refutation count, and invalidation warning.
pub fn ledger_row_with_status(ui: &mut Ui, e: &Evidence, selected: bool, invalidated_by: Option<&str>) -> bool {
    let t = Tokens::get(ui.ctx());
    let col = confidence_color(Some(e.confidence));
    let resp = egui::Frame::new()
        .fill(if selected { t.accent_soft } else { t.card })
        .stroke(if invalidated_by.is_some() { egui::Stroke::new(1.0, t.danger) } else { egui::Stroke::NONE })
        .corner_radius(t.r_sm())
        .inner_margin(theme::pad::FIELD_COMPACT)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                ui.painter().circle_filled(r.center(), 3.5, col);
                ui.label(RichText::new(nice_operation(&e.operation)).font(theme::medium(theme::CAPTION)));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new(tr(crate::theme::confidence_label(Some(e.confidence)))).size(theme::TINY).color(col));
                });
            });
            if e.assurance_level.is_some() || invalidated_by.is_some() || !e.invalidates_conclusions.is_empty() || e.execution_binding.is_some() {
                ui.horizontal_wrapped(|ui| {
                    if let Some(level) = e.assurance_level {
                        let (icon, label, c) = assurance_meta(level, &t);
                        badge_chip(ui, icon, label, c, &t);
                    }
                    if invalidated_by.is_some() {
                        badge_chip(ui, "triangle-alert", "Invalidated", t.danger, &t);
                    }
                    if !e.invalidates_conclusions.is_empty() {
                        widgets::pill(ui, &trf("Refutes {n}", &[("n", &e.invalidates_conclusions.len().to_string())]), t.warning, t.raised);
                    }
                    if e.execution_binding.is_some() {
                        widgets::pill(ui, "Bound", t.accent_ink, t.raised);
                    }
                });
            }
            ui.add(
                egui::Label::new(
                    RichText::new(truncate(&e.summary, 160)).size(theme::CAPTION).line_height(Some(theme::leading(theme::CAPTION))).color(t.text_dim),
                )
                .wrap(),
            );
        })
        .response;
    let resp = resp.interact(egui::Sense::click());
    if resp.hovered() && !selected {
        ui.painter().rect_stroke(resp.rect, t.radius_sm, egui::Stroke::new(1.0, t.field_border), egui::StrokeKind::Inside);
    }
    resp.clicked()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operation_names_read_nicely() {
        assert_eq!(nice_operation("native_strings_browse"), "Native strings browse");
        assert_eq!(nice_operation(""), "");
        assert_eq!(truncate("héllo", 2), "hé…");
    }

    #[test]
    fn parses_static_and_module_rva_locators() {
        let both = parse_locator("address", "libnative.so+0x1234 -> static:0x401234").expect("combined locator");
        assert_eq!(both.module.as_deref(), Some("libnative.so"));
        assert_eq!(both.rva, Some(0x1234));
        assert_eq!(both.static_va, Some(0x401234));
        assert_eq!(both.primary_address().as_deref(), Some("0x401234"));

        let va = parse_locator("address", "0x401000").expect("plain va");
        assert_eq!(va.static_va, Some(0x401000));

        let off = parse_locator("file_offset", "offset:0x80").expect("file offset");
        assert_eq!(off.file_offset, Some(0x80));
        assert_eq!(off.hex_offset(), Some(0x80));

        assert!(parse_locator("symbol", "main").is_none());
    }
}
