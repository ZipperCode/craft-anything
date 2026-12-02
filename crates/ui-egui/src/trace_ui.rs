//! Live dynamic trace stream panel for the Workbench bottom dock (`BottomTab::Trace`).
//!
//! Aggregates dynamic trace observations from:
//! - `frida_jni_register`
//! - `frida_jni_trace`
//! - `frida_native_functions`
//! - `instruction_trace`
//! - `reverse_dynamic_evidence`
//!
//! Supports real-time module / function / keyword filtering, Pause/Resume capture freezing,
//! non-destructive Clear (without modifying the Evidence Ledger), and one-click address jumping
//! to Disassembly, Pseudo-C or Hex via `evidence_ui::parse_locator`.

use crate::evidence_ui::{self, ParsedLocator};
use crate::i18n::{tr, trf};
use crate::state::CenterTab;
use crate::theme::{self, Tokens};
use crate::{CraftApp, icons, widgets};
use craft_anything_engine::evidence::Evidence;
use egui::{RichText, Ui, Vec2};
use serde_json::Value;
use std::collections::BTreeSet;

/// Operations automatically collected into the bottom Trace stream.
pub const TRACE_OPERATIONS: &[&str] = &["frida_jni_register", "frida_jni_trace", "frida_native_functions", "instruction_trace", "reverse_dynamic_evidence"];

/// One normalized dynamic trace row extracted from session evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceEntry {
    pub evidence_id: String,
    pub source_op: String,
    pub kind: String,
    pub timestamp: String,
    pub module: String,
    pub symbol: String,
    pub locator_raw: Option<String>,
    pub locator: Option<ParsedLocator>,
    pub detail: String,
    pub status: Option<String>,
}

/// Persistent UI state owned by `CraftApp` for the bottom Trace panel.
#[derive(Debug, Clone, Default)]
pub struct TracePanelState {
    pub module_filter: String,
    pub symbol_filter: String,
    pub keyword_filter: String,
    pub paused: bool,
    pub frozen_entries: Vec<TraceEntry>,
    pub cleared_evidence_ids: BTreeSet<String>,
}

impl TracePanelState {
    /// Pause or resume ingesting newly arriving trace items from the session ledger.
    pub fn set_paused(&mut self, paused: bool, ledger: &[Evidence]) {
        if paused && !self.paused {
            self.frozen_entries = collect_trace_entries(ledger, &self.cleared_evidence_ids);
        } else if !paused {
            self.frozen_entries.clear();
        }
        self.paused = paused;
    }

    /// Clear currently visible trace entries from the view without mutating the Evidence Ledger.
    pub fn clear_view(&mut self, ledger: &[Evidence]) {
        for ev in ledger {
            if TRACE_OPERATIONS.contains(&ev.operation.as_str()) {
                self.cleared_evidence_ids.insert(ev.id.clone());
            }
        }
        self.frozen_entries.clear();
    }

    /// Restore previously cleared trace entries from the underlying Evidence Ledger.
    pub fn restore_cleared(&mut self) {
        self.cleared_evidence_ids.clear();
    }

    /// Return the active trace entries (frozen snapshot when paused, else live ledger projection)
    /// filtered by module, symbol/JNI class, and free-text keyword.
    pub fn visible_entries(&self, ledger: &[Evidence]) -> Vec<TraceEntry> {
        let base = if self.paused { self.frozen_entries.clone() } else { collect_trace_entries(ledger, &self.cleared_evidence_ids) };
        filter_trace_entries(base, &self.module_filter, &self.symbol_filter, &self.keyword_filter)
    }
}

/// Filter trace entries by module, function/JNI symbol, and free-text keyword (all case-insensitive).
pub fn filter_trace_entries(entries: Vec<TraceEntry>, module_q: &str, symbol_q: &str, keyword_q: &str) -> Vec<TraceEntry> {
    let mod_q = module_q.trim().to_ascii_lowercase();
    let sym_q = symbol_q.trim().to_ascii_lowercase();
    let kw_q = keyword_q.trim().to_ascii_lowercase();
    entries
        .into_iter()
        .filter(|e| {
            if !mod_q.is_empty() && !e.module.to_ascii_lowercase().contains(&mod_q) {
                return false;
            }
            if !sym_q.is_empty() && !e.symbol.to_ascii_lowercase().contains(&sym_q) {
                return false;
            }
            if !kw_q.is_empty() {
                let hay = format!(
                    "{} {} {} {} {} {} {}",
                    e.source_op,
                    e.kind,
                    e.module,
                    e.symbol,
                    e.locator_raw.as_deref().unwrap_or(""),
                    e.detail,
                    e.status.as_deref().unwrap_or("")
                )
                .to_ascii_lowercase();
                if !hay.contains(&kw_q) {
                    return false;
                }
            }
            true
        })
        .collect()
}

/// Collect and normalize dynamic trace entries from all trace-producing evidence in `ledger`,
/// skipping any evidence IDs explicitly hidden by Clear.
pub fn collect_trace_entries(ledger: &[Evidence], cleared_ids: &BTreeSet<String>) -> Vec<TraceEntry> {
    let mut out = Vec::new();
    for ev in ledger {
        if cleared_ids.contains(&ev.id) || !TRACE_OPERATIONS.contains(&ev.operation.as_str()) {
            continue;
        }
        extract_entries_from_evidence(ev, &mut out);
    }
    out
}

fn json_str<'a>(obj: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| obj.get(*k).and_then(Value::as_str)).map(str::trim).filter(|s| !s.is_empty())
}

fn json_addr(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| match obj.get(*k)? {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => n.as_u64().map(|v| format!("0x{v:x}")),
        _ => None,
    })
}

fn build_locator_text(module: &str, rva: Option<&str>, static_va: Option<&str>, raw_addr: Option<&str>) -> Option<String> {
    if let (Some(r), Some(s)) = (rva, static_va) {
        if !module.is_empty() {
            return Some(format!("{module}+{r} -> static:{s}"));
        }
        return Some(format!("static:{s}"));
    }
    if let Some(r) = rva {
        if !module.is_empty() {
            return Some(format!("{module}+{r}"));
        }
        return Some(r.to_string());
    }
    if let Some(s) = static_va {
        return Some(format!("static:{s}"));
    }
    if let Some(a) = raw_addr {
        if !module.is_empty() && !a.contains('+') && !a.starts_with("static:") && !a.starts_with("offset:") {
            return Some(format!("{module}+{a}"));
        }
        return Some(a.to_string());
    }
    None
}

fn locator_from_evidence(ev: &Evidence) -> Option<(String, ParsedLocator)> {
    for loc in &ev.locations {
        if let Some(parsed) = evidence_ui::parse_locator(&loc.kind, &loc.value) {
            return Some((loc.value.clone(), parsed));
        }
    }
    None
}

fn extract_entries_from_evidence(ev: &Evidence, out: &mut Vec<TraceEntry>) {
    let ts = ev.result.get("timestamp").and_then(Value::as_str).or_else(|| ev.result.get("recorded_at").and_then(Value::as_str)).unwrap_or("").to_string();
    match ev.operation.as_str() {
        "reverse_dynamic_evidence" => {
            let coords = ev.result.get("coordinates").and_then(Value::as_object);
            let module = coords.and_then(|c| json_str(c, &["module"])).or(ev.subject.name.as_deref()).unwrap_or("").to_string();
            let symbol = coords.and_then(|c| json_str(c, &["symbol"])).unwrap_or("").to_string();
            let rva = coords.and_then(|c| json_addr(c, &["rva"]));
            let static_va = coords.and_then(|c| json_addr(c, &["static_va"]));
            let runtime_va = coords.and_then(|c| json_addr(c, &["runtime_va"]));

            let (locator_raw, locator) = if let Some(raw) = build_locator_text(&module, rva.as_deref(), static_va.as_deref(), runtime_va.as_deref()) {
                let parsed = evidence_ui::parse_locator("module_rva", &raw);
                (Some(raw), parsed)
            } else {
                locator_from_evidence(ev).map(|(r, p)| (Some(r), Some(p))).unwrap_or((None, None))
            };

            let kind = ev.result.get("kind").and_then(Value::as_str).unwrap_or("dynamic").to_string();
            let summary = ev.result.get("summary").and_then(Value::as_str).unwrap_or(&ev.summary);
            let payload_brief = ev
                .result
                .get("payload")
                .filter(|v| !v.is_null() && **v != Value::Object(serde_json::Map::new()))
                .map(|v| evidence_ui::truncate(&v.to_string(), 140));
            let detail = match payload_brief {
                Some(p) => format!("{summary} · {p}"),
                None => summary.to_string(),
            };
            out.push(TraceEntry {
                evidence_id: ev.id.clone(),
                source_op: ev.operation.clone(),
                kind,
                timestamp: ts,
                module,
                symbol,
                locator_raw,
                locator,
                detail,
                status: ev.result.get("assurance_level").and_then(Value::as_str).map(str::to_string),
            });
        }

        "frida_jni_register" => {
            let mut pushed = false;
            for (arr_key, status_lbl) in [("confirmed", "confirmed"), ("rejected", "rejected")] {
                if let Some(arr) = ev.result.get(arr_key).and_then(Value::as_array) {
                    for item in arr {
                        let Some(obj) = item.as_object() else { continue };
                        let module = json_str(obj, &["module", "library", "so"]).unwrap_or("").to_string();
                        let class_name = json_str(obj, &["class_name", "class"]).unwrap_or("");
                        let method_name = json_str(obj, &["method_name", "method", "name"]).unwrap_or("");
                        let symbol = match (class_name.is_empty(), method_name.is_empty()) {
                            (false, false) => format!("{class_name}.{method_name}"),
                            (false, true) => class_name.to_string(),
                            (true, false) => method_name.to_string(),
                            (true, true) => "RegisterNatives".to_string(),
                        };
                        let rva = json_addr(obj, &["rva", "offset"]);
                        let addr = json_addr(obj, &["fn_ptr", "address", "static_va"]);
                        let locator_raw = build_locator_text(&module, rva.as_deref(), None, addr.as_deref());
                        let locator = locator_raw.as_deref().and_then(|s| evidence_ui::parse_locator("module_rva", s));
                        let sig = json_str(obj, &["signature", "descriptor"]).unwrap_or("");
                        let retval = obj.get("retval").and_then(Value::as_i64).map(|r| format!("retval={r}")).unwrap_or_default();
                        let detail = [sig, &retval].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" · ");
                        out.push(TraceEntry {
                            evidence_id: ev.id.clone(),
                            source_op: ev.operation.clone(),
                            kind: "jni_register".into(),
                            timestamp: json_str(obj, &["timestamp"]).unwrap_or(&ts).to_string(),
                            module,
                            symbol,
                            locator_raw,
                            locator,
                            detail: if detail.is_empty() { ev.summary.clone() } else { detail },
                            status: Some(status_lbl.to_string()),
                        });
                        pushed = true;
                    }
                }
            }
            if !pushed && ev.result.get("dry_run").and_then(Value::as_bool) != Some(true) {
                let (locator_raw, locator) = locator_from_evidence(ev).map(|(r, p)| (Some(r), Some(p))).unwrap_or((None, None));
                out.push(TraceEntry {
                    evidence_id: ev.id.clone(),
                    source_op: ev.operation.clone(),
                    kind: "jni_register".into(),
                    timestamp: ts,
                    module: ev.subject.name.clone().unwrap_or_default(),
                    symbol: "RegisterNatives".into(),
                    locator_raw,
                    locator,
                    detail: ev.summary.clone(),
                    status: None,
                });
            }
        }

        "frida_jni_trace" | "frida_native_functions" => {
            let kind = if ev.operation == "frida_jni_trace" { "jni_trace" } else { "native_call" };
            let mut pushed = false;
            if let Some(arr) = ev.result.get("events").and_then(Value::as_array) {
                for item in arr {
                    let Some(obj) = item.as_object() else { continue };
                    let module = json_str(obj, &["module", "library", "so"]).unwrap_or("").to_string();
                    let class_name = json_str(obj, &["class", "class_name"]).unwrap_or("");
                    let fn_name = json_str(obj, &["jni_api", "symbol", "function", "method", "name"]).unwrap_or("");
                    let symbol = if !class_name.is_empty() && !fn_name.is_empty() {
                        format!("{class_name}::{fn_name}")
                    } else if !fn_name.is_empty() {
                        fn_name.to_string()
                    } else {
                        class_name.to_string()
                    };
                    let rva = json_addr(obj, &["rva", "offset"]);
                    let addr = json_addr(obj, &["address", "static_va", "pc", "caller"]);
                    let locator_raw = build_locator_text(&module, rva.as_deref(), None, addr.as_deref());
                    let locator = locator_raw.as_deref().and_then(|s| evidence_ui::parse_locator("address", s));
                    let mut parts = Vec::new();
                    if let Some(args) = obj.get("args") {
                        parts.push(format!("args={}", evidence_ui::truncate(&args.to_string(), 80)));
                    }
                    if let Some(ret) = obj.get("retval").or_else(|| obj.get("ret")) {
                        parts.push(format!("ret={}", evidence_ui::truncate(&ret.to_string(), 60)));
                    }
                    out.push(TraceEntry {
                        evidence_id: ev.id.clone(),
                        source_op: ev.operation.clone(),
                        kind: kind.into(),
                        timestamp: json_str(obj, &["timestamp"]).unwrap_or(&ts).to_string(),
                        module,
                        symbol,
                        locator_raw,
                        locator,
                        detail: if parts.is_empty() { ev.summary.clone() } else { parts.join(" · ") },
                        status: json_str(obj, &["status"]).map(str::to_string),
                    });
                    pushed = true;
                }
            }
            if !pushed && ev.result.get("dry_run").and_then(Value::as_bool) != Some(true) {
                let (locator_raw, locator) = locator_from_evidence(ev).map(|(r, p)| (Some(r), Some(p))).unwrap_or((None, None));
                out.push(TraceEntry {
                    evidence_id: ev.id.clone(),
                    source_op: ev.operation.clone(),
                    kind: kind.into(),
                    timestamp: ts,
                    module: ev.subject.name.clone().unwrap_or_default(),
                    symbol: String::new(),
                    locator_raw,
                    locator,
                    detail: ev.summary.clone(),
                    status: None,
                });
            }
        }

        "instruction_trace" => {
            let mut pushed = false;
            for arr_key in ["instructions", "events", "trace"] {
                if let Some(arr) = ev.result.get(arr_key).and_then(Value::as_array) {
                    for item in arr.iter().take(500) {
                        let Some(obj) = item.as_object() else { continue };
                        let module = json_str(obj, &["module"]).unwrap_or("").to_string();
                        let symbol = json_str(obj, &["symbol", "function"]).unwrap_or("").to_string();
                        let rva = json_addr(obj, &["rva", "offset"]);
                        let addr = json_addr(obj, &["address", "pc", "static_va"]);
                        let locator_raw = build_locator_text(&module, rva.as_deref(), None, addr.as_deref());
                        let locator = locator_raw.as_deref().and_then(|s| evidence_ui::parse_locator("address", s));
                        let disasm = json_str(obj, &["disasm", "mnemonic", "instruction"]).unwrap_or("");
                        out.push(TraceEntry {
                            evidence_id: ev.id.clone(),
                            source_op: ev.operation.clone(),
                            kind: "instruction_trace".into(),
                            timestamp: json_str(obj, &["timestamp"]).unwrap_or(&ts).to_string(),
                            module,
                            symbol,
                            locator_raw,
                            locator,
                            detail: if disasm.is_empty() { ev.summary.clone() } else { disasm.to_string() },
                            status: None,
                        });
                        pushed = true;
                    }
                }
            }
            if !pushed {
                let (locator_raw, locator) = locator_from_evidence(ev).map(|(r, p)| (Some(r), Some(p))).unwrap_or((None, None));
                out.push(TraceEntry {
                    evidence_id: ev.id.clone(),
                    source_op: ev.operation.clone(),
                    kind: "instruction_trace".into(),
                    timestamp: ts,
                    module: ev.subject.name.clone().unwrap_or_default(),
                    symbol: String::new(),
                    locator_raw,
                    locator,
                    detail: ev.summary.clone(),
                    status: ev.result.get("action").and_then(Value::as_str).map(str::to_string),
                });
            }
        }
        _ => {}
    }
}

/// Render the bottom dock **Trace** tab.
pub fn show(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    let visible = app.trace.visible_entries(&app.view.ledger);

    let mut toggle_pause = false;
    let mut clear_clicked = false;
    let mut restore_clicked = false;
    let mut jump_req: Option<(ParsedLocator, CenterTab)> = None;
    let mut select_evidence_id: Option<String> = None;

    // Toolbar: real-time module / function / keyword filters + Pause/Resume + Clear.
    ui.horizontal_wrapped(|ui| {
        icons::show(ui, "activity", theme::icon::SM, if app.trace.paused { t.warning } else { t.accent });
        ui.label(theme::label_text(&tr("Dynamic trace stream"), theme::CAPTION).color(t.text));
        widgets::pill(ui, &trf("{n} events", &[("n", &visible.len().to_string())]), t.text_dim, t.raised);
        if app.trace.paused {
            widgets::pill(ui, &tr("Paused"), t.warning, t.raised);
        }

        widgets::named(
            ui.add(
                egui::TextEdit::singleline(&mut app.trace.module_filter)
                    .hint_text(tr("Module…"))
                    .desired_width(120.0)
                    .frame(widgets::text_field_frame_compact(&t)),
            ),
            "Filter trace by module",
        );
        widgets::named(
            ui.add(
                egui::TextEdit::singleline(&mut app.trace.symbol_filter)
                    .hint_text(tr("Function / JNI class…"))
                    .desired_width(150.0)
                    .frame(widgets::text_field_frame_compact(&t)),
            ),
            "Filter trace by function or JNI class",
        );
        widgets::named(
            ui.add(
                egui::TextEdit::singleline(&mut app.trace.keyword_filter)
                    .hint_text(tr("Keyword…"))
                    .desired_width(140.0)
                    .frame(widgets::text_field_frame_compact(&t)),
            ),
            "Filter trace by keyword",
        );

        let pause_icon = if app.trace.paused { "play" } else { "circle-stop" };
        if widgets::secondary(ui, Some(pause_icon), if app.trace.paused { "Resume" } else { "Pause" }).clicked() {
            toggle_pause = true;
        }
        if widgets::secondary(ui, Some("trash-2"), "Clear view").clicked() {
            clear_clicked = true;
        }
        if !app.trace.cleared_evidence_ids.is_empty() && widgets::link(ui, "Restore cleared").clicked() {
            restore_clicked = true;
        }
    });

    ui.add_space(theme::space::XS);

    if visible.is_empty() {
        widgets::empty_state(
            ui,
            "activity",
            "No dynamic trace entries yet",
            "Run frida_jni_register, frida_jni_trace, frida_native_functions, instruction_trace or reverse_dynamic_evidence to stream runtime events here.",
        );
    } else {
        egui::ScrollArea::vertical().id_salt("trace-stream-scroll").auto_shrink([false, false]).show(ui, |ui| {
            for (idx, entry) in visible.iter().enumerate() {
                ui.push_id(idx, |ui| {
                    widgets::panel(&t).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            widgets::pill(ui, &entry.kind, t.accent_ink, t.raised);
                            if let Some(st) = &entry.status {
                                let col = if st == "rejected" {
                                    t.danger
                                } else if st == "confirmed" {
                                    t.success
                                } else {
                                    t.text_dim
                                };
                                widgets::pill(ui, st, col, t.raised);
                            }
                            if !entry.module.is_empty() {
                                ui.label(RichText::new(&entry.module).font(theme::mono(theme::CODE)).color(t.text));
                            }
                            if !entry.symbol.is_empty() {
                                ui.label(RichText::new(&entry.symbol).font(theme::mono(theme::CODE)).color(t.accent_ink));
                            }
                            if let Some(raw) = &entry.locator_raw {
                                ui.label(RichText::new(raw).font(theme::mono(theme::TINY)).color(t.text_dim));
                            }
                            if widgets::link_text(ui, RichText::new(&entry.evidence_id).font(theme::mono(theme::TINY))).clicked() {
                                select_evidence_id = Some(entry.evidence_id.clone());
                            }
                        });

                        if !entry.detail.is_empty() {
                            ui.add(egui::Label::new(RichText::new(&entry.detail).color(t.text_dim).size(theme::CAPTION)).wrap());
                        }

                        if let Some(loc) = &entry.locator {
                            ui.add_space(theme::space::XXS);
                            ui.horizontal_wrapped(|ui| {
                                if widgets::secondary(ui, Some("cpu"), "Jump to Disassembly").clicked() {
                                    jump_req = Some((loc.clone(), CenterTab::Disassembly));
                                }
                                if widgets::secondary(ui, Some("code"), "Jump to Pseudo-C").clicked() {
                                    jump_req = Some((loc.clone(), CenterTab::PseudoC));
                                }
                                if loc.hex_offset().is_some() && widgets::secondary(ui, Some("binary"), "Jump to Hex").clicked() {
                                    jump_req = Some((loc.clone(), CenterTab::Hex));
                                }
                                ui.allocate_space(Vec2::ZERO);
                            });
                        }
                    });
                });
                ui.add_space(theme::space::XS);
            }
        });
    }

    if toggle_pause {
        app.toggle_trace_pause();
    }
    if clear_clicked {
        app.clear_trace_view();
    }
    if restore_clicked {
        app.trace.restore_cleared();
    }
    if let Some((loc, tab)) = jump_req {
        app.jump_to_locator(loc, tab);
    }
    if let Some(id) = select_evidence_id {
        app.state.selected_evidence = Some(id);
        app.state.views.remove(&CenterTab::Result);
        app.state.center = CenterTab::Result;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_engine::evidence::{Confidence, Environment, EvidenceBuilder, Location, Subject};
    use serde_json::json;

    #[test]
    fn collects_filters_pauses_and_clears_trace_entries_non_destructively() {
        let ev1 = EvidenceBuilder::new(
            "reverse_dynamic_evidence",
            Subject { kind: "dynamic_observation".into(), sha256: None, name: Some("libsign.so".into()) },
            Environment::builtin(false),
        )
        .summary("Observed JNI sign_token call")
        .confidence(Confidence::Observed)
        .locations(vec![Location::new("module_rva", "libsign.so+0x1234")])
        .result(json!({
            "kind": "jni_trace",
            "summary": "Observed JNI sign_token call",
            "coordinates": {
                "module": "libsign.so",
                "rva": "0x1234",
                "static_va": "0x401234",
                "symbol": "Java_com_demo_Sign_hash"
            },
            "payload": { "retval": 0 }
        }))
        .build()
        .unwrap();

        let ev2 = EvidenceBuilder::new(
            "frida_jni_register",
            Subject { kind: "device".into(), sha256: None, name: Some("frida:jni_register".into()) },
            Environment::builtin(false),
        )
        .summary("Captured 1 confirmed RegisterNatives")
        .confidence(Confidence::Observed)
        .result(json!({
            "template": "jni_register",
            "dry_run": false,
            "confirmed": [{
                "module": "libcrypto.so",
                "class_name": "com.demo.Crypto",
                "method_name": "encrypt",
                "rva": "0x2400",
                "retval": 0
            }],
            "rejected": []
        }))
        .build()
        .unwrap();

        let ledger = vec![ev1.clone(), ev2.clone()];
        let mut st = TracePanelState::default();
        let all = st.visible_entries(&ledger);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].locator.as_ref().and_then(ParsedLocator::primary_address).as_deref(), Some("0x401234"));
        assert_eq!(all[1].symbol, "com.demo.Crypto.encrypt");

        // Module filter
        st.module_filter = "libsign".into();
        assert_eq!(st.visible_entries(&ledger).len(), 1);
        st.module_filter.clear();

        // Pause freezes snapshot against new arrivals
        st.set_paused(true, std::slice::from_ref(&ev1));
        assert_eq!(st.visible_entries(&ledger).len(), 1);
        st.set_paused(false, &ledger);
        assert_eq!(st.visible_entries(&ledger).len(), 2);

        // Clear hides current view without mutating ledger
        st.clear_view(&ledger);
        assert!(st.visible_entries(&ledger).is_empty());
        assert_eq!(ledger.len(), 2);
        st.restore_cleared();
        assert_eq!(st.visible_entries(&ledger).len(), 2);
    }
}
