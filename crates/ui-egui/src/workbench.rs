//! Experienced mode: a dense workbench. Left rail lists, centre tabbed views, right inspector /
//! evidence / unknowns, bottom agent console / jobs / log.

use crate::evidence_ui::{self, json_tree, truncate};
use crate::i18n::tr;
use crate::state::{BottomTab, CenterTab, Fill, RailKind, RightTab};
use crate::theme::{self, Tokens};
use crate::{CraftApp, Pick, Route, chat, icons, widgets};
use craft_anything_engine::Consent;
use egui::{Margin, RichText, Ui, Vec2};
use serde_json::{Value, json};

/// Keys that usually hold a row's address.
const ADDRESS_KEYS: &[&str] = &["address", "addr", "start", "entry", "va", "rva", "offset"];
/// Keys that usually hold a row's display name.
const NAME_KEYS: &[&str] = &["name", "symbol", "label", "value", "text", "string", "module", "path", "class", "id"];
/// Keys that usually hold the list in a result object, best first.
const LIST_KEYS: &[&str] = &[
    "items",
    "functions",
    "functions",
    "strings",
    "imports",
    "exports",
    "segments",
    "sections",
    "classes",
    "modules",
    "resources",
    "entries",
    "results",
    "instructions",
    "lines",
    "requests",
    "targets",
];
const MAX_ROWS: usize = 50_000;

/// The rows of a list result.
pub fn rows(v: &Value) -> &[Value] {
    match v {
        Value::Array(a) => a.as_slice(),
        Value::Object(m) => {
            for k in LIST_KEYS {
                if let Some(Value::Array(a)) = m.get(*k) {
                    return a.as_slice();
                }
            }
            m.values().find_map(|v| v.as_array().filter(|a| !a.is_empty())).map(Vec::as_slice).unwrap_or(&[])
        }
        _ => &[],
    }
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// A row's address as `0x…` text.
pub fn row_address(v: &Value) -> Option<String> {
    let m = v.as_object()?;
    ADDRESS_KEYS.iter().find_map(|k| match m.get(*k)? {
        Value::Number(n) => n.as_u64().map(|a| format!("0x{a:x}")),
        Value::String(s) => Some(s.clone()),
        _ => None,
    })
}

pub fn row_name(v: &Value) -> Option<String> {
    match v {
        Value::Object(m) => NAME_KEYS.iter().find_map(|k| m.get(*k).and_then(scalar)),
        other => scalar(other),
    }
}

/// A short secondary text for a row (kind, size, library…).
fn row_detail(v: &Value) -> Option<String> {
    let m = v.as_object()?;
    ["kind", "type", "library", "dll", "section", "size", "permissions", "flags"].iter().find_map(|k| m.get(*k).and_then(scalar).map(|s| format!("{k}: {s}")))
}

fn row_text(v: &Value) -> String {
    let mut s = row_name(v).unwrap_or_default();
    if let Some(a) = row_address(v) {
        s.push(' ');
        s.push_str(&a);
    }
    s.to_lowercase()
}

pub fn show(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    egui::Panel::left("wb-rail-icons")
        .exact_size(48.0)
        .resizable(false)
        .frame(egui::Frame::new().fill(t.chrome).inner_margin(theme::pad::TIGHT))
        .show(ui, |ui| rail_icons(app, ui));
    egui::Panel::left("wb-rail")
        .default_size(290.0)
        .size_range(200.0..=520.0)
        .frame(egui::Frame::new().fill(t.chrome).inner_margin(Margin { left: 4, right: 8, top: 10, bottom: 8 }))
        .show(ui, |ui| crate::guard_ui(ui, "rail", |ui| rail(app, ui)));
    egui::Panel::right("wb-right")
        .default_size(330.0)
        .size_range(240.0..=560.0)
        .frame(egui::Frame::new().fill(t.chrome).inner_margin(Margin { left: 8, right: 10, top: 10, bottom: 8 }))
        .show(ui, |ui| crate::guard_ui(ui, "inspector", |ui| right(app, ui)));
    let mut open = app.state.bottom_open;
    // A new id: nobody could resize the old one, so its saved sizes were never anyone's choice.
    egui::Panel::bottom("wb-console")
        .resizable(true)
        .default_size(280.0)
        .size_range(120.0..=600.0)
        .frame(egui::Frame::new().fill(t.chrome).inner_margin(Margin { left: 8, right: 10, top: 4, bottom: 8 }))
        .show_collapsible(ui, &mut open, |ui| crate::guard_ui(ui, "bottom", |ui| bottom(app, ui)));
    app.state.bottom_open = open;
    if !app.state.bottom_open {
        egui::Panel::bottom("wb-bottom-closed").exact_size(30.0).frame(egui::Frame::new().fill(t.chrome).inner_margin(theme::pad::CHIP)).show(ui, |ui| {
            ui.horizontal(|ui| {
                if icons::button(ui, "chevron-up", theme::ControlSize::Small, false, "Show the console").clicked() {
                    app.state.bottom_open = true;
                }
                status_line(app, ui);
            });
        });
    }
    egui::CentralPanel::default()
        .frame(egui::Frame::new().fill(t.canvas).inner_margin(Margin::ZERO))
        .show(ui, |ui| crate::guard_ui(ui, "centre", |ui| center(app, ui)));
}

fn rail_icons(app: &mut CraftApp, ui: &mut Ui) {
    ui.vertical_centered(|ui| {
        for k in RailKind::ALL {
            let on = app.state.rail == k;
            if icons::button(ui, k.icon(), theme::ControlSize::Medium, on, k.title()).clicked() && !on {
                app.state.rail = k;
                app.state.rail_filter.clear();
                app.ensure_rail_loaded();
            }
            ui.add_space(theme::space::XXS);
        }
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Center), |ui| {
            if icons::button(ui, "search", theme::ControlSize::Medium, app.state.palette.open, "Command palette (Ctrl/⌘ K)").clicked() {
                app.state.palette.open = true;
            }
            // Projects and their builds; a dot when one needs an answer.
            let r = icons::button(ui, "hammer", theme::ControlSize::Medium, false, "Projects and builds");
            if !app.asking.is_empty() {
                let t = Tokens::get(ui.ctx());
                ui.painter().circle_filled(r.rect.right_top() + egui::vec2(-7.0, 7.0), 4.5, t.warning);
            }
            if r.clicked() {
                app.state.screen = if app.workspace.is_some() { crate::state::Screen::Project } else { crate::state::Screen::Home };
            }
        });
    });
}

fn panel_title(ui: &mut Ui, title: &str, count: Option<usize>) {
    let t = Tokens::get(ui.ctx());
    ui.horizontal(|ui| {
        ui.label(theme::label_text(&tr(title), theme::LABEL).color(t.text));
        if let Some(n) = count {
            widgets::pill(ui, &n.to_string(), t.text_dim, t.raised);
        }
    });
}

fn rail(app: &mut CraftApp, ui: &mut Ui) {
    let kind = app.state.rail;
    if kind == RailKind::Targets {
        targets_list(app, ui);
        return;
    }
    if kind == RailKind::Toolbox {
        crate::toolbox_ui::show(app, ui);
        return;
    }
    if kind == RailKind::Saved {
        let fill = app.state.lists.remove(&kind).unwrap_or_default();
        saved_list(app, ui, &fill);
        app.state.lists.entry(kind).or_insert(fill);
        return;
    }
    // Lent out while it's drawn, not copied every frame (a list can hold thousands of rows); a
    // reload started meanwhile (it puts Loading in its place) wins.
    let fill = app.state.lists.remove(&kind).unwrap_or_default();
    rail_list(app, ui, kind, &fill);
    app.state.lists.entry(kind).or_insert(fill);
}

fn rail_list(app: &mut CraftApp, ui: &mut Ui, kind: RailKind, fill: &Fill) {
    let t = Tokens::get(ui.ctx());
    let all: Vec<&Value> = match fill {
        Fill::Ready(e) => rows(&e.result).iter().take(MAX_ROWS).collect(),
        Fill::Value(v) => rows(v).iter().take(MAX_ROWS).collect(),
        _ => Vec::new(),
    };
    ui.horizontal(|ui| {
        panel_title(ui, kind.title(), matches!(fill, Fill::Ready(_) | Fill::Value(_)).then_some(all.len()));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if icons::button(ui, "refresh-cw", theme::ControlSize::Small, false, "Reload").clicked() {
                app.load_rail(kind);
            }
        });
    });
    ui.add_space(theme::space::XS);
    widgets::named(
        ui.add(
            egui::TextEdit::singleline(&mut app.state.rail_filter)
                .hint_text(tr("Filter…"))
                .desired_width(f32::INFINITY)
                .frame(widgets::text_field_frame_compact(&t)),
        ),
        "Filter",
    );
    ui.add_space(theme::space::SM);
    if app.view.active.is_none() {
        widgets::empty_state(ui, "folder-open", "Nothing open", "Open a file or drop one here.");
        ui.vertical_centered(|ui| {
            if widgets::primary_icon(ui, Some("folder-open"), "Open…", true).clicked() {
                app.pick(Pick::OpenFile);
            }
        });
        return;
    }
    match fill {
        Fill::Idle => {
            app.ensure_rail_loaded();
            ui.add(crate::widgets::Spinner::new().color(t.accent));
        }
        Fill::Loading => {
            ui.horizontal(|ui| {
                ui.add(crate::widgets::Spinner::new().color(t.accent));
                ui.label(RichText::new(tr("Loading…")).color(t.text_dim));
            });
        }
        Fill::Unavailable(reason) => {
            widgets::empty_state(ui, "hammer", "Not available yet", reason);
        }
        Fill::Blocked(reason, rem) => {
            widgets::empty_state(ui, "lock", reason, rem.as_deref().unwrap_or(""));
        }
        Fill::DeepNeeded => crate::engine_ui::deep_needed(app, ui),
        Fill::Error(msg, rem) => {
            widgets::empty_state(ui, "triangle-alert", msg, rem.as_deref().unwrap_or(""));
        }
        Fill::Ready(_) | Fill::Value(_) => {
            let filter = app.state.rail_filter.trim().to_lowercase();
            let idx: Vec<usize> = all.iter().enumerate().filter(|(_, r)| filter.is_empty() || row_text(r).contains(&filter)).map(|(i, _)| i).collect();
            if idx.is_empty() {
                widgets::empty_state(ui, "search", if all.is_empty() { "Nothing found" } else { "No matches" }, "");
                return;
            }
            let row_h = 34.0;
            let mut clicked = None;
            egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, row_h, idx.len(), |ui, range| {
                for i in range {
                    let Some(r) = idx.get(i).and_then(|i| all.get(*i)).copied() else { continue };
                    let selected = app.state.selection.as_ref() == Some(r);
                    if list_row(ui, r, selected, row_h) {
                        clicked = Some(r.clone());
                    }
                }
            });
            if let Some(r) = clicked {
                select_row(app, r);
            }
        }
    }
}

/// What studies already found, read from the saved evidence: one kind at a time (functions,
/// strings, imports, the call graph, decompiled code), newest first. Nothing runs again to show it.
fn saved_list(app: &mut CraftApp, ui: &mut Ui, fill: &Fill) {
    use craft_anything_engine::tools::evidence_groups::Group;
    let t = Tokens::get(ui.ctx());
    let v = match fill {
        Fill::Value(v) => Some(v),
        _ => None,
    };
    // New evidence (a study or the agent saved more): read the list again.
    if matches!(fill, Fill::Idle) || (!matches!(fill, Fill::Loading) && app.state.saved_seen != Some(app.view.ledger_len) && !app.view_dirty) {
        app.load_saved();
    }
    ui.horizontal(|ui| {
        panel_title(ui, RailKind::Saved.title(), v.and_then(|v| v.get("total")).and_then(Value::as_u64).map(|n| n as usize));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if icons::button(ui, "refresh-cw", theme::ControlSize::Small, false, "Reload").clicked() {
                app.load_saved();
            }
        });
    });
    ui.add_space(theme::space::XS);
    let count = |g: Group| {
        v.and_then(|v| v.get("groups"))
            .and_then(Value::as_array)
            .and_then(|a| a.iter().find(|x| x.get("group").and_then(Value::as_str) == Some(g.id())))
            .and_then(|x| x.get("count"))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    // One button per kind: its name, then how many records; the one showing is selected.
    ui.horizontal_wrapped(|ui| {
        for g in Group::ALL {
            let on = app.state.saved_group == g;
            let text = format!("{} {}", tr(g.title()), count(g));
            if ui.add(egui::Button::selectable(on, text)).clicked() && !on {
                app.state.saved_group = g;
                app.state.rail_filter.clear();
                app.load_saved();
            }
        }
    });
    ui.add_space(theme::space::SM);
    match fill {
        Fill::Idle | Fill::Loading => {
            ui.add(crate::widgets::Spinner::new().color(t.accent));
        }
        Fill::Blocked(reason, rem) | Fill::Error(reason, rem) => widgets::empty_state(ui, "triangle-alert", reason, rem.as_deref().unwrap_or("")),
        Fill::Unavailable(reason) => widgets::empty_state(ui, "hammer", "Not available yet", reason),
        Fill::DeepNeeded => crate::engine_ui::deep_needed(app, ui),
        Fill::Ready(_) | Fill::Value(_) => {
            let records: &[Value] = v.and_then(|v| v.get("records")).and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
            if records.is_empty() {
                widgets::empty_state(ui, RailKind::Saved.icon(), "No saved findings yet", "What tools find is saved here; nothing runs again to show it.");
                return;
            }
            let mut clicked = None;
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                for r in records {
                    let id = r.get("evidence_id").and_then(Value::as_str);
                    let selected = id.is_some() && app.state.selected_evidence.as_deref() == id;
                    if saved_row(ui, r, selected) {
                        clicked = Some(r.clone());
                    }
                }
                let shown = records.len() as u64;
                let total = v.and_then(|v| v.get("total")).and_then(Value::as_u64).unwrap_or(shown);
                if total > shown {
                    ui.label(RichText::new(crate::i18n::trf("… {n} older", &[("n", &(total - shown).to_string())])).color(t.text_faint));
                }
            });
            if let Some(r) = clicked {
                select_saved(app, r);
            }
        }
    }
}

/// One saved record: its summary, and the tool and engine that made it.
fn saved_row(ui: &mut Ui, r: &Value, selected: bool) -> bool {
    let t = Tokens::get(ui.ctx());
    let s = |k: &str| r.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let summary = Some(s("summary")).filter(|x| !x.is_empty()).unwrap_or_else(|| s("operation"));
    let detail = format!("{} · {}", s("operation"), s("engine"));
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 40.0), egui::Sense::click());
    if selected {
        ui.painter().rect_filled(rect, t.radius_sm, t.accent_soft);
    } else if resp.hovered() {
        ui.painter().rect_filled(rect, t.radius_sm, t.hover);
    }
    resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, selected, &summary));
    widgets::focus_ring(ui, &resp, rect);
    let clip = rect.shrink2(Vec2::new(6.0, 0.0));
    let x = rect.left() + 8.0;
    let g = ui.painter().layout_no_wrap(truncate(&summary, 120), egui::FontId::proportional(theme::SMALL), t.text);
    ui.painter().with_clip_rect(clip).galley(egui::pos2(x, rect.top() + 4.0), g, t.text);
    let g = ui.painter().layout_no_wrap(detail, theme::mono(theme::TINY), t.text_faint);
    ui.painter().with_clip_rect(clip).galley(egui::pos2(x, rect.top() + 23.0), g, t.text_faint);
    resp.clicked()
}

/// Show a saved record in the Result view and the Inspector (with "Ask about this").
fn select_saved(app: &mut CraftApp, r: Value) {
    let Some(id) = r.get("evidence_id").and_then(Value::as_str).map(str::to_string) else { return };
    app.state.selection = Some(r);
    app.state.right = RightTab::Inspector;
    app.state.views.remove(&CenterTab::Result);
    app.state.center = CenterTab::Result;
    // The Result view shows the newest records from memory; an older one is read by its id.
    if !app.view.ledger.iter().any(|e| e.id == id) {
        app.run_tool("core_evidence_show", json!({"evidence_id": id}), Route::View(CenterTab::Result), Consent::NotAsked);
    }
    app.state.selected_evidence = Some(id);
}

/// The saved item a selection stands for, when it is one (a row of the Saved findings list).
pub fn saved_attachment(sel: &Value) -> Option<crate::state::ChatAttachment> {
    let s = |k: &str| sel.get(k).and_then(Value::as_str).map(str::to_string);
    let evidence_id = s("evidence_id")?;
    let operation = s("operation")?;
    let label = s("summary").filter(|x| !x.is_empty()).unwrap_or_else(|| operation.clone());
    Some(crate::state::ChatAttachment { evidence_id, operation, label: truncate(&label, 80), item: None })
}

fn list_row(ui: &mut Ui, r: &Value, selected: bool, h: f32) -> bool {
    let t = Tokens::get(ui.ctx());
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), h), egui::Sense::click());
    if selected {
        ui.painter().rect_filled(rect, t.radius_sm, t.accent_soft);
    } else if resp.hovered() {
        ui.painter().rect_filled(rect, t.radius_sm, t.hover);
    }
    let name = row_name(r).unwrap_or_else(|| truncate(&r.to_string(), 80));
    let addr = row_address(r);
    resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, selected, &name));
    let x = rect.left() + 8.0;
    if let Some(a) = &addr {
        let g = ui.painter().layout_no_wrap(a.clone(), theme::mono(theme::TINY), if selected { t.accent_ink } else { t.text_faint });
        ui.painter().galley(egui::pos2(x, rect.top() + 3.0), g, t.text_faint);
    }
    let name_y = if addr.is_some() { rect.top() + 17.0 } else { rect.center().y - 8.0 };
    let name_g = ui.painter().layout_no_wrap(truncate(&name, 120), theme::mono(theme::CODE), t.text);
    let clip = rect.shrink2(Vec2::new(6.0, 0.0));
    ui.painter().with_clip_rect(clip).galley(egui::pos2(x, name_y), name_g, t.text);
    if let Some(d) = row_detail(r) {
        let g = ui.painter().layout_no_wrap(d, egui::FontId::proportional(theme::TINY), t.text_faint);
        let pos = egui::pos2(rect.right() - g.size().x - 8.0, rect.top() + 4.0);
        ui.painter().with_clip_rect(clip).galley(pos, g, t.text_faint);
    }
    resp.clicked()
}

fn select_row(app: &mut CraftApp, r: Value) {
    app.state.selection = Some(r);
    app.state.right = RightTab::Inspector;
    app.state.views.retain(|k, _| *k == CenterTab::Result);
    let tab = app.state.center;
    if !tab.tools().is_empty() && app.first_tool(tab.tools()).is_some() {
        app.load_view(tab);
    }
}

fn targets_list(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    ui.horizontal(|ui| {
        panel_title(ui, "Targets", Some(app.view.targets.len()));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if icons::button(ui, "plus", theme::ControlSize::Small, false, "Open another target").clicked() {
                app.pick(Pick::OpenFile);
            }
        });
    });
    ui.add_space(theme::space::SM);
    if app.view.targets.is_empty() {
        widgets::empty_state(ui, "layers", "No targets", "Open files, folders or apps; you can have several open at once.");
        return;
    }
    let mut pick = None;
    for tgt in &app.view.targets {
        let active = app.view.active.as_ref() == Some(&tgt.id);
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 50.0), egui::Sense::click());
        if active {
            ui.painter().rect_filled(rect, t.radius, t.accent_soft);
        } else if resp.hovered() {
            ui.painter().rect_filled(rect, t.radius, t.hover);
        }
        let ir = egui::Rect::from_min_size(rect.min + Vec2::new(8.0, 10.0), Vec2::splat(30.0));
        ui.painter().rect_filled(ir, t.radius_sm, t.raised);
        icons::paint(ui, ir, crate::kind_icon(tgt.kind), theme::icon::MD, if active { t.accent_ink } else { t.icon });
        ui.painter().text(egui::pos2(ir.right() + 10.0, rect.top() + 8.0), egui::Align2::LEFT_TOP, &tgt.name, theme::medium(theme::SMALL), t.text);
        ui.painter().text(
            egui::pos2(ir.right() + 10.0, rect.top() + 27.0),
            egui::Align2::LEFT_TOP,
            format!("{} · {}", tgt.kind.id(), crate::human_bytes(tgt.bytes.len())),
            egui::FontId::proportional(theme::TINY),
            t.text_faint,
        );
        if resp.on_hover_text(tgt.path.display().to_string()).clicked() && !active {
            pick = Some(tgt.id.clone());
        }
    }
    if let Some(id) = pick {
        app.run_tool("core_target_select", json!({"target_id": id}), Route::Silent, Consent::NotAsked);
        app.state.lists.clear();
        app.state.views.clear();
        app.state.selection = None;
    }
}

/// A tab strip; returns the clicked tab index.
fn tab_strip(ui: &mut Ui, tabs: &[(&str, &str)], selected: usize) -> Option<usize> {
    let t = Tokens::get(ui.ctx());
    let mut picked = None;
    // Every title or none: when they don't all fit, every tab shows only its icon (the title on
    // hover), so no tab is cut off at the panel's edge.
    let width =
        |ui: &Ui, title: &str, icon: &str| widgets::label_galley(ui, &tr(title), theme::CAPTION, t.text).size().x + if icon.is_empty() { 22.0 } else { 42.0 };
    let needed: f32 = tabs.iter().map(|(icon, title)| width(ui, title, icon) + 2.0).sum();
    let icons_only = needed > ui.available_width() && tabs.iter().all(|(icon, _)| !icon.is_empty());
    // Narrower than even the icons: the strip scrolls, so the last tabs can still be reached.
    let scrolls = icons_only && tabs.len() as f32 * 36.0 > ui.available_width();
    let mut row = |ui: &mut Ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = theme::space::XXS;
            for (i, (icon, title)) in tabs.iter().enumerate() {
                let on = i == selected;
                let g = widgets::label_galley(ui, &tr(title), theme::CAPTION, t.text);
                let w = if icons_only { 34.0 } else { width(ui, title, icon) };
                let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 32.0), egui::Sense::click());
                resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, on, tr(title)));
                let resp = if icons_only {
                    // The title on hover, and while the tab has keyboard focus (its ring is showing), so
                    // a keyboard user can read which tab it is.
                    if resp.has_focus() && !resp.hovered() {
                        resp.show_tooltip_text(tr(title));
                    }
                    if scrolls && resp.gained_focus() {
                        resp.scroll_to_me(None);
                    }
                    resp.on_hover_text(tr(title))
                } else {
                    resp
                };
                if !on {
                    let h = widgets::hover_t(ui, &resp);
                    ui.painter().rect_filled(rect.shrink2(Vec2::new(0.0, 3.0)), t.radius_sm, theme::mix(egui::Color32::TRANSPARENT, t.hover, h));
                }
                widgets::focus_ring(ui, &resp, rect.shrink2(Vec2::new(0.0, 3.0)));
                let col = if on { t.text } else { t.text_dim };
                let mut x = rect.left() + 10.0;
                if !icon.is_empty() {
                    icons::paint(
                        ui,
                        egui::Rect::from_min_size(egui::pos2(x, rect.center().y - 7.0), Vec2::splat(14.0)),
                        icon,
                        14.0,
                        if on { t.accent } else { t.text_faint },
                    );
                    x += 20.0;
                }
                if !icons_only {
                    ui.painter().galley_with_override_text_color(egui::pos2(x, rect.center().y - g.size().y / 2.0), g, col);
                }
                if on {
                    ui.painter().hline(rect.x_range().shrink(6.0), rect.bottom() - 1.0, egui::Stroke::new(2.0, t.accent));
                }
                if resp.clicked() && !on {
                    picked = Some(i);
                }
            }
        });
    };
    if scrolls {
        egui::ScrollArea::horizontal().id_salt("tab_strip").show(ui, |ui| row(ui));
    } else {
        row(ui);
    }
    picked
}

fn center(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    egui::Frame::new().fill(t.chrome).inner_margin(theme::pad::GUTTER).show(ui, |ui| {
        ui.set_width(ui.available_width());
        let tabs: Vec<(&str, &str)> = CenterTab::ALL.iter().map(|c| (c.icon(), c.title())).collect();
        let sel = CenterTab::ALL.iter().position(|c| *c == app.state.center).unwrap_or(0);
        if let Some(i) = tab_strip(ui, &tabs, sel)
            && let Some(tab) = CenterTab::ALL.get(i).copied()
        {
            app.state.center = tab;
            if app.state.selection.is_some() && matches!(app.state.views.get(&tab), None | Some(Fill::Idle)) && app.first_tool(tab.tools()).is_some() {
                app.load_view(tab);
            }
        }
    });
    ui.painter().hline(ui.max_rect().x_range(), ui.cursor().top(), egui::Stroke::new(1.0, t.separator));
    egui::Frame::new().inner_margin(theme::pad::CARD).show(ui, |ui| {
        ui.set_width(ui.available_width());
        if app.view.active.is_none() && app.state.center != CenterTab::Result {
            no_target(app, ui);
            return;
        }
        let tab = app.state.center;
        if matches!(tab, CenterTab::Disassembly | CenterTab::PseudoC | CenterTab::Hex | CenterTab::Graph | CenterTab::Network) {
            re_quick_actions_bar(app, ui, tab);
            ui.add_space(theme::space::XS);
        }
        match tab {
            CenterTab::Result => result_view(app, ui),
            CenterTab::Hex if !matches!(app.state.views.get(&tab), Some(Fill::Ready(_) | Fill::Value(_) | Fill::Loading)) => hex_view(app, ui),
            _ => tool_view(app, ui, tab),
        }
    });
}

/// Reverse-engineering quick actions triggered from the center toolbar or view context menus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReQuickAction {
    DeepAnalyze,
    FridaHook,
    UnidbgTriton,
    RecordEvidenceBindWorkflow,
}

/// Target & selection coordinates automatically injected into reverse-engineering actions.
#[derive(Debug, Clone, Default)]
pub struct ReActionContext {
    pub target_name: String,
    pub target_sha256: String,
    pub symbol: Option<String>,
    pub address: Option<String>,
    pub tab: CenterTab,
    pub evidence_id: Option<String>,
}

impl ReActionContext {
    fn label(&self) -> String {
        match (&self.symbol, &self.address) {
            (Some(sym), Some(addr)) => format!("{sym} @ {addr}"),
            (Some(sym), None) => sym.clone(),
            (None, Some(addr)) => addr.clone(),
            (None, None) => self.target_name.clone(),
        }
    }
}

fn active_re_context(app: &CraftApp, tab: CenterTab, override_addr: Option<String>, override_sym: Option<String>) -> ReActionContext {
    let (target_name, target_sha256) =
        app.view.active_target().map(|t| (t.name.clone(), t.sha256.clone())).unwrap_or_else(|| ("active target".into(), String::new()));
    let symbol = override_sym.or_else(|| app.state.selection.as_ref().and_then(row_name));
    let address = override_addr
        .or_else(|| (tab == CenterTab::Hex).then(|| app.state.hex_selected_offset.map(|o| format!("0x{o:x}"))).flatten())
        .or_else(|| app.state.selection.as_ref().and_then(row_address));
    let evidence_id = match app.state.views.get(&tab) {
        Some(Fill::Ready(e)) => Some(e.id.clone()),
        _ => app.state.selected_evidence.clone().or_else(|| app.view.ledger.first().map(|e| e.id.clone())),
    };
    ReActionContext { target_name, target_sha256, symbol, address, tab, evidence_id }
}

fn re_quick_actions_bar(app: &mut CraftApp, ui: &mut Ui, tab: CenterTab) {
    let t = Tokens::get(ui.ctx());
    let ctx = active_re_context(app, tab, None, None);
    let mut picked = None;
    egui::Frame::new().fill(t.raised).corner_radius(t.r_sm()).inner_margin(theme::pad::FIELD_COMPACT).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(ctx.label()).font(theme::mono(theme::TINY)).color(t.accent_ink));
            if !ctx.target_sha256.is_empty() {
                ui.label(
                    RichText::new(format!("sha256:{}", ctx.target_sha256.get(..12).unwrap_or(&ctx.target_sha256)))
                        .font(theme::mono(theme::TINY))
                        .color(t.text_faint),
                );
            }
            if widgets::secondary(ui, Some("bot"), "Deep-analyze with Agent").clicked() {
                picked = Some(ReQuickAction::DeepAnalyze);
            }
            if widgets::secondary(ui, Some("radar"), "Frida / JNI trace").clicked() {
                picked = Some(ReQuickAction::FridaHook);
            }
            if widgets::secondary(ui, Some("cpu"), "Unidbg / Triton replay").clicked() {
                picked = Some(ReQuickAction::UnidbgTriton);
            }
            if widgets::secondary(ui, Some("shield-check"), "Record Evidence / Bind Workflow").clicked() {
                picked = Some(ReQuickAction::RecordEvidenceBindWorkflow);
            }
        });
    });
    if let Some(action) = picked {
        app.trigger_re_quick_action(action, ctx);
    }
}

fn re_context_menu(ui: &mut Ui, picked: &mut Option<ReQuickAction>) {
    if ui.button(tr("Deep-analyze with Agent")).clicked() {
        *picked = Some(ReQuickAction::DeepAnalyze);
        ui.close();
    }
    if ui.button(tr("Generate Frida Hook / JNI trace")).clicked() {
        *picked = Some(ReQuickAction::FridaHook);
        ui.close();
    }
    if ui.button(tr("Analyze with Unidbg / Triton")).clicked() {
        *picked = Some(ReQuickAction::UnidbgTriton);
        ui.close();
    }
    if ui.button(tr("Record as Evidence / Bind Workflow")).clicked() {
        *picked = Some(ReQuickAction::RecordEvidenceBindWorkflow);
        ui.close();
    }
}

fn no_target(app: &mut CraftApp, ui: &mut Ui) {
    ui.add_space(ui.available_height() * 0.2);
    widgets::empty_state(
        ui,
        "scan-search",
        "Open something to start",
        "A program, an app bundle, an APK, a JavaScript bundle, a folder… or drop it on the window.",
    );
    ui.vertical_centered(|ui| {
        ui.horizontal(|ui| {
            ui.add_space((ui.available_width() - 300.0).max(0.0) / 2.0);
            if widgets::primary_icon(ui, Some("folder-open"), "Open a file…", true).clicked() {
                app.pick(Pick::OpenFile);
            }
            if widgets::secondary(ui, Some("folder"), "Open a folder…").clicked() {
                app.pick(Pick::OpenFolder);
            }
        });
        ui.add_space(theme::space::MD);
        let t = Tokens::get(ui.ctx());
        ui.label(RichText::new(tr("Tip: press Ctrl/⌘ K to run any tool.")).color(t.text_faint));
    });
}

fn tool_view(app: &mut CraftApp, ui: &mut Ui, tab: CenterTab) {
    let fill = app.state.views.get(&tab).cloned().unwrap_or_default();
    match fill {
        Fill::Idle => {
            if app.first_tool(tab.tools()).is_none() {
                widgets::empty_state(
                    ui,
                    tab.icon(),
                    &format!("{} {}", tr(tab.title()), tr("isn't available yet")),
                    "This view arrives with the next engines. The Hex and Result views work today.",
                );
            } else if app.state.selection.is_none() {
                widgets::empty_state(ui, tab.icon(), "Pick something on the left", "Choose a function, string or section to see it here.");
            } else {
                app.load_view(tab);
            }
        }
        Fill::Loading => {
            ui.horizontal(|ui| {
                ui.add(crate::widgets::Spinner::new().color(Tokens::get(ui.ctx()).accent));
                ui.label(tr("Working…"));
            });
        }
        Fill::Unavailable(reason) => widgets::empty_state(ui, tab.icon(), "Not available yet", &reason),
        Fill::Blocked(reason, rem) => widgets::empty_state(ui, "lock", &reason, rem.as_deref().unwrap_or("")),
        Fill::DeepNeeded => crate::engine_ui::deep_needed(app, ui),
        Fill::Error(msg, rem) => widgets::empty_state(ui, "triangle-alert", &msg, rem.as_deref().unwrap_or("")),
        Fill::Ready(e) => {
            // The summary wraps beside its badge rather than running off the panel's edge.
            ui.horizontal_top(|ui| {
                widgets::confidence_badge(ui, Some(e.confidence));
                ui.add(egui::Label::new(RichText::new(&e.summary).color(Tokens::get(ui.ctx()).text_dim)).wrap());
            });
            ui.add_space(theme::space::SM);
            if let Some((action, addr, sym)) = render_result(ui, &e.result, tab) {
                let ctx = active_re_context(app, tab, addr, sym);
                app.trigger_re_quick_action(action, ctx);
            }
        }
        Fill::Value(v) => {
            if let Some((action, addr, sym)) = render_result(ui, &v, tab) {
                let ctx = active_re_context(app, tab, addr, sym);
                app.trigger_re_quick_action(action, ctx);
            }
        }
    }
}

/// Code-like text in a result, if any.
pub fn code_text(v: &Value) -> Option<&str> {
    match v {
        Value::String(s) => Some(s),
        Value::Object(m) => ["pseudo_c", "pseudocode", "code", "source", "text", "listing", "disassembly", "dot", "mermaid"]
            .iter()
            .find_map(|k| m.get(*k).and_then(Value::as_str)),
        _ => None,
    }
}

fn render_result(ui: &mut Ui, v: &Value, tab: CenterTab) -> Option<(ReQuickAction, Option<String>, Option<String>)> {
    let t = Tokens::get(ui.ctx());
    if let Some(code) = code_text(v) {
        return code_view(ui, code, &t);
    }
    let r = rows(v);
    if !r.is_empty() && matches!(tab, CenterTab::Disassembly | CenterTab::Network | CenterTab::Hex) {
        return table(ui, r, &t);
    }
    egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| json_tree(ui, "result", v, 0));
    None
}

/// Monospace code with line numbers, light keyword colouring, and right-click reverse-engineering actions.
fn code_view(ui: &mut Ui, code: &str, t: &Tokens) -> Option<(ReQuickAction, Option<String>, Option<String>)> {
    let lines: Vec<&str> = code.lines().collect();
    let row_h = 18.0;
    let mut picked: Option<(ReQuickAction, Option<String>, Option<String>)> = None;
    egui::Frame::new().fill(t.code_bg).corner_radius(t.r()).inner_margin(theme::pad::TIGHT).show(ui, |ui| {
        egui::ScrollArea::both().auto_shrink([false, false]).show_rows(ui, row_h, lines.len(), |ui, range| {
            for i in range {
                let Some(line) = lines.get(i) else { continue };
                let resp = ui
                    .horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = theme::space::MD;
                        ui.add_sized(
                            Vec2::new(38.0, row_h),
                            egui::Label::new(RichText::new(format!("{:>4}", i + 1)).font(theme::mono(theme::CODE)).color(t.text_faint)),
                        );
                        ui.label(highlight(line, t))
                    })
                    .inner;
                let mut act = None;
                resp.context_menu(|ui| re_context_menu(ui, &mut act));
                if let Some(a) = act {
                    let addr = evidence_ui::parse_locator("address", line).and_then(|l| l.primary_address());
                    picked = Some((a, addr, None));
                }
            }
        });
    });
    picked
}

const KEYWORDS: &[&str] = &[
    "if", "else", "while", "for", "return", "do", "switch", "case", "break", "goto", "int", "void", "char", "long", "unsigned", "struct", "const", "function",
    "var", "let", "call", "jmp", "ret", "push", "pop", "mov",
];

fn highlight(line: &str, t: &Tokens) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    let font = theme::mono(theme::CODE);
    let comment = line.find("//").or_else(|| line.find(';').filter(|_| !line.trim_end().ends_with(';')));
    let (code, rest) = match comment {
        Some(i) => (line.get(..i).unwrap_or(line), line.get(i..).unwrap_or("")),
        None => (line, ""),
    };
    let mut word = String::new();
    let flush = |job: &mut egui::text::LayoutJob, word: &mut String| {
        if word.is_empty() {
            return;
        }
        let col = if KEYWORDS.contains(&word.as_str()) {
            t.accent_ink
        } else if word.starts_with("0x") || word.chars().all(|c| c.is_ascii_digit()) {
            theme::SEEN_IT
        } else {
            t.text
        };
        job.append(word, 0.0, egui::TextFormat { font_id: font.clone(), color: col, ..Default::default() });
        word.clear();
    };
    let mut in_str = false;
    let mut s = String::new();
    for c in code.chars() {
        if in_str {
            s.push(c);
            if c == '"' {
                job.append(&s, 0.0, egui::TextFormat { font_id: font.clone(), color: theme::BEST_GUESS, ..Default::default() });
                s.clear();
                in_str = false;
            }
            continue;
        }
        if c == '"' {
            flush(&mut job, &mut word);
            in_str = true;
            s.push(c);
        } else if c.is_alphanumeric() || c == '_' {
            word.push(c);
        } else {
            flush(&mut job, &mut word);
            job.append(&c.to_string(), 0.0, egui::TextFormat { font_id: font.clone(), color: t.text_dim, ..Default::default() });
        }
    }
    flush(&mut job, &mut word);
    if !s.is_empty() {
        job.append(&s, 0.0, egui::TextFormat { font_id: font.clone(), color: theme::BEST_GUESS, ..Default::default() });
    }
    if !rest.is_empty() {
        job.append(rest, 0.0, egui::TextFormat { font_id: font.clone(), color: t.text_faint, italics: true, ..Default::default() });
    }
    job
}

/// A generic table: columns from the first row's keys (up to 6), with reverse-engineering context menu.
fn table(ui: &mut Ui, rows: &[Value], t: &Tokens) -> Option<(ReQuickAction, Option<String>, Option<String>)> {
    let cols: Vec<String> = rows.first().and_then(Value::as_object).map(|m| m.keys().take(6).cloned().collect()).unwrap_or_else(|| vec!["value".into()]);
    let row_h = 20.0;
    let mut picked: Option<(ReQuickAction, Option<String>, Option<String>)> = None;
    ui.horizontal(|ui| {
        for c in &cols {
            ui.add_sized(Vec2::new(150.0, 18.0), egui::Label::new(theme::label_text(c, theme::CAPTION).color(t.text_faint)));
        }
    });
    egui::ScrollArea::both().auto_shrink([false, false]).show_rows(ui, row_h, rows.len().min(MAX_ROWS), |ui, range| {
        for i in range {
            let Some(r) = rows.get(i) else { continue };
            let row_resp = ui
                .horizontal(|ui| {
                    for c in &cols {
                        let v = match r {
                            Value::Object(m) => m.get(c).map(|v| scalar(v).unwrap_or_else(|| v.to_string())).unwrap_or_default(),
                            other => scalar(other).unwrap_or_default(),
                        };
                        ui.add_sized(Vec2::new(150.0, row_h), egui::Label::new(RichText::new(truncate(&v, 40)).font(theme::mono(theme::CODE))).truncate());
                    }
                })
                .response
                .interact(egui::Sense::click());
            let mut act = None;
            row_resp.context_menu(|ui| re_context_menu(ui, &mut act));
            if let Some(a) = act {
                picked = Some((a, row_address(r), row_name(r)));
            }
        }
    });
    picked
}

/// The built-in hex view of the active target's bytes (works with no tools at all).
fn hex_view(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    let Some(target) = app.view.active_target().cloned() else { return };
    let bytes = target.bytes.clone();
    if bytes.is_empty() {
        widgets::empty_state(ui, "folder", "A folder has no bytes of its own", "Open one of the files inside it to see its bytes.");
        return;
    }
    let goto_id = ui.id().with("hex-goto");
    let mut goto: String = ui.data_mut(|d| d.get_temp::<String>(goto_id).unwrap_or_default());
    let mut scroll_to: Option<usize> = None;
    if let Some(off) = app.state.hex_jump_offset.take() {
        let clamped = (off as usize).min(bytes.len().saturating_sub(1));
        scroll_to = Some(clamped / 16);
        app.state.hex_selected_offset = Some(clamped as u64);
        goto = format!("0x{clamped:x}");
    }
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("{} · {}", target.name, crate::human_bytes(bytes.len()))).font(theme::medium(theme::CAPTION)));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let r = ui.add(
                egui::TextEdit::singleline(&mut goto)
                    .hint_text(tr("Go to offset (0x…)"))
                    .desired_width(150.0)
                    .font(theme::mono(theme::CODE))
                    .frame(widgets::text_field_frame_compact(&t)),
            );
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                let s = goto.trim().trim_start_matches("0x").trim_start_matches("0X");
                if let Ok(off) = usize::from_str_radix(s, 16) {
                    scroll_to = Some(off / 16);
                    app.state.hex_selected_offset = Some(off as u64);
                }
            }
        });
    });
    ui.data_mut(|d| d.insert_temp(goto_id, goto));
    ui.add_space(theme::space::SM);
    let rows = bytes.len().div_ceil(16);
    let row_h = 18.0;
    let mut hex_action: Option<(ReQuickAction, u64)> = None;
    let selected_row = app.state.hex_selected_offset.map(|o| (o as usize) / 16);
    egui::Frame::new().fill(t.code_bg).corner_radius(t.r()).inner_margin(theme::pad::TIGHT).show(ui, |ui| {
        let mut area = egui::ScrollArea::both().auto_shrink([false, false]);
        if let Some(r) = scroll_to {
            area = area.vertical_scroll_offset(r as f32 * (row_h + ui.spacing().item_spacing.y));
        }
        area.show_rows(ui, row_h, rows, |ui, range| {
            for row in range {
                let start = row * 16;
                let Some(chunk) = bytes.get(start..(start + 16).min(bytes.len())) else { continue };
                let mut job = egui::text::LayoutJob::default();
                let f = theme::mono(theme::CODE);
                let row_col = if selected_row == Some(row) { t.accent_ink } else { t.text_faint };
                job.append(&format!("{start:08x}  "), 0.0, egui::TextFormat { font_id: f.clone(), color: row_col, ..Default::default() });
                for (i, b) in chunk.iter().enumerate() {
                    let col = if *b == 0 {
                        t.text_faint
                    } else if b.is_ascii_graphic() {
                        t.text
                    } else {
                        t.accent_ink
                    };
                    let sep = if i == 7 { "  " } else { " " };
                    job.append(&format!("{b:02x}{sep}"), 0.0, egui::TextFormat { font_id: f.clone(), color: col, ..Default::default() });
                }
                for i in chunk.len()..16 {
                    job.append(if i == 7 { "    " } else { "   " }, 0.0, egui::TextFormat { font_id: f.clone(), color: t.text, ..Default::default() });
                }
                let ascii: String = chunk.iter().map(|b| if b.is_ascii_graphic() || *b == b' ' { *b as char } else { '·' }).collect();
                job.append(&format!(" {ascii}"), 0.0, egui::TextFormat { font_id: f.clone(), color: t.text_dim, ..Default::default() });
                let resp = ui.add(egui::Label::new(job).sense(egui::Sense::click()));
                if resp.clicked() {
                    app.state.hex_selected_offset = Some(start as u64);
                }
                let mut act = None;
                resp.context_menu(|ui| re_context_menu(ui, &mut act));
                if let Some(a) = act {
                    app.state.hex_selected_offset = Some(start as u64);
                    hex_action = Some((a, start as u64));
                }
            }
        });
    });
    if let Some((action, off)) = hex_action {
        let ctx = active_re_context(app, CenterTab::Hex, Some(format!("0x{off:x}")), None);
        app.trigger_re_quick_action(action, ctx);
    }
}

fn result_view(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    let fill = app.state.views.get(&CenterTab::Result).cloned();
    let selected = app.state.selected_evidence.as_ref().and_then(|id| app.view.ledger.iter().find(|e| &e.id == id)).cloned();
    match (fill, selected) {
        (Some(Fill::Loading), _) => {
            ui.horizontal(|ui| {
                ui.add(crate::widgets::Spinner::new().color(t.accent));
                ui.label(tr("Working…"));
            });
        }
        (Some(Fill::Error(m, r)), _) => widgets::empty_state(ui, "triangle-alert", &m, r.as_deref().unwrap_or("")),
        (Some(Fill::Blocked(m, r)), _) => widgets::empty_state(ui, "lock", &m, r.as_deref().unwrap_or("")),
        (Some(Fill::DeepNeeded), _) => crate::engine_ui::deep_needed(app, ui),
        (Some(Fill::Value(v)), None) => {
            egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| json_tree(ui, "result", &v, 0));
        }
        (_, Some(e)) => evidence_view(app, ui, &e, &t),
        (Some(Fill::Ready(e)), None) => evidence_view(app, ui, &e, &t),
        _ => widgets::empty_state(
            ui,
            "clipboard-list",
            "No result yet",
            "Run a tool from the command palette (Ctrl/⌘ K), or pick a finding in the Evidence panel.",
        ),
    }
}

fn evidence_view(app: &mut CraftApp, ui: &mut Ui, e: &craft_anything_engine::evidence::Evidence, t: &Tokens) {
    let invalidated = craft_anything_engine::evidence::resolve_invalidated_ids(app.view.ledger.iter());
    let invalidated_by = invalidated.get(&e.id).map(String::as_str);
    let mut ev_action = None;
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        ev_action = evidence_ui::proof_card_with_ledger(ui, e, &app.view.ledger, true, true, invalidated_by);
        ui.add_space(theme::space::MD);
        if let Some(code) = code_text(&e.result) {
            let _ = code_view(ui, code, t);
        } else {
            json_tree(ui, "result", &e.result, 0);
        }
    });
    if let Some(action) = ev_action {
        match action {
            evidence_ui::EvidenceAction::JumpToLocator { locator, tab } => app.jump_to_locator(locator, tab),
            evidence_ui::EvidenceAction::SelectEvidence(id) => {
                app.state.selected_evidence = Some(id);
                app.state.views.remove(&CenterTab::Result);
                app.state.center = CenterTab::Result;
            }
            evidence_ui::EvidenceAction::RefuteAndCascade(id) => app.cascade_evidence_refutation(id),
        }
    }
}

fn right(app: &mut CraftApp, ui: &mut Ui) {
    let tabs = [
        ("search", "Inspector"),
        ("shield-check", "Evidence"),
        ("circle-help", "Unknowns"),
        ("workflow", "Workflow"),
        ("book-open", "Knowledge"),
        ("sparkles", "Skills"),
    ];
    let sel = match app.state.right {
        RightTab::Inspector => 0,
        RightTab::Evidence => 1,
        RightTab::Unknowns => 2,
        RightTab::Workflow => 3,
        RightTab::Knowledge => 4,
        RightTab::Skills => 5,
    };
    if let Some(i) = tab_strip(ui, &tabs, sel) {
        app.state.right = [RightTab::Inspector, RightTab::Evidence, RightTab::Unknowns, RightTab::Workflow, RightTab::Knowledge, RightTab::Skills]
            .get(i)
            .copied()
            .unwrap_or_default();
    }
    ui.add_space(theme::space::SM);
    match app.state.right {
        RightTab::Inspector => inspector(app, ui),
        RightTab::Evidence => ledger(app, ui),
        RightTab::Unknowns => unknowns(app, ui),
        RightTab::Workflow => crate::workflow_ui::show(app, ui),
        RightTab::Knowledge => crate::knowledge_ui::show(app, ui),
        RightTab::Skills => crate::skills_ui::show(app, ui),
    }
}

fn kv(ui: &mut Ui, k: &str, v: &str, t: &Tokens) {
    ui.label(RichText::new(tr(k)).color(t.text_faint).size(theme::CAPTION));
    ui.add(egui::Label::new(RichText::new(v).font(theme::mono(theme::CODE))).wrap());
    ui.end_row();
}

fn inspector(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        if let Some(sel) = app.state.selection.clone() {
            widgets::panel(&t).show(ui, |ui| {
                ui.set_width(ui.available_width());
                widgets::caption(ui, "Selection");
                ui.label(RichText::new(row_name(&sel).unwrap_or_else(|| "—".into())).font(theme::semibold(theme::BODY)));
                ui.add_space(theme::space::XS);
                egui::Grid::new("sel-grid").num_columns(2).spacing([10.0, 4.0]).show(ui, |ui| {
                    if let Value::Object(m) = &sel {
                        for (k, v) in m.iter().take(30) {
                            kv(ui, k, &scalar(v).unwrap_or_else(|| truncate(&v.to_string(), 200)), &t);
                        }
                    }
                });
                ui.add_space(theme::space::SM);
                if let Some(a) = saved_attachment(&sel) {
                    // A saved record: the chat carries it, so the AI can read it and look further.
                    if widgets::secondary(ui, Some("message-square"), "Ask about this").clicked() {
                        app.state.chat_attachment = Some(a);
                        app.state.bottom = BottomTab::Agent;
                        app.state.bottom_open = true;
                        app.state.focus_composer = true;
                    }
                } else if widgets::secondary(ui, Some("message-square"), "Ask the agent about this").clicked() {
                    let what = row_name(&sel).or_else(|| row_address(&sel)).unwrap_or_default();
                    app.state.input = crate::i18n::trf("What does {what} do?", &[("what", &what)]);
                    app.state.bottom = BottomTab::Agent;
                    app.state.bottom_open = true;
                }
            });
            ui.add_space(theme::space::SM);
        }
        match app.view.active_target().cloned() {
            Some(tgt) => {
                widgets::panel(&t).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    widgets::caption(ui, "Target");
                    ui.horizontal(|ui| {
                        icons::show(ui, crate::kind_icon(tgt.kind), theme::icon::MD, t.accent);
                        ui.label(RichText::new(&tgt.name).font(theme::semibold(theme::SMALL)));
                    });
                    ui.label(RichText::new(tr(tgt.kind.plain())).color(t.text_dim));
                    ui.add_space(theme::space::XS);
                    egui::Grid::new("tgt-grid").num_columns(2).spacing([10.0, 4.0]).show(ui, |ui| {
                        kv(ui, "Kind", &tgt.kind.id(), &t);
                        kv(ui, "Size", &crate::human_bytes(tgt.bytes.len()), &t);
                        kv(ui, "SHA-256", tgt.sha256.get(..16).unwrap_or(&tgt.sha256), &t);
                        kv(ui, "Path", &tgt.path.display().to_string(), &t);
                        kv(ui, "Mode", if app.view.clean_room { "Clean room" } else { "Deep" }, &t);
                    });
                });
            }
            None => widgets::empty_state(ui, "search", "Nothing selected", "Details about the selected item appear here."),
        }
    });
}

fn ledger(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    ui.horizontal(|ui| {
        panel_title(ui, "Evidence ledger", Some(app.view.ledger_len));
    });
    ui.add_space(theme::space::XS);
    if app.view.ledger.is_empty() && app.view.findings.is_empty() {
        widgets::empty_state(ui, "shield-check", "No evidence yet", "Every finding is saved here with how sure we are.");
        return;
    }
    let mut pick = None;
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        if !app.view.findings.is_empty() {
            panel_title(ui, "findings", Some(app.view.findings.len()));
            for finding in &app.view.findings {
                ui.add_space(theme::space::SM);
                ui.label(RichText::new(&finding.id).font(theme::mono(theme::CODE)).color(t.accent));
                ui.add(egui::Label::new(&finding.statement).wrap());
                ui.label(RichText::new(finding.confidence.plain_label()).color(t.text_dim).size(theme::CAPTION));
                for id in &finding.evidence_ids {
                    // Ids like the finding's own above them: mono, the same size, never translated.
                    if widgets::link_text(ui, RichText::new(id).font(theme::mono(theme::CODE))).clicked() {
                        pick = Some(id.clone());
                    }
                }
                ui.separator();
            }
        }
        let invalidated = craft_anything_engine::evidence::resolve_invalidated_ids(app.view.ledger.iter());
        for e in &app.view.ledger {
            let selected = app.state.selected_evidence.as_ref() == Some(&e.id);
            let inv = invalidated.get(&e.id).map(String::as_str);
            if evidence_ui::ledger_row_with_status(ui, e, selected, inv) {
                pick = Some(e.id.clone());
            }
            ui.add_space(theme::space::XS);
        }
        if app.view.ledger_len > app.view.ledger.len() {
            ui.label(RichText::new(crate::i18n::trf("… {n} older", &[("n", &(app.view.ledger_len - app.view.ledger.len()).to_string())])).color(t.text_faint));
        }
    });
    if let Some(id) = pick {
        app.state.selected_evidence = Some(id);
        app.state.views.remove(&CenterTab::Result);
        app.state.center = CenterTab::Result;
    }
}

fn unknowns(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    panel_title(ui, "Open questions", Some(app.view.unknowns.len()));
    ui.add_space(theme::space::XS);
    if app.view.unknowns.is_empty() {
        widgets::empty_state(ui, "circle-help", "No open questions", "Things we couldn't establish yet are listed here, with what would settle them.");
        return;
    }
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        for u in &app.view.unknowns {
            widgets::panel(&t).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let sev = format!("{:?}", u.severity);
                    let col = match u.severity {
                        craft_anything_engine::evidence::Severity::Critical | craft_anything_engine::evidence::Severity::High => t.danger,
                        craft_anything_engine::evidence::Severity::Medium => t.warning,
                        craft_anything_engine::evidence::Severity::Low => t.text_dim,
                    };
                    widgets::pill(ui, &sev, col, t.raised);
                    widgets::pill(ui, &format!("{:?}", u.status), t.text_dim, t.raised);
                    ui.label(RichText::new(&u.domain).color(t.text_faint).size(theme::TINY));
                });
                ui.add(egui::Label::new(RichText::new(&u.question)).wrap());
                if let Some(r) = &u.resolution {
                    ui.label(RichText::new(r).color(t.success).size(theme::CAPTION));
                }
            });
            ui.add_space(theme::space::XS);
        }
    });
}

fn status_line(app: &CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    let n = app.jobs.running().filter(|j| j.visible).count();
    let text = if n > 0 { crate::i18n::trf("{n} job(s) running", &[("n", &n.to_string())]) } else { tr("Ready") };
    // One label that shortens: in a narrow console, two would run over the tabs beside them. The
    // count goes first so it's what stays; the Jobs tab's title also says how many are running.
    let text = format!("{} {} · {text}", app.view.findings.len(), tr("findings"));
    ui.add(egui::Label::new(RichText::new(text).color(t.text_faint).size(theme::CAPTION)).truncate());
}

fn bottom(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    ui.horizontal(|ui| {
        let n_jobs = app.jobs.running().filter(|j| j.visible).count();
        let jobs_title = if n_jobs > 0 { crate::i18n::trf("Jobs ({n})", &[("n", &n_jobs.to_string())]) } else { tr("Jobs") };
        // The Raw tab shows only when Settings turns it on (#547).
        if !app.state.show_raw && app.state.bottom == BottomTab::Raw {
            app.state.bottom = BottomTab::Agent;
        }
        let mut tabs = vec![("bot", "Agent"), ("radar", "Sessions"), ("activity", jobs_title.as_str()), ("terminal", "Log")];
        let mut kinds = vec![BottomTab::Agent, BottomTab::Sessions, BottomTab::Jobs, BottomTab::Log];
        if app.state.show_raw {
            tabs.push(("braces", "Raw"));
            kinds.push(BottomTab::Raw);
        }
        let sel = kinds.iter().position(|k| *k == app.state.bottom).unwrap_or(0);
        // Reserve room on the right for the collapse button and status summary so `tab_strip`
        // collapses to icon-only tabs before colliding with the status line on narrow consoles.
        let tab_budget = (ui.available_width() - 136.0).max(tabs.len() as f32 * 36.0).min(ui.available_width());
        let clicked =
            ui.allocate_ui_with_layout(Vec2::new(tab_budget, 32.0), egui::Layout::left_to_right(egui::Align::Center), |ui| tab_strip(ui, &tabs, sel)).inner;
        if let Some(i) = clicked {
            app.state.bottom = kinds.get(i).copied().unwrap_or_default();
        }
        let tabs_right = ui.cursor().left();
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if icons::button(ui, "chevron-down", theme::ControlSize::Small, false, "Hide the console").clicked() {
                app.state.bottom_open = false;
            }
            let avail = (ui.cursor().right() - tabs_right).max(0.0);
            if avail > 0.0 {
                ui.allocate_ui_with_layout(Vec2::new(avail, ui.available_height()), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    status_line(app, ui)
                });
            }
        });
    });
    ui.painter().hline(ui.max_rect().x_range(), ui.cursor().top(), egui::Stroke::new(1.0, t.separator));
    ui.add_space(theme::space::SM);
    match app.state.bottom {
        BottomTab::Agent => chat::conversation(app, ui, true),
        BottomTab::Sessions => crate::sessions_ui::show(app, ui),
        BottomTab::Jobs => jobs(app, ui),
        BottomTab::Log => log_view(app, ui),
        BottomTab::Raw => crate::raw_view::show(app, ui),
    }
}

fn jobs(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    let visible: Vec<_> = app.jobs.list.iter().filter(|j| j.visible).collect();
    if visible.is_empty() {
        ui.label(RichText::new(tr("No jobs yet. Long tasks show their progress here, and you can cancel them.")).color(t.text_faint));
        return;
    }
    let mut cancel = None;
    let mut clear = false;
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        for j in visible.iter().rev() {
            ui.horizontal(|ui| {
                let (icon, col) = match &j.outcome {
                    None => ("loader", t.accent),
                    Some(Ok(())) => ("check", t.success),
                    Some(Err(_)) => ("triangle-alert", t.danger),
                };
                icons::show(ui, icon, theme::icon::SM, col);
                ui.add_sized(Vec2::new(220.0, 18.0), egui::Label::new(RichText::new(tr(&j.title)).font(theme::medium(theme::CAPTION))).truncate());
                let secs = j.finished_at.unwrap_or_else(std::time::Instant::now).duration_since(j.started).as_secs_f32();
                ui.label(RichText::new(format!("{secs:.1}s")).font(theme::mono(theme::TINY)).color(t.text_faint));
                match &j.outcome {
                    None => {
                        let p = j.progress();
                        ui.add(crate::widgets::ProgressBar::new(p.as_ref().and_then(|p| p.fraction)).size(Vec2::new(160.0, 8.0)).color(t.accent));
                        if let Some(p) = p {
                            ui.label(RichText::new(p.message).color(t.text_dim).size(theme::CAPTION));
                        }
                        if icons::button(ui, "x", theme::ControlSize::Small, false, "Cancel").clicked() {
                            cancel = Some(j.id);
                        }
                    }
                    Some(Err(e)) => {
                        ui.add(egui::Label::new(RichText::new(e).color(t.danger).size(theme::CAPTION)).truncate());
                    }
                    Some(Ok(())) => {}
                }
            });
        }
        ui.add_space(theme::space::XS);
        if widgets::link(ui, "Clear finished").clicked() {
            clear = true;
        }
    });
    if let Some(id) = cancel {
        app.jobs.cancel(id);
    }
    if clear {
        app.jobs.clear_finished();
    }
}

fn log_view(app: &CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    let start = app.log.first().map(|l| l.at);
    egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
        for l in &app.log {
            let secs = start.map(|s| l.at.duration_since(s).as_secs_f32()).unwrap_or(0.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{secs:>8.2}")).font(theme::mono(theme::TINY)).color(t.text_faint));
                ui.label(RichText::new(&l.text).font(theme::mono(theme::TINY)).color(if l.error { t.danger } else { t.text_dim }));
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// After an open, a busy session leaves the old snapshot: the list waits for the new one
    /// rather than loading with the old target's tool.
    #[test]
    fn an_empty_workbench_retries_a_busy_session_and_loads_the_jar() {
        use craft_anything_engine::{Engine, Mode, Session, Settings};
        use std::time::Duration;

        let engine =
            std::sync::Arc::new(Engine::new(Session::new(Settings { mode: Mode::Experienced, first_run_done: true, deep_mode: true, ..Default::default() })));
        let mut app = crate::demo::app(engine.clone());
        let ctx = egui::Context::default();
        crate::CraftApp::setup_context(&ctx);
        app.state.rail = RailKind::Classes;
        assert!(app.view.active_target().is_none());
        let path = std::path::PathBuf::from("/samples/notes.jar");
        engine.session().add_target(craft_anything_engine::target::Target::from_bytes(
            path.clone(),
            "notes.jar".into(),
            craft_anything_testkit::java::notes_jar(),
        ));
        let busy = engine.session();
        app.handle_done(crate::jobs::Finished {
            job: 0,
            result: Ok(crate::Done::Opened { path: path.clone(), result: Ok(json!({"path": path, "name": "notes.jar"})), detach_workspace: false }),
        });
        // No toast, spinner, job or user event should be needed to wake the empty view.
        app.state.toasts.clear();
        for frame in 0..8 {
            let raw = egui::RawInput { time: Some(frame as f64 * 0.25), ..Default::default() };
            let mut output = ctx.run_ui(raw, |ui| app.tick(ui.ctx()));
            if frame >= 2 {
                // egui subtracts its predicted frame duration from the requested delay.
                let delay = output.viewport_output[&egui::ViewportId::ROOT].repaint_delay;
                assert!((Duration::from_millis(50)..=Duration::from_millis(100)).contains(&delay), "{delay:?}");
            }
            output.textures_delta.clear();
            assert!(app.view_dirty);
            assert!(app.view.active_target().is_none());
            assert!(matches!(app.state.lists.get(&RailKind::Classes), None | Some(Fill::Idle)));
        }
        drop(busy);
        let start = std::time::Instant::now();
        loop {
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| app.show(ui));
            output.textures_delta.clear();
            if matches!(app.state.lists.get(&RailKind::Classes), Some(Fill::Ready(e)) if e.operation == "java_classes_find") {
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "{:?}", app.state.lists.get(&RailKind::Classes));
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!app.view_dirty);
        assert_eq!(app.view.active_target().unwrap().path, path);
    }

    #[test]
    fn the_rail_waits_for_a_fresh_snapshot() {
        let mut app = crate::demo::app(crate::demo::engine(craft_anything_engine::Mode::Experienced, true));
        app.view.active = Some("t_old".into());
        app.state.rail = RailKind::Classes;
        app.state.lists.clear();
        app.view_dirty = true;
        {
            let engine = app.engine.clone();
            let _busy = engine.session();
            app.refresh_view();
            app.ensure_rail_loaded();
        }
        assert!(!app.state.lists.contains_key(&RailKind::Classes), "{:?}", app.state.lists.get(&RailKind::Classes));
        app.view_dirty = false;
        app.ensure_rail_loaded();
        assert!(app.state.lists.contains_key(&RailKind::Classes));
    }

    /// A narrow strip shows only icons; the focused tab shows its title without the pointer on it.
    #[test]
    fn an_icon_only_tab_shows_its_title_while_it_has_focus() {
        use egui_kittest::{Harness, kittest::Queryable};
        let tabs = [("search", "Inspector"), ("shield-check", "Evidence"), ("circle-help", "Unknowns")];
        // Fonts installed in a pass bind from the next one: draw from the second pass.
        let mut fonts = false;
        let mut h = Harness::builder().with_size(egui::vec2(120.0, 80.0)).build_ui(move |ui| {
            if !std::mem::replace(&mut fonts, true) {
                crate::theme::install_fonts(ui.ctx());
                return;
            }
            tab_strip(ui, &tabs, 0);
        });
        assert_eq!(h.query_all_by_label("Evidence").count(), 1, "the tab alone, no title shown yet");
        h.get_by_label("Evidence").focus();
        h.run_steps(3);
        assert_eq!(h.query_all_by_label("Evidence").count(), 2, "the tab and its title");
    }

    /// Narrower than even the icons, the strip scrolls: a tab past the edge comes into view and can be picked.
    #[test]
    fn a_strip_narrower_than_its_icons_still_reaches_the_last_tab() {
        use egui_kittest::{Harness, kittest::Queryable};
        let tabs = [
            ("search", "Inspector"),
            ("shield-check", "Evidence"),
            ("circle-help", "Unknowns"),
            ("search", "One"),
            ("search", "Two"),
            ("search", "Three"),
            ("search", "Last"),
        ];
        let picked = std::rc::Rc::new(std::cell::Cell::new(None));
        let seen = picked.clone();
        let mut fonts = false;
        let mut h = Harness::builder().with_size(egui::vec2(150.0, 80.0)).build_ui(move |ui| {
            if !std::mem::replace(&mut fonts, true) {
                crate::theme::install_fonts(ui.ctx());
                return;
            }
            if let Some(i) = tab_strip(ui, &tabs, 0) {
                seen.set(Some(i));
            }
        });
        assert!(h.get_by_label("Last").rect().left() >= 150.0, "the last tab starts past the edge");
        h.get_by_label("Last").focus();
        h.run_steps(3);
        // The focused tab also shows its title, so take the tab: it comes first.
        let tab = || h.query_all_by_label("Last").next().expect("the tab");
        assert!(tab().rect().right() <= 150.0, "focus scrolls it into view");
        tab().click();
        h.run_steps(2);
        assert_eq!(picked.get(), Some(6));
    }

    #[test]
    fn recorded_findings_render_even_without_evidence_rows() {
        let mut app = crate::demo::app(crate::demo::engine(craft_anything_engine::Mode::Beginner, false));
        app.view.findings = vec![craft_anything_engine::tools::investigation_tools::Finding {
            id: "fnd_1".into(),
            statement: "A recorded answer from the shared investigation".into(),
            evidence_ids: Vec::new(),
            confidence: craft_anything_engine::evidence::Confidence::Observed,
        }];
        app.view.ledger.clear();
        let context = egui::Context::default();
        crate::theme::install_fonts(&context);
        let mut output = context.run_ui(egui::RawInput::default(), |ui| ledger(&mut app, ui));
        output.textures_delta.clear();
        let text = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::epaint::Shape::Text(text) => Some(text.galley.text().to_string()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("fnd_1") && text.contains("A recorded answer"), "{text}");
    }

    #[test]
    fn rows_are_found_in_common_shapes() {
        assert_eq!(rows(&json!([1, 2])).len(), 2);
        assert_eq!(rows(&json!({"total": 3, "functions": [{"name": "main", "address": 4096}]})).len(), 1);
        assert_eq!(rows(&json!({"weird": [1, 2, 3]})).len(), 3);
        assert!(rows(&json!("x")).is_empty());
        let r = json!({"name": "main", "address": 4096});
        assert_eq!(row_address(&r).as_deref(), Some("0x1000"));
        assert_eq!(row_name(&r).as_deref(), Some("main"));
        assert!(row_text(&r).contains("main"));
    }

    #[test]
    fn highlighting_never_panics_on_odd_lines() {
        let t = Tokens::for_kind(crate::theme::ThemeKind::Studio);
        for l in ["", "\"unterminated", "if (x) { return 0x10; } // done", "mov eax, 1 ; comment", "日本語 \"文字\""] {
            let _ = highlight(l, &t);
        }
    }
}
