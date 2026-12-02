//! Bottom-pane Sessions panel: displays `RuntimeSessionRegistry` sessions (Frida, Browser/CDP,
//! DAP, IDA, Ghidra, Unidbg, Generic), five-layer observable readiness, heartbeat/stale status,
//! filtered `UniversalDynamicEvent` stream, deterministic `RestorePlan`, one-click restore, and
//! safe disconnect via registered `runtime_session_*` tools.

use crate::i18n::{tr, trf};
use crate::theme::{self, Tokens};
use crate::{CraftApp, icons, widgets};
use craft_anything_engine::runtime_sessions::{
    DynamicEventKind, DynamicEventSource, RestorePlan, RuntimeSessionRecord, RuntimeSessionStatus, UniversalDynamicEvent,
};
use egui::{RichText, Ui, Vec2};

#[derive(Debug, Clone, Default)]
pub struct SessionsPanelState {
    pub sessions: Vec<RuntimeSessionRecord>,
    pub selected_id: Option<String>,
    pub restore_plan: Option<RestorePlan>,
    pub kind_filter: Option<DynamicEventKind>,
    pub source_filter: Option<DynamicEventSource>,
    pub loading: bool,
    pub loaded: bool,
    pub error: Option<String>,
}

impl SessionsPanelState {
    pub fn selected(&self) -> Option<&RuntimeSessionRecord> {
        if let Some(id) = &self.selected_id
            && let Some(rec) = self.sessions.iter().find(|s| &s.id == id)
        {
            return Some(rec);
        }
        self.sessions.first()
    }
}

const ALL_EVENT_KINDS: [DynamicEventKind; 13] = [
    DynamicEventKind::Stdout,
    DynamicEventKind::Stderr,
    DynamicEventKind::Message,
    DynamicEventKind::Trace,
    DynamicEventKind::Lifecycle,
    DynamicEventKind::Error,
    DynamicEventKind::Network,
    DynamicEventKind::Crypto,
    DynamicEventKind::Storage,
    DynamicEventKind::Dom,
    DynamicEventKind::Breakpoint,
    DynamicEventKind::Step,
    DynamicEventKind::Custom,
];

const ALL_EVENT_SOURCES: [DynamicEventSource; 7] = [
    DynamicEventSource::Frida,
    DynamicEventSource::Browser,
    DynamicEventSource::Dap,
    DynamicEventSource::Ida,
    DynamicEventSource::Ghidra,
    DynamicEventSource::Unidbg,
    DynamicEventSource::Custom,
];

fn session_status_meta(status: RuntimeSessionStatus, t: &Tokens) -> (&'static str, &'static str, egui::Color32) {
    match status {
        RuntimeSessionStatus::Active => ("check", "Active", t.success),
        RuntimeSessionStatus::Idle => ("activity", "Idle", t.accent_ink),
        RuntimeSessionStatus::Stale => ("triangle-alert", "Stale", t.warning),
        RuntimeSessionStatus::Closed => ("circle-stop", "Closed", t.text_faint),
        RuntimeSessionStatus::Failed => ("triangle-alert", "Failed", t.danger),
        RuntimeSessionStatus::Unknown => ("circle-help", "Unknown", t.text_dim),
    }
}

fn status_chip(ui: &mut Ui, icon: &str, label: &str, fg: egui::Color32, t: &Tokens) {
    egui::Frame::new().fill(t.raised).corner_radius(t.r_sm()).inner_margin(theme::pad::CHIP).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = theme::space::XS;
            icons::show(ui, icon, theme::icon::SM, fg);
            ui.label(RichText::new(tr(label)).size(theme::TINY).color(fg));
        });
    });
}

enum SessionAction {
    Refresh,
    Heartbeat(String),
    Disconnect(String),
    LoadRestorePlan(String),
    ExecuteRestore(Box<RestorePlan>),
}

pub fn show(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    if !app.sessions.loaded && !app.sessions.loading {
        app.refresh_runtime_sessions();
    }

    let mut actions = Vec::new();
    ui.horizontal_wrapped(|ui| {
        let active_n = app.sessions.sessions.iter().filter(|s| matches!(s.status, RuntimeSessionStatus::Active | RuntimeSessionStatus::Idle)).count();
        let stale_n = app.sessions.sessions.iter().filter(|s| s.status == RuntimeSessionStatus::Stale).count();
        ui.label(theme::label_text(&tr("Runtime sessions"), theme::LABEL).color(t.text));
        widgets::pill(ui, &trf("{n} active", &[("n", &active_n.to_string())]), t.success, t.raised);
        if stale_n > 0 {
            widgets::pill(ui, &trf("{n} stale", &[("n", &stale_n.to_string())]), t.warning, t.raised);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if icons::button(ui, "refresh-cw", theme::ControlSize::Small, false, "Refresh sessions").clicked() {
                actions.push(SessionAction::Refresh);
            }
            if app.sessions.loading {
                ui.add(widgets::Spinner::new().size(14.0).color(t.accent));
            }
        });
    });

    if let Some(err) = &app.sessions.error {
        ui.add(egui::Label::new(RichText::new(err).color(t.danger).size(theme::CAPTION)).wrap());
    }

    ui.add_space(theme::space::XS);
    if app.sessions.sessions.is_empty() && !app.sessions.loading {
        widgets::empty_state(
            ui,
            "radar",
            "No runtime sessions registered",
            "Dynamic sessions (Frida, CDP, DAP, IDA, Ghidra, Unidbg) appear here with live event streams and restore plans.",
        );
    } else {
        let total_w = ui.available_width();
        let list_w = (total_w * 0.34).clamp(180.0, 300.0);
        let avail_h = ui.available_height().max(100.0);
        let selected_id = app.sessions.selected().map(|s| s.id.clone());
        let selected_rec = app.sessions.selected().cloned();
        let restore_plan = app.sessions.restore_plan.clone();
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(Vec2::new(list_w, avail_h), egui::Layout::top_down(egui::Align::Min), |ui| {
                egui::ScrollArea::vertical().id_salt("sessions-list").auto_shrink([false, false]).show(ui, |ui| {
                    let mut pick = None;
                    for s in &app.sessions.sessions {
                        let on = selected_id.as_deref() == Some(s.id.as_str());
                        if session_row(ui, s, on, &t) {
                            pick = Some(s.id.clone());
                        }
                        ui.add_space(theme::space::XXS);
                    }
                    if let Some(id) = pick {
                        app.sessions.selected_id = Some(id);
                        app.sessions.restore_plan = None;
                    }
                });
            });
            ui.separator();
            let detail_w = (ui.available_width()).max(180.0);
            ui.allocate_ui_with_layout(Vec2::new(detail_w, avail_h), egui::Layout::top_down(egui::Align::Min), |ui| {
                if let Some(rec) = selected_rec {
                    render_detail(
                        ui,
                        &rec,
                        restore_plan.as_ref().filter(|p| p.session_id == rec.id),
                        &mut app.sessions.kind_filter,
                        &mut app.sessions.source_filter,
                        &t,
                        &mut actions,
                    );
                }
            });
        });
    }

    for action in actions {
        match action {
            SessionAction::Refresh => app.refresh_runtime_sessions(),
            SessionAction::Heartbeat(id) => app.heartbeat_runtime_session(id, None),
            SessionAction::Disconnect(id) => app.heartbeat_runtime_session(id, Some(RuntimeSessionStatus::Closed)),
            SessionAction::LoadRestorePlan(id) => app.plan_runtime_session_restore(id),
            SessionAction::ExecuteRestore(plan) => app.execute_runtime_session_restore(*plan),
        }
    }
}

fn session_row(ui: &mut Ui, s: &RuntimeSessionRecord, selected: bool, t: &Tokens) -> bool {
    let (icon, status_label, col) = session_status_meta(s.status, t);
    let resp = egui::Frame::new()
        .fill(if selected { t.accent_soft } else { t.card })
        .corner_radius(t.r_sm())
        .inner_margin(theme::pad::FIELD_COMPACT)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                widgets::pill(ui, s.kind.as_str(), t.accent_ink, t.raised);
                ui.label(RichText::new(s.name.as_deref().unwrap_or(&s.id)).font(theme::medium(theme::CAPTION)).color(t.text));
            });
            ui.horizontal_wrapped(|ui| {
                status_chip(ui, icon, status_label, col, t);
                ui.label(RichText::new(trf("HB #{n}", &[("n", &s.heartbeat_count.to_string())])).font(theme::mono(theme::TINY)).color(t.text_faint));
            });
            ui.add(egui::Label::new(RichText::new(&s.target_summary).size(theme::TINY).color(t.text_dim)).truncate());
        })
        .response;
    resp.interact(egui::Sense::click()).clicked()
}

fn render_detail(
    ui: &mut Ui,
    rec: &RuntimeSessionRecord,
    restore_plan: Option<&RestorePlan>,
    kind_filter: &mut Option<DynamicEventKind>,
    source_filter: &mut Option<DynamicEventSource>,
    t: &Tokens,
    actions: &mut Vec<SessionAction>,
) {
    let (icon, status_label, col) = session_status_meta(rec.status, t);
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(rec.name.as_deref().unwrap_or(&rec.id)).font(theme::semibold(theme::SMALL)).color(t.text));
        widgets::pill(ui, rec.kind.as_str(), t.accent_ink, t.accent_soft);
        status_chip(ui, icon, status_label, col, t);
        ui.label(
            RichText::new(trf("Timeout {s}s · last {ts}", &[("s", &rec.stale_timeout_sec.to_string()), ("ts", &rec.last_heartbeat_at)]))
                .font(theme::mono(theme::TINY))
                .color(t.text_faint),
        );
    });

    // Five-layer observable readiness strip.
    let connected = matches!(rec.status, RuntimeSessionStatus::Active | RuntimeSessionStatus::Idle);
    let target_ok = connected && !rec.target_summary.trim().is_empty();
    let executed_ok = target_ok && !rec.events.is_empty();
    ui.horizontal_wrapped(|ui| {
        layer_chip(ui, "L1 Installed", Some(true), t);
        layer_chip(ui, "L2 Configured", Some(true), t);
        layer_chip(ui, "L3 Transport", Some(connected), t);
        layer_chip(ui, "L4 Target", Some(target_ok), t);
        layer_chip(ui, "L5 Verified", executed_ok.then_some(true), t);
    });

    ui.add_space(theme::space::XS);
    ui.horizontal_wrapped(|ui| {
        if widgets::secondary(ui, Some("activity"), "Heartbeat").clicked() {
            actions.push(SessionAction::Heartbeat(rec.id.clone()));
        }
        if widgets::secondary(ui, Some("refresh-cw"), "Restore plan").clicked() {
            actions.push(SessionAction::LoadRestorePlan(rec.id.clone()));
        }
        if rec.status != RuntimeSessionStatus::Closed && widgets::secondary(ui, Some("circle-stop"), "Disconnect").clicked() {
            actions.push(SessionAction::Disconnect(rec.id.clone()));
        }
    });

    if let Some(plan) = restore_plan {
        ui.add_space(theme::space::XS);
        egui::Frame::new().fill(t.card).stroke(egui::Stroke::new(1.0, t.accent_soft)).corner_radius(t.r_sm()).inner_margin(theme::pad::FIELD_COMPACT).show(
            ui,
            |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(tr("Restore plan")).font(theme::semibold(theme::CAPTION)).color(t.text));
                    widgets::pill(ui, &plan.restore_tool, t.accent_ink, t.accent_soft);
                    if plan.can_restore && widgets::primary(ui, "Restore now").clicked() {
                        actions.push(SessionAction::ExecuteRestore(Box::new(plan.clone())));
                    }
                });
                ui.add(egui::Label::new(RichText::new(&plan.reasoning).size(theme::TINY).color(t.text_dim)).wrap());
                for step in &plan.instructions {
                    ui.add(egui::Label::new(RichText::new(format!("• {step}")).size(theme::TINY).color(t.text_dim)).wrap());
                }
            },
        );
    }

    ui.add_space(theme::space::XS);
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(tr("Event stream")).font(theme::medium(theme::CAPTION)).color(t.text));
        egui::ComboBox::from_id_salt("session-ev-kind").selected_text(kind_filter.map(|k| format!("{k:?}")).unwrap_or_else(|| tr("All kinds"))).show_ui(
            ui,
            |ui| {
                if ui.selectable_label(kind_filter.is_none(), tr("All kinds")).clicked() {
                    *kind_filter = None;
                }
                for k in ALL_EVENT_KINDS {
                    if ui.selectable_label(*kind_filter == Some(k), format!("{k:?}")).clicked() {
                        *kind_filter = Some(k);
                    }
                }
            },
        );
        egui::ComboBox::from_id_salt("session-ev-source").selected_text(source_filter.map(|s| format!("{s:?}")).unwrap_or_else(|| tr("All sources"))).show_ui(
            ui,
            |ui| {
                if ui.selectable_label(source_filter.is_none(), tr("All sources")).clicked() {
                    *source_filter = None;
                }
                for s in ALL_EVENT_SOURCES {
                    if ui.selectable_label(*source_filter == Some(s), format!("{s:?}")).clicked() {
                        *source_filter = Some(s);
                    }
                }
            },
        );
    });

    let filtered: Vec<&UniversalDynamicEvent> =
        rec.events.iter().filter(|ev| kind_filter.is_none_or(|k| ev.kind == k) && source_filter.is_none_or(|s| ev.source == s)).collect();

    egui::ScrollArea::vertical().id_salt("session-events").auto_shrink([false, false]).show(ui, |ui| {
        if filtered.is_empty() {
            ui.label(RichText::new(tr("No dynamic events match the current filter.")).size(theme::CAPTION).color(t.text_faint));
            return;
        }
        for ev in filtered.iter().rev() {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(format!("#{}", ev.seq)).font(theme::mono(theme::TINY)).color(t.text_faint));
                widgets::pill(ui, &format!("{:?}", ev.source), t.accent_ink, t.raised);
                let kind_col = if ev.kind == DynamicEventKind::Error { t.danger } else { t.text_dim };
                widgets::pill(ui, &format!("{:?}", ev.kind), kind_col, t.raised);
                if let Some(ch) = &ev.channel {
                    ui.label(RichText::new(ch).font(theme::mono(theme::TINY)).color(t.text_dim));
                }
                let body = ev
                    .raw
                    .clone()
                    .or_else(|| ev.payload.as_ref().map(|v| crate::evidence_ui::truncate(&v.to_string(), 160)))
                    .or_else(|| ev.target.clone())
                    .unwrap_or_default();
                ui.add(egui::Label::new(RichText::new(body).font(theme::mono(theme::TINY)).color(t.text)).wrap());
            });
        }
    });
}

fn layer_chip(ui: &mut Ui, label: &str, state: Option<bool>, t: &Tokens) {
    let (icon, fg) = match state {
        Some(true) => ("check", t.success),
        Some(false) => ("x", t.warning),
        None => ("circle-help", t.text_faint),
    };
    status_chip(ui, icon, label, fg, t);
}
