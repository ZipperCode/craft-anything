//! Right-pane Knowledge panel: search verified conclusions & recovery patterns via
//! `core_knowledge_search`, audit via `core_knowledge_audit`, manage expiration/staleness via
//! `core_knowledge_manage`, and inject recommended parameters/guidance into Agent chat.

use crate::i18n::{tr, trf};
use crate::state::{BottomTab, CenterTab, RightTab};
use crate::theme::{self, Tokens};
use crate::{CraftApp, icons, widgets};
use craft_anything_engine::knowledge::{KnowledgeAuditReport, KnowledgeConfidence, KnowledgeKind, KnowledgeRecord, KnowledgeSearchHit, KnowledgeStatus};
use egui::{RichText, Ui};

#[derive(Debug, Clone)]
pub struct KnowledgePanelState {
    pub query: String,
    pub target_format: String,
    pub include_bundled: bool,
    pub include_stale: bool,
    pub include_inactive: bool,
    pub hits: Vec<KnowledgeSearchHit>,
    pub audit: Option<KnowledgeAuditReport>,
    pub loading: bool,
    pub loaded: bool,
    pub error: Option<String>,
}

impl Default for KnowledgePanelState {
    fn default() -> Self {
        Self {
            query: String::new(),
            target_format: String::new(),
            include_bundled: true,
            include_stale: false,
            include_inactive: false,
            hits: Vec::new(),
            audit: None,
            loading: false,
            loaded: false,
            error: None,
        }
    }
}

enum KnowledgeAction {
    Search,
    Audit(bool),
    Manage { record_id: String, action: &'static str, reason: &'static str },
    UseInChat(Box<KnowledgeRecord>),
    SelectEvidence(String),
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

pub fn show(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    if !app.knowledge.loaded && !app.knowledge.loading {
        app.search_knowledge();
    }

    let mut actions = Vec::new();
    ui.horizontal(|ui| {
        ui.label(theme::label_text(&tr("Knowledge"), theme::LABEL).color(t.text));
        widgets::pill(ui, &app.knowledge.hits.len().to_string(), t.text_dim, t.raised);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if icons::button(ui, "refresh-cw", theme::ControlSize::Small, false, "Search knowledge").clicked() {
                actions.push(KnowledgeAction::Search);
            }
            if app.knowledge.loading {
                ui.add(widgets::Spinner::new().size(14.0).color(t.accent));
            }
        });
    });
    ui.add_space(theme::space::XS);

    let q_resp = ui.add(
        egui::TextEdit::singleline(&mut app.knowledge.query)
            .desired_width(ui.available_width())
            .hint_text(tr("Search keywords…"))
            .frame(widgets::text_field_frame_compact(&t)),
    );
    ui.add_space(theme::space::XXS);
    let fmt_resp = ui.add(
        egui::TextEdit::singleline(&mut app.knowledge.target_format)
            .desired_width(ui.available_width())
            .hint_text(tr("Target format (e.g. apk, elf, pe, web)…"))
            .frame(widgets::text_field_frame_compact(&t)),
    );
    if (q_resp.lost_focus() || fmt_resp.lost_focus()) && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
        actions.push(KnowledgeAction::Search);
    }
    ui.add_space(theme::space::XS);
    ui.horizontal_wrapped(|ui| {
        if ui.checkbox(&mut app.knowledge.include_stale, tr("Include stale")).changed() {
            actions.push(KnowledgeAction::Search);
        }
        if ui.checkbox(&mut app.knowledge.include_inactive, tr("Include expired")).changed() {
            actions.push(KnowledgeAction::Search);
        }
    });
    ui.add_space(theme::space::XS);
    ui.horizontal_wrapped(|ui| {
        if widgets::primary_icon(ui, Some("search"), "Search", !app.knowledge.loading).clicked() {
            actions.push(KnowledgeAction::Search);
        }
        if widgets::secondary(ui, Some("shield-check"), "Audit").clicked() {
            actions.push(KnowledgeAction::Audit(false));
        }
    });
    ui.add_space(theme::space::SM);

    if let Some(err) = &app.knowledge.error {
        ui.add(egui::Label::new(RichText::new(err).color(t.danger).size(theme::CAPTION)).wrap());
        ui.add_space(theme::space::XS);
    }

    if let Some(audit) = &app.knowledge.audit {
        egui::Frame::new().fill(t.raised).corner_radius(t.r_sm()).inner_margin(theme::pad::FIELD_COMPACT).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new(trf(
                    "Audit: {checked} checked · {stale} stale · {dups} duplicate groups",
                    &[
                        ("checked", &audit.checked_count.to_string()),
                        ("stale", &audit.stale_record_ids.len().to_string()),
                        ("dups", &audit.duplicate_groups.len().to_string()),
                    ],
                ))
                .size(theme::CAPTION)
                .color(t.text_dim),
            );
            if !audit.stale_record_ids.is_empty() && widgets::link(ui, "Mark audited stale records").clicked() {
                actions.push(KnowledgeAction::Audit(true));
            }
        });
        ui.add_space(theme::space::SM);
    }

    if app.knowledge.hits.is_empty() && !app.knowledge.loading {
        widgets::empty_state(
            ui,
            "book-open",
            "No matching knowledge",
            "Verified conclusions and workflow recovery patterns promoted from evidence appear here.",
        );
    } else {
        egui::ScrollArea::vertical().id_salt("knowledge-scroll").auto_shrink([false, false]).show(ui, |ui| {
            for hit in &app.knowledge.hits {
                render_hit(ui, hit, &t, &mut actions);
                ui.add_space(theme::space::XS);
            }
        });
    }

    for action in actions {
        match action {
            KnowledgeAction::Search => app.search_knowledge(),
            KnowledgeAction::Audit(mark_stale) => app.audit_knowledge(mark_stale),
            KnowledgeAction::Manage { record_id, action, reason } => app.manage_knowledge(record_id, action, reason.to_string()),
            KnowledgeAction::UseInChat(rec) => {
                app.state.input = format_knowledge_for_chat(&rec);
                app.state.bottom = BottomTab::Agent;
                app.state.bottom_open = true;
                app.state.focus_composer = true;
            }
            KnowledgeAction::SelectEvidence(id) => {
                app.state.selected_evidence = Some(id);
                app.state.right = RightTab::Evidence;
                app.state.views.remove(&CenterTab::Result);
                app.state.center = CenterTab::Result;
            }
        }
    }
}

fn render_hit(ui: &mut Ui, hit: &KnowledgeSearchHit, t: &Tokens, actions: &mut Vec<KnowledgeAction>) {
    let rec = &hit.record;
    widgets::panel(t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(&rec.title).font(theme::semibold(theme::SMALL)).color(t.text));
        });
        ui.horizontal_wrapped(|ui| {
            let (kind_icon, kind_label) = match rec.kind {
                KnowledgeKind::VerifiedConclusion => ("shield-check", "Verified conclusion"),
                KnowledgeKind::RecoveryPattern => ("wrench", "Recovery pattern"),
            };
            status_chip(ui, kind_icon, kind_label, t.accent_ink, t);
            let (conf_label, conf_col) = match rec.confidence {
                KnowledgeConfidence::High => ("High confidence", t.success),
                KnowledgeConfidence::Medium => ("Medium confidence", t.accent_ink),
                KnowledgeConfidence::Low => ("Low confidence", t.warning),
            };
            widgets::pill(ui, conf_label, conf_col, t.raised);
            widgets::pill(ui, &hit.scope, t.text_dim, t.raised);
            widgets::pill(ui, &rec.target_format, t.text_faint, t.raised);
        });
        ui.horizontal_wrapped(|ui| {
            let (st_icon, st_label, st_col) = match rec.status {
                KnowledgeStatus::Active => ("check", "Active", t.success),
                KnowledgeStatus::Expired => ("triangle-alert", "Expired", t.warning),
                KnowledgeStatus::Disabled => ("lock", "Disabled", t.text_faint),
                KnowledgeStatus::Merged => ("link", "Merged", t.text_dim),
            };
            status_chip(ui, st_icon, st_label, st_col, t);
            if rec.stale {
                status_chip(ui, "triangle-alert", "Stale", t.danger, t);
            }
        });
        if let Some(reason) = &rec.stale_reason {
            ui.add(egui::Label::new(RichText::new(reason).size(theme::TINY).color(t.danger)).wrap());
        }
        ui.add_space(theme::space::XXS);
        ui.add(egui::Label::new(RichText::new(&rec.summary).size(theme::CAPTION).color(t.text_dim)).wrap());
        if let Some(guidance) = &rec.actionable_guidance {
            ui.add(egui::Label::new(RichText::new(guidance).size(theme::TINY).color(t.text)).wrap());
        }
        if let Some(tool) = &rec.tool {
            ui.label(RichText::new(format!("{}: {tool}", tr("Tool"))).font(theme::mono(theme::TINY)).color(t.text_faint));
        }
        if !rec.source_evidence_ids.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(tr("Source evidence:")).size(theme::TINY).color(t.text_faint));
                for id in &rec.source_evidence_ids {
                    let short = id.get(..14).unwrap_or(id);
                    if widgets::link_text(ui, RichText::new(short).font(theme::mono(theme::TINY))).clicked() {
                        actions.push(KnowledgeAction::SelectEvidence(id.clone()));
                    }
                }
            });
        }
        ui.add_space(theme::space::XS);
        ui.horizontal_wrapped(|ui| {
            if widgets::secondary(ui, Some("message-square"), "Apply to chat").clicked() {
                actions.push(KnowledgeAction::UseInChat(Box::new(rec.clone())));
            }
            if hit.scope != "bundled" {
                if rec.status == KnowledgeStatus::Active {
                    if widgets::secondary(ui, Some("triangle-alert"), "Mark expired").clicked() {
                        actions.push(KnowledgeAction::Manage {
                            record_id: rec.id.clone(),
                            action: "expire",
                            reason: "Marked expired from Workbench Knowledge panel",
                        });
                    }
                } else if widgets::secondary(ui, Some("check"), "Reactivate").clicked() {
                    actions.push(KnowledgeAction::Manage {
                        record_id: rec.id.clone(),
                        action: "activate",
                        reason: "Reactivated from Workbench Knowledge panel",
                    });
                }
            }
        });
    });
}

/// Format a knowledge record's tool, recommended params and guidance into an Agent prompt.
pub fn format_knowledge_for_chat(rec: &KnowledgeRecord) -> String {
    let mut parts = vec![format!("Apply verified knowledge [{}]: {}", rec.id, rec.title)];
    if let Some(tool) = &rec.tool {
        parts.push(format!("Recommended tool: {tool}"));
    }
    if let Some(params) = &rec.params {
        parts.push(format!("Recommended params: {params}"));
    }
    if let Some(guidance) = &rec.actionable_guidance {
        parts.push(format!("Guidance: {guidance}"));
    }
    parts.join("\n")
}
