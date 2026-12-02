//! Right-pane Skill Manager (`RightTab::Skills`): browse all 7 built-in reverse-engineering skills
//! plus custom workspace (`.agents/skills/`) and user (`~/.craft-anything/skills/`) skills, highlight
//! skills auto-matched to the current target/evidence/workflow, and preview full `SKILL.md` and
//! `references/*.md` content.

use crate::i18n::{tr, trf};
use crate::theme::{self, Tokens};
use crate::{CraftApp, chat, icons, widgets};
use craft_anything_ai::skills::{
    SkillDiscoveryRoots, SkillDoc, SkillSelection, SkillSelectionContext, SkillSource, SkillSummary, default_user_skills_dir, load_skill_catalog_with_roots,
    select_skills, summarize_catalog,
};
use egui::{RichText, Ui};
use std::collections::BTreeSet;
use std::path::PathBuf;

/// State owned by `CraftApp` for the Skills right-panel.
#[derive(Debug, Clone, Default)]
pub struct SkillsPanelState {
    pub catalog: Vec<SkillDoc>,
    pub summaries: Vec<SkillSummary>,
    pub query: String,
    pub source_filter: Option<SkillSourceFilter>,
    pub selected_skill: Option<String>,
    /// `None` previews `SKILL.md`; `Some(name)` previews `references/<name>.md`.
    pub selected_reference: Option<String>,
    pub loading: bool,
    pub loaded: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkillSourceFilter {
    Builtin,
    User,
    Workspace,
}

/// Build discovery roots from the current workspace/project root and user skills directory.
pub fn discovery_roots(workspace_root: Option<PathBuf>, config_dir: Option<PathBuf>) -> SkillDiscoveryRoots {
    SkillDiscoveryRoots { user_skills_dir: default_user_skills_dir(), config_skills_dir: config_dir.map(|d| d.join("skills")), workspace_root }
}

/// Load the merged skill catalog (`Workspace > User > Builtin`) and its summaries.
pub fn load_catalog_snapshot(roots: &SkillDiscoveryRoots) -> (Vec<SkillDoc>, Vec<SkillSummary>) {
    let catalog = load_skill_catalog_with_roots(roots);
    let summaries = summarize_catalog(&catalog);
    (catalog, summaries)
}

/// Compute which skills automatically match the current Workbench target, evidence, and workflows.
pub fn auto_matched_skills(app: &CraftApp) -> SkillSelection {
    let mut ctx = SkillSelectionContext::default();
    for t in &app.view.targets {
        ctx.target_kinds.push(t.kind);
        ctx.target_names.push(t.name.clone());
    }
    for wf in &app.workflow.workflows {
        if let Some(fmt) = &wf.target_format
            && !fmt.is_empty()
        {
            ctx.workflow_formats.push(fmt.clone());
        }
    }
    for ev in app.view.ledger.iter().rev().take(32) {
        if !ev.operation.is_empty() {
            ctx.evidence_hints.push(ev.operation.clone());
        }
        if !ev.summary.is_empty() {
            ctx.evidence_hints.push(ev.summary.clone());
        }
    }
    select_skills(&app.skills.catalog, &ctx)
}

/// Pure helper returning the Markdown body for a chosen `(skill_id, reference_name)` pair.
pub fn preview_body<'a>(catalog: &'a [SkillDoc], skill_id: &str, reference: Option<&str>) -> Option<(&'a str, &'a str, &'a SkillSource)> {
    let doc = catalog.iter().find(|d| d.id == skill_id)?;
    if let Some(ref_name) = reference
        && let Some(r) = doc.references.iter().find(|r| r.name == ref_name)
    {
        return Some((&r.filename, &r.body, &r.source));
    }
    Some(("SKILL.md", &doc.body, &doc.source))
}

fn source_meta(src: &SkillSource, t: &Tokens) -> (&'static str, &'static str, egui::Color32) {
    match src {
        SkillSource::Builtin => ("layers", "Built-in", t.text_dim),
        SkillSource::User { .. } => ("folder", "User", t.accent_ink),
        SkillSource::Workspace { .. } => ("folder-open", "Workspace", t.success),
    }
}

fn matches_source_filter(src: &SkillSource, filter: Option<SkillSourceFilter>) -> bool {
    matches!(
        (filter, src),
        (None, _)
            | (Some(SkillSourceFilter::Builtin), SkillSource::Builtin)
            | (Some(SkillSourceFilter::User), SkillSource::User { .. })
            | (Some(SkillSourceFilter::Workspace), SkillSource::Workspace { .. })
    )
}

/// Render the Skill Manager right-pane tab.
pub fn show(app: &mut CraftApp, ui: &mut Ui) {
    if !app.skills.loaded && !app.skills.loading {
        app.refresh_skills();
    }
    let t = Tokens::get(ui.ctx());
    let selection = auto_matched_skills(app);
    let matched_ids: BTreeSet<String> = selection.skills.iter().map(|s| s.id.clone()).collect();

    ui.horizontal(|ui| {
        icons::show(ui, "book-open", theme::icon::SM, t.accent_ink);
        ui.label(theme::label_text(&tr("Skills"), theme::LABEL).color(t.text));
        widgets::pill(ui, &app.skills.summaries.len().to_string(), t.text_dim, t.raised);
        if !matched_ids.is_empty() {
            widgets::pill(ui, &trf("{n} matched", &[("n", &matched_ids.len().to_string())]), t.success, t.raised);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if icons::button(ui, "refresh-cw", theme::ControlSize::Small, false, "Refresh skills").clicked() {
                app.refresh_skills();
            }
            if app.skills.loading {
                ui.add(widgets::Spinner::new().size(14.0).color(t.accent));
            }
        });
    });

    ui.add_space(theme::space::XS);
    widgets::named(
        ui.add(
            egui::TextEdit::singleline(&mut app.skills.query)
                .desired_width(ui.available_width())
                .hint_text(tr("Search skills or references..."))
                .frame(widgets::text_field_frame_compact(&t)),
        ),
        "Search skills",
    );
    ui.add_space(theme::space::XS);

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = theme::space::XXS;
        if widgets::selectable_pill(ui, &tr("All"), app.skills.source_filter.is_none(), &t) {
            app.skills.source_filter = None;
        }
        for (filt, label) in [(SkillSourceFilter::Builtin, "Built-in"), (SkillSourceFilter::Workspace, "Workspace"), (SkillSourceFilter::User, "User")] {
            let active = app.skills.source_filter == Some(filt);
            if widgets::selectable_pill(ui, &tr(label), active, &t) {
                app.skills.source_filter = if active { None } else { Some(filt) };
            }
        }
    });
    ui.add_space(theme::space::XS);

    let q = app.skills.query.trim().to_ascii_lowercase();
    let summaries = app.skills.summaries.clone();
    let filtered: Vec<&SkillSummary> = summaries
        .iter()
        .filter(|s| matches_source_filter(&s.source, app.skills.source_filter))
        .filter(|s| {
            if q.is_empty() {
                return true;
            }
            s.id.to_ascii_lowercase().contains(&q)
                || s.name.to_ascii_lowercase().contains(&q)
                || s.description.to_ascii_lowercase().contains(&q)
                || s.references.iter().any(|r| r.to_ascii_lowercase().contains(&q))
        })
        .collect();

    if app.skills.selected_skill.is_none()
        && let Some(first) = filtered.first()
    {
        app.skills.selected_skill = Some(first.id.clone());
    }

    egui::ScrollArea::vertical().id_salt("skills-panel-scroll").auto_shrink([false; 2]).show(ui, |ui| {
        if filtered.is_empty() {
            widgets::empty_state(
                ui,
                "book-open",
                "No skills match",
                "Clear the filter or place custom SKILL.md files in .agents/skills/ or ~/.craft-anything/skills/.",
            );
            return;
        }
        for s in &filtered {
            let is_selected = app.skills.selected_skill.as_deref() == Some(s.id.as_str());
            let is_matched = matched_ids.contains(&s.id);
            let border = if is_selected {
                t.accent
            } else if is_matched {
                t.success
            } else {
                t.card_border
            };
            egui::Frame::new()
                .fill(if is_selected { t.accent_soft } else { t.card })
                .stroke(egui::Stroke::new(if is_selected || is_matched { 1.25 } else { 1.0 }, border))
                .corner_radius(t.r())
                .inner_margin(theme::pad::FIELD_COMPACT)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        let btn = ui.add(egui::Button::new(RichText::new(&s.name).font(theme::semibold(theme::SMALL)).color(t.text)).frame(false));
                        if btn.clicked() {
                            app.skills.selected_skill = Some(s.id.clone());
                            app.skills.selected_reference = None;
                        }
                        let (src_icon, src_lbl, src_col) = source_meta(&s.source, &t);
                        egui::Frame::new().fill(t.raised).corner_radius(t.r_sm()).inner_margin(theme::pad::CHIP).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 3.0;
                                icons::show(ui, src_icon, theme::icon::SM, src_col);
                                ui.label(RichText::new(tr(src_lbl)).size(theme::TINY).color(src_col));
                            });
                        });
                        if is_matched {
                            egui::Frame::new().fill(t.raised).corner_radius(t.r_sm()).inner_margin(theme::pad::CHIP).show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 3.0;
                                    icons::show(ui, "sparkles", theme::icon::SM, t.success);
                                    ui.label(RichText::new(tr("Auto-matched")).size(theme::TINY).color(t.success));
                                });
                            });
                        }
                    });
                    ui.label(RichText::new(&s.id).font(theme::mono(theme::TINY)).color(t.text_faint));
                    if !s.description.is_empty() {
                        ui.add(egui::Label::new(RichText::new(&s.description).size(theme::CAPTION).color(t.text_dim)).wrap());
                    }
                    if !s.references.is_empty() {
                        ui.add_space(theme::space::XXS);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = theme::space::XXS;
                            ui.label(RichText::new(tr("References:")).size(theme::TINY).color(t.text_faint));
                            for r in &s.references {
                                let ref_active = is_selected && app.skills.selected_reference.as_deref() == Some(r.as_str());
                                if widgets::selectable_pill(ui, &format!("{r}.md"), ref_active, &t) {
                                    app.skills.selected_skill = Some(s.id.clone());
                                    app.skills.selected_reference = Some(r.clone());
                                }
                            }
                        });
                    }
                });
            ui.add_space(theme::space::XS);
        }

        if let Some(skill_id) = app.skills.selected_skill.clone()
            && let Some((doc_name, body, src)) = preview_body(&app.skills.catalog, &skill_id, app.skills.selected_reference.as_deref())
        {
            let doc_name = doc_name.to_string();
            let body = body.to_string();
            let src_path = match src {
                SkillSource::Builtin => tr("Embedded built-in skill"),
                SkillSource::User { path } | SkillSource::Workspace { path } => path.display().to_string(),
            };
            ui.add_space(theme::space::SM);
            widgets::panel(&t).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    icons::show(ui, "file-code", theme::icon::SM, t.accent_ink);
                    ui.label(RichText::new(format!("{skill_id}/{doc_name}")).font(theme::mono(theme::CAPTION)).color(t.text));
                    if app.skills.selected_reference.is_some() && widgets::link(ui, "Back to SKILL.md").clicked() {
                        app.skills.selected_reference = None;
                    }
                });
                ui.label(RichText::new(src_path).font(theme::mono(theme::TINY)).color(t.text_faint));
                ui.separator();
                chat::rich_text(ui, &body, false);
            });
        }
    });
}
