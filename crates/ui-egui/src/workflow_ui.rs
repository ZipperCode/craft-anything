//! Right-pane Workflow panel: G0–G4 gates, steps, failure attribution, recovery plans,
//! acceptance criteria badges, dependency approvals, and named-path workspace artifact cleanup.
//!
//! Every read and mutation runs through registered `core_workflow_*` / `project_artifact_*` tools
//! on background workers (never synchronous UI I/O).

use crate::i18n::{tr, trf};
use crate::state::{CenterTab, Modal, RightTab};
use crate::theme::{self, Tokens};
use crate::{CraftApp, icons, widgets};
use craft_anything_engine::workflow::{
    AcceptanceCriterion, AcceptanceCriterionStatus, DependencyScope, FailureAttribution, Gate, RecoveryPlan, StepDecision, WorkflowDependencyRecord,
    WorkflowRecord, WorkflowStatus, WorkflowStepRecord, WorkflowStepStatus,
};
use craft_anything_engine::workspace_artifacts::{ProtectedDeletionApproval, WorkspaceArtifactRecord};
use egui::{RichText, Ui};
use std::collections::{BTreeMap, BTreeSet};

/// State owned by `CraftApp` for the Workflow right-panel and its confirmation modals.
#[derive(Debug, Clone, Default)]
pub struct WorkflowPanelState {
    pub workflows: Vec<WorkflowRecord>,
    pub selected_id: Option<String>,
    pub artifacts: Vec<WorkspaceArtifactRecord>,
    pub selected_artifact_paths: BTreeSet<String>,
    pub recovery_plans: BTreeMap<(String, String), RecoveryPlan>,
    pub loading: bool,
    pub loaded: bool,
    pub busy_action: bool,
    pub error: Option<String>,
    /// Reason typed inside the acceptance-waive modal (non-empty required).
    pub waive_reason: String,
    /// Reason typed inside the dependency delivery-approval modal (non-empty required).
    pub dependency_reason: String,
    /// Reason typed inside the protected artifact deletion modal (non-empty required when protected).
    pub clean_reason: String,
    /// Explicit confirmation checkbox inside the protected artifact deletion modal.
    pub clean_confirmed: bool,
}

impl WorkflowPanelState {
    pub fn active(&self) -> Option<&WorkflowRecord> {
        if let Some(id) = &self.selected_id
            && let Some(wf) = self.workflows.iter().find(|w| &w.id == id)
        {
            return Some(wf);
        }
        self.workflows.first()
    }
}

/// Accessible status presentation (icon + label + colour, never colour alone).
pub fn criterion_badge_meta(status: AcceptanceCriterionStatus, invalidated: bool, t: &Tokens) -> (&'static str, &'static str, egui::Color32) {
    if invalidated {
        return ("triangle-alert", "Invalidated by evidence", t.danger);
    }
    match status {
        AcceptanceCriterionStatus::Pending => ("circle-help", "Pending", t.text_dim),
        AcceptanceCriterionStatus::Satisfied => ("check", "Satisfied", t.success),
        AcceptanceCriterionStatus::ProxyVerified => ("triangle-alert", "Proxy verified", t.warning),
        AcceptanceCriterionStatus::Waived => ("info", "Waived", t.accent_ink),
    }
}

fn step_badge_meta(step: &WorkflowStepRecord, t: &Tokens) -> (&'static str, &'static str, egui::Color32) {
    if step.decision == Some(StepDecision::InvalidatedByEvidence) {
        return ("triangle-alert", "Invalidated by evidence", t.danger);
    }
    match step.status {
        WorkflowStepStatus::Pending => ("circle-help", "Pending", t.text_dim),
        WorkflowStepStatus::Running => ("activity", "Running", t.accent_ink),
        WorkflowStepStatus::Completed => ("check", "Completed", t.success),
        WorkflowStepStatus::Failed => ("triangle-alert", "Failed", t.danger),
        WorkflowStepStatus::Skipped => ("info", "Skipped", t.text_faint),
    }
}

fn workflow_status_meta(status: WorkflowStatus, t: &Tokens) -> (&'static str, &'static str, egui::Color32) {
    match status {
        WorkflowStatus::Active => ("activity", "Active", t.accent_ink),
        WorkflowStatus::Completed => ("check", "Completed", t.success),
        WorkflowStatus::Failed => ("triangle-alert", "Failed", t.danger),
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

enum WorkflowAction {
    Refresh,
    CascadeRefutation(String),
    DiagnoseRecovery(String, String, Option<String>),
    ApplyRecovery(String, String, Option<String>),
    OpenWaiveModal { workflow_id: String, criterion_id: String, title: String, subject: String },
    OpenDepApproveModal { workflow_id: String, dependency_id: String, name: String, kind: String, scope: DependencyScope },
    OpenCleanModal { paths: Vec<String>, protected_paths: Vec<String> },
    SelectEvidence(String),
}

pub fn show(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    if !app.workflow.loaded && !app.workflow.loading {
        app.refresh_workflows();
    }

    let mut actions = Vec::new();
    ui.horizontal(|ui| {
        ui.label(theme::label_text(&tr("Workflow"), theme::LABEL).color(t.text));
        if !app.workflow.workflows.is_empty() {
            widgets::pill(ui, &app.workflow.workflows.len().to_string(), t.text_dim, t.raised);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if icons::button(ui, "refresh-cw", theme::ControlSize::Small, false, "Refresh workflows").clicked() {
                actions.push(WorkflowAction::Refresh);
            }
            if app.workflow.loading || app.workflow.busy_action {
                ui.add(widgets::Spinner::new().size(14.0).color(t.accent));
            }
        });
    });
    ui.add_space(theme::space::XS);

    if let Some(err) = &app.workflow.error {
        egui::Frame::new().fill(t.card).stroke(egui::Stroke::new(1.0, t.danger)).corner_radius(t.r()).inner_margin(theme::pad::FIELD_COMPACT).show(ui, |ui| {
            ui.horizontal(|ui| {
                icons::show(ui, "triangle-alert", theme::icon::SM, t.danger);
                ui.add(egui::Label::new(RichText::new(err).color(t.danger).size(theme::CAPTION)).wrap());
            });
        });
        ui.add_space(theme::space::XS);
    }

    egui::ScrollArea::vertical().id_salt("workflow-scroll").auto_shrink([false, false]).show(ui, |ui| {
        if app.workflow.workflows.len() > 1 {
            let current = app.workflow.active().map(|w| w.id.clone()).unwrap_or_default();
            egui::ComboBox::from_id_salt("workflow-select").selected_text(&current).show_ui(ui, |ui| {
                for wf in &app.workflow.workflows {
                    let label = format!("{} — {}", wf.id, wf.title);
                    if ui.selectable_label(app.workflow.selected_id.as_deref() == Some(wf.id.as_str()), label).clicked() {
                        app.workflow.selected_id = Some(wf.id.clone());
                    }
                }
            });
            ui.add_space(theme::space::SM);
        }

        if let Some(wf) = app.workflow.active().cloned() {
            render_workflow(ui, &wf, &app.workflow.recovery_plans, &t, &mut actions);
        } else if !app.workflow.loading {
            widgets::empty_state(
                ui,
                "workflow",
                "No active workflow",
                "Create a G0–G4 workflow through the agent or Command palette (core_workflow_create) to track gates, acceptance criteria and recovery plans.",
            );
        }

        ui.add_space(theme::space::MD);
        render_artifacts_section(ui, &app.workflow.artifacts, &mut app.workflow.selected_artifact_paths, &t, &mut actions);
    });

    for action in actions {
        match action {
            WorkflowAction::Refresh => app.refresh_workflows(),
            WorkflowAction::CascadeRefutation(wf_id) => app.cascade_workflow_refutation(wf_id),
            WorkflowAction::DiagnoseRecovery(wf_id, step_id, err) => app.recover_workflow_step(wf_id, step_id, err, false),
            WorkflowAction::ApplyRecovery(wf_id, step_id, err) => app.recover_workflow_step(wf_id, step_id, err, true),
            WorkflowAction::OpenWaiveModal { workflow_id, criterion_id, title, subject } => {
                app.workflow.waive_reason.clear();
                app.state.modal = Some(Modal::WorkflowWaive { workflow_id, criterion_id, title, subject });
            }
            WorkflowAction::OpenDepApproveModal { workflow_id, dependency_id, name, kind, scope } => {
                app.workflow.dependency_reason.clear();
                app.state.modal = Some(Modal::WorkflowDependencyApprove { workflow_id, dependency_id, name, kind, scope });
            }
            WorkflowAction::OpenCleanModal { paths, protected_paths } => {
                app.workflow.clean_reason.clear();
                app.workflow.clean_confirmed = false;
                app.state.modal = Some(Modal::ProtectedArtifactClean { paths, protected_paths });
            }
            WorkflowAction::SelectEvidence(id) => {
                app.state.selected_evidence = Some(id);
                app.state.right = RightTab::Evidence;
                app.state.views.remove(&CenterTab::Result);
                app.state.center = CenterTab::Result;
            }
        }
    }
}

fn render_workflow(ui: &mut Ui, wf: &WorkflowRecord, recovery_plans: &BTreeMap<(String, String), RecoveryPlan>, t: &Tokens, actions: &mut Vec<WorkflowAction>) {
    widgets::panel(t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(&wf.title).font(theme::semibold(theme::BODY)).color(t.text));
            let (icon, label, col) = workflow_status_meta(wf.status, t);
            status_chip(ui, icon, label, col, t);
        });
        ui.label(RichText::new(format!("{} · rev {}", wf.id, wf.revision)).font(theme::mono(theme::TINY)).color(t.text_faint));
        if let Some(path) = &wf.target_path {
            ui.add(egui::Label::new(RichText::new(path).font(theme::mono(theme::TINY)).color(t.text_dim)).truncate());
        }
        ui.add_space(theme::space::SM);
        render_gate_strip(ui, wf.current_gate, t);
        ui.add_space(theme::space::XS);
        if widgets::secondary(ui, Some("shield-check"), "Check refutation cascade").clicked() {
            actions.push(WorkflowAction::CascadeRefutation(wf.id.clone()));
        }
    });

    ui.add_space(theme::space::SM);
    widgets::caption(ui, "Steps & acceptance criteria");
    for step in &wf.steps {
        ui.add_space(theme::space::XS);
        let criteria = wf.acceptance.get(&step.id).map(Vec::as_slice).unwrap_or(&[]);
        let plan = recovery_plans.get(&(wf.id.clone(), step.id.clone()));
        render_step_card(ui, &wf.id, step, criteria, plan, t, actions);
    }

    if !wf.dependencies.is_empty() {
        ui.add_space(theme::space::MD);
        widgets::caption(ui, "Dependencies (experiment vs delivery)");
        for dep in &wf.dependencies {
            ui.add_space(theme::space::XS);
            render_dependency_card(ui, &wf.id, dep, t, actions);
        }
    }
}

fn render_gate_strip(ui: &mut Ui, current: Gate, t: &Tokens) {
    const GATES: [(Gate, &str); 5] = [(Gate::G0, "G0"), (Gate::G1, "G1"), (Gate::G2, "G2"), (Gate::G3, "G3"), (Gate::G4, "G4")];
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = theme::space::XS;
        for (gate, name) in GATES {
            let (icon, fg, bg) = if gate < current {
                ("check", t.success, t.raised)
            } else if gate == current {
                ("activity", t.accent_ink, t.accent_soft)
            } else {
                ("circle-help", t.text_faint, t.raised)
            };
            egui::Frame::new().fill(bg).corner_radius(t.r_sm()).inner_margin(theme::pad::CHIP).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 3.0;
                    icons::show(ui, icon, theme::icon::SM, fg);
                    ui.label(RichText::new(name).font(theme::mono(theme::TINY)).color(fg));
                });
            });
        }
    });
}

fn render_step_card(
    ui: &mut Ui,
    wf_id: &str,
    step: &WorkflowStepRecord,
    criteria: &[AcceptanceCriterion],
    plan: Option<&RecoveryPlan>,
    t: &Tokens,
    actions: &mut Vec<WorkflowAction>,
) {
    let invalidated = step.decision == Some(StepDecision::InvalidatedByEvidence);
    widgets::panel(t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            widgets::pill(ui, step.gate.as_str(), t.accent_ink, t.accent_soft);
            ui.label(RichText::new(&step.title).font(theme::semibold(theme::SMALL)).color(t.text));
            let (icon, label, col) = step_badge_meta(step, t);
            status_chip(ui, icon, label, col, t);
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(&step.tool).font(theme::mono(theme::TINY)).color(t.text_dim));
            ui.label(
                RichText::new(trf("Attempts {used}/{max}", &[("used", &step.attempts.to_string()), ("max", &step.max_attempts.to_string())]))
                    .size(theme::TINY)
                    .color(t.text_faint),
            );
            if step.is_delivery() {
                status_chip(ui, "shield", "Delivery", t.warning, t);
            }
        });
        if let Some(reason) = &step.decision_reason {
            ui.add(egui::Label::new(RichText::new(reason).size(theme::CAPTION).color(if invalidated { t.danger } else { t.text_dim })).wrap());
        }
        if let Some(err) = &step.error {
            ui.add(egui::Label::new(RichText::new(err).size(theme::CAPTION).color(t.danger)).wrap());
        }

        if let Some(meta) = &step.recovery_metadata
            && let Some(attr) = &meta.attribution
        {
            render_attribution(ui, attr, t);
        }

        if let Some(p) = plan {
            render_recovery_plan(ui, wf_id, step, p, t, actions);
        } else if step.status == WorkflowStepStatus::Failed || step.error.is_some() {
            ui.add_space(theme::space::XS);
            if widgets::secondary(ui, Some("wrench"), "Diagnose recovery").clicked() {
                actions.push(WorkflowAction::DiagnoseRecovery(wf_id.to_string(), step.id.clone(), step.error.clone()));
            }
        }

        if !criteria.is_empty() {
            ui.add_space(theme::space::XS);
            for crit in criteria {
                render_criterion(ui, wf_id, crit, invalidated && crit.status == AcceptanceCriterionStatus::Pending, t, actions);
            }
        }
    });
}

fn render_attribution(ui: &mut Ui, attr: &FailureAttribution, t: &Tokens) {
    ui.add_space(theme::space::XS);
    egui::Frame::new().fill(t.raised).corner_radius(t.r_sm()).inner_margin(theme::pad::FIELD_COMPACT).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            icons::show(ui, "triangle-alert", theme::icon::SM, t.warning);
            ui.label(RichText::new(tr("Failure attribution")).font(theme::medium(theme::TINY)).color(t.text));
            widgets::pill(ui, &format!("{:?}", attr.category), t.warning, t.card);
            widgets::pill(ui, &format!("{:?}", attr.confidence), t.text_dim, t.card);
        });
        ui.add(egui::Label::new(RichText::new(&attr.cause).size(theme::CAPTION).color(t.text_dim)).wrap());
        if let Some(hint) = &attr.install_hint {
            ui.add(egui::Label::new(RichText::new(hint).size(theme::TINY).color(t.accent_ink)).wrap());
        }
    });
}

fn render_recovery_plan(ui: &mut Ui, wf_id: &str, step: &WorkflowStepRecord, plan: &RecoveryPlan, t: &Tokens, actions: &mut Vec<WorkflowAction>) {
    ui.add_space(theme::space::XS);
    egui::Frame::new().fill(t.raised).stroke(egui::Stroke::new(1.0, t.accent_soft)).corner_radius(t.r_sm()).inner_margin(theme::pad::FIELD_COMPACT).show(
        ui,
        |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                icons::show(ui, "wrench", theme::icon::SM, t.accent_ink);
                ui.label(RichText::new(tr("Recovery plan")).font(theme::medium(theme::CAPTION)).color(t.text));
                widgets::pill(ui, &format!("{:?}", plan.suggested_action), t.accent_ink, t.accent_soft);
            });
            ui.add(egui::Label::new(RichText::new(&plan.reasoning).size(theme::CAPTION).color(t.text_dim)).wrap());
            ui.label(RichText::new(format!("{} -> {}", plan.original_tool, plan.next_tool)).font(theme::mono(theme::TINY)).color(t.text_faint));
            if let Some(hint) = &plan.install_hint {
                ui.add(egui::Label::new(RichText::new(hint).size(theme::TINY).color(t.warning)).wrap());
            }
            if plan.can_retry && !plan.exhausted {
                ui.add_space(theme::space::XS);
                if widgets::primary(ui, "Apply recovery").clicked() {
                    actions.push(WorkflowAction::ApplyRecovery(wf_id.to_string(), step.id.clone(), step.error.clone()));
                }
            }
        },
    );
}

fn render_criterion(ui: &mut Ui, wf_id: &str, crit: &AcceptanceCriterion, invalidated: bool, t: &Tokens, actions: &mut Vec<WorkflowAction>) {
    ui.add_space(theme::space::XXS);
    egui::Frame::new().fill(t.canvas).stroke(egui::Stroke::new(1.0, t.card_border)).corner_radius(t.r_sm()).inner_margin(theme::pad::FIELD_COMPACT).show(
        ui,
        |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                let (icon, label, col) = criterion_badge_meta(crit.status, invalidated, t);
                status_chip(ui, icon, label, col, t);
                ui.label(RichText::new(&crit.title).size(theme::CAPTION).color(t.text));
            });
            ui.label(RichText::new(format!("{}: {}", tr("Subject"), crit.subject)).font(theme::mono(theme::TINY)).color(t.text_faint));
            if crit.status == AcceptanceCriterionStatus::ProxyVerified {
                ui.label(RichText::new(tr("Proxy observation does not close the original acceptance criterion.")).size(theme::TINY).color(t.warning));
            }
            if let Some(reason) = &crit.waiver_reason {
                ui.add(egui::Label::new(RichText::new(trf("Waiver reason: {reason}", &[("reason", reason)])).size(theme::TINY).color(t.text_dim)).wrap());
            }
            if !crit.satisfied_by_evidence_ids.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(tr("Evidence:")).size(theme::TINY).color(t.text_faint));
                    for id in &crit.satisfied_by_evidence_ids {
                        let short = id.get(..14).unwrap_or(id);
                        if widgets::link_text(ui, RichText::new(short).font(theme::mono(theme::TINY))).clicked() {
                            actions.push(WorkflowAction::SelectEvidence(id.clone()));
                        }
                    }
                });
            }
            if !matches!(crit.status, AcceptanceCriterionStatus::Satisfied | AcceptanceCriterionStatus::Waived) {
                ui.add_space(theme::space::XXS);
                if widgets::secondary(ui, Some("shield"), "Waive…").clicked() {
                    actions.push(WorkflowAction::OpenWaiveModal {
                        workflow_id: wf_id.to_string(),
                        criterion_id: crit.id.clone(),
                        title: crit.title.clone(),
                        subject: crit.subject.clone(),
                    });
                }
            }
        },
    );
}

fn render_dependency_card(ui: &mut Ui, wf_id: &str, dep: &WorkflowDependencyRecord, t: &Tokens, actions: &mut Vec<WorkflowAction>) {
    widgets::panel(t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(&dep.name).font(theme::semibold(theme::SMALL)).color(t.text));
            widgets::pill(ui, &dep.kind, t.text_dim, t.raised);
            match dep.scope {
                DependencyScope::Experiment => status_chip(ui, "flask-conical", "Experiment scope", t.accent_ink, t),
                DependencyScope::Delivery => status_chip(ui, "shield", "Delivery scope", t.warning, t),
            }
        });
        ui.horizontal_wrapped(|ui| {
            if dep.approved_for_experiment {
                status_chip(ui, "check", "Experiment approved", t.success, t);
            } else {
                status_chip(ui, "circle-help", "Experiment unapproved", t.text_faint, t);
            }
            if dep.approved_for_delivery {
                status_chip(ui, "shield-check", "Delivery approved", t.success, t);
            } else {
                status_chip(ui, "lock", "Delivery not approved", t.warning, t);
            }
        });
        if let Some(notes) = &dep.approval_notes {
            ui.add(egui::Label::new(RichText::new(notes).size(theme::TINY).color(t.text_dim)).wrap());
        }
        if !dep.approved_for_delivery {
            ui.add_space(theme::space::XS);
            if widgets::secondary(ui, Some("shield-check"), "Approve for delivery…").clicked() {
                actions.push(WorkflowAction::OpenDepApproveModal {
                    workflow_id: wf_id.to_string(),
                    dependency_id: dep.id.clone(),
                    name: dep.name.clone(),
                    kind: dep.kind.clone(),
                    scope: dep.scope,
                });
            }
        }
    });
}

fn render_artifacts_section(
    ui: &mut Ui,
    artifacts: &[WorkspaceArtifactRecord],
    selected: &mut BTreeSet<String>,
    t: &Tokens,
    actions: &mut Vec<WorkflowAction>,
) {
    widgets::caption(ui, "Workspace artifacts");
    if artifacts.is_empty() {
        ui.label(RichText::new(tr("No tracked workspace artifacts yet.")).size(theme::CAPTION).color(t.text_faint));
        return;
    }
    for art in artifacts {
        let protected = art.is_effectively_protected();
        let mut checked = selected.contains(&art.relative_path);
        ui.horizontal_wrapped(|ui| {
            if ui.checkbox(&mut checked, "").changed() {
                if checked {
                    selected.insert(art.relative_path.clone());
                } else {
                    selected.remove(&art.relative_path);
                }
            }
            ui.label(RichText::new(&art.relative_path).font(theme::mono(theme::TINY)).color(t.text));
            widgets::pill(ui, &format!("{:?}", art.classification), t.text_dim, t.raised);
            if protected {
                status_chip(ui, "lock", "Protected", t.warning, t);
            }
        });
    }
    if !selected.is_empty() {
        ui.add_space(theme::space::XS);
        let paths: Vec<String> = selected.iter().cloned().collect();
        let protected_paths: Vec<String> =
            artifacts.iter().filter(|a| selected.contains(&a.relative_path) && a.is_effectively_protected()).map(|a| a.relative_path.clone()).collect();
        if widgets::secondary(ui, Some("trash-2"), "Clean selected artifacts…").clicked() {
            actions.push(WorkflowAction::OpenCleanModal { paths, protected_paths });
        }
    }
}

/// Modal: explicit waiver of a workflow acceptance criterion (written reason required).
pub fn waive_modal(app: &mut CraftApp, ui: &mut Ui, workflow_id: &str, criterion_id: &str, title: &str, subject: &str, close: &mut bool) {
    let t = Tokens::get(ui.ctx());
    ui.label(theme::heading(tr("Waive acceptance criterion"), theme::SECTION));
    ui.add_space(theme::space::XS);
    ui.label(RichText::new(title).font(theme::semibold(theme::BODY)).color(t.text));
    ui.label(RichText::new(format!("{}: {subject}", tr("Subject"))).font(theme::mono(theme::CAPTION)).color(t.text_dim));
    ui.add_space(theme::space::SM);
    ui.label(
        RichText::new(tr("Waiving an acceptance criterion requires an explicit written reason and is recorded in the workflow audit log."))
            .size(theme::CAPTION)
            .color(t.warning),
    );
    ui.add_space(theme::space::SM);
    ui.label(RichText::new(tr("Reason (required)")).size(theme::CAPTION).color(t.text));
    ui.add(
        egui::TextEdit::multiline(&mut app.workflow.waive_reason)
            .desired_rows(3)
            .desired_width(ui.available_width())
            .hint_text(tr("Explain why this criterion is explicitly waived…"))
            .frame(widgets::text_field_frame_compact(&t)),
    );
    ui.add_space(theme::space::MD);
    let can_confirm = !app.workflow.waive_reason.trim().is_empty();
    ui.horizontal(|ui| {
        if widgets::primary_icon(ui, Some("shield"), "Confirm waiver", can_confirm).clicked() && can_confirm {
            let reason = app.workflow.waive_reason.trim().to_string();
            app.waive_workflow_acceptance(workflow_id.to_string(), criterion_id.to_string(), reason);
            *close = true;
        }
        if widgets::secondary(ui, None, "Cancel").clicked() {
            *close = true;
        }
    });
}

/// Target fields for [`dependency_approve_modal`].
pub struct DepApproveTarget<'a> {
    pub workflow_id: &'a str,
    pub dependency_id: &'a str,
    pub name: &'a str,
    pub kind: &'a str,
    pub scope: DependencyScope,
}

/// Modal: explicit delivery authorization for a workflow dependency (distinct from experiment approval).
pub fn dependency_approve_modal(app: &mut CraftApp, ui: &mut Ui, target: DepApproveTarget<'_>, close: &mut bool) {
    let t = Tokens::get(ui.ctx());
    ui.label(theme::heading(tr("Approve dependency for delivery"), theme::SECTION));
    ui.add_space(theme::space::XS);
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(target.name).font(theme::semibold(theme::BODY)).color(t.text));
        widgets::pill(ui, target.kind, t.text_dim, t.raised);
        match target.scope {
            DependencyScope::Experiment => status_chip(ui, "flask-conical", "Experiment scope", t.accent_ink, &t),
            DependencyScope::Delivery => status_chip(ui, "shield", "Delivery scope", t.warning, &t),
        }
    });
    ui.add_space(theme::space::SM);
    ui.label(
        RichText::new(tr(
            "Experiment approval never grants delivery authorization. Confirming below explicitly authorizes this dependency for Delivery scope (cannot override disallowed dependencies).",
        ))
        .size(theme::CAPTION)
        .color(t.warning),
    );
    ui.add_space(theme::space::SM);
    ui.label(RichText::new(tr("Approval reason (required)")).size(theme::CAPTION).color(t.text));
    ui.add(
        egui::TextEdit::multiline(&mut app.workflow.dependency_reason)
            .desired_rows(3)
            .desired_width(ui.available_width())
            .hint_text(tr("Explain why this dependency is authorized for delivery…"))
            .frame(widgets::text_field_frame_compact(&t)),
    );
    ui.add_space(theme::space::MD);
    let can_confirm = !app.workflow.dependency_reason.trim().is_empty();
    ui.horizontal(|ui| {
        if widgets::primary_icon(ui, Some("shield-check"), "Approve for delivery", can_confirm).clicked() && can_confirm {
            let reason = app.workflow.dependency_reason.trim().to_string();
            app.approve_workflow_dependency(target.workflow_id.to_string(), target.dependency_id.to_string(), reason);
            *close = true;
        }
        if widgets::secondary(ui, None, "Cancel").clicked() {
            *close = true;
        }
    });
}

/// Modal: named-path confirmation for cleaning workspace artifacts (explicitly enumerating protected paths).
pub fn protected_artifact_clean_modal(app: &mut CraftApp, ui: &mut Ui, paths: &[String], protected_paths: &[String], close: &mut bool) {
    let t = Tokens::get(ui.ctx());
    ui.label(theme::heading(tr("Confirm artifact cleanup"), theme::SECTION));
    ui.add_space(theme::space::XS);
    ui.label(RichText::new(tr("Only the exact relative paths listed below will be deleted from .cany/artifacts/:")).size(theme::CAPTION).color(t.text_dim));
    ui.add_space(theme::space::XS);
    egui::Frame::new().fill(t.code_bg).corner_radius(t.r_sm()).inner_margin(theme::pad::FIELD_COMPACT).show(ui, |ui| {
        ui.set_width(ui.available_width());
        for p in paths {
            let is_prot = protected_paths.iter().any(|pp| pp == p);
            ui.horizontal(|ui| {
                icons::show(ui, if is_prot { "lock" } else { "file" }, theme::icon::SM, if is_prot { t.warning } else { t.text_dim });
                ui.label(RichText::new(p).font(theme::mono(theme::CAPTION)).color(t.text));
                if is_prot {
                    widgets::pill(ui, "Protected", t.warning, t.raised);
                }
            });
        }
    });

    let needs_protected = !protected_paths.is_empty();
    if needs_protected {
        ui.add_space(theme::space::SM);
        ui.label(
            RichText::new(tr("Protected artifacts require an explicit written reason and confirmation of every listed path."))
                .size(theme::CAPTION)
                .color(t.danger),
        );
        ui.add_space(theme::space::XS);
        ui.add(
            egui::TextEdit::multiline(&mut app.workflow.clean_reason)
                .desired_rows(2)
                .desired_width(ui.available_width())
                .hint_text(tr("Reason for deleting protected artifacts…"))
                .frame(widgets::text_field_frame_compact(&t)),
        );
        ui.add_space(theme::space::XS);
        ui.checkbox(&mut app.workflow.clean_confirmed, tr("I confirm deleting the exact protected paths listed above"));
    }

    ui.add_space(theme::space::MD);
    let can_confirm = !paths.is_empty() && (!needs_protected || (app.workflow.clean_confirmed && !app.workflow.clean_reason.trim().is_empty()));
    ui.horizontal(|ui| {
        if widgets::primary_icon(ui, Some("trash-2"), "Delete named artifacts", can_confirm).clicked() && can_confirm {
            let approval = needs_protected.then(|| ProtectedDeletionApproval {
                approved: true,
                reason: app.workflow.clean_reason.trim().to_string(),
                approved_paths: protected_paths.to_vec(),
            });
            app.clean_workspace_artifacts(paths.to_vec(), approval);
            app.workflow.selected_artifact_paths.clear();
            *close = true;
        }
        if widgets::secondary(ui, None, "Cancel").clicked() {
            *close = true;
        }
    });
}
