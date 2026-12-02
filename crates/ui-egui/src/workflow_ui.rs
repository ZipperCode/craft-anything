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
    AcceptanceCriterion, AcceptanceCriterionStatus, BuildArtifactRecord, BuildSignatureStatus, CascadeRefutationReport, DependencyScope, FailureAttribution,
    Gate, PatchStatus, RecoveryPlan, RuntimeVerificationStatus, StepDecision, VerificationStatus, WorkflowDependencyRecord, WorkflowRecord, WorkflowStatus,
    WorkflowStepRecord, WorkflowStepStatus,
};
use craft_anything_engine::workspace_artifacts::{ProtectedDeletionApproval, WorkspaceArtifactRecord};
use egui::{RichText, Ui};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Supported target formats offered in the "New workflow" modal.
pub const WORKFLOW_TARGET_KINDS: &[&str] = &["apk", "dex", "elf", "pe", "macho", "web", "generic"];

/// Form draft for the "New workflow" modal (`core_workflow_create`).
#[derive(Debug, Clone)]
pub struct WorkflowCreateDraft {
    pub title: String,
    pub goal: String,
    pub target_kind: String,
    /// Initial acceptance criteria, one per non-empty line.
    pub initial_criteria: String,
}

impl Default for WorkflowCreateDraft {
    fn default() -> Self {
        Self { title: String::new(), goal: String::new(), target_kind: "generic".into(), initial_criteria: String::new() }
    }
}

/// Form draft for the "Register lineage" modal (`core_workflow_lineage_register`).
#[derive(Debug, Clone, Default)]
pub struct WorkflowLineageDraft {
    pub target_path: String,
    pub original_sha256: String,
    pub parent_sha256: String,
    pub output_sha256: String,
    pub package_set_path: String,
    pub abi: String,
    pub target_version: String,
    pub scope: DependencyScope,
}

/// Per-gate summary computed for the horizontal G0–G4 interactive stepper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateSummary {
    pub gate: Gate,
    pub step_count: usize,
    pub completed_steps: usize,
    pub blocker_count: usize,
    pub blockers: Vec<String>,
}

/// State owned by `CraftApp` for the Workflow right-panel and its confirmation modals.
#[derive(Debug, Clone, Default)]
pub struct WorkflowPanelState {
    pub workflows: Vec<WorkflowRecord>,
    pub selected_id: Option<String>,
    pub artifacts: Vec<WorkspaceArtifactRecord>,
    pub selected_artifact_paths: BTreeSet<String>,
    pub recovery_plans: BTreeMap<(String, String), RecoveryPlan>,
    /// Gate currently inspected in the G0–G4 stepper callout.
    pub inspected_gate: Option<Gate>,
    /// Optional gate filter applied to the step list.
    pub filter_gate: Option<Gate>,
    /// Most recent refutation cascade report returned by `core_workflow_refutation_cascade`.
    pub last_cascade: Option<CascadeRefutationReport>,
    pub loading: bool,
    pub loaded: bool,
    pub busy_action: bool,
    pub error: Option<String>,
    /// Draft inside the "New workflow" modal.
    pub create_draft: WorkflowCreateDraft,
    /// Draft inside the "Register lineage" modal.
    pub lineage_draft: WorkflowLineageDraft,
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

/// Human-readable title for each G0–G4 gate.
pub fn gate_title(gate: Gate) -> &'static str {
    match gate {
        Gate::G0 => "Initial triage",
        Gate::G1 => "Manifest & headers",
        Gate::G2 => "Deep static analysis",
        Gate::G3 => "Dynamic verification",
        Gate::G4 => "Delivery sign-off",
    }
}

/// Compute step counts and concrete gate blockers across G0–G4 for `wf`.
pub fn summarize_gates(wf: &WorkflowRecord) -> [GateSummary; 5] {
    const ALL: [Gate; 5] = [Gate::G0, Gate::G1, Gate::G2, Gate::G3, Gate::G4];
    let mut out = ALL.map(|gate| GateSummary { gate, step_count: 0, completed_steps: 0, blocker_count: 0, blockers: Vec::new() });
    for (idx, gate) in ALL.iter().copied().enumerate() {
        let summary = &mut out[idx];
        for step in wf.steps.iter().filter(|s| s.gate == gate) {
            summary.step_count += 1;
            if step.status == WorkflowStepStatus::Completed && step.decision != Some(StepDecision::InvalidatedByEvidence) {
                summary.completed_steps += 1;
            }
            if step.decision == Some(StepDecision::InvalidatedByEvidence) {
                let reason = step.decision_reason.as_deref().unwrap_or("Invalidated by evidence");
                summary.blockers.push(format!("{} — {reason}", step.title));
            } else if step.status == WorkflowStepStatus::Failed {
                let reason = step.error.as_deref().unwrap_or("Failed");
                summary.blockers.push(format!("{} — {reason}", step.title));
            }
            if let Some(criteria) = wf.acceptance.get(&step.id) {
                for c in criteria {
                    match c.status {
                        AcceptanceCriterionStatus::Pending => {
                            summary.blockers.push(format!("{} [{}]", c.title, c.subject));
                        }
                        AcceptanceCriterionStatus::ProxyVerified => {
                            let note = tr("Needs direct evidence");
                            summary.blockers.push(format!("{} [{}] — {note}", c.title, c.subject));
                        }
                        AcceptanceCriterionStatus::Satisfied | AcceptanceCriterionStatus::Waived => {}
                    }
                }
            }
        }
        if gate == Gate::G4 {
            for dep in wf.dependencies.iter().filter(|d| d.scope == DependencyScope::Delivery && !d.approved_for_delivery) {
                summary.blockers.push(format!("{} ({})", dep.name, tr("Delivery not approved")));
            }
        }
        summary.blocker_count = summary.blockers.len();
    }
    out
}

/// Build `core_workflow_create` JSON parameters from a [`WorkflowCreateDraft`].
pub fn build_create_params(draft: &WorkflowCreateDraft, target_path: Option<&str>, target_sha256: Option<&str>) -> Result<Value, String> {
    let title = draft.title.trim();
    if title.is_empty() {
        return Err(tr("Workflow title is required."));
    }
    let kind = draft.target_kind.trim().to_ascii_lowercase();
    let target_format = if kind.is_empty() { "generic".to_string() } else { kind };
    let starter_tool = match target_format.as_str() {
        "apk" => "android_package_inspect",
        "dex" => "dex_search",
        "elf" => "elf_lief_inspect",
        _ => "triage",
    };
    let goal = draft.goal.trim();
    let step_title = if goal.is_empty() { format!("{title} — G0 triage") } else { goal.to_string() };
    let subject = target_path.map(str::trim).filter(|s| !s.is_empty()).unwrap_or(title);
    let criteria: Vec<Value> = draft
        .initial_criteria
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .enumerate()
        .map(|(idx, line)| {
            json!({
                "id": format!("ac_{}", idx + 1),
                "step_id": "step_g0",
                "title": line,
                "subject": subject,
                "status": "pending",
            })
        })
        .collect();
    let mut params = json!({
        "title": title,
        "target_format": target_format,
        "steps": [{
            "id": "step_g0",
            "title": step_title,
            "tool": starter_tool,
            "gate": "G0",
            "params_summary": if goal.is_empty() { json!({}) } else { json!({ "goal": goal }) },
        }],
        "acceptance_criteria": criteria,
    });
    if let Some(path) = target_path.map(str::trim).filter(|s| !s.is_empty()) {
        params["target_path"] = json!(path);
    }
    if let Some(sha) = target_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        params["target_sha256"] = json!(sha);
    }
    Ok(params)
}

/// Build `core_workflow_lineage_register` JSON parameters from a [`WorkflowLineageDraft`].
pub fn build_lineage_params(workflow_id: &str, draft: &WorkflowLineageDraft) -> Result<Value, String> {
    let target_path = draft.target_path.trim();
    if target_path.is_empty() {
        return Err(tr("Target artifact path is required."));
    }
    let original_sha = draft.original_sha256.trim();
    if original_sha.is_empty() {
        return Err(tr("Original SHA-256 is required."));
    }
    let parent_sha = {
        let p = draft.parent_sha256.trim();
        if p.is_empty() { original_sha } else { p }
    };
    let mut params = json!({
        "workflow_id": workflow_id,
        "target_path": target_path,
        "original_sha256": original_sha,
        "parent_sha256": parent_sha,
        "scope": draft.scope,
    });
    let out_sha = draft.output_sha256.trim();
    if !out_sha.is_empty() {
        params["output_sha256"] = json!(out_sha);
    }
    let pkg_set = draft.package_set_path.trim();
    if !pkg_set.is_empty() {
        params["package_set_path"] = json!(pkg_set);
    }
    let abi = draft.abi.trim();
    if !abi.is_empty() {
        params["abi"] = json!(abi);
    }
    let ver = draft.target_version.trim();
    if !ver.is_empty() {
        params["target_version"] = json!(ver);
    }
    Ok(params)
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
    OpenCreateModal,
    OpenLineageModal(String),
    CascadeRefutation(String),
    DismissCascade,
    ToggleInspectGate(Gate),
    SetFilterGate(Option<Gate>),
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
            if widgets::secondary(ui, Some("plus"), "New workflow").clicked() {
                actions.push(WorkflowAction::OpenCreateModal);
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

        if let Some(report) = app.workflow.last_cascade.clone() {
            render_cascade_banner(ui, &report, &t, &mut actions);
            ui.add_space(theme::space::SM);
        }

        if let Some(wf) = app.workflow.active().cloned() {
            render_workflow(ui, &wf, app.workflow.inspected_gate, app.workflow.filter_gate, &app.workflow.recovery_plans, &t, &mut actions);
        } else if !app.workflow.loading {
            widgets::empty_state(
                ui,
                "workflow",
                "No active workflow",
                "Create a G0–G4 workflow through the agent or Command palette (core_workflow_create) to track gates, acceptance criteria and recovery plans.",
            );
            ui.vertical_centered(|ui| {
                if widgets::primary_icon(ui, Some("plus"), "New workflow", true).clicked() {
                    actions.push(WorkflowAction::OpenCreateModal);
                }
            });
        }

        ui.add_space(theme::space::MD);
        render_artifacts_section(ui, &app.workflow.artifacts, &mut app.workflow.selected_artifact_paths, &t, &mut actions);
    });

    for action in actions {
        match action {
            WorkflowAction::Refresh => app.refresh_workflows(),
            WorkflowAction::OpenCreateModal => {
                let mut draft = WorkflowCreateDraft::default();
                if let Some(tgt) = app.view.active_target() {
                    draft.title = format!("Analyze {}", tgt.name);
                    draft.target_kind = match tgt.kind {
                        craft_anything_engine::TargetKind::Apk => "apk",
                        craft_anything_engine::TargetKind::Dex => "dex",
                        craft_anything_engine::TargetKind::Elf => "elf",
                        craft_anything_engine::TargetKind::Pe | craft_anything_engine::TargetKind::Managed => "pe",
                        craft_anything_engine::TargetKind::MachO | craft_anything_engine::TargetKind::MachOFat => "macho",
                        craft_anything_engine::TargetKind::NetworkCapture
                        | craft_anything_engine::TargetKind::Script
                        | craft_anything_engine::TargetKind::Asar
                        | craft_anything_engine::TargetKind::Wasm => "web",
                        _ => "generic",
                    }
                    .into();
                }
                app.workflow.create_draft = draft;
                app.workflow.error = None;
                app.state.modal = Some(Modal::WorkflowCreate);
            }
            WorkflowAction::OpenLineageModal(workflow_id) => {
                let mut draft = WorkflowLineageDraft::default();
                if let Some(wf) = app.workflow.workflows.iter().find(|w| w.id == workflow_id) {
                    if let Some(p) = &wf.target_path {
                        draft.target_path = p.clone();
                    }
                    if let Some(sha) = &wf.target_sha256 {
                        draft.original_sha256 = sha.clone();
                        draft.parent_sha256 = sha.clone();
                    }
                }
                if draft.target_path.is_empty()
                    && let Some(tgt) = app.view.active_target()
                {
                    draft.target_path = tgt.path.display().to_string();
                    if draft.original_sha256.is_empty() {
                        draft.original_sha256 = tgt.sha256.clone();
                        draft.parent_sha256 = tgt.sha256.clone();
                    }
                }
                app.workflow.lineage_draft = draft;
                app.workflow.error = None;
                app.state.modal = Some(Modal::WorkflowLineageRegister { workflow_id });
            }
            WorkflowAction::CascadeRefutation(wf_id) => app.cascade_workflow_refutation(wf_id),
            WorkflowAction::DismissCascade => app.workflow.last_cascade = None,
            WorkflowAction::ToggleInspectGate(gate) => {
                if app.workflow.inspected_gate == Some(gate) {
                    app.workflow.inspected_gate = None;
                } else {
                    app.workflow.inspected_gate = Some(gate);
                }
            }
            WorkflowAction::SetFilterGate(gate) => {
                app.workflow.filter_gate = gate;
            }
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

fn render_cascade_banner(ui: &mut Ui, r: &CascadeRefutationReport, t: &Tokens, actions: &mut Vec<WorkflowAction>) {
    let has_impact = !r.reopened_steps.is_empty() || !r.reopened_criteria.is_empty() || !r.failed_build_ids.is_empty();
    let stroke_col = if has_impact { t.danger } else { t.success };
    egui::Frame::new().fill(t.card).stroke(egui::Stroke::new(1.25, stroke_col)).corner_radius(t.r()).inner_margin(theme::pad::FIELD_COMPACT).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            icons::show(ui, if has_impact { "triangle-alert" } else { "shield-check" }, theme::icon::SM, stroke_col);
            ui.label(RichText::new(tr("Refutation cascade result")).font(theme::semibold(theme::CAPTION)).color(t.text));
            if r.workflow_reactivated {
                status_chip(ui, "activity", "Workflow reactivated", t.warning, t);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if icons::button(ui, "x", theme::ControlSize::Small, false, "Close").clicked() {
                    actions.push(WorkflowAction::DismissCascade);
                }
            });
        });
        if !has_impact {
            ui.label(RichText::new(tr("No workflow steps or acceptance criteria were invalidated.")).size(theme::CAPTION).color(t.text_dim));
            return;
        }
        if !r.invalidated_evidence_ids.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(tr("Invalidated evidence:")).size(theme::TINY).color(t.text_faint));
                for id in &r.invalidated_evidence_ids {
                    let short = id.get(..14).unwrap_or(id);
                    if widgets::link_text(ui, RichText::new(short).font(theme::mono(theme::TINY)).color(t.danger)).clicked() {
                        actions.push(WorkflowAction::SelectEvidence(id.clone()));
                    }
                }
            });
        }
        if !r.reopened_steps.is_empty() {
            ui.add(
                egui::Label::new(
                    RichText::new(trf("Affected steps ({n}): {list}", &[("n", &r.reopened_steps.len().to_string()), ("list", &r.reopened_steps.join(", "))]))
                        .size(theme::CAPTION)
                        .color(t.danger),
                )
                .wrap(),
            );
        }
        if !r.reopened_criteria.is_empty() {
            ui.add(
                egui::Label::new(
                    RichText::new(trf(
                        "Invalidated acceptance criteria ({n}): {list}",
                        &[("n", &r.reopened_criteria.len().to_string()), ("list", &r.reopened_criteria.join(", "))],
                    ))
                    .size(theme::CAPTION)
                    .color(t.warning),
                )
                .wrap(),
            );
        }
        if !r.failed_build_ids.is_empty() {
            ui.add(
                egui::Label::new(
                    RichText::new(trf(
                        "Invalidated builds ({n}): {list}",
                        &[("n", &r.failed_build_ids.len().to_string()), ("list", &r.failed_build_ids.join(", "))],
                    ))
                    .size(theme::CAPTION)
                    .color(t.danger),
                )
                .wrap(),
            );
        }
    });
}

fn render_workflow(
    ui: &mut Ui,
    wf: &WorkflowRecord,
    inspected_gate: Option<Gate>,
    filter_gate: Option<Gate>,
    recovery_plans: &BTreeMap<(String, String), RecoveryPlan>,
    t: &Tokens,
    actions: &mut Vec<WorkflowAction>,
) {
    let summaries = summarize_gates(wf);
    let total_blockers: usize = summaries.iter().map(|s| s.blocker_count).sum();

    widgets::panel(t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(&wf.title).font(theme::semibold(theme::BODY)).color(t.text));
            let (icon, label, col) = workflow_status_meta(wf.status, t);
            status_chip(ui, icon, label, col, t);
            if total_blockers > 0 {
                status_chip(ui, "triangle-alert", &trf("{n} blocker(s)", &[("n", &total_blockers.to_string())]), t.danger, t);
            }
        });
        ui.label(RichText::new(format!("{} · rev {}", wf.id, wf.revision)).font(theme::mono(theme::TINY)).color(t.text_faint));
        if let Some(path) = &wf.target_path {
            ui.add(egui::Label::new(RichText::new(path).font(theme::mono(theme::TINY)).color(t.text_dim)).truncate());
        }
        ui.add_space(theme::space::SM);
        render_gate_stepper(ui, wf.current_gate, &summaries, inspected_gate, filter_gate, t, actions);
        ui.add_space(theme::space::XS);
        ui.horizontal_wrapped(|ui| {
            if widgets::secondary(ui, Some("triangle-alert"), "Refute & cascade").clicked() {
                actions.push(WorkflowAction::CascadeRefutation(wf.id.clone()));
            }
            if widgets::secondary(ui, Some("package"), "Register lineage").clicked() {
                actions.push(WorkflowAction::OpenLineageModal(wf.id.clone()));
            }
        });
    });

    ui.add_space(theme::space::SM);
    ui.horizontal_wrapped(|ui| {
        widgets::caption(ui, "Steps & acceptance criteria");
        if let Some(g) = filter_gate {
            widgets::pill(ui, g.as_str(), t.accent_ink, t.accent_soft);
            if widgets::link(ui, "Show all gates").clicked() {
                actions.push(WorkflowAction::SetFilterGate(None));
            }
        }
    });
    for step in wf.steps.iter().filter(|s| filter_gate.is_none_or(|g| s.gate == g)) {
        ui.add_space(theme::space::XS);
        let criteria = wf.acceptance.get(&step.id).map(Vec::as_slice).unwrap_or(&[]);
        let plan = recovery_plans.get(&(wf.id.clone(), step.id.clone()));
        render_step_card(ui, &wf.id, step, criteria, plan, t, actions);
    }

    ui.add_space(theme::space::MD);
    render_lineage_section(ui, &wf.id, &wf.build_lineage, t, actions);

    if !wf.dependencies.is_empty() {
        ui.add_space(theme::space::MD);
        widgets::caption(ui, "Dependencies (experiment vs delivery)");
        for dep in &wf.dependencies {
            ui.add_space(theme::space::XS);
            render_dependency_card(ui, &wf.id, dep, t, actions);
        }
    }
}

fn render_gate_stepper(
    ui: &mut Ui,
    current: Gate,
    summaries: &[GateSummary; 5],
    inspected: Option<Gate>,
    filter_gate: Option<Gate>,
    t: &Tokens,
    actions: &mut Vec<WorkflowAction>,
) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = theme::space::XXS;
        for (i, summary) in summaries.iter().enumerate() {
            let gate = summary.gate;
            let has_blockers = summary.blocker_count > 0;
            let is_selected = inspected == Some(gate) || filter_gate == Some(gate);
            let (icon, fg, bg, border) = if has_blockers {
                ("triangle-alert", t.danger, t.raised, if is_selected { t.danger } else { t.card_border })
            } else if gate < current || (summary.step_count > 0 && summary.completed_steps == summary.step_count) {
                ("check", t.success, t.raised, if is_selected { t.success } else { t.card_border })
            } else if gate == current {
                ("activity", t.accent_ink, t.accent_soft, t.accent)
            } else {
                ("circle-help", t.text_faint, t.raised, if is_selected { t.accent } else { t.card_border })
            };
            let label_text = if has_blockers { format!("{} !{}", gate.as_str(), summary.blocker_count) } else { gate.as_str().to_string() };
            let resp = ui
                .add(
                    egui::Button::new(RichText::new(&label_text).font(theme::mono(theme::TINY)).color(fg))
                        .fill(bg)
                        .stroke(egui::Stroke::new(if is_selected { 1.5 } else { 1.0 }, border))
                        .corner_radius(t.r_sm()),
                )
                .on_hover_text(format!("{} — {} ({}/{})", gate.as_str(), tr(gate_title(gate)), summary.completed_steps, summary.step_count));
            // Draw semantic status icon on top-left corner or inline via accessible tooltip + dual coding.
            let icon_rect = egui::Rect::from_min_size(egui::pos2(resp.rect.left() - 2.0, resp.rect.top() - 2.0), egui::Vec2::splat(10.0));
            icons::paint(ui, icon_rect, icon, 10.0, fg);
            resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Button, true, is_selected, format!("{} {}", gate.as_str(), tr(gate_title(gate)))));
            if resp.clicked() {
                actions.push(WorkflowAction::ToggleInspectGate(gate));
            }
            if i < 4 {
                ui.label(RichText::new("›").size(theme::CAPTION).color(t.text_faint));
            }
        }
    });

    let active_detail = inspected.or_else(|| summaries.iter().find(|s| s.gate == current && s.blocker_count > 0).map(|s| s.gate));
    if let Some(g) = active_detail
        && let Some(sum) = summaries.iter().find(|s| s.gate == g)
    {
        ui.add_space(theme::space::XS);
        let stroke = if sum.blocker_count > 0 { t.warning } else { t.card_border };
        egui::Frame::new().fill(t.canvas).stroke(egui::Stroke::new(1.0, stroke)).corner_radius(t.r_sm()).inner_margin(theme::pad::FIELD_COMPACT).show(
            ui,
            |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    widgets::pill(ui, g.as_str(), t.accent_ink, t.accent_soft);
                    ui.label(RichText::new(tr(gate_title(g))).font(theme::medium(theme::CAPTION)).color(t.text));
                    ui.label(
                        RichText::new(trf("{done}/{total} steps", &[("done", &sum.completed_steps.to_string()), ("total", &sum.step_count.to_string())]))
                            .size(theme::TINY)
                            .color(t.text_faint),
                    );
                    let filtered = filter_gate == Some(g);
                    let btn_label = if filtered { "Show all gates" } else { "Jump to gate" };
                    if widgets::link(ui, btn_label).clicked() {
                        actions.push(WorkflowAction::SetFilterGate(if filtered { None } else { Some(g) }));
                    }
                });
                if sum.blockers.is_empty() {
                    ui.label(RichText::new(tr("No blockers on this gate.")).size(theme::TINY).color(t.success));
                } else {
                    ui.label(
                        RichText::new(trf("Gate blockers ({n})", &[("n", &sum.blocker_count.to_string())])).font(theme::medium(theme::TINY)).color(t.danger),
                    );
                    for b in sum.blockers.iter().take(6) {
                        ui.horizontal_top(|ui| {
                            icons::show(ui, "triangle-alert", theme::icon::SM, t.danger);
                            ui.add(egui::Label::new(RichText::new(b).size(theme::TINY).color(t.text_dim)).wrap());
                        });
                    }
                }
            },
        );
    }
}

fn render_lineage_section(ui: &mut Ui, wf_id: &str, builds: &[BuildArtifactRecord], t: &Tokens, actions: &mut Vec<WorkflowAction>) {
    ui.horizontal_wrapped(|ui| {
        widgets::caption(ui, "Build & Split APK lineage");
        widgets::pill(ui, &builds.len().to_string(), t.text_dim, t.raised);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if widgets::secondary(ui, Some("plus"), "Register lineage").clicked() {
                actions.push(WorkflowAction::OpenLineageModal(wf_id.to_string()));
            }
        });
    });
    if builds.is_empty() {
        ui.label(RichText::new(tr("No build or Split APK lineage registered yet.")).size(theme::CAPTION).color(t.text_faint));
        return;
    }
    for build in builds {
        ui.add_space(theme::space::XS);
        widgets::panel(t).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                icons::show(ui, "package", theme::icon::SM, t.accent_ink);
                ui.label(RichText::new(&build.build_id).font(theme::mono(theme::CAPTION)).color(t.text));
                if let Some(abi) = &build.abi {
                    widgets::pill(ui, abi, t.text_dim, t.raised);
                }
                let (sig_icon, sig_lbl, sig_col) = match build.signature.status {
                    BuildSignatureStatus::Signed => ("shield-check", "Signed", t.success),
                    BuildSignatureStatus::Unsigned => ("triangle-alert", "Unsigned", t.warning),
                    BuildSignatureStatus::Unknown => ("circle-help", "Signature unknown", t.text_faint),
                };
                status_chip(ui, sig_icon, sig_lbl, sig_col, t);
                let (ver_icon, ver_lbl, ver_col) = match build.verification_result.status {
                    VerificationStatus::Verified => ("check", "Verified", t.success),
                    VerificationStatus::Failed => ("triangle-alert", "Failed", t.danger),
                    VerificationStatus::Unverified => ("circle-help", "Unverified", t.text_dim),
                };
                status_chip(ui, ver_icon, ver_lbl, ver_col, t);
                let (rt_icon, rt_lbl, rt_col) = match build.verification_result.runtime_status {
                    RuntimeVerificationStatus::Verified => ("activity", "Runtime verified", t.success),
                    RuntimeVerificationStatus::Failed => ("triangle-alert", "Runtime failed", t.danger),
                    RuntimeVerificationStatus::Pending => ("circle-help", "Runtime pending", t.text_faint),
                };
                status_chip(ui, rt_icon, rt_lbl, rt_col, t);
            });
            ui.add(egui::Label::new(RichText::new(&build.target_path).font(theme::mono(theme::TINY)).color(t.text_dim)).truncate());
            ui.label(
                RichText::new(format!(
                    "out: {} · orig: {}",
                    build.output_sha256.get(..12).unwrap_or(&build.output_sha256),
                    build.original_sha256.get(..12).unwrap_or(&build.original_sha256),
                ))
                .font(theme::mono(theme::TINY))
                .color(t.text_faint),
            );
            if !build.cumulative_patches.is_empty() {
                let active = build.cumulative_patches.iter().filter(|p| p.status == PatchStatus::Active).count();
                let retired = build.cumulative_patches.len().saturating_sub(active);
                ui.label(
                    RichText::new(trf("Patches: {active} active, {retired} retired", &[("active", &active.to_string()), ("retired", &retired.to_string())]))
                        .size(theme::TINY)
                        .color(t.text_dim),
                );
            }
            if let Some(ps) = &build.package_set {
                ui.add_space(theme::space::XXS);
                egui::Frame::new()
                    .fill(t.canvas)
                    .stroke(egui::Stroke::new(1.0, t.card_border))
                    .corner_radius(t.r_sm())
                    .inner_margin(theme::pad::FIELD_COMPACT)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            status_chip(ui, "layers", "Split APK set", t.accent_ink, t);
                            ui.label(RichText::new(format!("{} (v{})", ps.package, ps.version_code)).font(theme::mono(theme::TINY)).color(t.text));
                            widgets::pill(ui, &trf("{n} splits", &[("n", &ps.members.len().to_string())]), t.text_dim, t.raised);
                        });
                        ui.label(
                            RichText::new(format!("set_sha256: {}", ps.set_sha256.get(..16).unwrap_or(&ps.set_sha256)))
                                .font(theme::mono(theme::TINY))
                                .color(t.text_faint),
                        );
                        for m in &ps.members {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new(format!("• {} ({})", m.name, m.filename)).font(theme::mono(theme::TINY)).color(t.text_dim));
                                ui.label(
                                    RichText::new(format!("{} · {}", crate::human_bytes(m.size as usize), m.sha256.get(..10).unwrap_or(&m.sha256)))
                                        .font(theme::mono(theme::TINY))
                                        .color(t.text_faint),
                                );
                            });
                        }
                    });
            }
        });
    }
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

/// Modal: create a new G0–G4 workflow (`core_workflow_create`).
pub fn create_workflow_modal(app: &mut CraftApp, ui: &mut Ui, close: &mut bool) {
    let t = Tokens::get(ui.ctx());
    ui.label(theme::heading(tr("New workflow"), theme::SECTION));
    ui.add_space(theme::space::XS);
    ui.label(RichText::new(tr("Title")).size(theme::CAPTION).color(t.text));
    widgets::named(
        ui.add(
            egui::TextEdit::singleline(&mut app.workflow.create_draft.title)
                .desired_width(ui.available_width())
                .hint_text(tr("e.g. Analyze APK signature verification"))
                .frame(widgets::text_field_frame_compact(&t)),
        ),
        "Workflow title",
    );
    ui.add_space(theme::space::SM);
    ui.label(RichText::new(tr("Goal")).size(theme::CAPTION).color(t.text));
    widgets::named(
        ui.add(
            egui::TextEdit::singleline(&mut app.workflow.create_draft.goal)
                .desired_width(ui.available_width())
                .hint_text(tr("What should this workflow prove or recover?"))
                .frame(widgets::text_field_frame_compact(&t)),
        ),
        "Workflow goal",
    );
    ui.add_space(theme::space::SM);
    ui.label(RichText::new(tr("Target kind")).size(theme::CAPTION).color(t.text));
    egui::ComboBox::from_id_salt("workflow-create-kind").selected_text(&app.workflow.create_draft.target_kind).show_ui(ui, |ui| {
        for kind in WORKFLOW_TARGET_KINDS {
            if ui.selectable_label(app.workflow.create_draft.target_kind == *kind, *kind).clicked() {
                app.workflow.create_draft.target_kind = (*kind).to_string();
            }
        }
    });
    ui.add_space(theme::space::SM);
    ui.label(RichText::new(tr("Initial acceptance criteria (one per line)")).size(theme::CAPTION).color(t.text));
    widgets::named(
        ui.add(
            egui::TextEdit::multiline(&mut app.workflow.create_draft.initial_criteria)
                .desired_rows(3)
                .desired_width(ui.available_width())
                .hint_text(tr("e.g. Confirm JNI registration target\nVerify decrypted payload matches capture"))
                .frame(widgets::text_field_frame_compact(&t)),
        ),
        "Initial acceptance criteria",
    );
    if let Some(err) = &app.workflow.error {
        ui.add_space(theme::space::XS);
        ui.colored_label(t.danger, err);
    }
    ui.add_space(theme::space::MD);
    let can_submit = !app.workflow.create_draft.title.trim().is_empty();
    ui.horizontal(|ui| {
        if widgets::primary_icon(ui, Some("plus"), "Create workflow", can_submit).clicked() && can_submit {
            let draft = app.workflow.create_draft.clone();
            app.create_workflow(draft);
            *close = true;
        }
        if widgets::secondary(ui, None, "Cancel").clicked() {
            *close = true;
        }
    });
}

/// Modal: register build or Split APK lineage (`core_workflow_lineage_register`).
pub fn register_lineage_modal(app: &mut CraftApp, ui: &mut Ui, workflow_id: &str, close: &mut bool) {
    let t = Tokens::get(ui.ctx());
    ui.label(theme::heading(tr("Register lineage"), theme::SECTION));
    ui.label(RichText::new(workflow_id).font(theme::mono(theme::TINY)).color(t.text_faint));
    ui.add_space(theme::space::SM);

    ui.label(RichText::new(tr("Target artifact path")).size(theme::CAPTION).color(t.text));
    widgets::named(
        ui.add(
            egui::TextEdit::singleline(&mut app.workflow.lineage_draft.target_path)
                .desired_width(ui.available_width())
                .hint_text(tr("Path to modified APK, Split APK base, or binary"))
                .frame(widgets::text_field_frame_compact(&t)),
        ),
        "Target artifact path",
    );
    ui.add_space(theme::space::XS);
    ui.label(RichText::new(tr("Original SHA-256")).size(theme::CAPTION).color(t.text));
    widgets::named(
        ui.add(
            egui::TextEdit::singleline(&mut app.workflow.lineage_draft.original_sha256)
                .desired_width(ui.available_width())
                .hint_text("64-hex SHA-256")
                .frame(widgets::text_field_frame_compact(&t)),
        ),
        "Original SHA-256",
    );
    ui.add_space(theme::space::XS);
    ui.label(RichText::new(tr("Parent SHA-256 (optional, defaults to original)")).size(theme::CAPTION).color(t.text));
    widgets::named(
        ui.add(
            egui::TextEdit::singleline(&mut app.workflow.lineage_draft.parent_sha256)
                .desired_width(ui.available_width())
                .hint_text("64-hex SHA-256")
                .frame(widgets::text_field_frame_compact(&t)),
        ),
        "Parent SHA-256",
    );
    ui.add_space(theme::space::XS);
    ui.label(RichText::new(tr("Split APK package-set.json path (optional)")).size(theme::CAPTION).color(t.text));
    widgets::named(
        ui.add(
            egui::TextEdit::singleline(&mut app.workflow.lineage_draft.package_set_path)
                .desired_width(ui.available_width())
                .hint_text("package-set.json")
                .frame(widgets::text_field_frame_compact(&t)),
        ),
        "Split APK package-set.json path",
    );
    ui.add_space(theme::space::XS);
    ui.horizontal(|ui| {
        ui.label(RichText::new(tr("ABI")).size(theme::CAPTION).color(t.text));
        ui.add(
            egui::TextEdit::singleline(&mut app.workflow.lineage_draft.abi)
                .desired_width(140.0)
                .hint_text("arm64-v8a")
                .frame(widgets::text_field_frame_compact(&t)),
        );
        ui.label(RichText::new(tr("Scope")).size(theme::CAPTION).color(t.text));
        ui.radio_value(&mut app.workflow.lineage_draft.scope, DependencyScope::Experiment, tr("Experiment scope"));
        ui.radio_value(&mut app.workflow.lineage_draft.scope, DependencyScope::Delivery, tr("Delivery scope"));
    });
    if let Some(err) = &app.workflow.error {
        ui.add_space(theme::space::XS);
        ui.colored_label(t.danger, err);
    }
    ui.add_space(theme::space::MD);
    let can_submit = !app.workflow.lineage_draft.target_path.trim().is_empty() && !app.workflow.lineage_draft.original_sha256.trim().is_empty();
    ui.horizontal(|ui| {
        if widgets::primary_icon(ui, Some("package"), "Register lineage", can_submit).clicked() && can_submit {
            let draft = app.workflow.lineage_draft.clone();
            app.register_workflow_lineage(workflow_id.to_string(), draft);
            *close = true;
        }
        if widgets::secondary(ui, None, "Cancel").clicked() {
            *close = true;
        }
    });
}
