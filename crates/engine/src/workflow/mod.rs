//! Unified G0–G4 workflow state machine, acceptance gates, dependency isolation,
//! refutation cascades, recovery planning, and Split APK build lineage.
//!
//! Persists inside `<project.cany>/investigation/workflows/<workflow_id>.json` (or in session
//! memory when no project is open), unified with `investigation_tools.rs` as the single source of
//! truth for `.cany` projects.

pub mod acceptance;
pub mod contracts;
pub mod package_set;
pub mod recovery;

pub use acceptance::{
    AcceptanceEvaluation, CascadeRefutationReport, all_acceptance_closed, approve_dependency, assert_criterion_subject_immutable, cascade_evidence_refutation,
    collect_invalidated_evidence, evaluate_acceptance_satisfaction, normalize_acceptance_criteria, normalize_dependencies, recompute_workflow_status,
    validate_constraints, validate_deployment_constraints, waive_acceptance,
};
pub use contracts::{
    AcceptanceCriterion, AcceptanceCriterionInput, AcceptanceCriterionStatus, AssuranceLevelSpec, AttributionConfidence, BuildArtifactRecord,
    BuildSignatureInfo, BuildSignatureStatus, BuildVerificationResult, CapabilityDepth, CumulativePatchRecord, DEFAULT_MAX_ATTEMPTS, DependencyScope,
    FailureAttribution, FailureCategory, Gate, HARD_MAX_ATTEMPTS, PackageSetManifest, PackageSetMemberInfo, PatchStatus, ProgressionAuditEntry,
    ProgressionStatus, RecoveryActionKind, RecoveryAuditEntry, RecoveryPlan, RuntimeVerificationStatus, StepDecision, StepRecoveryMetadata, StepResumeMetadata,
    StepRetryEntry, SuggestedRecoveryAction, TargetDeviceConstraints, VerificationStatus, WorkflowDependencyRecord, WorkflowRecord, WorkflowStatus,
    WorkflowStepInput, WorkflowStepRecord, WorkflowStepStatus,
};
pub use package_set::{
    MAX_PACKAGE_SET_MANIFEST_BYTES, PatchRetirement, RegisterBuildLineageInput, ValidatedPackageSetManifest, accumulate_patches, compute_package_set_sha256,
    parse_and_validate_package_set_manifest, register_build_lineage,
};
pub use recovery::{apply_step_recovery, attribute_failure, generate_recovery_plan};

use crate::journal;
use crate::project::write_atomic;
use crate::session::Session;
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::sync::Mutex;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, PoisonError};

#[derive(Default)]
struct WorkflowCache {
    workflows: BTreeMap<String, WorkflowRecord>,
}

type Slot = Mutex<WorkflowCache>;

fn workflows_dir(session: &Session) -> Option<PathBuf> {
    session.project.as_ref().map(|p| p.root.join("investigation").join("workflows"))
}

fn safe_id(id: &str) -> Result<String, ToolError> {
    let trimmed = id.trim();
    if trimmed.is_empty() || trimmed.len() > 96 || !trimmed.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) {
        return Err(ToolError::invalid(format!("Invalid workflow id '{id}'")));
    }
    Ok(trimmed.to_string())
}

fn cache_put(session: &mut Session, wf: WorkflowRecord) {
    match session.ext.get::<Slot>() {
        Some(slot) => {
            slot.lock().unwrap_or_else(PoisonError::into_inner).workflows.insert(wf.id.clone(), wf);
        }
        None => {
            let mut cache = WorkflowCache::default();
            cache.workflows.insert(wf.id.clone(), wf);
            session.ext.insert(Arc::new(Mutex::new(cache)));
        }
    }
}

/// Clear the in-memory workflow cache (called when detaching or switching projects).
pub(crate) fn clear_cache(session: &mut Session) {
    if let Some(slot) = session.ext.get::<Slot>() {
        slot.lock().unwrap_or_else(PoisonError::into_inner).workflows.clear();
    }
}

/// Load a workflow by ID from `<project.cany>/investigation/workflows/` or session memory.
pub fn load_workflow(session: &Session, workflow_id: &str) -> Result<WorkflowRecord, ToolError> {
    let id = safe_id(workflow_id)?;
    if let Some(dir) = workflows_dir(session) {
        let path = dir.join(format!("{id}.json"));
        match std::fs::read(&path) {
            Ok(bytes) => {
                return serde_json::from_slice(&bytes).map_err(|e| ToolError::new(ErrorCode::GarbledOutput, format!("Workflow '{id}' is corrupt: {e}")));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(ToolError::new(ErrorCode::NotFound, format!("Unknown workflow '{id}'")));
            }
            Err(e) => return Err(ToolError::io(path.display(), e)),
        }
    }
    session
        .ext
        .get::<Slot>()
        .and_then(|slot| slot.lock().unwrap_or_else(PoisonError::into_inner).workflows.get(&id).cloned())
        .ok_or_else(|| ToolError::new(ErrorCode::NotFound, format!("Unknown workflow '{id}'")))
}

/// List all workflows in the open `.cany` project (or in session memory when no project is open).
pub fn list_workflows(session: &Session) -> Result<Vec<WorkflowRecord>, ToolError> {
    if let Some(dir) = workflows_dir(session) {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(ToolError::io(dir.display(), e)),
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(bytes) = std::fs::read(&path)
                && let Ok(wf) = serde_json::from_slice::<WorkflowRecord>(&bytes)
            {
                out.push(wf);
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        return Ok(out);
    }
    Ok(session.ext.get::<Slot>().map(|slot| slot.lock().unwrap_or_else(PoisonError::into_inner).workflows.values().cloned().collect()).unwrap_or_default())
}

/// Atomically persist a workflow record into `.cany/investigation/workflows/` (and update session cache).
pub fn save_workflow(session: &mut Session, mut wf: WorkflowRecord) -> Result<WorkflowRecord, ToolError> {
    let id = safe_id(&wf.id)?;
    wf.revision = wf.revision.saturating_add(1);
    let (_, date, time) = journal::now_utc();
    wf.updated_at = format!("{date}T{time}Z");

    if let Some(dir) = workflows_dir(session) {
        std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
        let text = serde_json::to_vec_pretty(&wf).map_err(|e| ToolError::internal(e.to_string()))?;
        write_atomic(&dir.join(format!("{id}.json")), &text)?;
    }
    cache_put(session, wf.clone());
    Ok(wf)
}

/// Input parameters for creating a new workflow.
#[derive(Debug, Clone)]
pub struct CreateWorkflowInput {
    pub id: Option<String>,
    pub title: String,
    pub target_path: Option<String>,
    pub target_sha256: Option<String>,
    pub target_format: Option<String>,
    pub steps: Vec<WorkflowStepInput>,
    pub acceptance_criteria: Vec<AcceptanceCriterionInput>,
    pub target_device_constraints: Option<TargetDeviceConstraints>,
    pub dependencies: Vec<WorkflowDependencyRecord>,
}

/// Create and persist a new G0–G4 workflow with strict initial-creation invariants.
pub fn create_workflow(session: &mut Session, input: CreateWorkflowInput) -> Result<WorkflowRecord, ToolError> {
    if input.title.trim().is_empty() {
        return Err(ToolError::invalid("Workflow requires a non-empty title"));
    }
    if let Some(constraints) = &input.target_device_constraints {
        validate_constraints(constraints)?;
    }

    let (_, date, time) = journal::now_utc();
    let now_iso = format!("{date}T{time}Z");

    let mut seen_steps = BTreeSet::new();
    let mut steps = Vec::with_capacity(input.steps.len());
    for s in input.steps {
        let sid = s.id.trim().to_string();
        if sid.is_empty() || sid.len() > 64 {
            return Err(ToolError::invalid("Step id must be 1..=64 characters"));
        }
        if !seen_steps.insert(sid.clone()) {
            return Err(ToolError::invalid(format!("Duplicate workflow step id '{sid}'")));
        }
        if s.title.trim().is_empty() || s.tool.trim().is_empty() {
            return Err(ToolError::invalid(format!("Step '{sid}' requires non-empty title and tool")));
        }
        steps.push(WorkflowStepRecord {
            id: sid,
            title: s.title.trim().to_string(),
            tool: s.tool.trim().to_string(),
            gate: s.gate,
            params_summary: s.params_summary,
            status: WorkflowStepStatus::Pending,
            attempts: 0,
            max_attempts: s.max_attempts.clamp(1, HARD_MAX_ATTEMPTS),
            outputs: None,
            artifact_refs: Vec::new(),
            evidence_ids: Vec::new(),
            knowledge_refs: Vec::new(),
            runtime_session_ids: Vec::new(),
            error: None,
            next_params: None,
            recovery_metadata: None,
            decision: None,
            decision_reason: None,
            progression_status: Some(ProgressionStatus::Proposed),
            is_delivery_step: s.is_delivery_step,
            delivery_scope: s.delivery_scope,
            created_at: now_iso.clone(),
            updated_at: now_iso.clone(),
        });
    }

    // Strict initial creation checks: reject initial satisfied/waived/proxy_verified criteria and pre-approved delivery deps.
    let acceptance = normalize_acceptance_criteria(&steps, input.acceptance_criteria, true)?;
    let dependencies = normalize_dependencies(input.dependencies, true)?;

    let existing_count = list_workflows(session)?.len();
    let id = match input.id {
        Some(explicit) => safe_id(&explicit)?,
        None => format!("wf_{}", existing_count + 1),
    };
    if load_workflow(session, &id).is_ok() {
        return Err(ToolError::invalid(format!("Workflow '{id}' already exists")));
    }

    let initial_gate = steps.first().map(|s| s.gate).unwrap_or(Gate::G0);
    let wf = WorkflowRecord {
        id,
        title: input.title.trim().to_string(),
        target_path: input.target_path,
        target_sha256: input.target_sha256,
        target_format: input.target_format,
        status: WorkflowStatus::Active,
        current_gate: initial_gate,
        steps,
        acceptance,
        active_proof: BTreeMap::new(),
        target_device_constraints: input.target_device_constraints,
        dependencies,
        build_lineage: Vec::new(),
        progression_audit: Vec::new(),
        revision: 0,
        created_at: now_iso.clone(),
        updated_at: now_iso,
    };

    save_workflow(session, wf)
}

/// Input for recording a workflow step's execution outcome.
#[derive(Debug, Clone)]
pub struct RecordStepOutcomeInput {
    pub workflow_id: String,
    pub step_id: String,
    pub status: WorkflowStepStatus,
    pub outputs: Option<Value>,
    pub evidence_ids: Vec<String>,
    pub artifact_refs: Vec<String>,
    pub knowledge_refs: Vec<String>,
    pub runtime_session_ids: Vec<String>,
    pub error: Option<String>,
    pub delivery_mode: Option<String>,
    pub extra_dependencies: Vec<WorkflowDependencyRecord>,
}

/// Record the outcome of a workflow step.
///
/// Before completing a step:
/// 1. Runs `cascade_evidence_refutation` against the current session ledger.
/// 2. If the step is a delivery step (`is_delivery()`), enforces deployment constraints
///    (experiment vs delivery isolation, disallowed dependencies, `requires_standalone`).
/// 3. Evaluates every acceptance criterion bound to `step_id`:
///    - Proxy observations are recorded as `ProxyVerified` and **block** step completion.
///    - Unsatisfied criteria **block** step completion.
///    - Satisfied criteria record their active proof in `workflow.active_proof[step_id]`.
pub fn record_step_outcome(session: &mut Session, input: RecordStepOutcomeInput) -> Result<(WorkflowRecord, CascadeRefutationReport), ToolError> {
    let mut wf = load_workflow(session, &input.workflow_id)?;

    // Always cascade refutation first so stale/refuted proofs cannot survive silently.
    let cascade = cascade_evidence_refutation(session, &mut wf, &[]);

    let step_idx = wf
        .steps
        .iter()
        .position(|s| s.id == input.step_id)
        .ok_or_else(|| ToolError::new(ErrorCode::NotFound, format!("Unknown step '{}' in workflow '{}'", input.step_id, wf.id)))?;

    let (_, date, time) = journal::now_utc();
    let now_iso = format!("{date}T{time}Z");
    let is_delivery = wf.steps[step_idx].is_delivery();

    // Verify all cited evidence IDs exist in the session ledger.
    for ev_id in &input.evidence_ids {
        session.resolve_evidence(ev_id)?;
    }

    if input.status == WorkflowStepStatus::Completed {
        // Enforce deployment constraints on delivery steps.
        validate_deployment_constraints(&wf, is_delivery, input.delivery_mode.as_deref(), &input.extra_dependencies)?;

        let invalidated = collect_invalidated_evidence(session, &[]);

        // Evaluate every acceptance criterion attached to this step.
        let mut blocking_reasons = Vec::new();
        let mut active_proof_ids = Vec::new();
        let mut proxy_persisted = false;

        if let Some(criteria) = wf.acceptance.get_mut(&input.step_id) {
            for crit in criteria.iter_mut() {
                if crit.status == AcceptanceCriterionStatus::Waived {
                    continue;
                }
                match evaluate_acceptance_satisfaction(session, crit, &input.evidence_ids, &invalidated) {
                    AcceptanceEvaluation::Satisfied { evidence_ids } => {
                        crit.status = AcceptanceCriterionStatus::Satisfied;
                        crit.satisfied_by_evidence_ids = evidence_ids.clone();
                        crit.is_proxy = false;
                        crit.proxy_for_criterion_id = None;
                        crit.proxy_evidence_ids.clear();
                        crit.updated_at = Some(now_iso.clone());
                        for id in evidence_ids {
                            if !active_proof_ids.contains(&id) {
                                active_proof_ids.push(id);
                            }
                        }
                    }
                    AcceptanceEvaluation::ProxyVerified { proxy_evidence_ids, reason } => {
                        crit.status = AcceptanceCriterionStatus::ProxyVerified;
                        crit.is_proxy = true;
                        crit.proxy_for_criterion_id = Some(crit.id.clone());
                        crit.proxy_evidence_ids = proxy_evidence_ids;
                        crit.updated_at = Some(now_iso.clone());
                        proxy_persisted = true;
                        blocking_reasons.push(reason);
                    }
                    AcceptanceEvaluation::Unsatisfied { reason } => {
                        blocking_reasons.push(reason);
                    }
                }
            }
        }

        if !blocking_reasons.is_empty() {
            // Persist proxy_verified markers before returning error so proxy isolation is observable.
            if proxy_persisted {
                wf.steps[step_idx].progression_status = Some(ProgressionStatus::HeldPendingDecision);
                wf.steps[step_idx].decision = Some(StepDecision::Held);
                wf.steps[step_idx].decision_reason = Some(blocking_reasons.join(" | "));
                let _ = save_workflow(session, wf);
            }
            return Err(ToolError::invalid(format!(
                "Step '{}' cannot complete; unsatisfied acceptance criteria: {}",
                input.step_id,
                blocking_reasons.join(" | ")
            )));
        }

        if active_proof_ids.is_empty() {
            active_proof_ids = input.evidence_ids.clone();
        }
        if !active_proof_ids.is_empty() {
            wf.active_proof.insert(input.step_id.clone(), active_proof_ids);
        }
    }

    let step = &mut wf.steps[step_idx];
    if matches!(input.status, WorkflowStepStatus::Running | WorkflowStepStatus::Completed | WorkflowStepStatus::Failed) {
        step.attempts = step.attempts.saturating_add(1);
    }
    step.status = input.status;
    if let Some(outputs) = input.outputs {
        step.outputs = Some(outputs);
    }
    for id in input.evidence_ids {
        if !step.evidence_ids.contains(&id) {
            step.evidence_ids.push(id);
        }
    }
    for r in input.artifact_refs {
        if !step.artifact_refs.contains(&r) {
            step.artifact_refs.push(r);
        }
    }
    for k in input.knowledge_refs {
        if !step.knowledge_refs.contains(&k) {
            step.knowledge_refs.push(k);
        }
    }
    for rs in input.runtime_session_ids {
        if !step.runtime_session_ids.contains(&rs) {
            step.runtime_session_ids.push(rs);
        }
    }
    step.error = input.error.clone();
    step.updated_at = now_iso.clone();

    match input.status {
        WorkflowStepStatus::Completed => {
            step.progression_status = Some(ProgressionStatus::Completed);
            step.decision = Some(StepDecision::Completed);
            step.decision_reason = None;
        }
        WorkflowStepStatus::Failed => {
            step.progression_status = Some(ProgressionStatus::HeldPendingDecision);
            step.decision = Some(StepDecision::Held);
            if let Some(err_msg) = &input.error {
                let attribution = attribute_failure(&step.tool, err_msg);
                let meta = step.recovery_metadata.get_or_insert_with(StepRecoveryMetadata::default);
                meta.failure_reason = Some(err_msg.clone());
                meta.attribution = Some(attribution);
            }
        }
        WorkflowStepStatus::Running | WorkflowStepStatus::Pending | WorkflowStepStatus::Skipped => {
            step.progression_status = Some(ProgressionStatus::Recorded);
        }
    }

    recompute_workflow_status(&mut wf);
    let saved = save_workflow(session, wf)?;
    Ok((saved, cascade))
}

/// Run `cascade_evidence_refutation` across every workflow stored in the session/project.
pub fn cascade_all_workflows(session: &mut Session, extra_refuted_ids: &[String]) -> Result<Vec<CascadeRefutationReport>, ToolError> {
    let workflows = list_workflows(session)?;
    let mut reports = Vec::new();
    for mut wf in workflows {
        let report = cascade_evidence_refutation(session, &mut wf, extra_refuted_ids);
        if !report.reopened_steps.is_empty() || !report.reopened_criteria.is_empty() || !report.failed_build_ids.is_empty() {
            save_workflow(session, wf)?;
        }
        reports.push(report);
    }
    Ok(reports)
}
