//! Acceptance criteria gates, proxy observation isolation, experiment-vs-delivery dependency
//! enforcement, and evidence refutation cascade (`cascade_evidence_refutation`).

use crate::journal;
use crate::session::Session;
use crate::workflow::contracts::{
    AcceptanceCriterion, AcceptanceCriterionInput, AcceptanceCriterionStatus, DependencyScope, ProgressionAuditEntry, ProgressionStatus,
    RuntimeVerificationStatus, StepDecision, TargetDeviceConstraints, VerificationStatus, WorkflowDependencyRecord, WorkflowRecord, WorkflowStatus,
    WorkflowStepRecord, WorkflowStepStatus,
};
use craft_anything_evidence::{AssuranceLevel, ErrorCode, Evidence, ToolError, resolve_invalidated_ids};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_ID_LEN: usize = 64;
const MAX_SUBJECT_LEN: usize = 256;

/// Outcome of evaluating an [`AcceptanceCriterion`] against cited evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcceptanceEvaluation {
    /// Evidence is valid, meets `min_assurance`, and matches the criterion's immutable `subject`.
    Satisfied { evidence_ids: Vec<String> },
    /// Evidence is valid and meets `min_assurance`, but observed a DIFFERENT subject (proxy).
    /// Proxy observations NEVER close the original criterion.
    ProxyVerified { proxy_evidence_ids: Vec<String>, reason: String },
    /// Evidence failed verification (missing, invalidated/refuted, or below `min_assurance`).
    Unsatisfied { reason: String },
}

/// Summary of state changes performed by [`cascade_evidence_refutation`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CascadeRefutationReport {
    pub workflow_id: String,
    pub invalidated_evidence_ids: Vec<String>,
    pub reopened_steps: Vec<String>,
    pub reopened_criteria: Vec<String>,
    pub failed_build_ids: Vec<String>,
    pub workflow_reactivated: bool,
}

/// Validate and normalize initial acceptance criteria for a workflow.
///
/// Enforces:
/// - Non-empty `id`, `step_id`, and immutable `subject`
/// - No duplicate criterion IDs; every `step_id` exists in `steps`
/// - When `is_initial_creation` is true, any initial status other than `Pending` (`Satisfied`,
///   `Waived`, `ProxyVerified`) is strictly rejected.
pub fn normalize_acceptance_criteria(
    steps: &[WorkflowStepRecord],
    inputs: Vec<AcceptanceCriterionInput>,
    is_initial_creation: bool,
) -> Result<BTreeMap<String, Vec<AcceptanceCriterion>>, ToolError> {
    let (_, date, time) = journal::now_utc();
    let now_iso = format!("{date}T{time}Z");
    let step_ids: BTreeSet<&str> = steps.iter().map(|s| s.id.as_str()).collect();
    let mut seen_ids = BTreeSet::new();
    let mut by_step: BTreeMap<String, Vec<AcceptanceCriterion>> = BTreeMap::new();

    for item in inputs {
        let id = item.id.trim().to_string();
        let step_id = item.step_id.trim().to_string();
        let title = item.title.trim().to_string();
        let subject = item.subject.trim().to_string();

        if id.is_empty() || id.len() > MAX_ID_LEN {
            return Err(ToolError::invalid("Acceptance criterion id must be 1..=64 characters"));
        }
        if !seen_ids.insert(id.clone()) {
            return Err(ToolError::invalid(format!("Duplicate acceptance criterion id '{id}'")));
        }
        if step_id.is_empty() || !step_ids.contains(step_id.as_str()) {
            return Err(ToolError::invalid(format!("Acceptance criterion '{id}' references unknown step_id '{step_id}'")));
        }
        if title.is_empty() {
            return Err(ToolError::invalid(format!("Acceptance criterion '{id}' requires a non-empty title")));
        }
        if subject.is_empty() || subject.len() > MAX_SUBJECT_LEN {
            return Err(ToolError::invalid(format!("Acceptance criterion '{id}' requires an immutable subject (1..={MAX_SUBJECT_LEN} characters)")));
        }
        if is_initial_creation
            && let Some(status) = item.status
            && status != AcceptanceCriterionStatus::Pending
        {
            return Err(ToolError::invalid(format!(
                "Initial acceptance criterion '{id}' status must be 'pending' (got '{status:?}'). Initial satisfaction or waiver cannot be claimed at workflow creation."
            )));
        }

        let criterion = AcceptanceCriterion {
            id,
            step_id: step_id.clone(),
            title,
            subject,
            required_evidence_types: item.required_evidence_types,
            min_assurance: item.min_assurance,
            status: AcceptanceCriterionStatus::Pending,
            satisfied_by_evidence_ids: Vec::new(),
            is_proxy: false,
            proxy_for_criterion_id: None,
            proxy_evidence_ids: Vec::new(),
            waiver_reason: None,
            waiver_timestamp: None,
            waived_by_decision: None,
            created_at: Some(now_iso.clone()),
            updated_at: Some(now_iso.clone()),
        };
        by_step.entry(step_id).or_default().push(criterion);
    }

    Ok(by_step)
}

/// Update mutable fields of an existing acceptance criterion while enforcing immutable `subject`.
pub fn assert_criterion_subject_immutable(existing: &AcceptanceCriterion, attempted_subject: &str) -> Result<(), ToolError> {
    if existing.subject.trim() != attempted_subject.trim() {
        return Err(ToolError::invalid(format!(
            "Acceptance criterion '{}' subject '{}' is immutable and cannot be changed to '{}'",
            existing.id, existing.subject, attempted_subject
        )));
    }
    Ok(())
}

/// Validate and normalize workflow dependencies.
/// Rejects duplicate IDs and strictly forbids `approved_for_delivery = true` on initial creation.
pub fn normalize_dependencies(deps: Vec<WorkflowDependencyRecord>, is_initial_creation: bool) -> Result<Vec<WorkflowDependencyRecord>, ToolError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(deps.len());

    for mut dep in deps {
        dep.id = dep.id.trim().to_string();
        dep.name = dep.name.trim().to_string();
        dep.kind = dep.kind.trim().to_string();
        if dep.id.is_empty() || dep.id.len() > MAX_ID_LEN {
            return Err(ToolError::invalid("Dependency id must be 1..=64 characters"));
        }
        if !seen.insert(dep.id.clone()) {
            return Err(ToolError::invalid(format!("Duplicate dependency id '{}'", dep.id)));
        }
        if dep.name.is_empty() {
            return Err(ToolError::invalid(format!("Dependency '{}' requires a non-empty name", dep.id)));
        }
        if dep.kind.is_empty() {
            return Err(ToolError::invalid(format!("Dependency '{}' requires a non-empty kind", dep.id)));
        }
        if is_initial_creation && dep.approved_for_delivery {
            return Err(ToolError::invalid(format!(
                "Dependency '{}' cannot be created with approved_for_delivery=true. Delivery authorization requires explicit approval via 'core_workflow_dependency_approve'.",
                dep.id
            )));
        }
        out.push(dep);
    }

    Ok(out)
}

/// Collect all invalidated evidence IDs from the session ledger (direct `invalidates_conclusions`
/// plus transitive `links`) combined with any explicitly supplied IDs.
pub fn collect_invalidated_evidence(session: &Session, extra_refuted: &[String]) -> BTreeMap<String, String> {
    let records: Vec<Evidence> = session.ledger().cloned().collect();
    let mut invalidated = resolve_invalidated_ids(records.iter());

    for id in extra_refuted {
        let trimmed = id.trim();
        if !trimmed.is_empty() && !invalidated.contains_key(trimmed) {
            invalidated.insert(trimmed.to_string(), "explicit_refutation".to_string());
        }
    }

    // Re-propagate transitively if extra_refuted seeded any additional root.
    if !extra_refuted.is_empty() {
        let mut changed = true;
        while changed {
            changed = false;
            for rec in &records {
                if invalidated.contains_key(&rec.id) {
                    continue;
                }
                if let Some(bad_parent) = rec.links.iter().find(|l| invalidated.contains_key(l.as_str())) {
                    let cause = invalidated.get(bad_parent.as_str()).cloned().unwrap_or_else(|| bad_parent.clone());
                    invalidated.insert(rec.id.clone(), cause);
                    changed = true;
                }
            }
        }
    }

    invalidated
}

/// Evaluate whether `evidence_ids` satisfy `criterion`.
///
/// - Refuted/stale evidence is rejected.
/// - Evidence below `criterion.min_assurance` is rejected.
/// - Evidence that is otherwise valid but observed a DIFFERENT subject than `criterion.subject`
///   returns [`AcceptanceEvaluation::ProxyVerified`] and NEVER satisfies the original criterion.
pub fn evaluate_acceptance_satisfaction(
    session: &Session,
    criterion: &AcceptanceCriterion,
    evidence_ids: &[String],
    invalidated: &BTreeMap<String, String>,
) -> AcceptanceEvaluation {
    if evidence_ids.is_empty() {
        return AcceptanceEvaluation::Unsatisfied { reason: format!("Acceptance criterion '{}' requires at least one supporting evidence id", criterion.id) };
    }

    let min_assurance: Option<AssuranceLevel> = criterion.min_assurance.map(Into::into);
    let mut matching_ids = Vec::new();
    let mut proxy_ids = Vec::new();
    let mut proxy_subjects = Vec::new();
    let mut failure_reasons = Vec::new();

    for ev_id in evidence_ids {
        let ev = match session.resolve_evidence(ev_id) {
            Ok(ev) => ev,
            Err(_) => {
                failure_reasons.push(format!("unknown evidence '{ev_id}'"));
                continue;
            }
        };
        if let Some(cause) = invalidated.get(ev_id) {
            failure_reasons.push(format!("evidence '{ev_id}' was invalidated by '{cause}'"));
            continue;
        }
        if let Some(min) = min_assurance
            && !ev.meets_assurance(min)
        {
            failure_reasons.push(format!("evidence '{ev_id}' assurance {:?} is below required {:?}", ev.assurance_level, min));
            continue;
        }
        if !criterion.required_evidence_types.is_empty() && !criterion.required_evidence_types.iter().any(|t| t == &ev.operation || t == &ev.subject.kind) {
            failure_reasons.push(format!(
                "evidence '{ev_id}' (op='{}', kind='{}') does not match required_evidence_types {:?}",
                ev.operation, ev.subject.kind, criterion.required_evidence_types
            ));
            continue;
        }

        let observed_subject = ev.effective_subject().unwrap_or("");
        if observed_subject == criterion.subject.trim() {
            matching_ids.push(ev_id.clone());
        } else {
            proxy_ids.push(ev_id.clone());
            proxy_subjects.push(if observed_subject.is_empty() { "<none>".to_string() } else { observed_subject.to_string() });
        }
    }

    if !matching_ids.is_empty() {
        return AcceptanceEvaluation::Satisfied { evidence_ids: matching_ids };
    }
    if !proxy_ids.is_empty() {
        return AcceptanceEvaluation::ProxyVerified {
            proxy_evidence_ids: proxy_ids,
            reason: format!(
                "Observed proxy subject(s) [{}] do not match immutable criterion subject '{}'; recorded as proxy_verified and cannot close criterion '{}'.",
                proxy_subjects.join(", "),
                criterion.subject,
                criterion.id
            ),
        };
    }

    AcceptanceEvaluation::Unsatisfied {
        reason: if failure_reasons.is_empty() {
            format!("No valid evidence satisfied acceptance criterion '{}'", criterion.id)
        } else {
            failure_reasons.join("; ")
        },
    }
}

/// Explicitly waive an acceptance criterion. Requires `approved_by_user == true` and a non-empty `reason`.
pub fn waive_acceptance(
    workflow: &mut WorkflowRecord,
    criterion_id: &str,
    reason: &str,
    approved_by_user: bool,
    decision_label: &str,
) -> Result<AcceptanceCriterion, ToolError> {
    if reason.trim().is_empty() {
        return Err(ToolError::invalid("Waiving an acceptance criterion requires a non-empty reason"));
    }
    if !approved_by_user {
        return Err(ToolError::new(
            ErrorCode::ConsentRequired,
            format!("Waiving acceptance criterion '{criterion_id}' requires explicit user approval (approved_by_user=true)."),
        )
        .with_remediation("Confirm the waiver explicitly with the user and retry with approved_by_user=true."));
    }

    let (_, date, time) = journal::now_utc();
    let now_iso = format!("{date}T{time}Z");

    for criteria in workflow.acceptance.values_mut() {
        if let Some(crit) = criteria.iter_mut().find(|c| c.id == criterion_id) {
            crit.status = AcceptanceCriterionStatus::Waived;
            crit.waiver_reason = Some(reason.trim().to_string());
            crit.waiver_timestamp = Some(now_iso.clone());
            crit.waived_by_decision = Some(decision_label.to_string());
            crit.updated_at = Some(now_iso);
            return Ok(crit.clone());
        }
    }

    Err(ToolError::new(ErrorCode::NotFound, format!("Unknown acceptance criterion '{criterion_id}' in workflow '{}'", workflow.id)))
}

fn dep_matches_disallowed(dep: &WorkflowDependencyRecord, disallowed: &[String]) -> bool {
    let id_low = dep.id.to_ascii_lowercase();
    let name_low = dep.name.to_ascii_lowercase();
    let kind_low = dep.kind.to_ascii_lowercase();
    disallowed.iter().any(|d| {
        let pat = d.trim().to_ascii_lowercase();
        !pat.is_empty() && (id_low == pat || name_low == pat || name_low.contains(&pat) || kind_low == pat)
    })
}

/// Enforce deployment constraints on delivery steps and delivery build artifacts.
///
/// Checks in strict order:
/// 1. `VIOLATION_UNALLOWED_DELIVERY_MODE`
/// 2. `VIOLATION_EXPERIMENTAL_DEPENDENCY_IN_DELIVERY` (experiment dep without `approved_for_delivery`)
/// 3. `VIOLATION_DISALLOWED_DEPENDENCY` (cannot be overridden even by delivery approval)
/// 4. `VIOLATION_NON_STANDALONE_DEPENDENCY` (`requires_standalone` forbids external services or non-target hosts)
pub fn validate_deployment_constraints(
    workflow: &WorkflowRecord,
    is_delivery: bool,
    delivery_mode: Option<&str>,
    extra_deps: &[WorkflowDependencyRecord],
) -> Result<(), ToolError> {
    if !is_delivery {
        return Ok(());
    }

    let constraints = workflow.target_device_constraints.as_ref();

    // 1. Allowed delivery modes.
    if let Some(c) = constraints
        && !c.allowed_delivery_modes.is_empty()
    {
        let mode = delivery_mode.map(str::trim).filter(|m| !m.is_empty());
        let ok = mode.is_some_and(|m| c.allowed_delivery_modes.iter().any(|allowed| allowed.eq_ignore_ascii_case(m)));
        if !ok {
            return Err(ToolError::invalid(format!(
                "VIOLATION_UNALLOWED_DELIVERY_MODE: delivery mode {:?} is not in allowed_delivery_modes {:?}",
                mode, c.allowed_delivery_modes
            ))
            .with_details(serde_json::json!({"violation": "VIOLATION_UNALLOWED_DELIVERY_MODE"})));
        }
    }

    let all_deps: Vec<&WorkflowDependencyRecord> = workflow.dependencies.iter().chain(extra_deps.iter()).collect();
    let target_env = constraints.and_then(|c| c.target_environment.as_deref()).map(str::trim).filter(|s| !s.is_empty());

    for dep in all_deps {
        // 2. Experimental dependency cannot enter delivery without explicit `approved_for_delivery`.
        if dep.scope == DependencyScope::Experiment && !dep.approved_for_delivery {
            return Err(ToolError::new(
                ErrorCode::ConsentRequired,
                format!(
                    "VIOLATION_EXPERIMENTAL_DEPENDENCY_IN_DELIVERY: experiment dependency '{}' ({}) is not approved for delivery. Experiment approval never authorizes delivery.",
                    dep.id, dep.name
                ),
            )
            .with_remediation("Remove the experimental dependency from delivery or explicitly authorize it via core_workflow_dependency_approve.")
            .with_details(serde_json::json!({
                "violation": "VIOLATION_EXPERIMENTAL_DEPENDENCY_IN_DELIVERY",
                "dependency_id": dep.id,
            })));
        }

        // 3. Disallowed dependencies in target constraints cannot be overridden even by delivery approval.
        if let Some(c) = constraints
            && dep_matches_disallowed(dep, &c.disallowed_dependencies)
        {
            return Err(ToolError::invalid(format!(
                "VIOLATION_DISALLOWED_DEPENDENCY: dependency '{}' ({}) is explicitly disallowed by target_device_constraints",
                dep.id, dep.name
            ))
            .with_details(serde_json::json!({
                "violation": "VIOLATION_DISALLOWED_DEPENDENCY",
                "dependency_id": dep.id,
            })));
        }

        // 4. Standalone constraint forbids external services and off-device hosts.
        if constraints.is_some_and(|c| c.requires_standalone) {
            let is_external_kind = dep.kind.eq_ignore_ascii_case("external_service");
            let is_off_device_host = dep
                .target_host
                .as_deref()
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .is_some_and(|host| !host.eq_ignore_ascii_case("target_device") && !target_env.is_some_and(|env| host.eq_ignore_ascii_case(env)));
            if is_external_kind || is_off_device_host {
                return Err(ToolError::invalid(format!(
                    "VIOLATION_NON_STANDALONE_DEPENDENCY: target requires standalone delivery, rejecting dependency '{}' (kind='{}', target_host={:?})",
                    dep.id, dep.kind, dep.target_host
                ))
                .with_details(serde_json::json!({
                    "violation": "VIOLATION_NON_STANDALONE_DEPENDENCY",
                    "dependency_id": dep.id,
                })));
            }
        }
    }

    Ok(())
}

/// Explicitly approve a workflow dependency for delivery.
/// Requires `approved_by_user == true` and non-empty `reason`; cannot override `disallowed_dependencies`
/// or `requires_standalone` constraints.
pub fn approve_dependency(
    workflow: &mut WorkflowRecord,
    dependency_id: &str,
    reason: &str,
    approved_by_user: bool,
    decision_label: &str,
) -> Result<WorkflowDependencyRecord, ToolError> {
    if reason.trim().is_empty() {
        return Err(ToolError::invalid("Approving a dependency for delivery requires a non-empty reason"));
    }
    if !approved_by_user {
        return Err(ToolError::new(
            ErrorCode::ConsentRequired,
            format!("Approving dependency '{dependency_id}' for delivery requires explicit user approval (approved_by_user=true)."),
        )
        .with_remediation("Confirm delivery approval with the user and retry with approved_by_user=true."));
    }

    let constraints = workflow.target_device_constraints.clone();
    let dep = workflow
        .dependencies
        .iter_mut()
        .find(|d| d.id == dependency_id)
        .ok_or_else(|| ToolError::new(ErrorCode::NotFound, format!("Unknown dependency '{dependency_id}' in workflow '{}'", workflow.id)))?;

    if let Some(c) = &constraints
        && dep_matches_disallowed(dep, &c.disallowed_dependencies)
    {
        return Err(ToolError::invalid(format!(
            "VIOLATION_DISALLOWED_DEPENDENCY: dependency '{}' is disallowed by target_device_constraints and cannot be approved for delivery",
            dep.id
        )));
    }

    let (_, date, time) = journal::now_utc();
    let now_iso = format!("{date}T{time}Z");
    dep.approved_for_delivery = true;
    dep.approval_notes = Some(reason.trim().to_string());
    dep.approved_at = Some(now_iso);
    dep.decision_id = Some(decision_label.to_string());
    Ok(dep.clone())
}

/// Cascade evidence refutation across a workflow:
/// 1. Any completed step whose `active_proof` (or satisfied criteria proof, or `step.evidence_ids`)
///    references refuted/stale evidence is reopened to `Pending`, marked `InvalidatedByEvidence`
///    and `HeldPendingDecision`, its `active_proof` cleared, and an audit entry recorded.
/// 2. Any `Satisfied` acceptance criterion backed by refuted/stale evidence is reset to `Pending`
///    with `satisfied_by_evidence_ids` cleared.
/// 3. Any `BuildArtifactRecord` in `build_lineage` whose `runtime_status == Verified` relies on
///    refuted/stale evidence (or mismatched `output_sha256`) is marked `Failed`.
/// 4. If any step/criterion/build was invalidated and `workflow.status == Completed`, restores
///    `workflow.status = Active`.
pub fn cascade_evidence_refutation(session: &Session, workflow: &mut WorkflowRecord, extra_refuted_ids: &[String]) -> CascadeRefutationReport {
    let invalidated = collect_invalidated_evidence(session, extra_refuted_ids);
    let (_, date, time) = journal::now_utc();
    let now_iso = format!("{date}T{time}Z");

    let mut report =
        CascadeRefutationReport { workflow_id: workflow.id.clone(), invalidated_evidence_ids: invalidated.keys().cloned().collect(), ..Default::default() };

    if invalidated.is_empty() {
        return report;
    }

    // 1. Reopen dependent completed steps & clear active_proof.
    for step in &mut workflow.steps {
        if step.status != WorkflowStepStatus::Completed {
            continue;
        }
        let proof_ids: Vec<String> = if let Some(active) = workflow.active_proof.get(&step.id)
            && !active.is_empty()
        {
            active.clone()
        } else {
            let mut from_criteria: Vec<String> =
                workflow.acceptance.get(&step.id).into_iter().flatten().flat_map(|c| c.satisfied_by_evidence_ids.iter().cloned()).collect();
            if from_criteria.is_empty() {
                from_criteria = step.evidence_ids.clone();
            }
            from_criteria
        };

        let hit_ids: Vec<String> = proof_ids.iter().filter(|id| invalidated.contains_key(id.as_str())).cloned().collect();
        if !hit_ids.is_empty() {
            let reason = format!("Active supporting evidence was refuted or became stale: {}", hit_ids.join(", "));
            step.status = WorkflowStepStatus::Pending;
            step.progression_status = Some(ProgressionStatus::HeldPendingDecision);
            step.decision = Some(StepDecision::InvalidatedByEvidence);
            step.decision_reason = Some(reason.clone());
            step.updated_at = now_iso.clone();
            workflow.active_proof.remove(&step.id);

            workflow.progression_audit.push(ProgressionAuditEntry {
                step_id: step.id.clone(),
                step_title: step.title.clone(),
                tool: step.tool.clone(),
                gate: step.gate,
                action: "cascade_evidence_refutation".into(),
                status: ProgressionStatus::HeldPendingDecision,
                decision: StepDecision::InvalidatedByEvidence,
                reason,
                is_low_risk: false,
                timestamp: now_iso.clone(),
                knowledge_refs: step.knowledge_refs.clone(),
            });
            report.reopened_steps.push(step.id.clone());
        }
    }

    // 2. Reopen satisfied acceptance criteria whose evidence was invalidated.
    for criteria in workflow.acceptance.values_mut() {
        for crit in criteria.iter_mut() {
            if crit.status == AcceptanceCriterionStatus::Satisfied && crit.satisfied_by_evidence_ids.iter().any(|id| invalidated.contains_key(id.as_str())) {
                crit.status = AcceptanceCriterionStatus::Pending;
                crit.satisfied_by_evidence_ids.clear();
                crit.updated_at = Some(now_iso.clone());
                report.reopened_criteria.push(crit.id.clone());
            }
        }
    }

    // 3. Invalidate build lineage runtime verification backed by refuted/stale or mismatched evidence.
    for build in &mut workflow.build_lineage {
        if build.verification_result.runtime_status != RuntimeVerificationStatus::Verified || build.runtime_evidence_ids.is_empty() {
            continue;
        }
        let mut bad_ids = Vec::new();
        for ev_id in &build.runtime_evidence_ids {
            if invalidated.contains_key(ev_id.as_str()) {
                bad_ids.push(ev_id.clone());
            } else if let Ok(ev) = session.resolve_evidence(ev_id)
                && ev.effective_sha256().is_none_or(|h| !h.eq_ignore_ascii_case(&build.output_sha256))
            {
                bad_ids.push(ev_id.clone());
            }
        }
        if !bad_ids.is_empty() {
            build.verification_result.runtime_status = RuntimeVerificationStatus::Failed;
            build.verification_result.status = VerificationStatus::Failed;
            build.verification_result.failure_reason = Some(format!(
                "Runtime verification evidence was refuted or became stale: {}. Prior revision runtime evidence cannot be inherited.",
                bad_ids.join(", ")
            ));
            build.updated_at = now_iso.clone();
            report.failed_build_ids.push(build.build_id.clone());
        }
    }

    // 4. Reactivate completed workflow if any dependency was invalidated.
    if (!report.reopened_steps.is_empty() || !report.reopened_criteria.is_empty() || !report.failed_build_ids.is_empty())
        && workflow.status == WorkflowStatus::Completed
    {
        workflow.status = WorkflowStatus::Active;
        report.workflow_reactivated = true;
    }

    if !report.reopened_steps.is_empty() || !report.reopened_criteria.is_empty() || !report.failed_build_ids.is_empty() {
        workflow.updated_at = now_iso;
    }

    report
}

/// Check if all acceptance criteria in a workflow are closed (`Satisfied` or `Waived`).
/// `Pending` and `ProxyVerified` both count as OPEN.
pub fn all_acceptance_closed(workflow: &WorkflowRecord) -> bool {
    workflow.acceptance.values().flatten().all(|c| matches!(c.status, AcceptanceCriterionStatus::Satisfied | AcceptanceCriterionStatus::Waived))
}

/// Recompute `workflow.current_gate` and `workflow.status` after step/acceptance updates.
pub fn recompute_workflow_status(workflow: &mut WorkflowRecord) {
    if let Some(next_open) = workflow.steps.iter().find(|s| !matches!(s.status, WorkflowStepStatus::Completed | WorkflowStepStatus::Skipped)) {
        workflow.current_gate = next_open.gate;
    } else if let Some(last) = workflow.steps.last() {
        workflow.current_gate = last.gate;
    }

    let all_steps_done =
        !workflow.steps.is_empty() && workflow.steps.iter().all(|s| matches!(s.status, WorkflowStepStatus::Completed | WorkflowStepStatus::Skipped));

    if all_steps_done && all_acceptance_closed(workflow) {
        workflow.status = WorkflowStatus::Completed;
    } else if workflow.status == WorkflowStatus::Completed {
        workflow.status = WorkflowStatus::Active;
    }
}

/// Convenience helper for checking `TargetDeviceConstraints` structure validity.
pub fn validate_constraints(constraints: &TargetDeviceConstraints) -> Result<(), ToolError> {
    if let Some(env) = &constraints.target_environment
        && env.trim().is_empty()
    {
        return Err(ToolError::invalid("target_device_constraints.target_environment cannot be blank"));
    }
    Ok(())
}
