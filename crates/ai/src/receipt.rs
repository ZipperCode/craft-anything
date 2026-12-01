//! Delivery Receipt reconciliation, disk-drift verification, workflow progress snapshots, and
//! persistence.
//!
//! At normal turn termination, the agent kernel reconciles ONLY the domain workflows actually
//! touched during the turn (never scanning unrelated historical workflows). Every
//! [`AcceptanceCriterion`] is re-verified against the current evidence ledger and on-disk target
//! hashes, producing a deterministic [`DeliveryReceipt`] persisted into the project/session
//! without launching an extra model turn.

use craft_anything_engine::Session;
use craft_anything_engine::workflow::{
    AcceptanceCriterionStatus, AcceptanceEvaluation, Gate, ProgressionStatus, WorkflowRecord, WorkflowStepStatus, collect_invalidated_evidence,
    evaluate_acceptance_satisfaction, load_workflow,
};
use craft_anything_evidence::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static RECEIPT_SEQ: AtomicU64 = AtomicU64::new(0);

/// Verification state of one acceptance criterion in a [`DeliveryReceipt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcceptanceAuditStatus {
    Satisfied,
    Missing,
    Drifted,
    ProxyVerified,
    Waived,
    Unbound,
}

/// Detailed audit result for one acceptance criterion (or an explicit unbound sentinel).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptanceAuditItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    pub criterion_id: String,
    pub title: String,
    pub subject: String,
    pub status: AcceptanceAuditStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_ids: Vec<String>,
    pub reason: String,
}

/// Aggregated acceptance verification counts and itemized breakdown.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptanceSummary {
    pub satisfied: usize,
    pub missing: usize,
    pub drifted: usize,
    pub proxy_verified: usize,
    pub waived: usize,
    pub unbound: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<AcceptanceAuditItem>,
}

impl AcceptanceSummary {
    fn push(&mut self, item: AcceptanceAuditItem) {
        match item.status {
            AcceptanceAuditStatus::Satisfied => self.satisfied += 1,
            AcceptanceAuditStatus::Missing => self.missing += 1,
            AcceptanceAuditStatus::Drifted => self.drifted += 1,
            AcceptanceAuditStatus::ProxyVerified => self.proxy_verified += 1,
            AcceptanceAuditStatus::Waived => self.waived += 1,
            AcceptanceAuditStatus::Unbound => self.unbound += 1,
        }
        self.items.push(item);
    }
}

/// Per-workflow summary included in a [`DeliveryReceipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowReceiptEntry {
    pub workflow_id: String,
    pub title: String,
    pub status: String,
    pub current_gate: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_sha256: Option<String>,
    pub target_drifted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_drift_reason: Option<String>,
    pub completed_steps: usize,
    pub pending_steps: usize,
    pub blocked_steps: usize,
    pub abandoned_steps: usize,
}

/// Structured end-of-turn delivery reconciliation receipt.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryReceipt {
    /// True only when at least one domain workflow was touched in this turn.
    pub workflow_bound: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub touched_workflow_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub completed: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub abandoned: Vec<String>,
    pub acceptance: AcceptanceSummary,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workflows: Vec<WorkflowReceiptEntry>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_path: Option<PathBuf>,
}

/// One pending or blocked workflow step inspected by the auto-advance scheduler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowStepCandidate {
    pub workflow_id: String,
    pub step_id: String,
    pub title: String,
    pub tool: String,
    pub gate: Gate,
    pub is_delivery: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocker_reason: Option<String>,
}

/// Snapshot of touched workflow progress for bounded auto-advance and blocker detection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowProgressSnapshot {
    pub touched_workflow_ids: Vec<String>,
    pub actionable_steps: Vec<WorkflowStepCandidate>,
    pub blocked_steps: Vec<WorkflowStepCandidate>,
    pub completed_steps: usize,
}

impl WorkflowProgressSnapshot {
    pub fn has_remaining(&self) -> bool {
        !self.actionable_steps.is_empty() || !self.blocked_steps.is_empty()
    }

    pub fn all_remaining_blocked(&self) -> bool {
        self.actionable_steps.is_empty() && !self.blocked_steps.is_empty()
    }
}

/// Inspect ONLY the workflows touched in the current turn to determine actionable vs blocked steps.
pub fn snapshot_workflow_progress(session: &Session, touched_workflow_ids: &BTreeSet<String>) -> WorkflowProgressSnapshot {
    let mut snap = WorkflowProgressSnapshot { touched_workflow_ids: touched_workflow_ids.iter().cloned().collect(), ..Default::default() };
    for wf_id in touched_workflow_ids {
        let Ok(wf) = load_workflow(session, wf_id) else {
            continue;
        };
        for step in &wf.steps {
            let is_blocked_prog = matches!(
                step.progression_status,
                Some(ProgressionStatus::HeldPendingDecision | ProgressionStatus::StoppedMissingDependency | ProgressionStatus::StoppedAmbiguousTarget)
            );
            match step.status {
                WorkflowStepStatus::Completed if !is_blocked_prog => {
                    snap.completed_steps += 1;
                }
                WorkflowStepStatus::Skipped => {}
                WorkflowStepStatus::Failed => {
                    snap.blocked_steps.push(WorkflowStepCandidate {
                        workflow_id: wf.id.clone(),
                        step_id: step.id.clone(),
                        title: step.title.clone(),
                        tool: step.tool.clone(),
                        gate: step.gate,
                        is_delivery: step.is_delivery(),
                        blocker_reason: step.error.clone().or_else(|| step.decision_reason.clone()),
                    });
                }
                WorkflowStepStatus::Pending | WorkflowStepStatus::Running | WorkflowStepStatus::Completed => {
                    if is_blocked_prog {
                        snap.blocked_steps.push(WorkflowStepCandidate {
                            workflow_id: wf.id.clone(),
                            step_id: step.id.clone(),
                            title: step.title.clone(),
                            tool: step.tool.clone(),
                            gate: step.gate,
                            is_delivery: step.is_delivery(),
                            blocker_reason: step.decision_reason.clone().or_else(|| step.error.clone()),
                        });
                    } else {
                        snap.actionable_steps.push(WorkflowStepCandidate {
                            workflow_id: wf.id.clone(),
                            step_id: step.id.clone(),
                            title: step.title.clone(),
                            tool: step.tool.clone(),
                            gate: step.gate,
                            is_delivery: step.is_delivery(),
                            blocker_reason: None,
                        });
                    }
                }
            }
        }
    }
    snap
}

/// Reconcile a [`DeliveryReceipt`] for ONLY the workflows touched during this turn.
///
/// - Never scans unrelated historical workflows.
/// - Re-evaluates every [`AcceptanceCriterion`] against the current evidence ledger and on-disk
///   target hashes.
/// - Explicitly reports `unbound` when no domain workflow was touched (never assumes success).
/// - Blocked steps are never counted as completed.
pub fn reconcile_delivery_receipt(session: &Session, touched_workflow_ids: &BTreeSet<String>) -> DeliveryReceipt {
    let mut receipt = DeliveryReceipt {
        workflow_bound: !touched_workflow_ids.is_empty(),
        touched_workflow_ids: touched_workflow_ids.iter().cloned().collect(),
        ..Default::default()
    };

    if touched_workflow_ids.is_empty() {
        receipt.acceptance.push(AcceptanceAuditItem {
            workflow_id: None,
            step_id: None,
            criterion_id: "unbound".into(),
            title: "No domain workflow bound".into(),
            subject: "session".into(),
            status: AcceptanceAuditStatus::Unbound,
            evidence_ids: Vec::new(),
            reason: "No domain workflow was touched in this turn; acceptance is unbound and not assumed satisfied.".into(),
        });
        receipt.summary = format_receipt_summary(&receipt);
        return receipt;
    }

    let invalidated = collect_invalidated_evidence(session, &[]);
    let project_root = session.project.as_ref().map(|p| p.root.clone());

    for wf_id in touched_workflow_ids {
        let Ok(wf) = load_workflow(session, wf_id) else {
            receipt.acceptance.push(AcceptanceAuditItem {
                workflow_id: Some(wf_id.clone()),
                step_id: None,
                criterion_id: format!("{wf_id}:missing"),
                title: "Workflow record missing".into(),
                subject: wf_id.clone(),
                status: AcceptanceAuditStatus::Unbound,
                evidence_ids: Vec::new(),
                reason: format!("Workflow `{wf_id}` was referenced during the turn but could not be loaded."),
            });
            continue;
        };

        let (target_drifted, target_drift_reason) = verify_workflow_target_on_disk(&wf, project_root.as_deref());

        let mut wf_completed = 0usize;
        let mut wf_pending = 0usize;
        let mut wf_blocked = 0usize;
        let mut wf_abandoned = 0usize;

        for step in &wf.steps {
            let label = format!("{}:{} {}", wf.id, step.id, step.title);
            let is_blocked_prog = matches!(
                step.progression_status,
                Some(ProgressionStatus::HeldPendingDecision | ProgressionStatus::StoppedMissingDependency | ProgressionStatus::StoppedAmbiguousTarget)
            );
            match step.status {
                WorkflowStepStatus::Completed if !is_blocked_prog => {
                    wf_completed += 1;
                    receipt.completed.push(label);
                }
                WorkflowStepStatus::Skipped => {
                    wf_abandoned += 1;
                    receipt.abandoned.push(label);
                }
                WorkflowStepStatus::Failed => {
                    wf_blocked += 1;
                    receipt.blocked.push(label);
                }
                WorkflowStepStatus::Pending | WorkflowStepStatus::Running | WorkflowStepStatus::Completed => {
                    if is_blocked_prog {
                        wf_blocked += 1;
                        receipt.blocked.push(label);
                    } else {
                        wf_pending += 1;
                        receipt.pending.push(label);
                    }
                }
            }
        }

        let mut total_criteria = 0usize;
        let step_evidence_by_id: BTreeMap<&str, &[String]> = wf.steps.iter().map(|s| (s.id.as_str(), s.evidence_ids.as_slice())).collect();

        for (step_id, criteria) in &wf.acceptance {
            for c in criteria {
                total_criteria += 1;
                if c.status == AcceptanceCriterionStatus::Waived {
                    receipt.acceptance.push(AcceptanceAuditItem {
                        workflow_id: Some(wf.id.clone()),
                        step_id: Some(step_id.clone()),
                        criterion_id: c.id.clone(),
                        title: c.title.clone(),
                        subject: c.subject.clone(),
                        status: AcceptanceAuditStatus::Waived,
                        evidence_ids: c.satisfied_by_evidence_ids.clone(),
                        reason: c.waiver_reason.clone().unwrap_or_else(|| "Explicitly waived via core_workflow_acceptance_waive.".into()),
                    });
                    continue;
                }

                let mut cited = Vec::new();
                let mut push_unique = |id: &String| {
                    if !cited.iter().any(|x| x == id) {
                        cited.push(id.clone());
                    }
                };
                for id in &c.satisfied_by_evidence_ids {
                    push_unique(id);
                }
                for id in &c.proxy_evidence_ids {
                    push_unique(id);
                }
                if let Some(proof) = wf.active_proof.get(step_id) {
                    for id in proof {
                        push_unique(id);
                    }
                }
                if let Some(step_evs) = step_evidence_by_id.get(step_id.as_str()) {
                    for id in *step_evs {
                        push_unique(id);
                    }
                }

                match evaluate_acceptance_satisfaction(session, c, &cited, &invalidated) {
                    AcceptanceEvaluation::Satisfied { evidence_ids } => {
                        if target_drifted {
                            receipt.acceptance.push(AcceptanceAuditItem {
                                workflow_id: Some(wf.id.clone()),
                                step_id: Some(step_id.clone()),
                                criterion_id: c.id.clone(),
                                title: c.title.clone(),
                                subject: c.subject.clone(),
                                status: AcceptanceAuditStatus::Drifted,
                                evidence_ids,
                                reason: target_drift_reason.clone().unwrap_or_else(|| "Target artifact drifted on disk since evidence was collected.".into()),
                            });
                        } else {
                            receipt.acceptance.push(AcceptanceAuditItem {
                                workflow_id: Some(wf.id.clone()),
                                step_id: Some(step_id.clone()),
                                criterion_id: c.id.clone(),
                                title: c.title.clone(),
                                subject: c.subject.clone(),
                                status: AcceptanceAuditStatus::Satisfied,
                                evidence_ids,
                                reason: "Verified against current evidence ledger and on-disk target hash.".into(),
                            });
                        }
                    }
                    AcceptanceEvaluation::ProxyVerified { proxy_evidence_ids, reason } => {
                        receipt.acceptance.push(AcceptanceAuditItem {
                            workflow_id: Some(wf.id.clone()),
                            step_id: Some(step_id.clone()),
                            criterion_id: c.id.clone(),
                            title: c.title.clone(),
                            subject: c.subject.clone(),
                            status: AcceptanceAuditStatus::ProxyVerified,
                            evidence_ids: proxy_evidence_ids,
                            reason,
                        });
                    }
                    AcceptanceEvaluation::Unsatisfied { reason } => {
                        let invalidated_hit = cited.iter().any(|id| invalidated.contains_key(id));
                        let prior_claimed = c.status == AcceptanceCriterionStatus::Satisfied
                            || !c.satisfied_by_evidence_ids.is_empty()
                            || (target_drifted && !cited.is_empty());
                        let status = if prior_claimed || invalidated_hit { AcceptanceAuditStatus::Drifted } else { AcceptanceAuditStatus::Missing };
                        let detail = if status == AcceptanceAuditStatus::Drifted {
                            if let Some(drift) = &target_drift_reason {
                                format!("{reason}; {drift}")
                            } else if invalidated_hit {
                                format!("Previously cited evidence was invalidated or refuted: {reason}")
                            } else {
                                format!("Previously satisfied criterion no longer verifies against the current ledger: {reason}")
                            }
                        } else {
                            reason
                        };
                        receipt.acceptance.push(AcceptanceAuditItem {
                            workflow_id: Some(wf.id.clone()),
                            step_id: Some(step_id.clone()),
                            criterion_id: c.id.clone(),
                            title: c.title.clone(),
                            subject: c.subject.clone(),
                            status,
                            evidence_ids: cited,
                            reason: detail,
                        });
                    }
                }
            }
        }

        if total_criteria == 0 {
            receipt.acceptance.push(AcceptanceAuditItem {
                workflow_id: Some(wf.id.clone()),
                step_id: None,
                criterion_id: format!("{}:unbound", wf.id),
                title: "No acceptance criteria declared".into(),
                subject: wf.target_path.clone().unwrap_or_else(|| wf.id.clone()),
                status: AcceptanceAuditStatus::Unbound,
                evidence_ids: Vec::new(),
                reason: format!("Workflow `{}` defines no acceptance criteria; completion is unbound.", wf.id),
            });
        }

        receipt.workflows.push(WorkflowReceiptEntry {
            workflow_id: wf.id.clone(),
            title: wf.title.clone(),
            status: enum_snake(&wf.status),
            current_gate: wf.current_gate.as_str().to_string(),
            target_path: wf.target_path.clone(),
            target_sha256: wf.target_sha256.clone(),
            target_drifted,
            target_drift_reason,
            completed_steps: wf_completed,
            pending_steps: wf_pending,
            blocked_steps: wf_blocked,
            abandoned_steps: wf_abandoned,
        });
    }

    receipt.summary = format_receipt_summary(&receipt);
    receipt
}

/// Persist a [`DeliveryReceipt`] atomically inside `receipts_dir` (for projects:
/// `<project.cany>/investigation/receipts/`). Sets `receipt.receipt_path` on success.
pub fn persist_delivery_receipt(receipts_dir: &Path, receipt: &mut DeliveryReceipt) -> Result<PathBuf, craft_anything_evidence::ToolError> {
    std::fs::create_dir_all(receipts_dir)
        .map_err(|e| craft_anything_evidence::ToolError::internal(format!("couldn't create receipts directory {}: {e}", receipts_dir.display())))?;
    let seq = RECEIPT_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
    let now_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    let path = receipts_dir.join(format!("receipt-{now_ms}-{seq:04}.json"));
    receipt.receipt_path = Some(path.clone());
    let bytes =
        serde_json::to_vec_pretty(receipt).map_err(|e| craft_anything_evidence::ToolError::internal(format!("couldn't encode delivery receipt: {e}")))?;
    craft_anything_engine::project::write_atomic(&path, &bytes)?;
    Ok(path)
}

/// Extract workflow IDs touched by a `core_workflow_*` tool invocation (from both input and output).
pub fn extract_touched_workflow_ids(tool: &str, input: &Value, output_text: &str) -> Vec<String> {
    if !tool.starts_with("core_workflow_") {
        return Vec::new();
    }
    let mut ids = BTreeSet::new();
    collect_workflow_ids_from_value(input, &mut ids);
    if let Ok(parsed) = serde_json::from_str::<Value>(output_text) {
        collect_workflow_ids_from_value(&parsed, &mut ids);
    }
    ids.into_iter().collect()
}

fn collect_workflow_ids_from_value(val: &Value, out: &mut BTreeSet<String>) {
    if let Some(obj) = val.as_object() {
        if let Some(id) = obj.get("workflow_id").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
            out.insert(id.to_string());
        }
        if let Some(wf) = obj.get("workflow").and_then(Value::as_object)
            && let Some(id) = wf.get("id").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
        {
            out.insert(id.to_string());
        }
        if (obj.contains_key("steps") || obj.contains_key("current_gate") || obj.contains_key("acceptance"))
            && let Some(id) = obj.get("id").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
        {
            out.insert(id.to_string());
        }
        if let Some(rec) = obj.get("record") {
            collect_workflow_ids_from_value(rec, out);
        }
        if let Some(res) = obj.get("result") {
            collect_workflow_ids_from_value(res, out);
        }
    }
}

fn verify_workflow_target_on_disk(wf: &WorkflowRecord, project_root: Option<&Path>) -> (bool, Option<String>) {
    if let (Some(path_str), Some(expected_sha)) = (wf.target_path.as_deref(), wf.target_sha256.as_deref())
        && let Some(reason) = check_file_hash_drift(path_str, expected_sha, project_root, "workflow target")
    {
        return (true, Some(reason));
    }
    for build in &wf.build_lineage {
        if !build.target_path.is_empty()
            && !build.output_sha256.is_empty()
            && let Some(reason) = check_file_hash_drift(&build.target_path, &build.output_sha256, project_root, &format!("build artifact {}", build.build_id))
        {
            return (true, Some(reason));
        }
    }
    (false, None)
}

fn check_file_hash_drift(path_str: &str, expected_sha: &str, project_root: Option<&Path>, label: &str) -> Option<String> {
    let raw_path = PathBuf::from(path_str);
    let resolved = if raw_path.is_absolute() {
        raw_path
    } else if let Some(root) = project_root {
        root.join(&raw_path)
    } else {
        raw_path
    };
    let bytes = match std::fs::read(&resolved) {
        Ok(b) => b,
        Err(e) => {
            return Some(format!("{label} `{path_str}` missing or unreadable on disk ({e})"));
        }
    };
    let actual_sha = sha256_hex(&bytes);
    if !actual_sha.eq_ignore_ascii_case(expected_sha.trim()) {
        return Some(format!("{label} `{path_str}` drifted on disk (expected sha256 {}, actual {})", expected_sha.trim(), actual_sha));
    }
    None
}

fn format_receipt_summary(r: &DeliveryReceipt) -> String {
    if !r.workflow_bound {
        return "Delivery receipt: unbound (no domain workflow touched in this turn; goal acceptance not assumed satisfied).".into();
    }
    let a = &r.acceptance;
    format!(
        "Delivery receipt [{}]: completed={}, pending={}, blocked={}, abandoned={} | acceptance: satisfied={}, missing={}, drifted={}, proxy_verified={}, waived={}, unbound={}",
        r.touched_workflow_ids.join(", "),
        r.completed.len(),
        r.pending.len(),
        r.blocked.len(),
        r.abandoned.len(),
        a.satisfied,
        a.missing,
        a.drifted,
        a.proxy_verified,
        a.waived,
        a.unbound,
    )
}

fn enum_snake<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v).ok().and_then(|j| j.as_str().map(str::to_string)).unwrap_or_else(|| "unknown".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_engine::workflow::{
        AcceptanceCriterionInput, CreateWorkflowInput, RecordStepOutcomeInput, WorkflowStepInput, create_workflow, load_workflow, record_step_outcome,
        save_workflow, waive_acceptance,
    };
    use craft_anything_evidence::{AssuranceLevel, Environment, EvidenceBuilder, Subject};
    use serde_json::json;

    fn add_evidence(session: &mut Session, op: &str, subject: &str, assurance: AssuranceLevel) -> String {
        let mut ev = EvidenceBuilder::new(op, Subject::default(), Environment::builtin(true)).result(json!({"subject": subject})).build().unwrap();
        ev.assurance_level = Some(assurance);
        ev.observation_subject = Some(subject.to_string());
        let id = ev.id.clone();
        session.record(ev).unwrap();
        id
    }

    #[test]
    fn unbound_when_no_workflow_touched() {
        let session = craft_anything_engine::testing::session();
        let receipt = reconcile_delivery_receipt(&session, &BTreeSet::new());
        assert!(!receipt.workflow_bound);
        assert_eq!(receipt.acceptance.unbound, 1);
        assert_eq!(receipt.acceptance.satisfied, 0);
        assert!(receipt.summary.contains("unbound"));
    }

    #[test]
    fn reconciles_all_acceptance_states_and_ignores_untouched_workflows() {
        let mut session = craft_anything_engine::testing::session();
        let dir = tempfile::tempdir().unwrap();
        let target_ok = dir.path().join("sample.bin");
        std::fs::write(&target_ok, b"original-bytes").unwrap();
        let sha_ok = sha256_hex(b"original-bytes");

        let target_drift = dir.path().join("drift.bin");
        std::fs::write(&target_drift, b"v1-bytes").unwrap();
        let sha_v1 = sha256_hex(b"v1-bytes");

        // Unrelated historical workflow that MUST NOT be scanned.
        create_workflow(
            &mut session,
            CreateWorkflowInput {
                id: Some("wf_historical".into()),
                title: "Historical".into(),
                target_path: None,
                target_sha256: None,
                target_format: None,
                steps: vec![WorkflowStepInput {
                    id: "s0".into(),
                    title: "Old step".into(),
                    tool: "core_target_list".into(),
                    gate: Gate::G0,
                    params_summary: json!({}),
                    max_attempts: 3,
                    is_delivery_step: false,
                    delivery_scope: None,
                }],
                acceptance_criteria: vec![],
                target_device_constraints: None,
                dependencies: vec![],
            },
        )
        .unwrap();

        let ev_direct = add_evidence(&mut session, "native_summary", "sample.bin", AssuranceLevel::StaticCandidate);
        let ev_proxy = add_evidence(&mut session, "native_summary", "emulator_proxy.bin", AssuranceLevel::StaticCandidate);

        create_workflow(
            &mut session,
            CreateWorkflowInput {
                id: Some("wf_main".into()),
                title: "Main analysis".into(),
                target_path: Some(target_ok.display().to_string()),
                target_sha256: Some(sha_ok),
                target_format: Some("elf".into()),
                steps: vec![
                    WorkflowStepInput {
                        id: "s_done".into(),
                        title: "Done".into(),
                        tool: "native_summary".into(),
                        gate: Gate::G0,
                        params_summary: json!({}),
                        max_attempts: 3,
                        is_delivery_step: false,
                        delivery_scope: None,
                    },
                    WorkflowStepInput {
                        id: "s_pend".into(),
                        title: "Pending".into(),
                        tool: "native_strings_list".into(),
                        gate: Gate::G1,
                        params_summary: json!({}),
                        max_attempts: 3,
                        is_delivery_step: false,
                        delivery_scope: None,
                    },
                    WorkflowStepInput {
                        id: "s_blk".into(),
                        title: "Blocked".into(),
                        tool: "native_decompile".into(),
                        gate: Gate::G2,
                        params_summary: json!({}),
                        max_attempts: 3,
                        is_delivery_step: false,
                        delivery_scope: None,
                    },
                    WorkflowStepInput {
                        id: "s_skip".into(),
                        title: "Skipped".into(),
                        tool: "native_imports_list".into(),
                        gate: Gate::G2,
                        params_summary: json!({}),
                        max_attempts: 3,
                        is_delivery_step: false,
                        delivery_scope: None,
                    },
                ],
                acceptance_criteria: vec![
                    AcceptanceCriterionInput {
                        id: "c_sat".into(),
                        step_id: "s_done".into(),
                        title: "Direct verified".into(),
                        subject: "sample.bin".into(),
                        required_evidence_types: vec!["native_summary".into()],
                        min_assurance: None,
                        status: None,
                    },
                    AcceptanceCriterionInput {
                        id: "c_miss".into(),
                        step_id: "s_pend".into(),
                        title: "Missing evidence".into(),
                        subject: "sample.bin".into(),
                        required_evidence_types: vec!["native_strings_list".into()],
                        min_assurance: None,
                        status: None,
                    },
                    AcceptanceCriterionInput {
                        id: "c_proxy".into(),
                        step_id: "s_pend".into(),
                        title: "Proxy only".into(),
                        subject: "real_device.bin".into(),
                        required_evidence_types: vec!["native_summary".into()],
                        min_assurance: None,
                        status: None,
                    },
                    AcceptanceCriterionInput {
                        id: "c_waive".into(),
                        step_id: "s_skip".into(),
                        title: "Waived".into(),
                        subject: "sample.bin".into(),
                        required_evidence_types: vec!["native_imports_list".into()],
                        min_assurance: None,
                        status: None,
                    },
                ],
                target_device_constraints: None,
                dependencies: vec![],
            },
        )
        .unwrap();

        record_step_outcome(
            &mut session,
            RecordStepOutcomeInput {
                workflow_id: "wf_main".into(),
                step_id: "s_done".into(),
                status: WorkflowStepStatus::Completed,
                outputs: None,
                artifact_refs: vec![],
                evidence_ids: vec![ev_direct.clone()],
                knowledge_refs: vec![],
                runtime_session_ids: vec![],
                error: None,
                delivery_mode: None,
                extra_dependencies: vec![],
            },
        )
        .unwrap();
        record_step_outcome(
            &mut session,
            RecordStepOutcomeInput {
                workflow_id: "wf_main".into(),
                step_id: "s_pend".into(),
                status: WorkflowStepStatus::Pending,
                outputs: None,
                artifact_refs: vec![],
                evidence_ids: vec![ev_proxy],
                knowledge_refs: vec![],
                runtime_session_ids: vec![],
                error: None,
                delivery_mode: None,
                extra_dependencies: vec![],
            },
        )
        .unwrap();
        record_step_outcome(
            &mut session,
            RecordStepOutcomeInput {
                workflow_id: "wf_main".into(),
                step_id: "s_blk".into(),
                status: WorkflowStepStatus::Failed,
                outputs: None,
                artifact_refs: vec![],
                evidence_ids: vec![],
                knowledge_refs: vec![],
                runtime_session_ids: vec![],
                error: Some("missing ghidra".into()),
                delivery_mode: None,
                extra_dependencies: vec![],
            },
        )
        .unwrap();
        record_step_outcome(
            &mut session,
            RecordStepOutcomeInput {
                workflow_id: "wf_main".into(),
                step_id: "s_skip".into(),
                status: WorkflowStepStatus::Skipped,
                outputs: None,
                artifact_refs: vec![],
                evidence_ids: vec![],
                knowledge_refs: vec![],
                runtime_session_ids: vec![],
                error: None,
                delivery_mode: None,
                extra_dependencies: vec![],
            },
        )
        .unwrap();
        let mut wf_main = load_workflow(&session, "wf_main").unwrap();
        waive_acceptance(&mut wf_main, "c_waive", "User accepted static scope", true, "dec_1").unwrap();
        save_workflow(&mut session, wf_main).unwrap();
        let ev_drift = add_evidence(&mut session, "native_summary", "drift.bin", AssuranceLevel::StaticCandidate);
        create_workflow(
            &mut session,
            CreateWorkflowInput {
                id: Some("wf_drift".into()),
                title: "Drifted target".into(),
                target_path: Some(target_drift.display().to_string()),
                target_sha256: Some(sha_v1),
                target_format: Some("elf".into()),
                steps: vec![WorkflowStepInput {
                    id: "s1".into(),
                    title: "Check".into(),
                    tool: "native_summary".into(),
                    gate: Gate::G0,
                    params_summary: json!({}),
                    max_attempts: 3,
                    is_delivery_step: false,
                    delivery_scope: None,
                }],
                acceptance_criteria: vec![AcceptanceCriterionInput {
                    id: "c_drift".into(),
                    step_id: "s1".into(),
                    title: "Must match disk".into(),
                    subject: "drift.bin".into(),
                    required_evidence_types: vec!["native_summary".into()],
                    min_assurance: None,
                    status: None,
                }],
                target_device_constraints: None,
                dependencies: vec![],
            },
        )
        .unwrap();
        record_step_outcome(
            &mut session,
            RecordStepOutcomeInput {
                workflow_id: "wf_drift".into(),
                step_id: "s1".into(),
                status: WorkflowStepStatus::Completed,
                outputs: None,
                artifact_refs: vec![],
                evidence_ids: vec![ev_drift],
                knowledge_refs: vec![],
                runtime_session_ids: vec![],
                error: None,
                delivery_mode: None,
                extra_dependencies: vec![],
            },
        )
        .unwrap();
        std::fs::write(&target_drift, b"v2-mutated-bytes").unwrap();

        let touched = BTreeSet::from(["wf_main".to_string(), "wf_drift".to_string()]);
        let receipt = reconcile_delivery_receipt(&session, &touched);
        assert!(receipt.workflow_bound);
        assert!(!receipt.touched_workflow_ids.contains(&"wf_historical".to_string()));
        assert_eq!(receipt.completed.len(), 2);
        assert_eq!(receipt.pending.len(), 1);
        assert_eq!(receipt.blocked.len(), 1);
        assert_eq!(receipt.abandoned.len(), 1);
        assert_eq!(receipt.acceptance.satisfied, 1);
        assert_eq!(receipt.acceptance.missing, 1);
        assert_eq!(receipt.acceptance.drifted, 1);
        assert_eq!(receipt.acceptance.proxy_verified, 1);
        assert_eq!(receipt.acceptance.waived, 1);
        assert_eq!(receipt.acceptance.unbound, 0);
    }
}
