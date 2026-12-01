//! Deterministic failure attribution, recovery planning, and `StepResumeMetadata` transitions.

use crate::journal;
use crate::workflow::contracts::{
    AttributionConfidence, CapabilityDepth, FailureAttribution, FailureCategory, HARD_MAX_ATTEMPTS, RecoveryActionKind, RecoveryAuditEntry, RecoveryPlan,
    StepRecoveryMetadata, StepResumeMetadata, StepRetryEntry, SuggestedRecoveryAction, WorkflowStepRecord, WorkflowStepStatus,
};
use craft_anything_evidence::{ErrorCode, ToolError};
use serde_json::{Value, json};

/// Deterministically classify a failed step's error message into a [`FailureAttribution`].
pub fn attribute_failure(tool: &str, raw_error: &str) -> FailureAttribution {
    let low = raw_error.to_ascii_lowercase();

    if low.contains("not found")
        || low.contains("enoent")
        || low.contains("engine_missing")
        || low.contains("command not found")
        || low.contains("no such file")
        || low.contains("not installed")
        || low.contains("missing dependency")
    {
        return FailureAttribution {
            category: FailureCategory::MissingDependency,
            cause: format!("Required tool or external runtime for '{tool}' is missing or not configured."),
            confidence: AttributionConfidence::High,
            raw_error: raw_error.to_string(),
            matched_pattern: Some("missing_dependency".into()),
            missing_tool: Some(tool.to_string()),
            install_hint: Some(format!("Install or configure '{tool}' via Craft Anything setup, or switch to a built-in fallback.")),
            setup_command: Some("craft-anything-cli setup-doctor".into()),
        };
    }

    if low.contains("no device")
        || low.contains("device offline")
        || low.contains("unauthorized")
        || low.contains("adb")
        || low.contains("emulator")
        || low.contains("device required")
    {
        return FailureAttribution {
            category: FailureCategory::DeviceRequired,
            cause: "Live target device or emulator is unavailable or disconnected.".into(),
            confidence: AttributionConfidence::High,
            raw_error: raw_error.to_string(),
            matched_pattern: Some("device_required".into()),
            missing_tool: None,
            install_hint: Some("Connect a target device/emulator or fall back to static/offline analysis (dynamic criteria will remain open).".into()),
            setup_command: None,
        };
    }

    if low.contains("timed out") || low.contains("timeout") || low.contains("deadline") {
        return FailureAttribution {
            category: FailureCategory::Timeout,
            cause: format!("Tool '{tool}' exceeded its execution timeout."),
            confidence: AttributionConfidence::High,
            raw_error: raw_error.to_string(),
            matched_pattern: Some("timeout".into()),
            missing_tool: None,
            install_hint: None,
            setup_command: None,
        };
    }

    if low.contains("truncat") || low.contains("over_limit") || low.contains("too large") || low.contains("output budget") {
        return FailureAttribution {
            category: FailureCategory::Truncated,
            cause: "Output exceeded size or paging bounds; narrow scope or use summary-first pagination.".into(),
            confidence: AttributionConfidence::High,
            raw_error: raw_error.to_string(),
            matched_pattern: Some("truncated".into()),
            missing_tool: None,
            install_hint: None,
            setup_command: None,
        };
    }

    if low.contains("invalid format") || low.contains("malformed") || low.contains("garbled") || low.contains("corrupt") || low.contains("bad magic") {
        return FailureAttribution {
            category: FailureCategory::InvalidFormat,
            cause: "Input artifact format could not be parsed by the selected tool.".into(),
            confidence: AttributionConfidence::Medium,
            raw_error: raw_error.to_string(),
            matched_pattern: Some("invalid_format".into()),
            missing_tool: None,
            install_hint: None,
            setup_command: None,
        };
    }

    if low.contains("not supported") || low.contains("unsupported") || low.contains("wrong_os") {
        return FailureAttribution {
            category: FailureCategory::Unsupported,
            cause: format!("Tool '{tool}' does not support this target or host platform."),
            confidence: AttributionConfidence::Medium,
            raw_error: raw_error.to_string(),
            matched_pattern: Some("unsupported".into()),
            missing_tool: None,
            install_hint: None,
            setup_command: None,
        };
    }

    FailureAttribution {
        category: FailureCategory::Unknown,
        cause: "Unclassified step failure; inspect raw error and evidence before retrying.".into(),
        confidence: AttributionConfidence::Low,
        raw_error: raw_error.to_string(),
        matched_pattern: None,
        missing_tool: None,
        install_hint: None,
        setup_command: None,
    }
}

/// Produce a deterministic [`RecoveryPlan`] for a failed workflow step, naming capability depth,
/// verification boundary, and any remaining acceptance obligations when falling back.
pub fn generate_recovery_plan(step: &WorkflowStepRecord, raw_error: Option<&str>) -> RecoveryPlan {
    let err_text = raw_error.or(step.error.as_deref()).unwrap_or("step failed without explicit error");
    let attribution = attribute_failure(&step.tool, err_text);
    let max_attempts = step.max_attempts.clamp(1, HARD_MAX_ATTEMPTS);
    let exhausted = step.attempts >= max_attempts;

    let (suggested_action, next_tool, next_params, alternatives, reasoning, depth, boundary, remaining) = match attribution.category {
        FailureCategory::MissingDependency => {
            let (fallback, depth, boundary, remaining) = match step.tool.as_str() {
                "frida" | "unidbg" => (
                    "native_function_pseudocode",
                    CapabilityDepth::Static,
                    "Static decompilation only; dynamic runtime call observation is NOT established.",
                    Some("Dynamic/runtime acceptance criteria remain pending until live execution evidence is gathered.".to_string()),
                ),
                "ghidra" | "ghidra_inspect" => {
                    ("native_disassemble", CapabilityDepth::Static, "Built-in disassembly fallback without external decompiler.", None)
                }
                _ => (
                    "core_overview_show",
                    CapabilityDepth::Triage,
                    "Built-in triage fallback only.",
                    Some("Original tool-specific acceptance criteria remain open until resolved.".to_string()),
                ),
            };
            (
                if exhausted { SuggestedRecoveryAction::Abort } else { SuggestedRecoveryAction::Fallback },
                fallback.to_string(),
                step.params_summary.clone(),
                vec![fallback.to_string(), step.tool.clone()],
                format!("Tool '{}' is unavailable; fall back to '{}' or install and resume.", step.tool, fallback),
                Some(depth),
                Some(boundary.to_string()),
                remaining,
            )
        }
        FailureCategory::DeviceRequired => (
            if exhausted { SuggestedRecoveryAction::Abort } else { SuggestedRecoveryAction::Fallback },
            "core_overview_show".to_string(),
            step.params_summary.clone(),
            vec!["core_overview_show".into(), "android_manifest_read".into()],
            "Live device unavailable; fall back to offline static analysis while keeping dynamic criteria open.".into(),
            Some(CapabilityDepth::Static),
            Some("Offline static inspection only; runtime behavior remains unverified.".into()),
            Some("Device-bound runtime acceptance criteria remain unsatisfied.".into()),
        ),
        FailureCategory::Timeout => (
            if exhausted { SuggestedRecoveryAction::Abort } else { SuggestedRecoveryAction::AdjustParams },
            step.tool.clone(),
            json!({"previous": step.params_summary, "scope": "narrowed", "detail": "summary"}),
            vec![step.tool.clone()],
            "Narrow query/target scope and retry with bounded summary-first parameters.".into(),
            Some(CapabilityDepth::Static),
            Some("Scoped retry preserves target verification boundary.".into()),
            None,
        ),
        FailureCategory::Truncated => (
            if exhausted { SuggestedRecoveryAction::Abort } else { SuggestedRecoveryAction::AdjustParams },
            step.tool.clone(),
            json!({"previous": step.params_summary, "detail": "summary", "offset": 0, "limit": 50}),
            vec![step.tool.clone(), "core_evidence_browse".into()],
            "Output hit size budget; switch to detail=summary and page with core_evidence_browse.".into(),
            Some(CapabilityDepth::Static),
            Some("Paginated read preserves completeness across pages.".into()),
            None,
        ),
        FailureCategory::InvalidFormat => (
            if exhausted { SuggestedRecoveryAction::Abort } else { SuggestedRecoveryAction::Fallback },
            "core_overview_show".to_string(),
            step.params_summary.clone(),
            vec!["core_overview_show".into(), "format_inspect".into()],
            "Re-identify container/file format before re-dispatching specialized parsers.".into(),
            Some(CapabilityDepth::Triage),
            Some("Format triage only.".into()),
            None,
        ),
        FailureCategory::Unsupported => (
            SuggestedRecoveryAction::Abort,
            step.tool.clone(),
            step.params_summary.clone(),
            Vec::new(),
            "Selected tool does not support this target or host OS; manual plan revision required.".into(),
            None,
            Some("Unsupported capability boundary.".into()),
            Some("Step acceptance criteria require an alternative supported strategy or explicit waiver.".into()),
        ),
        FailureCategory::Unknown => (
            if exhausted { SuggestedRecoveryAction::Abort } else { SuggestedRecoveryAction::Retry },
            step.tool.clone(),
            step.params_summary.clone(),
            vec![step.tool.clone()],
            "Retry with refined parameters after inspecting raw error output.".into(),
            None,
            None,
            None,
        ),
    };

    RecoveryPlan {
        install_hint: attribution.install_hint.clone(),
        setup_command: attribution.setup_command.clone(),
        attribution,
        suggested_action,
        original_tool: step.tool.clone(),
        next_tool,
        original_params: step.params_summary.clone(),
        next_params,
        alternatives,
        reasoning,
        can_retry: !exhausted && suggested_action != SuggestedRecoveryAction::Abort,
        current_attempts: step.attempts,
        max_attempts,
        exhausted,
        resume: None,
        capability_depth: depth,
        verification_boundary: boundary,
        remaining_acceptance: remaining,
    }
}

/// Apply a recovery or resume transition to a failed step.
///
/// Enforces:
/// - Step must currently be in `WorkflowStepStatus::Failed`.
/// - `step.attempts < max_attempts` (hard-capped at `HARD_MAX_ATTEMPTS = 10`).
/// - When `resume` specifies `installed_tool` with `verified == false`, the step stays `Failed`
///   and records an unapplied recovery audit entry.
pub fn apply_step_recovery(
    step: &mut WorkflowStepRecord,
    plan: &RecoveryPlan,
    action: RecoveryActionKind,
    override_tool: Option<String>,
    override_params: Option<Value>,
    resume: Option<StepResumeMetadata>,
    evidence_ids: Vec<String>,
) -> Result<RecoveryAuditEntry, ToolError> {
    if step.status != WorkflowStepStatus::Failed {
        return Err(ToolError::invalid(format!("Recovery can only run on a failed step; step '{}' is {:?}", step.id, step.status)));
    }
    let max_attempts = step.max_attempts.clamp(1, HARD_MAX_ATTEMPTS);
    if step.attempts >= max_attempts {
        return Err(ToolError::new(ErrorCode::OverLimit, format!("Step '{}' exhausted retry budget ({}/{})", step.id, step.attempts, max_attempts)));
    }

    let (_, date, time) = journal::now_utc();
    let now_iso = format!("{date}T{time}Z");
    let previous_tool = step.tool.clone();
    let proposed_tool = override_tool.unwrap_or_else(|| plan.next_tool.clone());
    let proposed_params = override_params.unwrap_or_else(|| plan.next_params.clone());

    let verified_ok = resume.as_ref().is_none_or(|r| r.verified);
    let applied = verified_ok && plan.suggested_action != SuggestedRecoveryAction::Abort;

    let audit = RecoveryAuditEntry {
        attempt: step.attempts.saturating_add(1),
        timestamp: now_iso.clone(),
        action,
        category: plan.attribution.category,
        cause: plan.attribution.cause.clone(),
        previous_tool,
        proposed_tool: proposed_tool.clone(),
        proposed_params: proposed_params.clone(),
        decision: if applied { "applied".into() } else { "blocked_unverified_dependency".into() },
        applied,
        evidence_ids,
        caller_result: None,
        capability_id: resume.as_ref().and_then(|r| r.capability_id.clone()),
        installed_tool: resume.as_ref().map(|r| r.installed_tool.clone()),
        verified: resume.as_ref().map(|r| r.verified),
        strategy: resume.as_ref().map(|r| r.strategy.clone()),
        capability_depth: plan.capability_depth,
        verification_boundary: plan.verification_boundary.clone(),
        remaining_acceptance: plan.remaining_acceptance.clone(),
    };

    let meta = step.recovery_metadata.get_or_insert_with(StepRecoveryMetadata::default);
    meta.failure_reason = step.error.clone();
    meta.fallback_tool = Some(proposed_tool.clone());
    meta.suggested_fix = Some(plan.reasoning.clone());
    meta.attribution = Some(plan.attribution.clone());
    meta.capability_depth = plan.capability_depth;
    meta.verification_boundary = plan.verification_boundary.clone();
    meta.remaining_acceptance = plan.remaining_acceptance.clone();
    meta.retry_history.push(StepRetryEntry {
        attempt: audit.attempt,
        timestamp: now_iso.clone(),
        error: step.error.clone(),
        caller_result: None,
        params: Some(proposed_params.clone()),
    });
    meta.recovery_audit.push(audit.clone());
    if let Some(res) = resume {
        meta.resume = Some(res);
    }

    if applied {
        step.tool = proposed_tool;
        step.next_params = Some(proposed_params);
        step.status = WorkflowStepStatus::Pending;
        step.error = None;
        step.updated_at = now_iso;
    }

    Ok(audit)
}
