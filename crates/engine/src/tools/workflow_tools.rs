//! Tool specs for the unified G0–G4 workflow state machine, acceptance criteria gates,
//! dependency approvals, refutation cascades, recovery planning, and Split APK build lineage.

use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use crate::workflow::{
    AcceptanceCriterionInput, BuildSignatureInfo, CreateWorkflowInput, CumulativePatchRecord, DependencyScope, PatchRetirement, RecordStepOutcomeInput,
    RecoveryActionKind, RegisterBuildLineageInput, StepResumeMetadata, TargetDeviceConstraints, WorkflowDependencyRecord, WorkflowStepInput,
    WorkflowStepStatus, apply_step_recovery, approve_dependency, cascade_all_workflows, cascade_evidence_refutation, create_workflow, generate_recovery_plan,
    list_workflows, load_workflow, record_step_outcome, register_build_lineage, save_workflow, waive_acceptance,
};
use craft_anything_evidence::{ErrorCode, ToolError};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::PathBuf;

pub fn specs() -> Vec<ToolSpec> {
    let w = Effects::MUTATES_SESSION.union(Effects::WRITES_FILESYSTEM);
    vec![
        ToolSpec {
            id: "core_workflow_create",
            title: "Create workflow",
            summary: "Create a G0–G4 workflow with steps, initial acceptance criteria (must start pending), target device constraints, and dependencies (cannot pre-approve delivery).",
            beginner: "Start a structured step-by-step analysis workflow with acceptance checks.",
            toolset: Toolset::Core,
            effects: w,
            requires: Requires::Nothing,
            input_schema: schema_of::<CreateWorkflowParams>,
            run: core_workflow_create,
        },
        ToolSpec {
            id: "core_workflow_show",
            title: "Show workflow",
            summary: "Show one workflow by id (gates, steps, acceptance criteria, active proofs, dependencies, build lineage, audit log) or list all workflows in the project.",
            beginner: "See the current workflow, steps, and acceptance checks.",
            toolset: Toolset::Core,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<ShowWorkflowParams>,
            run: core_workflow_show,
        },
        ToolSpec {
            id: "core_workflow_step_record",
            title: "Record workflow step",
            summary: "Record a workflow step outcome, enforce acceptance criteria (isolating proxy observations) and delivery dependency constraints, and cascade any evidence refutation.",
            beginner: "Record what happened in a workflow step and verify its proof.",
            toolset: Toolset::Core,
            effects: w,
            requires: Requires::Nothing,
            input_schema: schema_of::<RecordStepParams>,
            run: core_workflow_step_record,
        },
        ToolSpec {
            id: "core_workflow_acceptance_waive",
            title: "Waive acceptance criterion",
            summary: "Explicitly waive a workflow acceptance criterion with a non-empty reason and explicit user approval (approved_by_user=true).",
            beginner: "Approve skipping a specific acceptance check with a written reason.",
            toolset: Toolset::Core,
            effects: w,
            requires: Requires::Nothing,
            input_schema: schema_of::<WaiveAcceptanceParams>,
            run: core_workflow_acceptance_waive,
        },
        ToolSpec {
            id: "core_workflow_dependency_approve",
            title: "Approve dependency for delivery",
            summary: "Explicitly approve an experimental or delivery dependency for delivery scope with a reason and explicit user approval. Cannot override disallowed_dependencies.",
            beginner: "Approve using a dependency in the final deliverable.",
            toolset: Toolset::Core,
            effects: w,
            requires: Requires::Nothing,
            input_schema: schema_of::<ApproveDependencyParams>,
            run: core_workflow_dependency_approve,
        },
        ToolSpec {
            id: "core_workflow_refutation_cascade",
            title: "Cascade evidence refutation",
            summary: "Re-evaluate workflow steps, acceptance criteria, and build lineage against refuted or invalidated evidence, reopening dependent steps as InvalidatedByEvidence and reactivating completed workflows.",
            beginner: "Reopen any finished steps whose supporting proof was disproved.",
            toolset: Toolset::Core,
            effects: w,
            requires: Requires::Nothing,
            input_schema: schema_of::<CascadeRefutationParams>,
            run: core_workflow_refutation_cascade,
        },
        ToolSpec {
            id: "core_workflow_step_recover",
            title: "Plan or apply step recovery",
            summary: "Classify a failed step's error into a deterministic FailureAttribution and RecoveryPlan, and optionally apply a recovery or resume transition with StepResumeMetadata.",
            beginner: "Diagnose why a step failed and choose a safe retry or fallback.",
            toolset: Toolset::Core,
            effects: w,
            requires: Requires::Nothing,
            input_schema: schema_of::<RecoverStepParams>,
            run: core_workflow_step_recover,
        },
        ToolSpec {
            id: "core_workflow_lineage_register",
            title: "Register build lineage",
            summary: "Register a derivative build artifact (including Split APK package-set.json verification, cumulative patches, delivery constraints, and exact output_sha256 runtime evidence binding).",
            beginner: "Record a modified build or Split APK set and verify its hashes and patches.",
            toolset: Toolset::Core,
            effects: w,
            requires: Requires::Nothing,
            input_schema: schema_of::<RegisterLineageParams>,
            run: core_workflow_lineage_register,
        },
    ]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateWorkflowParams {
    #[serde(default)]
    pub id: Option<String>,
    pub title: String,
    #[serde(default)]
    pub target_path: Option<String>,
    #[serde(default)]
    pub target_sha256: Option<String>,
    #[serde(default)]
    pub target_format: Option<String>,
    pub steps: Vec<WorkflowStepInput>,
    #[serde(default)]
    pub acceptance_criteria: Vec<AcceptanceCriterionInput>,
    #[serde(default)]
    pub target_device_constraints: Option<TargetDeviceConstraints>,
    #[serde(default)]
    pub dependencies: Vec<WorkflowDependencyRecord>,
}

fn core_workflow_create(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: CreateWorkflowParams = parse_params(params)?;
    let wf = create_workflow(
        ctx.session,
        CreateWorkflowInput {
            id: p.id,
            title: p.title,
            target_path: p.target_path,
            target_sha256: p.target_sha256,
            target_format: p.target_format,
            steps: p.steps,
            acceptance_criteria: p.acceptance_criteria,
            target_device_constraints: p.target_device_constraints,
            dependencies: p.dependencies,
        },
    )?;
    Ok(ToolOutput::Value(json!({ "workflow": wf })))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ShowWorkflowParams {
    #[serde(default)]
    pub workflow_id: Option<String>,
}

fn core_workflow_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ShowWorkflowParams = parse_params(params)?;
    if let Some(id) = p.workflow_id {
        let wf = load_workflow(ctx.session, &id)?;
        Ok(ToolOutput::Value(json!({ "workflow": wf })))
    } else {
        let workflows = list_workflows(ctx.session)?;
        Ok(ToolOutput::Value(json!({ "count": workflows.len(), "workflows": workflows })))
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecordStepParams {
    pub workflow_id: String,
    pub step_id: String,
    pub status: WorkflowStepStatus,
    #[serde(default)]
    pub outputs: Option<Value>,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    #[serde(default)]
    pub artifact_refs: Vec<String>,
    #[serde(default)]
    pub knowledge_refs: Vec<String>,
    #[serde(default)]
    pub runtime_session_ids: Vec<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub delivery_mode: Option<String>,
    #[serde(default)]
    pub extra_dependencies: Vec<WorkflowDependencyRecord>,
}

fn core_workflow_step_record(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: RecordStepParams = parse_params(params)?;
    let (wf, cascade) = record_step_outcome(
        ctx.session,
        RecordStepOutcomeInput {
            workflow_id: p.workflow_id,
            step_id: p.step_id,
            status: p.status,
            outputs: p.outputs,
            evidence_ids: p.evidence_ids,
            artifact_refs: p.artifact_refs,
            knowledge_refs: p.knowledge_refs,
            runtime_session_ids: p.runtime_session_ids,
            error: p.error,
            delivery_mode: p.delivery_mode,
            extra_dependencies: p.extra_dependencies,
        },
    )?;
    Ok(ToolOutput::Value(json!({ "workflow": wf, "cascade": cascade })))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WaiveAcceptanceParams {
    pub workflow_id: String,
    pub criterion_id: String,
    pub reason: String,
    #[serde(default)]
    pub approved_by_user: bool,
}

fn core_workflow_acceptance_waive(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: WaiveAcceptanceParams = parse_params(params)?;
    let mut wf = load_workflow(ctx.session, &p.workflow_id)?;
    let decision_label = format!("explicit_approval:{:?}", ctx.caller);
    let crit = waive_acceptance(&mut wf, &p.criterion_id, &p.reason, p.approved_by_user, &decision_label)?;
    crate::workflow::recompute_workflow_status(&mut wf);
    let wf = save_workflow(ctx.session, wf)?;
    Ok(ToolOutput::Value(json!({ "criterion": crit, "workflow": wf })))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApproveDependencyParams {
    pub workflow_id: String,
    pub dependency_id: String,
    pub reason: String,
    #[serde(default)]
    pub approved_by_user: bool,
}

fn core_workflow_dependency_approve(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ApproveDependencyParams = parse_params(params)?;
    let mut wf = load_workflow(ctx.session, &p.workflow_id)?;
    let decision_label = format!("explicit_approval:{:?}", ctx.caller);
    let dep = approve_dependency(&mut wf, &p.dependency_id, &p.reason, p.approved_by_user, &decision_label)?;
    let wf = save_workflow(ctx.session, wf)?;
    Ok(ToolOutput::Value(json!({ "dependency": dep, "workflow": wf })))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CascadeRefutationParams {
    #[serde(default)]
    pub workflow_id: Option<String>,
    #[serde(default)]
    pub refuted_evidence_ids: Vec<String>,
}

fn core_workflow_refutation_cascade(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: CascadeRefutationParams = parse_params(params)?;
    if let Some(wf_id) = p.workflow_id {
        let mut wf = load_workflow(ctx.session, &wf_id)?;
        let report = cascade_evidence_refutation(ctx.session, &mut wf, &p.refuted_evidence_ids);
        let wf = save_workflow(ctx.session, wf)?;
        Ok(ToolOutput::Value(json!({ "report": report, "workflow": wf })))
    } else {
        let reports = cascade_all_workflows(ctx.session, &p.refuted_evidence_ids)?;
        Ok(ToolOutput::Value(json!({ "reports": reports })))
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecoverStepParams {
    pub workflow_id: String,
    pub step_id: String,
    #[serde(default)]
    pub raw_error: Option<String>,
    #[serde(default)]
    pub apply: bool,
    #[serde(default)]
    pub action: Option<RecoveryActionKind>,
    #[serde(default)]
    pub override_tool: Option<String>,
    #[serde(default)]
    pub override_params: Option<Value>,
    #[serde(default)]
    pub resume: Option<StepResumeMetadata>,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
}

fn core_workflow_step_recover(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: RecoverStepParams = parse_params(params)?;
    let mut wf = load_workflow(ctx.session, &p.workflow_id)?;
    let step_idx = wf
        .steps
        .iter()
        .position(|s| s.id == p.step_id)
        .ok_or_else(|| ToolError::new(ErrorCode::NotFound, format!("Unknown step '{}' in workflow '{}'", p.step_id, wf.id)))?;

    let plan = generate_recovery_plan(&wf.steps[step_idx], p.raw_error.as_deref());
    if !p.apply {
        return Ok(ToolOutput::Value(json!({ "plan": plan })));
    }

    let action = p.action.unwrap_or(RecoveryActionKind::Recover);
    let audit = apply_step_recovery(&mut wf.steps[step_idx], &plan, action, p.override_tool, p.override_params, p.resume, p.evidence_ids)?;
    let wf = save_workflow(ctx.session, wf)?;
    Ok(ToolOutput::Value(json!({ "plan": plan, "audit": audit, "workflow": wf })))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchRetirementParam {
    pub patch_id: String,
    pub reason: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegisterLineageParams {
    pub workflow_id: String,
    pub target_path: String,
    #[serde(default)]
    pub output_sha256: Option<String>,
    pub original_sha256: String,
    pub parent_sha256: String,
    #[serde(default)]
    pub parent_build_id: Option<String>,
    #[serde(default)]
    pub target_version: Option<String>,
    #[serde(default)]
    pub abi: Option<String>,
    #[serde(default)]
    pub architecture: Option<String>,
    #[serde(default)]
    pub new_patches: Vec<CumulativePatchRecord>,
    #[serde(default)]
    pub retirements: Vec<PatchRetirementParam>,
    #[serde(default)]
    pub signature: BuildSignatureInfo,
    #[serde(default)]
    pub scope: Option<DependencyScope>,
    #[serde(default)]
    pub delivery_mode: Option<String>,
    #[serde(default)]
    pub dependencies: Vec<WorkflowDependencyRecord>,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    #[serde(default)]
    pub runtime_evidence_ids: Vec<String>,
    #[serde(default)]
    pub package_set_path: Option<String>,
}

fn core_workflow_lineage_register(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: RegisterLineageParams = parse_params(params)?;
    let mut wf = load_workflow(ctx.session, &p.workflow_id)?;
    let build = register_build_lineage(
        ctx.session,
        &mut wf,
        RegisterBuildLineageInput {
            target_path: p.target_path,
            output_sha256: p.output_sha256,
            original_sha256: p.original_sha256,
            parent_sha256: p.parent_sha256,
            parent_build_id: p.parent_build_id,
            target_version: p.target_version,
            abi: p.abi,
            architecture: p.architecture,
            new_patches: p.new_patches,
            retirements: p.retirements.into_iter().map(|r| PatchRetirement { patch_id: r.patch_id, reason: r.reason }).collect(),
            signature: p.signature,
            scope: p.scope,
            delivery_mode: p.delivery_mode,
            dependencies: p.dependencies,
            evidence_ids: p.evidence_ids,
            runtime_evidence_ids: p.runtime_evidence_ids,
            package_set_path: p.package_set_path.map(PathBuf::from),
        },
    )?;
    let wf = save_workflow(ctx.session, wf)?;
    Ok(ToolOutput::Value(json!({ "build": build, "workflow": wf })))
}
