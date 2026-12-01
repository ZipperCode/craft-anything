//! Tool specs for `.cany/artifacts/` classification, protection, and named-path cleanup.

use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use crate::workspace_artifacts::{
    ArtifactClassification, CleanArtifactsRequest, ProtectedDeletionApproval, RegisterArtifactInput, clean_artifacts, list_artifacts, register_artifact,
};
use craft_anything_evidence::ToolError;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

pub fn specs() -> Vec<ToolSpec> {
    let w = Effects::MUTATES_SESSION.union(Effects::WRITES_FILESYSTEM);
    vec![
        ToolSpec {
            id: "project_artifact_register",
            title: "Register workspace artifact",
            summary: "Register and classify an artifact inside .cany/artifacts/ (experiment, baseline, original, evidence, rollback, userfile). All non-experiment artifacts are protected by default.",
            beginner: "Track an artifact file in this project and mark whether it is protected.",
            toolset: Toolset::Projects,
            effects: w,
            requires: Requires::Nothing,
            input_schema: schema_of::<RegisterArtifactParams>,
            run: project_artifact_register,
        },
        ToolSpec {
            id: "project_artifact_list",
            title: "List workspace artifacts",
            summary: "List tracked artifacts inside .cany/artifacts/ with their classifications and protection flags.",
            beginner: "See the artifacts saved in this project and which ones are protected.",
            toolset: Toolset::Projects,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<ListArtifactsParams>,
            run: project_artifact_list,
        },
        ToolSpec {
            id: "project_artifact_clean",
            title: "Clean workspace artifacts",
            summary: "Delete explicitly named relative paths inside .cany/artifacts/. Blanket boolean deletion is prohibited; protected artifacts require explicit named approval listing every protected path.",
            beginner: "Remove specific named artifact files from the project safely.",
            toolset: Toolset::Projects,
            effects: w.union(Effects::MAY_DISCARD_DATA),
            requires: Requires::Nothing,
            input_schema: schema_of::<CleanArtifactsParams>,
            run: project_artifact_clean,
        },
    ]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegisterArtifactParams {
    pub relative_path: String,
    #[serde(default)]
    pub classification: Option<ArtifactClassification>,
    #[serde(default)]
    pub protected: Option<bool>,
    #[serde(default)]
    pub text_content: Option<String>,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    #[serde(default)]
    pub workflow_id: Option<String>,
    #[serde(default)]
    pub step_id: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

fn project_artifact_register(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: RegisterArtifactParams = parse_params(params)?;
    let rec = register_artifact(
        ctx.session,
        RegisterArtifactInput {
            relative_path: p.relative_path,
            classification: p.classification,
            protected_override: p.protected,
            content: p.text_content.map(String::into_bytes),
            evidence_ids: p.evidence_ids,
            workflow_id: p.workflow_id,
            step_id: p.step_id,
            notes: p.notes,
        },
    )?;
    Ok(ToolOutput::Value(json!({ "artifact": rec })))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListArtifactsParams {
    #[serde(default)]
    pub classification: Option<ArtifactClassification>,
}

fn project_artifact_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ListArtifactsParams = parse_params(params)?;
    let artifacts = list_artifacts(ctx.session, p.classification)?;
    Ok(ToolOutput::Value(json!({ "count": artifacts.len(), "artifacts": artifacts })))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CleanArtifactsParams {
    /// Explicit non-empty list of relative paths inside .cany/artifacts/.
    pub paths: Vec<String>,
    /// Required when deleting any protected artifact; must list every targeted protected path.
    #[serde(default)]
    pub approval: Option<ProtectedDeletionApproval>,
}

fn project_artifact_clean(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: CleanArtifactsParams = parse_params(params)?;
    let result = clean_artifacts(ctx.session, CleanArtifactsRequest { paths: p.paths, approval: p.approval })?;
    Ok(ToolOutput::Value(json!({ "clean": result })))
}
