//! Tool specs for `KnowledgeStore`: search, verified-only promotion, audit, stale/expire/merge.

use crate::knowledge::{KnowledgeConfidence, KnowledgeKind, KnowledgeScope, KnowledgeSearchQuery, KnowledgeStatus, KnowledgeStore, PromoteKnowledgeInput};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::ToolError;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

pub fn specs() -> Vec<ToolSpec> {
    let w = Effects::MUTATES_SESSION.union(Effects::WRITES_FILESYSTEM);
    vec![
        ToolSpec {
            id: "core_knowledge_search",
            title: "Search knowledge",
            summary: "Search project-level, user-level, and bundled-seed knowledge records, filtering out stale, expired, and evidence-invalidated entries by default.",
            beginner: "Search saved reverse-engineering patterns and verified conclusions.",
            toolset: Toolset::Core,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<KnowledgeSearchParams>,
            run: core_knowledge_search,
        },
        ToolSpec {
            id: "core_knowledge_promote",
            title: "Promote verified knowledge",
            summary: "Promote a verified conclusion (backed by observed/derived non-refuted evidence, never unverified hypotheses) or a genuinely succeeded workflow recovery pattern into project or user knowledge.",
            beginner: "Save a proven conclusion or working recovery pattern for future reuse.",
            toolset: Toolset::Core,
            effects: w,
            requires: Requires::Nothing,
            input_schema: schema_of::<KnowledgePromoteParams>,
            run: core_knowledge_promote,
        },
        ToolSpec {
            id: "core_knowledge_audit",
            title: "Audit knowledge store",
            summary: "Audit knowledge records for duplicate fingerprints and invalidated backing evidence, optionally marking affected records stale.",
            beginner: "Check saved knowledge for duplicates or disproved backing evidence.",
            toolset: Toolset::Core,
            effects: w,
            requires: Requires::Nothing,
            input_schema: schema_of::<KnowledgeAuditParams>,
            run: core_knowledge_audit,
        },
        ToolSpec {
            id: "core_knowledge_manage",
            title: "Manage knowledge lifecycle",
            summary: "Mark a knowledge record stale, expire/disable it, or non-destructively merge duplicate records into a target record.",
            beginner: "Update, expire, or merge saved knowledge entries.",
            toolset: Toolset::Core,
            effects: w,
            requires: Requires::Nothing,
            input_schema: schema_of::<KnowledgeManageParams>,
            run: core_knowledge_manage,
        },
    ]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KnowledgeSearchParams {
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub target_format: Option<String>,
    #[serde(default)]
    pub target_hash: Option<String>,
    #[serde(default)]
    pub tool: Option<String>,
    #[serde(default)]
    pub kind: Option<KnowledgeKind>,
    #[serde(default)]
    pub confidence: Option<KnowledgeConfidence>,
    #[serde(default)]
    pub include_bundled: Option<bool>,
    #[serde(default)]
    pub include_stale: bool,
    #[serde(default)]
    pub include_inactive: bool,
    #[serde(default)]
    pub limit: Option<usize>,
}

fn core_knowledge_search(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: KnowledgeSearchParams = parse_params(params)?;
    let hits = KnowledgeStore::search(
        ctx.session,
        &KnowledgeSearchQuery {
            query: p.query,
            target_format: p.target_format,
            target_hash: p.target_hash,
            tool: p.tool,
            kind: p.kind,
            confidence: p.confidence,
            include_bundled: p.include_bundled,
            include_stale: p.include_stale,
            include_inactive: p.include_inactive,
            limit: p.limit,
        },
    )?;
    Ok(ToolOutput::Value(json!({ "count": hits.len(), "hits": hits })))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KnowledgePromoteParams {
    #[serde(default)]
    pub scope: KnowledgeScope,
    pub kind: KnowledgeKind,
    pub title: String,
    pub target_format: String,
    #[serde(default)]
    pub target_hash: Option<String>,
    #[serde(default)]
    pub tool: Option<String>,
    pub confidence: KnowledgeConfidence,
    pub summary: String,
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(default)]
    pub actionable_guidance: Option<String>,
    #[serde(default)]
    pub params: Option<Value>,
    #[serde(default)]
    pub source_evidence_ids: Vec<String>,
    #[serde(default)]
    pub source_hypothesis_id: Option<String>,
    #[serde(default)]
    pub source_finding_id: Option<String>,
    #[serde(default)]
    pub source_workflow_id: Option<String>,
    #[serde(default)]
    pub source_step_id: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
}

fn core_knowledge_promote(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: KnowledgePromoteParams = parse_params(params)?;
    let rec = KnowledgeStore::promote(
        ctx.session,
        PromoteKnowledgeInput {
            scope: p.scope,
            kind: p.kind,
            title: p.title,
            target_format: p.target_format,
            target_hash: p.target_hash,
            tool: p.tool,
            confidence: p.confidence,
            summary: p.summary,
            pattern: p.pattern,
            actionable_guidance: p.actionable_guidance,
            params: p.params,
            source_evidence_ids: p.source_evidence_ids,
            source_hypothesis_id: p.source_hypothesis_id,
            source_finding_id: p.source_finding_id,
            source_workflow_id: p.source_workflow_id,
            source_step_id: p.source_step_id,
            expires_at: p.expires_at,
        },
    )?;
    Ok(ToolOutput::Value(json!({ "record": rec })))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KnowledgeAuditParams {
    #[serde(default)]
    pub mark_stale: bool,
}

fn core_knowledge_audit(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: KnowledgeAuditParams = parse_params(params)?;
    let report = KnowledgeStore::audit(ctx.session, p.mark_stale)?;
    Ok(ToolOutput::Value(json!({ "audit": report })))
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KnowledgeManageAction {
    MarkStale,
    Expire,
    Disable,
    Activate,
    Merge,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KnowledgeManageParams {
    pub action: KnowledgeManageAction,
    pub record_id: String,
    #[serde(default)]
    pub source_ids: Vec<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

fn core_knowledge_manage(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: KnowledgeManageParams = parse_params(params)?;
    let reason = p.reason.as_deref().unwrap_or("");
    let rec = match p.action {
        KnowledgeManageAction::MarkStale => KnowledgeStore::mark_stale(ctx.session, &p.record_id, reason)?,
        KnowledgeManageAction::Expire => KnowledgeStore::set_status(ctx.session, &p.record_id, KnowledgeStatus::Expired, reason)?,
        KnowledgeManageAction::Disable => KnowledgeStore::set_status(ctx.session, &p.record_id, KnowledgeStatus::Disabled, reason)?,
        KnowledgeManageAction::Activate => KnowledgeStore::set_status(ctx.session, &p.record_id, KnowledgeStatus::Active, reason)?,
        KnowledgeManageAction::Merge => KnowledgeStore::merge(ctx.session, &p.record_id, &p.source_ids, p.reason.as_deref())?,
    };
    Ok(ToolOutput::Value(json!({ "record": rec })))
}
