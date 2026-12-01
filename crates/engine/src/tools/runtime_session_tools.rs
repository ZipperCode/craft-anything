//! Tool specs for `RuntimeSessionRegistry`: registration, listing/stale detection, heartbeats,
//! `RestorePlan`, and bounded `UniversalDynamicEvent` buffers.

use crate::runtime_sessions::{
    DynamicEventInput, RegisterRuntimeSessionInput, RuntimeSessionKind, RuntimeSessionRecoveryHint, RuntimeSessionRegistry, RuntimeSessionStatus,
};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::ToolError;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

pub fn specs() -> Vec<ToolSpec> {
    let w = Effects::MUTATES_SESSION.union(Effects::WRITES_FILESYSTEM);
    vec![
        ToolSpec {
            id: "runtime_session_register",
            title: "Register runtime session",
            summary: "Register a runtime instrumentation/debugging session (frida, browser, dap, ida, ghidra, unidbg, generic) with sanitized metadata and recovery hints.",
            beginner: "Record an active debugging or instrumentation session.",
            toolset: Toolset::Runtime,
            effects: w,
            requires: Requires::Nothing,
            input_schema: schema_of::<RegisterSessionParams>,
            run: runtime_session_register,
        },
        ToolSpec {
            id: "runtime_session_list",
            title: "List runtime sessions",
            summary: "List or inspect registered runtime sessions, automatically transitioning timed-out sessions to stale.",
            beginner: "See active, stale, or closed runtime sessions.",
            toolset: Toolset::Runtime,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<ListSessionsParams>,
            run: runtime_session_list,
        },
        ToolSpec {
            id: "runtime_session_heartbeat",
            title: "Heartbeat runtime session",
            summary: "Record a heartbeat for a runtime session (reviving stale sessions back to active) or transition it to closed/failed.",
            beginner: "Update a runtime session's live status.",
            toolset: Toolset::Runtime,
            effects: w,
            requires: Requires::Nothing,
            input_schema: schema_of::<HeartbeatParams>,
            run: runtime_session_heartbeat,
        },
        ToolSpec {
            id: "runtime_session_restore_plan",
            title: "Plan runtime session restore",
            summary: "Generate a deterministic RestorePlan for reconnecting or restarting a registered runtime session.",
            beginner: "Get step-by-step instructions to restore a disconnected runtime session.",
            toolset: Toolset::Runtime,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<RestorePlanParams>,
            run: runtime_session_restore_plan,
        },
        ToolSpec {
            id: "runtime_session_events",
            title: "Runtime session events",
            summary: "Append normalized UniversalDynamicEvents into a session's bounded event buffer or read recent events.",
            beginner: "Record or read recent dynamic trace events from a runtime session.",
            toolset: Toolset::Runtime,
            effects: w,
            requires: Requires::Nothing,
            input_schema: schema_of::<SessionEventsParams>,
            run: runtime_session_events,
        },
    ]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegisterSessionParams {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    pub kind: RuntimeSessionKind,
    pub target_summary: String,
    #[serde(default)]
    pub target_details: Value,
    #[serde(default)]
    pub connection: Value,
    #[serde(default)]
    pub recovery_hints: Option<RuntimeSessionRecoveryHint>,
    #[serde(default)]
    pub stale_timeout_sec: Option<u64>,
    #[serde(default)]
    pub max_event_capacity: Option<usize>,
    #[serde(default)]
    pub workflow_id: Option<String>,
    #[serde(default)]
    pub step_id: Option<String>,
    #[serde(default)]
    pub metadata: Option<Value>,
}

fn runtime_session_register(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: RegisterSessionParams = parse_params(params)?;
    let rec = RuntimeSessionRegistry::register(
        ctx.session,
        RegisterRuntimeSessionInput {
            id: p.id,
            name: p.name,
            kind: p.kind,
            target_summary: p.target_summary,
            target_details: p.target_details,
            connection: p.connection,
            recovery_hints: p.recovery_hints,
            stale_timeout_sec: p.stale_timeout_sec,
            max_event_capacity: p.max_event_capacity,
            workflow_id: p.workflow_id,
            step_id: p.step_id,
            metadata: p.metadata,
        },
        None,
    )?;
    Ok(ToolOutput::Value(json!({ "session": rec })))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListSessionsParams {
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub kind: Option<RuntimeSessionKind>,
    #[serde(default)]
    pub status: Option<RuntimeSessionStatus>,
}

fn runtime_session_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ListSessionsParams = parse_params(params)?;
    if let Some(id) = p.session_id {
        let rec = RuntimeSessionRegistry::get(ctx.session, &id, None)?;
        Ok(ToolOutput::Value(json!({ "session": rec })))
    } else {
        let sessions = RuntimeSessionRegistry::list(ctx.session, p.kind, p.status, None)?;
        Ok(ToolOutput::Value(json!({ "count": sessions.len(), "sessions": sessions })))
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatParams {
    pub session_id: String,
    #[serde(default)]
    pub status: Option<RuntimeSessionStatus>,
}

fn runtime_session_heartbeat(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: HeartbeatParams = parse_params(params)?;
    let rec = RuntimeSessionRegistry::heartbeat(ctx.session, &p.session_id, p.status, None)?;
    Ok(ToolOutput::Value(json!({ "session": rec })))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RestorePlanParams {
    pub session_id: String,
}

fn runtime_session_restore_plan(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: RestorePlanParams = parse_params(params)?;
    let plan = RuntimeSessionRegistry::restore_plan(ctx.session, &p.session_id, None)?;
    Ok(ToolOutput::Value(json!({ "restore_plan": plan })))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionEventsParams {
    pub session_id: String,
    #[serde(default)]
    pub append: Vec<DynamicEventInput>,
    #[serde(default)]
    pub tail: Option<usize>,
}

fn runtime_session_events(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SessionEventsParams = parse_params(params)?;
    if !p.append.is_empty() {
        let (rec, appended) = RuntimeSessionRegistry::push_events(ctx.session, &p.session_id, p.append, None)?;
        Ok(ToolOutput::Value(json!({
            "session_id": rec.id,
            "appended_count": appended.len(),
            "buffered_count": rec.events.len(),
            "max_event_capacity": rec.max_event_capacity,
            "appended": appended,
        })))
    } else {
        let rec = RuntimeSessionRegistry::get(ctx.session, &p.session_id, None)?;
        let limit = p.tail.unwrap_or(50).clamp(1, rec.max_event_capacity.max(1));
        let start = rec.events.len().saturating_sub(limit);
        let events = &rec.events[start..];
        Ok(ToolOutput::Value(json!({
            "session_id": rec.id,
            "buffered_count": rec.events.len(),
            "events": events,
        })))
    }
}
