//! Core data contracts for the G0–G4 workflow state machine, acceptance criteria,
//! dependency isolation, recovery attribution, and build/Split-APK lineage.

use craft_anything_evidence::AssuranceLevel;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;
pub const HARD_MAX_ATTEMPTS: u32 = 10;

/// Schema-friendly wrapper for [`AssuranceLevel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AssuranceLevelSpec {
    StaticCandidate,
    DynamicCallObservation,
    AlgorithmRecovery,
    IndependentReproduction,
}

impl From<AssuranceLevelSpec> for AssuranceLevel {
    fn from(v: AssuranceLevelSpec) -> Self {
        match v {
            AssuranceLevelSpec::StaticCandidate => AssuranceLevel::StaticCandidate,
            AssuranceLevelSpec::DynamicCallObservation => AssuranceLevel::DynamicCallObservation,
            AssuranceLevelSpec::AlgorithmRecovery => AssuranceLevel::AlgorithmRecovery,
            AssuranceLevelSpec::IndependentReproduction => AssuranceLevel::IndependentReproduction,
        }
    }
}

impl From<AssuranceLevel> for AssuranceLevelSpec {
    fn from(v: AssuranceLevel) -> Self {
        match v {
            AssuranceLevel::StaticCandidate => AssuranceLevelSpec::StaticCandidate,
            AssuranceLevel::DynamicCallObservation => AssuranceLevelSpec::DynamicCallObservation,
            AssuranceLevel::AlgorithmRecovery => AssuranceLevelSpec::AlgorithmRecovery,
            AssuranceLevel::IndependentReproduction => AssuranceLevelSpec::IndependentReproduction,
        }
    }
}

/// G0–G4 workflow gates:
/// - G0: Initial container/binary/format triage
/// - G1: Manifest, metadata, headers, constructors
/// - G2: Deep static/structural analysis
/// - G3: Dynamic/emulation/enrichment verification
/// - G4: Evidence ledger sign-off & delivery gate
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
pub enum Gate {
    #[default]
    G0,
    G1,
    G2,
    G3,
    G4,
}

impl Gate {
    pub const fn as_str(self) -> &'static str {
        match self {
            Gate::G0 => "G0",
            Gate::G1 => "G1",
            Gate::G2 => "G2",
            Gate::G3 => "G3",
            Gate::G4 => "G4",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowStatus {
    #[default]
    Active,
    Completed,
    Failed,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowStepStatus {
    #[default]
    Pending,
    Running,
    Completed,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProgressionStatus {
    Proposed,
    Recorded,
    HeldPendingDecision,
    StoppedMissingDependency,
    StoppedAmbiguousTarget,
    Completed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StepDecision {
    InvalidatedByEvidence,
    Approved,
    Held,
    Fallback,
    Waived,
    Completed,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DependencyScope {
    #[default]
    Experiment,
    Delivery,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AcceptanceCriterionStatus {
    #[default]
    Pending,
    Satisfied,
    Waived,
    ProxyVerified,
}

/// Acceptance gate criterion attached to a workflow step.
/// `subject` is immutable once created; initial status must be `pending`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AcceptanceCriterion {
    pub id: String,
    pub step_id: String,
    pub title: String,
    /// Canonical immutable target subject string.
    pub subject: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_evidence_types: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_assurance: Option<AssuranceLevelSpec>,
    #[serde(default)]
    pub status: AcceptanceCriterionStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub satisfied_by_evidence_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_proxy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_for_criterion_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxy_evidence_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiver_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiver_timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waived_by_decision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

/// Input shape accepted when creating a workflow's initial acceptance criteria.
/// Accepts optional `status` so callers attempting to smuggle `satisfied`/`waived` are rejected explicitly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcceptanceCriterionInput {
    pub id: String,
    pub step_id: String,
    pub title: String,
    pub subject: String,
    #[serde(default)]
    pub required_evidence_types: Vec<String>,
    #[serde(default)]
    pub min_assurance: Option<AssuranceLevelSpec>,
    #[serde(default)]
    pub status: Option<AcceptanceCriterionStatus>,
}

/// Constraints imposed by the target deployment environment.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TargetDeviceConstraints {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_environment: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disallowed_dependencies: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_delivery_modes: Vec<String>,
    #[serde(default)]
    pub requires_standalone: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Dependency required during experiments or delivery.
/// Experiment approval NEVER grants delivery authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowDependencyRecord {
    pub id: String,
    pub name: String,
    /// e.g. `framework`, `external_service`, `hook_agent`, `debugger`, `runtime_library`.
    pub kind: String,
    pub scope: DependencyScope,
    /// e.g. `target_device`, `workstation`, `external_phone`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_host: Option<String>,
    #[serde(default)]
    pub approved_for_experiment: bool,
    #[serde(default)]
    pub approved_for_delivery: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FailureCategory {
    MissingDependency,
    InvalidFormat,
    Timeout,
    Truncated,
    DeviceRequired,
    Unsupported,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AttributionConfidence {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FailureAttribution {
    pub category: FailureCategory,
    pub cause: String,
    pub confidence: AttributionConfidence,
    pub raw_error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_pattern: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing_tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_command: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityDepth {
    Static,
    Dynamic,
    Emulation,
    Instrumentation,
    Triage,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct StepResumeMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_id: Option<String>,
    pub installed_tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_command: Option<String>,
    pub verified: bool,
    /// e.g. `resume_original` or `fallback`.
    pub strategy: String,
    pub resumed_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resumed_params: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryActionKind {
    Recover,
    Retry,
    RetryPlan,
    Resume,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SuggestedRecoveryAction {
    Retry,
    Fallback,
    AdjustParams,
    Abort,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RecoveryAuditEntry {
    pub attempt: u32,
    pub timestamp: String,
    pub action: RecoveryActionKind,
    pub category: FailureCategory,
    pub cause: String,
    pub previous_tool: String,
    pub proposed_tool: String,
    #[serde(default)]
    pub proposed_params: Value,
    pub decision: String,
    pub applied: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_result: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_depth: Option<CapabilityDepth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_boundary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_acceptance: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RecoveryPlan {
    pub attribution: FailureAttribution,
    pub suggested_action: SuggestedRecoveryAction,
    pub original_tool: String,
    pub next_tool: String,
    #[serde(default)]
    pub original_params: Value,
    #[serde(default)]
    pub next_params: Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternatives: Vec<String>,
    pub reasoning: String,
    pub can_retry: bool,
    pub current_attempts: u32,
    pub max_attempts: u32,
    pub exhausted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume: Option<StepResumeMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_depth: Option<CapabilityDepth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_boundary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_acceptance: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct StepRetryEntry {
    pub attempt: u32,
    pub timestamp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_result: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct StepRecoveryMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_fix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution: Option<FailureAttribution>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retry_history: Vec<StepRetryEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovery_audit: Vec<RecoveryAuditEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume: Option<StepResumeMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_depth: Option<CapabilityDepth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_boundary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_acceptance: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PatchStatus {
    #[default]
    Active,
    Retired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CumulativePatchRecord {
    pub patch_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_member: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_path: Option<String>,
    pub offset: u64,
    /// Hex-encoded original bytes before patching.
    pub original_bytes: String,
    /// Hex-encoded expected bytes after patching.
    pub expected_bytes: String,
    #[serde(default)]
    pub status: PatchStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retirement_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_in_build_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BuildSignatureStatus {
    Signed,
    Unsigned,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BuildSignatureInfo {
    #[serde(default)]
    pub status: BuildSignatureStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    Verified,
    Failed,
    #[default]
    Unverified,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeVerificationStatus {
    #[default]
    Pending,
    Verified,
    Failed,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BuildVerificationResult {
    #[serde(default)]
    pub status: VerificationStatus,
    #[serde(default)]
    pub static_status: VerificationStatus,
    #[serde(default)]
    pub runtime_status: RuntimeVerificationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conditions: Option<Value>,
    #[serde(default)]
    pub checked_patches_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_patch_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PackageSetMemberInfo {
    pub name: String,
    pub filename: String,
    pub size: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alignment_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed: Option<bool>,
}

/// Split APK `package-set.json` manifest contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PackageSetManifest {
    pub format: String,
    pub package: String,
    #[serde(rename = "versionCode", alias = "version_code")]
    pub version_code: String,
    pub set_sha256: String,
    pub members: Vec<PackageSetMemberInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed: Option<bool>,
}

/// Build artifact lineage entry recorded inside a workflow.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BuildArtifactRecord {
    pub build_id: String,
    pub workflow_id: String,
    pub target_path: String,
    pub output_sha256: String,
    pub original_sha256: String,
    pub parent_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_build_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abi: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(default)]
    pub cumulative_patches: Vec<CumulativePatchRecord>,
    #[serde(default)]
    pub signature: BuildSignatureInfo,
    #[serde(default)]
    pub verification_result: BuildVerificationResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_device_constraints: Option<TargetDeviceConstraints>,
    #[serde(default)]
    pub scope: DependencyScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<WorkflowDependencyRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_evidence_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_set: Option<PackageSetManifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ProgressionAuditEntry {
    pub step_id: String,
    pub step_title: String,
    pub tool: String,
    pub gate: Gate,
    pub action: String,
    pub status: ProgressionStatus,
    pub decision: StepDecision,
    pub reason: String,
    pub is_low_risk: bool,
    pub timestamp: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub knowledge_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct WorkflowStepRecord {
    pub id: String,
    pub title: String,
    pub tool: String,
    pub gate: Gate,
    #[serde(default)]
    pub params_summary: Value,
    #[serde(default)]
    pub status: WorkflowStepStatus,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outputs: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifact_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub knowledge_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_session_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_params: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_metadata: Option<StepRecoveryMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<StepDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progression_status: Option<ProgressionStatus>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_delivery_step: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_scope: Option<DependencyScope>,
    pub created_at: String,
    pub updated_at: String,
}

impl WorkflowStepRecord {
    /// Whether this step crosses into delivery scope (G4 or explicitly marked delivery).
    pub fn is_delivery(&self) -> bool {
        self.is_delivery_step || self.delivery_scope == Some(DependencyScope::Delivery) || self.gate == Gate::G4
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowStepInput {
    pub id: String,
    pub title: String,
    pub tool: String,
    pub gate: Gate,
    #[serde(default)]
    pub params_summary: Value,
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    #[serde(default)]
    pub is_delivery_step: bool,
    #[serde(default)]
    pub delivery_scope: Option<DependencyScope>,
}

/// Persisted G0–G4 workflow state record living inside `<project.cany>/investigation/workflows/`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct WorkflowRecord {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_format: Option<String>,
    #[serde(default)]
    pub status: WorkflowStatus,
    #[serde(default)]
    pub current_gate: Gate,
    #[serde(default)]
    pub steps: Vec<WorkflowStepRecord>,
    /// Acceptance criteria indexed by `step_id`.
    #[serde(default)]
    pub acceptance: BTreeMap<String, Vec<AcceptanceCriterion>>,
    /// Active evidence proof IDs per `step_id` (cleared on refutation cascade).
    #[serde(default)]
    pub active_proof: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_device_constraints: Option<TargetDeviceConstraints>,
    #[serde(default)]
    pub dependencies: Vec<WorkflowDependencyRecord>,
    #[serde(default)]
    pub build_lineage: Vec<BuildArtifactRecord>,
    #[serde(default)]
    pub progression_audit: Vec<ProgressionAuditEntry>,
    #[serde(default)]
    pub revision: u64,
    pub created_at: String,
    pub updated_at: String,
}

fn default_max_attempts() -> u32 {
    DEFAULT_MAX_ATTEMPTS
}

fn is_false(b: &bool) -> bool {
    !*b
}
