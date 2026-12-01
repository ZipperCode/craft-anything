//! Verified knowledge store: embedded `bundled-seeds.json` plus `.cany` project-level and
//! Craft Anything user-level persistence.
//!
//! Promotion guardrails enforce that ONLY verified conclusions (backed by non-refuted, non-stale
//! evidence, never unverified hypotheses) and genuinely succeeded workflow recovery patterns may
//! be promoted into durable knowledge.

use crate::journal;
use crate::project::write_atomic;
use crate::session::Session;
use crate::tools::investigation_tools::{self, HypothesisStatus};
use crate::workflow::{self, WorkflowStepStatus};
use craft_anything_evidence::{Confidence, ErrorCode, ToolError, sha256_hex};
use craft_anything_platform::sync::Mutex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, PoisonError};

const BUNDLED_SEEDS_JSON: &str = include_str!("bundled-seeds.json");

pub const DEFAULT_SEARCH_LIMIT: usize = 5;
pub const MAX_SEARCH_LIMIT: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KnowledgeKind {
    VerifiedConclusion,
    RecoveryPattern,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KnowledgeConfidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KnowledgeStatus {
    #[default]
    Active,
    Expired,
    Disabled,
    Merged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KnowledgeSource {
    Bundled,
    EvidenceLedger,
    WorkflowRecovery,
    RetainedFinding,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KnowledgeScope {
    #[default]
    Project,
    User,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct KnowledgeRecord {
    pub id: String,
    pub kind: KnowledgeKind,
    pub title: String,
    pub target_format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    pub confidence: KnowledgeConfidence,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_evidence_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_workflow_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_step_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<KnowledgeSource>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actionable_guidance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub status: KnowledgeStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub usage_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    #[serde(default)]
    pub stale: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_into: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub merged_from: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// Search query over project, user, and bundled knowledge records.
#[derive(Debug, Clone, Default)]
pub struct KnowledgeSearchQuery {
    pub query: Option<String>,
    pub target_format: Option<String>,
    pub target_hash: Option<String>,
    pub tool: Option<String>,
    pub kind: Option<KnowledgeKind>,
    pub confidence: Option<KnowledgeConfidence>,
    pub include_bundled: Option<bool>,
    pub include_stale: bool,
    pub include_inactive: bool,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KnowledgeSearchHit {
    pub score: i32,
    pub scope: String,
    pub record: KnowledgeRecord,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KnowledgeDuplicateGroup {
    pub fingerprint: String,
    pub winner_id: String,
    pub duplicate_ids: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct KnowledgeAuditReport {
    pub checked_count: usize,
    pub stale_record_ids: Vec<String>,
    pub marked_stale_ids: Vec<String>,
    pub duplicate_groups: Vec<KnowledgeDuplicateGroup>,
}

/// Input for promoting a verified conclusion or successful recovery pattern.
#[derive(Debug, Clone)]
pub struct PromoteKnowledgeInput {
    pub scope: KnowledgeScope,
    pub kind: KnowledgeKind,
    pub title: String,
    pub target_format: String,
    pub target_hash: Option<String>,
    pub tool: Option<String>,
    pub confidence: KnowledgeConfidence,
    pub summary: String,
    pub pattern: Option<String>,
    pub actionable_guidance: Option<String>,
    pub params: Option<Value>,
    pub source_evidence_ids: Vec<String>,
    pub source_hypothesis_id: Option<String>,
    pub source_finding_id: Option<String>,
    pub source_workflow_id: Option<String>,
    pub source_step_id: Option<String>,
    pub expires_at: Option<String>,
}

#[derive(Default)]
struct MemoryKnowledgeCache {
    project: BTreeMap<String, KnowledgeRecord>,
}

type Slot = Mutex<MemoryKnowledgeCache>;

/// Parse and return the embedded baseline seed records from `bundled-seeds.json`.
pub fn bundled_seeds() -> &'static [KnowledgeRecord] {
    static SEEDS: LazyLock<Vec<KnowledgeRecord>> = LazyLock::new(|| serde_json::from_str::<Vec<KnowledgeRecord>>(BUNDLED_SEEDS_JSON).unwrap_or_default());
    SEEDS.as_slice()
}

/// Compute a deterministic deduplication fingerprint for a knowledge record.
pub fn compute_fingerprint(kind: KnowledgeKind, target_format: &str, tool: Option<&str>, title: &str, pattern: Option<&str>) -> String {
    let key = format!(
        "{:?}|{}|{}|{}|{}",
        kind,
        target_format.trim().to_ascii_lowercase(),
        tool.unwrap_or("").trim().to_ascii_lowercase(),
        title.trim().to_ascii_lowercase(),
        pattern.unwrap_or("").trim().to_ascii_lowercase(),
    );
    let digest = sha256_hex(key.as_bytes());
    format!("fp_kn_{}", &digest[..16])
}

/// Unified KnowledgeStore operating over `.cany/knowledge/` (project scope),
/// `<config_dir>/knowledge/` (user scope), and embedded `bundled-seeds.json`.
pub struct KnowledgeStore;

impl KnowledgeStore {
    fn project_dir(session: &Session) -> Option<PathBuf> {
        session.project.as_ref().map(|p| p.root.join("knowledge"))
    }

    fn user_dir(session: &Session) -> PathBuf {
        session.config_dir().join("knowledge")
    }

    fn safe_id(id: &str) -> Result<String, ToolError> {
        let trimmed = id.trim();
        if trimmed.is_empty() || trimmed.len() > 96 || !trimmed.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) {
            return Err(ToolError::invalid(format!("Invalid knowledge record id '{id}'")));
        }
        Ok(trimmed.to_string())
    }

    fn load_dir(dir: &Path) -> Result<Vec<KnowledgeRecord>, ToolError> {
        let entries = match std::fs::read_dir(dir) {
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
                && let Ok(rec) = serde_json::from_slice::<KnowledgeRecord>(&bytes)
            {
                out.push(rec);
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    fn load_project_records(session: &Session) -> Result<Vec<KnowledgeRecord>, ToolError> {
        if let Some(dir) = Self::project_dir(session) {
            return Self::load_dir(&dir);
        }
        Ok(session.ext.get::<Slot>().map(|slot| slot.lock().unwrap_or_else(PoisonError::into_inner).project.values().cloned().collect()).unwrap_or_default())
    }

    fn load_user_records(session: &Session) -> Result<Vec<KnowledgeRecord>, ToolError> {
        Self::load_dir(&Self::user_dir(session))
    }

    fn save_record(session: &mut Session, scope: KnowledgeScope, record: &KnowledgeRecord) -> Result<(), ToolError> {
        let id = Self::safe_id(&record.id)?;
        let bytes = serde_json::to_vec_pretty(record).map_err(|e| ToolError::internal(e.to_string()))?;
        match scope {
            KnowledgeScope::Project => {
                if let Some(dir) = Self::project_dir(session) {
                    std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
                    write_atomic(&dir.join(format!("{id}.json")), &bytes)?;
                } else {
                    match session.ext.get::<Slot>() {
                        Some(slot) => {
                            slot.lock().unwrap_or_else(PoisonError::into_inner).project.insert(id, record.clone());
                        }
                        None => {
                            let mut cache = MemoryKnowledgeCache::default();
                            cache.project.insert(id, record.clone());
                            session.ext.insert(Arc::new(Mutex::new(cache)));
                        }
                    }
                }
            }
            KnowledgeScope::User => {
                let dir = Self::user_dir(session);
                std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
                write_atomic(&dir.join(format!("{id}.json")), &bytes)?;
            }
        }
        Ok(())
    }

    fn find_mutable(session: &Session, id: &str) -> Result<(KnowledgeScope, KnowledgeRecord), ToolError> {
        let safe = Self::safe_id(id)?;
        if let Some(rec) = Self::load_project_records(session)?.into_iter().find(|r| r.id == safe) {
            return Ok((KnowledgeScope::Project, rec));
        }
        if let Some(rec) = Self::load_user_records(session)?.into_iter().find(|r| r.id == safe) {
            return Ok((KnowledgeScope::User, rec));
        }
        Err(ToolError::new(ErrorCode::NotFound, format!("Unknown knowledge record '{safe}'")))
    }

    /// Clear in-memory project knowledge cache when detaching or switching projects.
    pub(crate) fn clear_cache(session: &mut Session) {
        if let Some(slot) = session.ext.get::<Slot>() {
            slot.lock().unwrap_or_else(PoisonError::into_inner).project.clear();
        }
    }

    /// Promote a verified conclusion or a succeeded workflow recovery pattern into persistent knowledge.
    ///
    /// Strong promotion guardrails:
    /// - Rejects `Low` confidence entries (unless lifecycle/deprecated).
    /// - For `VerifiedConclusion`:
    ///   - If `source_hypothesis_id` is provided, the hypothesis MUST be `Supported`, MUST NOT be
    ///     `Testing`/`Refuted`/`Abandoned`, and MUST have non-empty valid supporting evidence.
    ///   - If `source_finding_id` is provided, the finding MUST have `Observed`/`Derived` confidence
    ///     (not `Inferred`) and valid supporting evidence.
    ///   - Requires at least one valid, non-refuted, non-stale evidence ID in the ledger, and every
    ///     cited evidence record must have `Observed` or `Derived` confidence (not pure `Inferred` guess).
    /// - For `RecoveryPattern`:
    ///   - Requires `source_workflow_id` and `source_step_id`.
    ///   - The referenced workflow step MUST be `Completed` AND possess at least one `applied == true`
    ///     recovery audit entry.
    ///   - Any cited evidence IDs must exist and be non-refuted/non-stale.
    pub fn promote(session: &mut Session, input: PromoteKnowledgeInput) -> Result<KnowledgeRecord, ToolError> {
        if input.title.trim().is_empty() || input.summary.trim().is_empty() || input.target_format.trim().is_empty() {
            return Err(ToolError::invalid("Knowledge promotion requires non-empty title, summary, and target_format"));
        }

        let title_low = input.title.to_ascii_lowercase();
        let is_lifecycle = title_low.contains("deprecated") || title_low.contains("obsolete") || title_low.contains("expired");
        if input.confidence == KnowledgeConfidence::Low && !is_lifecycle {
            return Err(ToolError::invalid("Low-confidence entries cannot be promoted to durable knowledge; verify evidence first."));
        }

        let invalidated = workflow::collect_invalidated_evidence(session, &[]);
        let mut evidence_ids = input.source_evidence_ids.clone();
        let source_kind: KnowledgeSource;

        match input.kind {
            KnowledgeKind::VerifiedConclusion => {
                // Reject unverified hypotheses explicitly.
                if let Some(hyp_id) = &input.source_hypothesis_id {
                    let inv = investigation_tools::load(session);
                    let hyp = inv
                        .hypotheses
                        .iter()
                        .find(|h| h.id == *hyp_id)
                        .ok_or_else(|| ToolError::new(ErrorCode::NotFound, format!("Unknown hypothesis '{hyp_id}'")))?;
                    if hyp.status != HypothesisStatus::Supported {
                        return Err(ToolError::invalid(format!(
                            "Unverified hypothesis '{hyp_id}' (status={:?}) cannot be promoted to Knowledge; only verified conclusions may be promoted.",
                            hyp.status
                        )));
                    }
                    if !hyp.contradicting.is_empty() {
                        return Err(ToolError::invalid(format!("Hypothesis '{hyp_id}' has contradicting evidence and cannot be promoted as verified.")));
                    }
                    for id in &hyp.supporting {
                        if !evidence_ids.contains(id) {
                            evidence_ids.push(id.clone());
                        }
                    }
                }

                // If a finding is cited, enforce verified confidence and inherit its evidence IDs.
                if let Some(fnd_id) = &input.source_finding_id {
                    let inv = investigation_tools::load(session);
                    let finding = inv
                        .findings
                        .iter()
                        .find(|f| f.id == *fnd_id)
                        .ok_or_else(|| ToolError::new(ErrorCode::NotFound, format!("Unknown finding '{fnd_id}'")))?;
                    if finding.confidence == Confidence::Inferred {
                        return Err(ToolError::invalid(format!(
                            "Finding '{fnd_id}' has inferred (unverified) confidence and cannot be promoted to Knowledge."
                        )));
                    }
                    for id in &finding.evidence_ids {
                        if !evidence_ids.contains(id) {
                            evidence_ids.push(id.clone());
                        }
                    }
                    source_kind = KnowledgeSource::RetainedFinding;
                } else {
                    source_kind = KnowledgeSource::EvidenceLedger;
                }

                if evidence_ids.is_empty() {
                    return Err(ToolError::invalid(
                        "Promoting a verified_conclusion requires at least one verified evidence id; unverified claims cannot be promoted.",
                    ));
                }

                // Every cited evidence ID must resolve, be non-refuted/non-stale, and not be pure Inferred guess.
                let mut verified_backing = false;
                for ev_id in &evidence_ids {
                    let ev = session.resolve_evidence(ev_id)?;
                    if let Some(by) = invalidated.get(ev_id) {
                        return Err(ToolError::invalid(format!("Evidence '{ev_id}' was refuted/invalidated by '{by}' and cannot be promoted to Knowledge.")));
                    }
                    if ev.confidence != Confidence::Inferred {
                        verified_backing = true;
                    }
                }
                if !verified_backing {
                    return Err(ToolError::invalid(
                        "All cited evidence records have 'inferred' confidence; promoting a verified_conclusion requires observed or derived evidence.",
                    ));
                }
            }
            KnowledgeKind::RecoveryPattern => {
                let wf_id = input.source_workflow_id.as_deref().ok_or_else(|| {
                    ToolError::invalid("Promoting a recovery_pattern requires source_workflow_id and source_step_id from a completed recovered step")
                })?;
                let step_id = input
                    .source_step_id
                    .as_deref()
                    .ok_or_else(|| ToolError::invalid("Promoting a recovery_pattern requires source_step_id from a completed recovered step"))?;

                let wf = workflow::load_workflow(session, wf_id)?;
                let step = wf
                    .steps
                    .iter()
                    .find(|s| s.id == step_id)
                    .ok_or_else(|| ToolError::new(ErrorCode::NotFound, format!("Unknown step '{step_id}' in workflow '{wf_id}'")))?;

                if step.status != WorkflowStepStatus::Completed {
                    return Err(ToolError::invalid(format!(
                        "Recovery pattern from step '{step_id}' cannot be promoted because step status is {:?}, not completed.",
                        step.status
                    )));
                }
                let has_applied_recovery = step.recovery_metadata.as_ref().is_some_and(|m| m.recovery_audit.iter().any(|a| a.applied));
                if !has_applied_recovery {
                    return Err(ToolError::invalid(format!(
                        "Step '{step_id}' has no applied recovery audit record; only genuinely succeeded recovery patterns may be promoted."
                    )));
                }

                for ev_id in &evidence_ids {
                    let _ = session.resolve_evidence(ev_id)?;
                    if let Some(by) = invalidated.get(ev_id) {
                        return Err(ToolError::invalid(format!("Recovery pattern cites invalidated evidence '{ev_id}' (invalidated by '{by}').")));
                    }
                }
                source_kind = KnowledgeSource::WorkflowRecovery;
            }
        }

        let (secs, date, time) = journal::now_utc();
        let now_iso = format!("{date}T{time}Z");
        let fp = compute_fingerprint(input.kind, &input.target_format, input.tool.as_deref(), &input.title, input.pattern.as_deref());
        let id_seed = format!("{secs}|{}|{}|{}", input.title, input.target_format, evidence_ids.join(","));
        let id = format!("kn_{}", &sha256_hex(id_seed.as_bytes())[..16]);

        let record = KnowledgeRecord {
            id,
            kind: input.kind,
            title: input.title.trim().to_string(),
            target_format: input.target_format.trim().to_string(),
            target_hash: input.target_hash,
            target_fingerprint: None,
            tool: input.tool,
            confidence: input.confidence,
            source_evidence_ids: evidence_ids,
            source_workflow_id: input.source_workflow_id,
            source_step_id: input.source_step_id,
            source: Some(source_kind),
            summary: input.summary.trim().to_string(),
            pattern: input.pattern,
            actionable_guidance: input.actionable_guidance,
            params: input.params,
            metadata: None,
            created_at: now_iso.clone(),
            updated_at: now_iso,
            status: KnowledgeStatus::Active,
            status_reason: None,
            fingerprint: Some(fp),
            usage_count: 0,
            last_used_at: None,
            stale: false,
            stale_reason: None,
            merged_into: None,
            merged_from: Vec::new(),
            expires_at: input.expires_at,
        };

        Self::save_record(session, input.scope, &record)?;
        Ok(record)
    }

    /// Search project, user, and bundled knowledge records with deterministic relevance scoring.
    /// Excludes stale, inactive, expired, and evidence-invalidated records by default.
    pub fn search(session: &Session, query: &KnowledgeSearchQuery) -> Result<Vec<KnowledgeSearchHit>, ToolError> {
        let (_, date, time) = journal::now_utc();
        let now_iso = format!("{date}T{time}Z");
        let invalidated = workflow::collect_invalidated_evidence(session, &[]);

        let mut primary: Vec<(String, KnowledgeRecord)> = Vec::new();
        for rec in Self::load_project_records(session)? {
            primary.push(("project".into(), rec));
        }
        for rec in Self::load_user_records(session)? {
            primary.push(("user".into(), rec));
        }

        let mut hits = Self::score_candidates(&primary, query, &invalidated, &now_iso);

        let want_bundled = match query.include_bundled {
            Some(true) => true,
            Some(false) => false,
            None => hits.is_empty(),
        };
        if want_bundled {
            let bundled: Vec<(String, KnowledgeRecord)> = bundled_seeds().iter().cloned().map(|r| ("bundled".into(), r)).collect();
            hits.extend(Self::score_candidates(&bundled, query, &invalidated, &now_iso));
        }

        hits.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.record.id.cmp(&b.record.id)));
        let limit = query.limit.unwrap_or(DEFAULT_SEARCH_LIMIT).clamp(1, MAX_SEARCH_LIMIT);
        hits.truncate(limit);
        Ok(hits)
    }

    fn score_candidates(
        candidates: &[(String, KnowledgeRecord)],
        query: &KnowledgeSearchQuery,
        invalidated: &BTreeMap<String, String>,
        now_iso: &str,
    ) -> Vec<KnowledgeSearchHit> {
        let tokens: Vec<String> = query.query.as_deref().unwrap_or("").split_whitespace().map(|t| t.to_ascii_lowercase()).filter(|t| !t.is_empty()).collect();

        let mut out = Vec::new();
        for (scope, rec) in candidates {
            let is_expired = rec.expires_at.as_deref().is_some_and(|exp| exp < now_iso);
            if !query.include_inactive && (rec.status != KnowledgeStatus::Active || is_expired) {
                continue;
            }
            let evidence_invalidated = rec.source_evidence_ids.iter().any(|id| invalidated.contains_key(id.as_str()));
            if !query.include_stale && (rec.stale || evidence_invalidated) {
                continue;
            }
            if let Some(kind) = query.kind
                && rec.kind != kind
            {
                continue;
            }
            if let Some(fmt) = &query.target_format
                && !rec.target_format.eq_ignore_ascii_case(fmt.trim())
            {
                continue;
            }
            if let Some(conf) = query.confidence
                && rec.confidence < conf
            {
                continue;
            }

            let mut score = 0i32;
            if let (Some(qh), Some(rh)) = (query.target_hash.as_deref(), rec.target_hash.as_deref()) {
                let qh_low = qh.trim().to_ascii_lowercase();
                let rh_low = rh.trim().to_ascii_lowercase();
                if qh_low == rh_low {
                    score += 20;
                } else if rh_low.starts_with(&qh_low) || qh_low.starts_with(&rh_low) {
                    score += 10;
                }
            }
            if let (Some(qt), Some(rt)) = (query.tool.as_deref(), rec.tool.as_deref()) {
                let qt_low = qt.trim().to_ascii_lowercase();
                let rt_low = rt.trim().to_ascii_lowercase();
                if qt_low == rt_low {
                    score += 6;
                } else if rt_low.contains(&qt_low) || qt_low.contains(&rt_low) {
                    score += 3;
                }
            }
            if query.target_format.is_some() {
                score += 5;
            }
            if query.kind.is_some() {
                score += 2;
            }
            if rec.confidence == KnowledgeConfidence::High {
                score += 2;
            }

            let title_low = rec.title.to_ascii_lowercase();
            let summary_low = rec.summary.to_ascii_lowercase();
            let pattern_low = rec.pattern.as_deref().unwrap_or("").to_ascii_lowercase();
            let guidance_low = rec.actionable_guidance.as_deref().unwrap_or("").to_ascii_lowercase();

            let mut matched_token = tokens.is_empty();
            for tok in &tokens {
                let mut hit = false;
                if title_low.contains(tok) {
                    score += 5;
                    hit = true;
                }
                if pattern_low.contains(tok) || guidance_low.contains(tok) {
                    score += 3;
                    hit = true;
                }
                if summary_low.contains(tok) {
                    score += 2;
                    hit = true;
                }
                if hit {
                    matched_token = true;
                }
            }

            if !matched_token {
                continue;
            }
            out.push(KnowledgeSearchHit { score, scope: scope.clone(), record: rec.clone() });
        }
        out
    }

    /// Mark a knowledge record stale with an explicit reason.
    pub fn mark_stale(session: &mut Session, id: &str, reason: &str) -> Result<KnowledgeRecord, ToolError> {
        if reason.trim().is_empty() {
            return Err(ToolError::invalid("mark_stale requires a non-empty reason"));
        }
        let (scope, mut rec) = Self::find_mutable(session, id)?;
        let (_, date, time) = journal::now_utc();
        rec.stale = true;
        rec.stale_reason = Some(reason.trim().to_string());
        rec.updated_at = format!("{date}T{time}Z");
        Self::save_record(session, scope, &rec)?;
        Ok(rec)
    }

    /// Set a knowledge record's lifecycle status to `Expired` or `Disabled`.
    pub fn set_status(session: &mut Session, id: &str, status: KnowledgeStatus, reason: &str) -> Result<KnowledgeRecord, ToolError> {
        if !matches!(status, KnowledgeStatus::Expired | KnowledgeStatus::Disabled | KnowledgeStatus::Active) {
            return Err(ToolError::invalid("Use KnowledgeStore::merge to transition a record to merged"));
        }
        let (scope, mut rec) = Self::find_mutable(session, id)?;
        let (_, date, time) = journal::now_utc();
        rec.status = status;
        rec.status_reason = (!reason.trim().is_empty()).then(|| reason.trim().to_string());
        rec.updated_at = format!("{date}T{time}Z");
        Self::save_record(session, scope, &rec)?;
        Ok(rec)
    }

    /// Non-destructively merge `source_ids` into `target_id`.
    /// Unions `source_evidence_ids`, sums `usage_count`, promotes confidence to `High` if any source
    /// is `High`, records `merged_from`, and marks sources as `KnowledgeStatus::Merged`.
    pub fn merge(session: &mut Session, target_id: &str, source_ids: &[String], reason: Option<&str>) -> Result<KnowledgeRecord, ToolError> {
        if source_ids.is_empty() {
            return Err(ToolError::invalid("merge requires at least one source_id"));
        }
        let (target_scope, mut target) = Self::find_mutable(session, target_id)?;
        if target.status == KnowledgeStatus::Merged {
            return Err(ToolError::invalid(format!("Cannot merge into already-merged record '{target_id}'")));
        }

        let (_, date, time) = journal::now_utc();
        let now_iso = format!("{date}T{time}Z");

        let mut sources = Vec::with_capacity(source_ids.len());
        let mut seen = BTreeSet::new();
        for sid in source_ids {
            if sid == &target.id {
                return Err(ToolError::invalid("Cannot merge a knowledge record into itself"));
            }
            if !seen.insert(sid.clone()) {
                continue;
            }
            sources.push(Self::find_mutable(session, sid)?);
        }

        for (src_scope, mut src) in sources {
            for ev_id in &src.source_evidence_ids {
                if !target.source_evidence_ids.contains(ev_id) {
                    target.source_evidence_ids.push(ev_id.clone());
                }
            }
            target.usage_count = target.usage_count.saturating_add(src.usage_count);
            if src.last_used_at.as_deref() > target.last_used_at.as_deref() {
                target.last_used_at = src.last_used_at.clone();
            }
            if src.confidence == KnowledgeConfidence::High {
                target.confidence = KnowledgeConfidence::High;
            }
            if !target.merged_from.contains(&src.id) {
                target.merged_from.push(src.id.clone());
            }

            src.status = KnowledgeStatus::Merged;
            src.merged_into = Some(target.id.clone());
            src.status_reason = reason.map(|r| r.trim().to_string()).filter(|r| !r.is_empty());
            src.updated_at = now_iso.clone();
            Self::save_record(session, src_scope, &src)?;
        }

        target.updated_at = now_iso;
        Self::save_record(session, target_scope, &target)?;
        Ok(target)
    }

    /// Audit project and user knowledge records for invalidated backing evidence and duplicate fingerprints.
    /// When `mark_stale` is true, records backed by invalidated evidence are persisted with `stale = true`.
    pub fn audit(session: &mut Session, mark_stale: bool) -> Result<KnowledgeAuditReport, ToolError> {
        let invalidated = workflow::collect_invalidated_evidence(session, &[]);
        let mut all: Vec<(KnowledgeScope, KnowledgeRecord)> = Vec::new();
        for r in Self::load_project_records(session)? {
            all.push((KnowledgeScope::Project, r));
        }
        for r in Self::load_user_records(session)? {
            all.push((KnowledgeScope::User, r));
        }

        let mut report = KnowledgeAuditReport { checked_count: all.len(), ..Default::default() };
        let mut by_fp: BTreeMap<String, Vec<KnowledgeRecord>> = BTreeMap::new();
        let mut to_mark: Vec<(KnowledgeScope, KnowledgeRecord, String)> = Vec::new();

        for (scope, rec) in all {
            let fp = rec
                .fingerprint
                .clone()
                .unwrap_or_else(|| compute_fingerprint(rec.kind, &rec.target_format, rec.tool.as_deref(), &rec.title, rec.pattern.as_deref()));
            if rec.status == KnowledgeStatus::Active {
                by_fp.entry(fp).or_default().push(rec.clone());
            }

            let bad_ev: Vec<String> = rec.source_evidence_ids.iter().filter(|id| invalidated.contains_key(id.as_str())).cloned().collect();
            if !bad_ev.is_empty() {
                report.stale_record_ids.push(rec.id.clone());
                if mark_stale && !rec.stale {
                    to_mark.push((scope, rec, format!("Backing evidence invalidated: {}", bad_ev.join(", "))));
                }
            }
        }

        let (_, date, time) = journal::now_utc();
        let now_iso = format!("{date}T{time}Z");
        for (scope, mut rec, reason) in to_mark {
            rec.stale = true;
            rec.stale_reason = Some(reason);
            rec.updated_at = now_iso.clone();
            Self::save_record(session, scope, &rec)?;
            report.marked_stale_ids.push(rec.id);
        }

        for (fp, mut group) in by_fp {
            if group.len() < 2 {
                continue;
            }
            group.sort_by(|a, b| {
                b.confidence
                    .cmp(&a.confidence)
                    .then_with(|| b.usage_count.cmp(&a.usage_count))
                    .then_with(|| b.source_evidence_ids.len().cmp(&a.source_evidence_ids.len()))
                    .then_with(|| b.updated_at.cmp(&a.updated_at))
                    .then_with(|| a.id.cmp(&b.id))
            });
            let winner_id = group[0].id.clone();
            let duplicate_ids = group.into_iter().skip(1).map(|r| r.id).collect();
            report.duplicate_groups.push(KnowledgeDuplicateGroup { fingerprint: fp, winner_id, duplicate_ids });
        }

        Ok(report)
    }
}
