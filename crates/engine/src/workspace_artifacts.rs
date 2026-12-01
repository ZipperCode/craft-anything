//! Protected workspace artifacts inside `.cany/artifacts/`.
//!
//! Classifies artifacts into `Experiment`, `Baseline`, `Original`, `Evidence`, `Rollback`, and
//! `Userfile`. Every non-`Experiment` artifact is protected by default.
//!
//! Cleanup STRICTLY accepts explicit named relative paths only (NO blanket boolean delete-all),
//! and deleting any protected artifact requires explicit named approval listing every targeted
//! protected path plus a non-empty reason.

use crate::journal;
use crate::project::write_atomic;
use crate::session::Session;
use craft_anything_evidence::{ErrorCode, ToolError, sha256_hex};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

/// Artifact classification inside `<project.cany>/artifacts/`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactClassification {
    /// Ephemeral experimental patch attempts, temp dumps, test modifications (unprotected by default).
    Experiment,
    /// Verified baseline binaries or snapshots (protected by default).
    Baseline,
    /// Original target reference artifacts (protected by default).
    Original,
    /// Artifacts linked to ledger evidence (protected by default).
    Evidence,
    /// Rollback/backup snapshots (protected by default).
    Rollback,
    /// User-supplied scripts or files (protected by default).
    #[default]
    Userfile,
}

impl ArtifactClassification {
    /// Non-experiment artifacts are ALWAYS protected by default.
    pub const fn default_protected(self) -> bool {
        !matches!(self, ArtifactClassification::Experiment)
    }
}

/// Infer default classification from a relative path and whether it is linked to evidence.
pub fn infer_classification(relative_path: &str, has_evidence_ids: bool) -> ArtifactClassification {
    let low = relative_path.to_ascii_lowercase();
    if low.contains("baseline") {
        ArtifactClassification::Baseline
    } else if low.contains("rollback") || low.contains("backup") || low.ends_with(".bak") {
        ArtifactClassification::Rollback
    } else if has_evidence_ids || low.contains("evidence") {
        ArtifactClassification::Evidence
    } else if low.contains("original") {
        ArtifactClassification::Original
    } else if low.contains("patch_attempt")
        || low.contains("experiment")
        || low.contains("attempt")
        || low.contains("tmp")
        || low.contains("temp")
        || low.contains("test_mod")
    {
        ArtifactClassification::Experiment
    } else {
        ArtifactClassification::Userfile
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WorkspaceArtifactRecord {
    pub relative_path: String,
    pub classification: ArtifactClassification,
    pub protected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl WorkspaceArtifactRecord {
    /// Effective protection: explicit `protected == true` OR any non-`Experiment` classification.
    pub const fn is_effectively_protected(&self) -> bool {
        self.protected || self.classification.default_protected()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceArtifactsManifest {
    pub schema_version: String,
    pub artifacts: BTreeMap<String, WorkspaceArtifactRecord>,
}

/// Explicit named approval required to delete protected artifacts.
/// Blanket boolean deletion is forbidden: `approved_paths` MUST explicitly list every targeted
/// protected relative path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProtectedDeletionApproval {
    /// Must be explicitly `true`.
    pub approved: bool,
    /// Non-empty justification recorded in the audit trail.
    pub reason: String,
    /// Explicit list of normalized relative paths approved for deletion.
    pub approved_paths: Vec<String>,
}

/// Request to clean explicitly named relative artifact paths inside `<project.cany>/artifacts/`.
/// Intentionally omits any blanket `delete_all` / free boolean flag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CleanArtifactsRequest {
    /// Explicit non-empty list of relative paths inside `.cany/artifacts/` to remove.
    pub paths: Vec<String>,
    /// Required whenever any path in `paths` resolves to a protected artifact.
    #[serde(default)]
    pub approval: Option<ProtectedDeletionApproval>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CleanArtifactsResult {
    pub artifacts_root: String,
    pub removed_paths: Vec<String>,
    pub retained_count: usize,
}

/// Input for registering/writing an artifact under `<project.cany>/artifacts/`.
#[derive(Debug, Clone)]
pub struct RegisterArtifactInput {
    pub relative_path: String,
    pub classification: Option<ArtifactClassification>,
    pub protected_override: Option<bool>,
    pub content: Option<Vec<u8>>,
    pub evidence_ids: Vec<String>,
    pub workflow_id: Option<String>,
    pub step_id: Option<String>,
    pub notes: Option<String>,
}

/// Normalize and strictly validate a relative artifact path inside `.cany/artifacts/`.
/// Rejects empty paths, absolute paths, `..`, root/prefix components, and `manifest.json`.
pub fn normalize_relative_artifact_path(raw: &str) -> Result<String, ToolError> {
    let trimmed = raw.trim().replace('\\', "/");
    if trimmed.is_empty() {
        return Err(ToolError::invalid("Artifact relative_path must not be empty"));
    }
    let path = Path::new(&trimmed);
    if path.is_absolute() {
        return Err(ToolError::invalid(format!("Artifact path '{raw}' must be a relative path inside .cany/artifacts/, not an absolute path")));
    }
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_string_lossy();
                if s.is_empty() {
                    continue;
                }
                parts.push(s.into_owned());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ToolError::invalid(format!("Artifact path '{raw}' escapes .cany/artifacts/ (parent or root components are forbidden)")));
            }
        }
    }
    if parts.is_empty() {
        return Err(ToolError::invalid(format!("Artifact path '{raw}' does not name a file")));
    }
    let normalized = parts.join("/");
    if normalized == "manifest.json" {
        return Err(ToolError::invalid("manifest.json is a reserved metadata index and cannot be targeted directly"));
    }
    Ok(normalized)
}

fn artifacts_root(session: &Session) -> Result<PathBuf, ToolError> {
    let project = session.project.as_ref().ok_or_else(|| {
        ToolError::unavailable("Workspace artifacts require an open .cany project.").with_remediation("Open or create a .cany project first.")
    })?;
    Ok(project.root.join("artifacts"))
}

fn load_manifest(root: &Path) -> Result<WorkspaceArtifactsManifest, ToolError> {
    let path = root.join("manifest.json");
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| ToolError::new(ErrorCode::GarbledOutput, format!("Corrupt artifacts/manifest.json: {e}"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(WorkspaceArtifactsManifest { schema_version: "1.0.0".into(), artifacts: BTreeMap::new() }),
        Err(e) => Err(ToolError::io(path.display(), e)),
    }
}

fn save_manifest(root: &Path, manifest: &WorkspaceArtifactsManifest) -> Result<(), ToolError> {
    std::fs::create_dir_all(root).map_err(|e| ToolError::io(root.display(), e))?;
    let bytes = serde_json::to_vec_pretty(manifest).map_err(|e| ToolError::internal(e.to_string()))?;
    write_atomic(&root.join("manifest.json"), &bytes)
}

/// Register (and optionally write) a classified artifact inside `<project.cany>/artifacts/`.
pub fn register_artifact(session: &Session, input: RegisterArtifactInput) -> Result<WorkspaceArtifactRecord, ToolError> {
    let root = artifacts_root(session)?;
    let rel = normalize_relative_artifact_path(&input.relative_path)?;
    std::fs::create_dir_all(&root).map_err(|e| ToolError::io(root.display(), e))?;

    let full_path = root.join(&rel);
    if let Some(parent) = full_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| ToolError::io(parent.display(), e))?;
    }

    // Ensure no symlink escape.
    let canonical_root = root.canonicalize().map_err(|e| ToolError::io(root.display(), e))?;
    if let Some(parent) = full_path.parent() {
        let canonical_parent = parent.canonicalize().map_err(|e| ToolError::io(parent.display(), e))?;
        if !canonical_parent.starts_with(&canonical_root) {
            return Err(ToolError::new(ErrorCode::NoPermission, format!("Artifact path '{rel}' escapes .cany/artifacts/")));
        }
    }

    if let Some(bytes) = &input.content {
        write_atomic(&full_path, bytes)?;
    }

    let (sha256, size_bytes) = match std::fs::read(&full_path) {
        Ok(bytes) => (Some(sha256_hex(&bytes)), Some(bytes.len() as u64)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, None),
        Err(e) => return Err(ToolError::io(full_path.display(), e)),
    };

    let classification = input.classification.unwrap_or_else(|| infer_classification(&rel, !input.evidence_ids.is_empty()));

    // Non-experiment artifacts are always protected by default; caller cannot silently unprotect a non-experiment artifact.
    let protected = if classification.default_protected() { true } else { input.protected_override.unwrap_or(false) };

    let (_, date, time) = journal::now_utc();
    let now_iso = format!("{date}T{time}Z");
    let mut manifest = load_manifest(&root)?;
    let created_at = manifest.artifacts.get(&rel).map(|existing| existing.created_at.clone()).unwrap_or_else(|| now_iso.clone());

    let record = WorkspaceArtifactRecord {
        relative_path: rel.clone(),
        classification,
        protected,
        sha256,
        size_bytes,
        evidence_ids: input.evidence_ids,
        workflow_id: input.workflow_id,
        step_id: input.step_id,
        notes: input.notes,
        created_at,
        updated_at: now_iso,
    };

    manifest.artifacts.insert(rel, record.clone());
    save_manifest(&root, &manifest)?;
    Ok(record)
}

/// List all registered artifacts in `<project.cany>/artifacts/`.
pub fn list_artifacts(session: &Session, classification_filter: Option<ArtifactClassification>) -> Result<Vec<WorkspaceArtifactRecord>, ToolError> {
    let root = artifacts_root(session)?;
    let manifest = load_manifest(&root)?;
    let out = manifest.artifacts.into_values().filter(|a| classification_filter.is_none_or(|c| a.classification == c)).collect();
    Ok(out)
}

/// Clean explicitly named relative paths inside `<project.cany>/artifacts/`.
///
/// Enforces:
/// 1. `request.paths` MUST be non-empty (no blanket deletion).
/// 2. Every path MUST be a normalized relative path inside `.cany/artifacts/` (no symlink escape, no directories).
/// 3. Any protected artifact (every non-`Experiment` artifact, any untracked file, or any `Experiment`
///    artifact explicitly marked `protected = true`) requires `request.approval` with `approved == true`,
///    non-empty `reason`, AND `approval.approved_paths` explicitly naming THAT exact relative path.
/// 4. Validation is all-or-nothing: if any target fails authorization, ZERO files are deleted.
pub fn clean_artifacts(session: &Session, request: CleanArtifactsRequest) -> Result<CleanArtifactsResult, ToolError> {
    if request.paths.is_empty() {
        return Err(ToolError::invalid("Artifact cleanup requires explicit named relative paths; blanket deletion is prohibited."));
    }

    let root = artifacts_root(session)?;
    let canonical_root = match root.canonicalize() {
        Ok(p) => p,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(ToolError::new(ErrorCode::NotFound, "No artifacts directory exists in this .cany project."));
        }
        Err(e) => return Err(ToolError::io(root.display(), e)),
    };

    let mut manifest = load_manifest(&root)?;
    let mut normalized_targets = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in &request.paths {
        let rel = normalize_relative_artifact_path(raw)?;
        if seen.insert(rel.clone()) {
            normalized_targets.push(rel);
        }
    }

    // Normalize approved paths if approval was supplied.
    let approved_set: BTreeSet<String> = match &request.approval {
        Some(app) if app.approved && !app.reason.trim().is_empty() => {
            let mut set = BTreeSet::new();
            for p in &app.approved_paths {
                set.insert(normalize_relative_artifact_path(p)?);
            }
            set
        }
        _ => BTreeSet::new(),
    };

    // Pass 1: validate EVERY target before touching disk (atomic all-or-nothing guard).
    let mut protected_missing_approval = Vec::new();
    let mut resolved_targets = Vec::with_capacity(normalized_targets.len());

    for rel in &normalized_targets {
        let candidate = root.join(rel);
        let lstat = std::fs::symlink_metadata(&candidate).ok();
        if let Some(meta) = &lstat {
            if meta.file_type().is_symlink() {
                return Err(ToolError::new(ErrorCode::NoPermission, format!("Refusing to delete symlink artifact '{rel}'")));
            }
            if meta.is_dir() {
                return Err(ToolError::invalid(format!("Artifact cleanup only accepts file paths, not directory '{rel}'")));
            }
            let canonical = candidate.canonicalize().map_err(|e| ToolError::io(candidate.display(), e))?;
            if !canonical.starts_with(&canonical_root) {
                return Err(ToolError::new(ErrorCode::NoPermission, format!("Artifact path '{rel}' escapes .cany/artifacts/")));
            }
        } else if !manifest.artifacts.contains_key(rel) {
            return Err(ToolError::new(ErrorCode::NotFound, format!("Unknown artifact '{rel}'")));
        }

        // Untracked files default to protected Userfile.
        let is_protected = manifest.artifacts.get(rel).map(WorkspaceArtifactRecord::is_effectively_protected).unwrap_or(true);

        if is_protected && !approved_set.contains(rel) {
            protected_missing_approval.push(rel.clone());
        }
        resolved_targets.push((rel.clone(), candidate));
    }

    if !protected_missing_approval.is_empty() {
        return Err(ToolError::new(
            ErrorCode::ConsentRequired,
            format!(
                "Protected artifact(s) cannot be deleted without explicit named approval (approved=true, non-empty reason, and exact path in approval.approved_paths): {}",
                protected_missing_approval.join(", ")
            ),
        )
        .with_remediation("Provide approval.approved=true, a non-empty reason, and list each protected relative path explicitly in approval.approved_paths.")
        .with_details(serde_json::json!({
            "protected_paths": protected_missing_approval,
        })));
    }

    // Pass 2: unlink approved targets and update manifest.
    let mut removed_paths = Vec::new();
    for (rel, path) in resolved_targets {
        if path.exists() {
            std::fs::remove_file(&path).map_err(|e| ToolError::io(path.display(), e))?;
        }
        manifest.artifacts.remove(&rel);
        removed_paths.push(rel);
    }

    save_manifest(&root, &manifest)?;
    Ok(CleanArtifactsResult { artifacts_root: root.display().to_string(), removed_paths, retained_count: manifest.artifacts.len() })
}
