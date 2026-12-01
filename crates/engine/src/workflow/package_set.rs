//! Split APK `package-set.json` manifest validation and cumulative build-artifact lineage.

use crate::journal;
use crate::session::Session;
use crate::workflow::acceptance::validate_deployment_constraints;
use crate::workflow::contracts::{
    BuildArtifactRecord, BuildSignatureInfo, BuildVerificationResult, CumulativePatchRecord, DependencyScope, PackageSetManifest, PackageSetMemberInfo,
    PatchStatus, RuntimeVerificationStatus, VerificationStatus, WorkflowDependencyRecord, WorkflowRecord,
};
use craft_anything_evidence::{ErrorCode, ToolError, resolve_invalidated_ids, sha256_hex};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

/// Maximum accepted size for a `package-set.json` manifest (1 MiB).
pub const MAX_PACKAGE_SET_MANIFEST_BYTES: u64 = 1024 * 1024;

/// Verified Split APK package-set manifest and canonical member paths.
#[derive(Debug, Clone)]
pub struct ValidatedPackageSetManifest {
    pub manifest: PackageSetManifest,
    pub manifest_sha256: String,
    pub manifest_dir: PathBuf,
    pub member_paths: BTreeMap<String, PathBuf>,
}

/// Deterministic aggregate SHA-256 of a Split APK package set:
/// members sorted ascending by `name`, joined as `<name>:<sha256_lower>` with `\n`.
pub fn compute_package_set_sha256(members: &[PackageSetMemberInfo]) -> String {
    let mut pairs: Vec<(&str, String)> = members.iter().map(|m| (m.name.as_str(), m.sha256.to_ascii_lowercase())).collect();
    pairs.sort_by(|a, b| a.0.cmp(b.0));
    let joined = pairs.into_iter().map(|(name, hash)| format!("{name}:{hash}")).collect::<Vec<_>>().join("\n");
    sha256_hex(joined.as_bytes())
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_member_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 128 && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_safe_relative_filename(filename: &str) -> bool {
    if filename.trim().is_empty() {
        return false;
    }
    let path = Path::new(filename);
    if path.is_absolute() {
        return false;
    }
    path.components().all(|c| matches!(c, Component::Normal(_)))
}

fn stream_file_sha256_and_size(path: &Path) -> Result<(String, u64), ToolError> {
    use sha2::{Digest, Sha256};
    let mut file = std::fs::File::open(path).map_err(|e| ToolError::io(path.display(), e))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| ToolError::io(path.display(), e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

/// Parse and verify a Split APK `package-set.json` manifest on disk.
/// Checks manifest size cap, schema invariants, exactly one `base` member, symlink containment,
/// per-member size & SHA-256, and aggregate `set_sha256`.
pub fn parse_and_validate_package_set_manifest(manifest_path: &Path) -> Result<ValidatedPackageSetManifest, ToolError> {
    let meta = std::fs::metadata(manifest_path).map_err(|e| ToolError::io(manifest_path.display(), e))?;
    if !meta.is_file() {
        return Err(ToolError::invalid(format!("{} is not a regular file", manifest_path.display())));
    }
    if meta.len() > MAX_PACKAGE_SET_MANIFEST_BYTES {
        return Err(ToolError::new(ErrorCode::OverLimit, format!("package-set.json exceeds 1 MiB limit ({} bytes)", meta.len())));
    }

    let raw_bytes = std::fs::read(manifest_path).map_err(|e| ToolError::io(manifest_path.display(), e))?;
    let manifest_sha256 = sha256_hex(&raw_bytes);

    // Support both string and integer versionCode in JSON.
    let mut raw_val: serde_json::Value =
        serde_json::from_slice(&raw_bytes).map_err(|e| ToolError::new(ErrorCode::GarbledOutput, format!("Invalid package-set.json: {e}")))?;
    if let Some(obj) = raw_val.as_object_mut()
        && let Some(vc) = obj.get("versionCode").or_else(|| obj.get("version_code")).cloned()
        && let Some(num) = vc.as_i64().or_else(|| vc.as_u64().and_then(|u| i64::try_from(u).ok()))
    {
        obj.insert("versionCode".into(), serde_json::Value::String(num.to_string()));
    }

    let manifest: PackageSetManifest =
        serde_json::from_value(raw_val).map_err(|e| ToolError::new(ErrorCode::GarbledOutput, format!("Malformed package-set.json: {e}")))?;

    if manifest.format != "apk_package_set" {
        return Err(ToolError::invalid(format!("Unsupported package-set format '{}'; expected 'apk_package_set'", manifest.format)));
    }
    if manifest.package.trim().is_empty() {
        return Err(ToolError::invalid("package-set.json requires a non-empty 'package' name"));
    }
    if manifest.version_code.trim().is_empty() {
        return Err(ToolError::invalid("package-set.json requires a non-empty 'versionCode'"));
    }
    if !is_valid_sha256_hex(&manifest.set_sha256) {
        return Err(ToolError::invalid("package-set.json 'set_sha256' must be a 64-character hex SHA-256"));
    }
    if manifest.members.is_empty() {
        return Err(ToolError::invalid("package-set.json must declare at least one APK member"));
    }

    let manifest_dir = manifest_path
        .parent()
        .ok_or_else(|| ToolError::invalid("package-set.json has no parent directory"))?
        .canonicalize()
        .map_err(|e| ToolError::io(manifest_path.display(), e))?;

    let mut seen_names = BTreeSet::new();
    let mut base_count = 0usize;
    let mut member_paths = BTreeMap::new();

    for m in &manifest.members {
        if !is_valid_member_name(&m.name) {
            return Err(ToolError::invalid(format!("Invalid package-set member name '{}'", m.name)));
        }
        if !seen_names.insert(m.name.clone()) {
            return Err(ToolError::invalid(format!("Duplicate package-set member '{}'", m.name)));
        }
        if m.name == "base" {
            base_count += 1;
        }
        if !is_valid_sha256_hex(&m.sha256) {
            return Err(ToolError::invalid(format!("Member '{}' has invalid SHA-256 '{}'", m.name, m.sha256)));
        }
        if !is_safe_relative_filename(&m.filename) {
            return Err(ToolError::invalid(format!(
                "Member '{}' filename '{}' must be a safe relative path inside the manifest directory",
                m.name, m.filename
            )));
        }

        let candidate = manifest_dir.join(&m.filename);
        let canonical = candidate.canonicalize().map_err(|e| ToolError::io(candidate.display(), e))?;
        if !canonical.starts_with(&manifest_dir) {
            return Err(ToolError::new(
                ErrorCode::NoPermission,
                format!("Member '{}' path '{}' escapes package-set directory via symlink", m.name, m.filename),
            ));
        }

        let (actual_hash, actual_size) = stream_file_sha256_and_size(&canonical)?;
        if actual_size != m.size {
            return Err(ToolError::new(ErrorCode::FileHashMismatch, format!("Member '{}' size mismatch: manifest={} disk={}", m.name, m.size, actual_size)));
        }
        if !actual_hash.eq_ignore_ascii_case(&m.sha256) {
            return Err(ToolError::new(
                ErrorCode::FileHashMismatch,
                format!("Member '{}' SHA-256 mismatch: manifest={} disk={}", m.name, m.sha256, actual_hash),
            ));
        }
        member_paths.insert(m.name.clone(), canonical);
    }

    if base_count != 1 {
        return Err(ToolError::invalid(format!("package-set.json must declare exactly one 'base' member, found {base_count}")));
    }

    let computed_set_sha = compute_package_set_sha256(&manifest.members);
    if !computed_set_sha.eq_ignore_ascii_case(&manifest.set_sha256) {
        return Err(ToolError::new(
            ErrorCode::FileHashMismatch,
            format!("package-set.json aggregate set_sha256 mismatch: manifest={} computed={}", manifest.set_sha256, computed_set_sha),
        ));
    }

    Ok(ValidatedPackageSetManifest { manifest, manifest_sha256, manifest_dir, member_paths })
}

/// Request to retire an existing active patch in a new derivative build.
#[derive(Debug, Clone)]
pub struct PatchRetirement {
    pub patch_id: String,
    pub reason: String,
}

fn byte_len_of_hex(hex_str: &str, label: &str) -> Result<u64, ToolError> {
    let trimmed = hex_str.trim();
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ToolError::invalid(format!("{label} must be non-empty even-length hex bytes")));
    }
    Ok((trimmed.len() / 2) as u64)
}

/// Accumulate cumulative patches from a parent build without mutating history.
/// Rejects silent `patch_id` collisions (must explicitly retire with a reason and use a new id)
/// and rejects overlapping active byte spans on the same `(package_member, member_path)`.
pub fn accumulate_patches(
    parent_patches: &[CumulativePatchRecord],
    new_patches: Vec<CumulativePatchRecord>,
    retirements: &[PatchRetirement],
    build_id: &str,
    now_iso: &str,
) -> Result<Vec<CumulativePatchRecord>, ToolError> {
    let mut accumulated: Vec<CumulativePatchRecord> = parent_patches.to_vec();

    for ret in retirements {
        if ret.reason.trim().is_empty() {
            return Err(ToolError::invalid(format!("Retiring patch '{}' requires a non-empty retirement_reason", ret.patch_id)));
        }
        let target = accumulated
            .iter_mut()
            .find(|p| p.patch_id == ret.patch_id && p.status == PatchStatus::Active)
            .ok_or_else(|| ToolError::invalid(format!("No active parent patch '{}' to retire", ret.patch_id)))?;
        target.status = PatchStatus::Retired;
        target.retirement_reason = Some(ret.reason.trim().to_string());
        target.retired_at = Some(now_iso.to_string());
        target.retired_in_build_id = Some(build_id.to_string());
    }

    let existing_ids: BTreeSet<String> = accumulated.iter().map(|p| p.patch_id.clone()).collect();
    let mut seen_new_ids = BTreeSet::new();

    for mut patch in new_patches {
        if patch.patch_id.trim().is_empty() {
            return Err(ToolError::invalid("Cumulative patch requires a non-empty patch_id"));
        }
        if existing_ids.contains(&patch.patch_id) || !seen_new_ids.insert(patch.patch_id.clone()) {
            return Err(ToolError::invalid(format!(
                "Patch id '{}' collides with an existing patch. Retire the old patch with a reason and assign a new patch_id.",
                patch.patch_id
            )));
        }
        let orig_len = byte_len_of_hex(&patch.original_bytes, "original_bytes")?;
        let exp_len = byte_len_of_hex(&patch.expected_bytes, "expected_bytes")?;
        if orig_len != exp_len {
            return Err(ToolError::invalid(format!(
                "Patch '{}' original_bytes ({orig_len} B) and expected_bytes ({exp_len} B) length mismatch",
                patch.patch_id
            )));
        }
        patch.status = PatchStatus::Active;
        if patch.created_at.trim().is_empty() {
            patch.created_at = now_iso.to_string();
        }
        accumulated.push(patch);
    }

    // Check overlapping spans among all active patches sharing the same (package_member, member_path).
    let active: Vec<&CumulativePatchRecord> = accumulated.iter().filter(|p| p.status == PatchStatus::Active).collect();
    for i in 0..active.len() {
        let a = active[i];
        let a_len = byte_len_of_hex(&a.expected_bytes, "expected_bytes")?;
        let a_end = a.offset.saturating_add(a_len);
        for b in active.iter().skip(i + 1) {
            if a.package_member == b.package_member && a.member_path == b.member_path {
                let b_len = byte_len_of_hex(&b.expected_bytes, "expected_bytes")?;
                let b_end = b.offset.saturating_add(b_len);
                if a.offset < b_end && b.offset < a_end {
                    return Err(ToolError::invalid(format!(
                        "Active patches '{}' ([{}..{})) and '{}' ([{}..{})) overlap on the same target member",
                        a.patch_id, a.offset, a_end, b.patch_id, b.offset, b_end
                    )));
                }
            }
        }
    }

    Ok(accumulated)
}

/// Parameters for registering a derivative build in workflow lineage.
#[derive(Debug, Clone)]
pub struct RegisterBuildLineageInput {
    pub target_path: String,
    pub output_sha256: Option<String>,
    pub original_sha256: String,
    pub parent_sha256: String,
    pub parent_build_id: Option<String>,
    pub target_version: Option<String>,
    pub abi: Option<String>,
    pub architecture: Option<String>,
    pub new_patches: Vec<CumulativePatchRecord>,
    pub retirements: Vec<PatchRetirement>,
    pub signature: BuildSignatureInfo,
    pub scope: Option<DependencyScope>,
    pub delivery_mode: Option<String>,
    pub dependencies: Vec<WorkflowDependencyRecord>,
    pub evidence_ids: Vec<String>,
    pub runtime_evidence_ids: Vec<String>,
    pub package_set_path: Option<PathBuf>,
}

/// Validate and register a build artifact record (including optional Split APK `package-set.json`)
/// into `workflow.build_lineage`.
pub fn register_build_lineage(session: &Session, workflow: &mut WorkflowRecord, input: RegisterBuildLineageInput) -> Result<BuildArtifactRecord, ToolError> {
    let (_, date, time) = journal::now_utc();
    let now_iso = format!("{date}T{time}Z");

    let effective_scope = input.scope.unwrap_or_else(|| {
        if workflow.target_device_constraints.as_ref().is_some_and(|c| c.requires_standalone) { DependencyScope::Delivery } else { DependencyScope::Experiment }
    });

    // Enforce deployment constraints before registering a delivery artifact.
    validate_deployment_constraints(workflow, effective_scope == DependencyScope::Delivery, input.delivery_mode.as_deref(), &input.dependencies)?;

    // Optional Split APK package-set.json validation.
    let validated_pkg_set = match &input.package_set_path {
        Some(path) => Some(parse_and_validate_package_set_manifest(path)?),
        None => None,
    };

    let output_sha256 = match (&validated_pkg_set, &input.output_sha256) {
        (Some(pkg), Some(explicit)) if !explicit.eq_ignore_ascii_case(&pkg.manifest.set_sha256) => {
            return Err(ToolError::invalid(format!("output_sha256 ({explicit}) does not match package-set.json set_sha256 ({})", pkg.manifest.set_sha256)));
        }
        (Some(pkg), _) => pkg.manifest.set_sha256.clone(),
        (None, Some(explicit)) if is_valid_sha256_hex(explicit) => explicit.to_ascii_lowercase(),
        (None, _) => return Err(ToolError::invalid("A 64-char hex output_sha256 or a valid package_set_path is required")),
    };

    let parent_patches: Vec<CumulativePatchRecord> = match &input.parent_build_id {
        Some(pid) => workflow
            .build_lineage
            .iter()
            .find(|b| b.build_id == *pid)
            .ok_or_else(|| ToolError::invalid(format!("Unknown parent_build_id '{pid}'")))?
            .cumulative_patches
            .clone(),
        None => Vec::new(),
    };

    let build_id = format!("bld_{}_{}", workflow.build_lineage.len() + 1, &output_sha256[..8]);
    let cumulative_patches = accumulate_patches(&parent_patches, input.new_patches, &input.retirements, &build_id, &now_iso)?;
    let active_patch_count = cumulative_patches.iter().filter(|p| p.status == PatchStatus::Active).count();

    // Runtime evidence must exist, be unrefuted/non-stale, and bind to exact `output_sha256`.
    let ledger_records: Vec<craft_anything_evidence::Evidence> = session.ledger().cloned().collect();
    let invalidated = resolve_invalidated_ids(ledger_records.iter());

    let (runtime_status, overall_status, failure_reason) = if input.runtime_evidence_ids.is_empty() {
        (RuntimeVerificationStatus::Pending, VerificationStatus::Unverified, None)
    } else {
        let mut runtime_ok = true;
        let mut fail_msg = None;
        for ev_id in &input.runtime_evidence_ids {
            let ev = session.resolve_evidence(ev_id)?;
            if let Some(by) = invalidated.get(ev_id) {
                runtime_ok = false;
                fail_msg = Some(format!("Runtime evidence {ev_id} was invalidated by {by}"));
                break;
            }
            match ev.effective_sha256() {
                Some(h) if h.eq_ignore_ascii_case(&output_sha256) => {}
                Some(other) => {
                    runtime_ok = false;
                    fail_msg = Some(format!(
                        "Runtime evidence {ev_id} is bound to sha256 {other}, not derivative output_sha256 {output_sha256}; prior revision runtime evidence cannot be inherited."
                    ));
                    break;
                }
                None => {
                    runtime_ok = false;
                    fail_msg = Some(format!("Runtime evidence {ev_id} lacks artifact sha256 binding to derivative output_sha256 {output_sha256}"));
                    break;
                }
            }
        }
        if runtime_ok {
            (RuntimeVerificationStatus::Verified, VerificationStatus::Verified, None)
        } else {
            (RuntimeVerificationStatus::Failed, VerificationStatus::Failed, fail_msg)
        }
    };

    let record = BuildArtifactRecord {
        build_id,
        workflow_id: workflow.id.clone(),
        target_path: input.target_path,
        output_sha256,
        original_sha256: input.original_sha256,
        parent_sha256: input.parent_sha256,
        parent_build_id: input.parent_build_id,
        target_version: input.target_version,
        abi: input.abi,
        architecture: input.architecture,
        cumulative_patches,
        signature: input.signature,
        verification_result: BuildVerificationResult {
            status: overall_status,
            static_status: VerificationStatus::Verified,
            runtime_status,
            verified_at: (overall_status == VerificationStatus::Verified).then(|| now_iso.clone()),
            conditions: None,
            checked_patches_count: active_patch_count,
            failed_patch_id: None,
            failure_reason,
        },
        target_device_constraints: workflow.target_device_constraints.clone(),
        scope: effective_scope,
        delivery_mode: input.delivery_mode,
        dependencies: input.dependencies,
        evidence_ids: input.evidence_ids,
        runtime_evidence_ids: input.runtime_evidence_ids,
        package_set: validated_pkg_set.as_ref().map(|v| v.manifest.clone()),
        manifest_sha256: validated_pkg_set.map(|v| v.manifest_sha256),
        created_at: now_iso.clone(),
        updated_at: now_iso,
    };

    workflow.build_lineage.push(record.clone());
    Ok(record)
}
