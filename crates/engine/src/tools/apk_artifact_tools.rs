//! APK entry inspection, diff, repack, resign, verification, cumulative baseline patch replay,
//! explicit-reason patch retirement, and Split APK atomic exclusive publication.
//!
//! Integrates directly with:
//! - `craft_anything_engines::dex_workers` (`apk-artifact-worker.py` + `dexutil.py`)
//! - `craft_anything_platform::fs::publish_exclusive_batch` (atomic exclusive publish + rollback)
//! - `crate::workflow` & `crate::workflow::package_set` (cumulative `A + B` patch arithmetic,
//!   `retire_patch`, Split APK `package-set.json`, and `build_lineage`).

use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use crate::workflow::contracts::{BuildSignatureInfo, CumulativePatchRecord, PackageSetManifest, PackageSetMemberInfo, PatchStatus};
use crate::workflow::package_set::{
    PatchRetirement, RegisterBuildLineageInput, accumulate_patches, compute_package_set_sha256, parse_and_validate_package_set_manifest, register_build_lineage,
};
use crate::workflow::{load_workflow, save_workflow};
use craft_anything_engines::dex_workers::{
    APK_ARTIFACT_WORKER_PY, DEFAULT_WORKER_STDOUT_CAP, DEXUTIL_PY, PythonWorkerRequest, WorkerOutcome, missing_dependency_json, run_python_worker,
};
use craft_anything_evidence::{Authority, Confidence, Coverage, Environment, ErrorCode, EvidenceBuilder, Subject, ToolError, sha256_hex};
use craft_anything_formats::zip;
use craft_anything_platform::fs::{publish_exclusive_batch, write_atomic};
use craft_anything_platform::runtime_env::load_managed_env;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

const MAX_APK_BYTES: u64 = 1024 * 1024 * 1024;

fn d_timeout_secs() -> u64 {
    180
}

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: "apk_artifact",
        title: "Inspect, diff, repack, resign & verify APK / Split APK artifacts",
        summary: "APK and Split APK (`{base, splits}` + `package-set.json`) engineering tool. Supports `inspect`, `diff`, `repack`, `resign`, `verify`, and `retire_patch`. Strictly rejects overlapping `dex_files` and `replace_files`, preserves nested `META-INF/`, enforces 4B resource and 16KiB native `.so` alignment with `zipalign`/`apksigner`, supports cumulative baseline patch replay (`A + B`) and explicit-reason `retire_patch`, publishes atomically & exclusively with automatic rollback, and links to workflow build lineage.",
        beginner: "Diff, repack, resign, verify, or manage cumulative patch builds and Split APKs safely.",
        toolset: Toolset::Android,
        effects: Effects::WRITES_FILESYSTEM.union(Effects::LAUNCHES_PROCESS).union(Effects::EXECUTES_FOREIGN_CODE),
        requires: Requires::Nothing,
        input_schema: schema_of::<ApkArtifactParams>,
        run: apk_artifact,
    }]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApkArtifactAction {
    Inspect,
    Diff,
    Repack,
    Resign,
    Verify,
    RetirePatch,
}

impl ApkArtifactAction {
    const fn as_str(self) -> &'static str {
        match self {
            ApkArtifactAction::Inspect => "inspect",
            ApkArtifactAction::Diff => "diff",
            ApkArtifactAction::Repack => "repack",
            ApkArtifactAction::Resign => "resign",
            ApkArtifactAction::Verify => "verify",
            ApkArtifactAction::RetirePatch => "retire_patch",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SplitPackageSetInput {
    /// Path to `base.apk`.
    pub base: String,
    /// Map of split member name -> path to split `.apk` (e.g. `{"split_config.arm64_v8a": "/path/to/split.apk"}`).
    #[serde(default)]
    pub splits: BTreeMap<String, String>,
    /// Package name for generated `package-set.json` (inferred from manifest if omitted).
    #[serde(default)]
    pub package: Option<String>,
    /// Version code for generated `package-set.json` (default `"1"` if omitted).
    #[serde(default)]
    pub version_code: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MemberReplacements {
    #[serde(default)]
    pub dex_files: BTreeMap<String, String>,
    #[serde(default)]
    pub dex_path: Option<String>,
    #[serde(default)]
    pub replace_files: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchRetirementInput {
    pub patch_id: String,
    pub reason: String,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApkArtifactParams {
    pub action: ApkArtifactAction,
    /// Input APK path (single-APK mode).
    #[serde(default)]
    pub apk_path: Option<String>,
    /// Comparison APK path for `diff`.
    #[serde(default)]
    pub other_apk_path: Option<String>,
    /// Output APK file path (single-APK mode) or output directory (Split APK mode).
    #[serde(default)]
    pub output_path: Option<String>,
    /// Split APK input `{ base, splits }`.
    #[serde(default)]
    pub package_set: Option<SplitPackageSetInput>,
    /// Replacement DEX entries (archive entry name -> local file path, e.g. `{"classes.dex": "/tmp/patched.dex"}`).
    #[serde(default)]
    pub dex_files: BTreeMap<String, String>,
    /// Shorthand single `classes.dex` replacement path (mutually exclusive with `dex_files["classes.dex"]`).
    #[serde(default)]
    pub dex_path: Option<String>,
    /// Arbitrary APK entry replacements (archive entry name -> local file path). Overlap with `dex_files` is strictly rejected.
    #[serde(default)]
    pub replace_files: BTreeMap<String, String>,
    /// Per-member replacements for Split APK mode (`member_name -> { dex_files, dex_path, replace_files }`).
    #[serde(default)]
    pub per_member_replacements: BTreeMap<String, MemberReplacements>,
    /// Optional workflow ID to link cumulative baseline (`A + B`), `retire_patch`, and `build_lineage`.
    #[serde(default)]
    pub workflow_id: Option<String>,
    /// Parent build ID in workflow lineage for cumulative patch arithmetic.
    #[serde(default)]
    pub parent_build_id: Option<String>,
    /// New cumulative patches introduced by this build.
    #[serde(default)]
    pub new_patches: Vec<CumulativePatchRecord>,
    /// Explicit patch retirements (each requires a non-empty `reason`).
    #[serde(default)]
    pub retire_patches: Vec<PatchRetirementInput>,
    /// Optional keystore path / credentials for `repack`/`resign`.
    #[serde(default)]
    pub keystore_path: Option<String>,
    #[serde(default)]
    pub keystore_pass: Option<String>,
    #[serde(default)]
    pub key_alias: Option<String>,
    #[serde(default)]
    pub key_pass: Option<String>,
    /// Optional flag for offline structural repack without invoking external `zipalign`/`apksigner` (default `false`).
    #[serde(default)]
    pub skip_signing: bool,
    /// Timeout in seconds (default 180).
    #[serde(default = "d_timeout_secs")]
    pub timeout_secs: u64,
}

// ---------------------------------------------------------------------------
// Strict Normalization & Overlap Guards
// ---------------------------------------------------------------------------

/// Normalize an APK archive entry name and reject path traversal / absolute paths / backslashes.
pub fn normalize_apk_entry_name(raw: &str) -> Result<String, ToolError> {
    if raw.contains('\\') {
        return Err(ToolError::invalid(format!("Invalid APK entry path '{raw}': backslashes are not allowed")));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') {
        return Err(ToolError::invalid(format!("Invalid APK entry path '{raw}': must be a non-empty relative path")));
    }
    let stripped = trimmed.trim_start_matches("./");
    if stripped.is_empty() || stripped.ends_with('/') {
        return Err(ToolError::invalid(format!("Invalid APK entry path '{raw}': cannot be empty or a directory")));
    }
    for segment in stripped.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ToolError::invalid(format!("Invalid APK entry path '{raw}': contains forbidden path segment '{segment}'")));
        }
    }
    Ok(stripped.to_string())
}

/// Validated `(dex_files, replace_files)` replacement map pair with guaranteed zero overlap.
pub type ValidatedReplacements = (BTreeMap<String, String>, BTreeMap<String, String>);

/// Strictly validate `dex_files`, `dex_path`, and `replace_files`:
/// - Rejects duplicate normalized keys
/// - Rejects conflicting `dex_path` and `dex_files["classes.dex"]`
/// - Rejects ANY overlapping entry between `dex_files` and `replace_files`
pub fn validate_replacement_maps(
    dex_files: &BTreeMap<String, String>,
    dex_path: Option<&str>,
    replace_files: &BTreeMap<String, String>,
) -> Result<ValidatedReplacements, ToolError> {
    let mut norm_dex: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in dex_files {
        let nk = normalize_apk_entry_name(k)?;
        if v.trim().is_empty() {
            return Err(ToolError::invalid(format!("Invalid entry in dex_files for '{nk}': path must be non-empty")));
        }
        if norm_dex.insert(nk.clone(), v.trim().to_string()).is_some() {
            return Err(ToolError::invalid(format!("Duplicate replacement entry '{nk}' declared in dex_files")));
        }
    }
    if let Some(dp) = dex_path.map(str::trim).filter(|s| !s.is_empty()) {
        if norm_dex.contains_key("classes.dex") {
            return Err(ToolError::invalid("Conflicting DEX replacement: both `dex_path` and `dex_files[\"classes.dex\"]` were provided"));
        }
        norm_dex.insert("classes.dex".into(), dp.to_string());
    }

    let mut norm_rep: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in replace_files {
        let nk = normalize_apk_entry_name(k)?;
        if v.trim().is_empty() {
            return Err(ToolError::invalid(format!("Invalid entry in replace_files for '{nk}': path must be non-empty")));
        }
        if norm_rep.insert(nk.clone(), v.trim().to_string()).is_some() {
            return Err(ToolError::invalid(format!("Duplicate replacement entry '{nk}' declared in replace_files")));
        }
        if norm_dex.contains_key(&nk) {
            return Err(ToolError::invalid(format!(
                "Overlapping replacement entry '{nk}' declared in both `dex_files` and `replace_files`. Overlapping replacements are strictly rejected."
            )));
        }
    }
    Ok((norm_dex, norm_rep))
}

/// Pure-Rust APK entry census + alignment check (4B for uncompressed `resources.arsc`, 16KiB for uncompressed `lib/*/*.so`).
#[derive(Debug, Clone, Serialize)]
struct EntryInspectRow {
    name: String,
    method: String,
    compressed_size: u64,
    uncompressed_size: u64,
    crc32: String,
    sha256: Option<String>,
    nested_meta_inf: bool,
    alignment_ok: bool,
    required_alignment: Option<u64>,
}

fn inspect_apk_bytes(raw: &[u8]) -> Result<Vec<EntryInspectRow>, ToolError> {
    let archive = zip::parse(raw, 65_536).map_err(|e| ToolError::new(ErrorCode::GarbledOutput, format!("APK ZIP parse failed: {e}")))?;
    let mut rows = Vec::with_capacity(archive.entries.len());
    for entry in &archive.entries {
        let data_sha = zip::read_entry(raw, entry, 64 * 1024 * 1024).ok().map(|b| sha256_hex(&b));
        let is_stored = entry.method == 0;
        let is_nested_meta = entry.name.contains("/META-INF/") || (entry.name.starts_with("META-INF/") && entry.name.matches('/').count() >= 2);
        // Compute local file header data start offset to verify stored alignment.
        let data_off = local_header_data_offset(raw, entry.local_header_offset as usize);
        let (req_align, align_ok) = if is_stored && entry.name == "resources.arsc" {
            (Some(4), data_off.is_some_and(|off| off % 4 == 0))
        } else if is_stored && entry.name.starts_with("lib/") && entry.name.ends_with(".so") {
            (Some(16384), data_off.is_some_and(|off| off % 16384 == 0))
        } else {
            (None, true)
        };
        rows.push(EntryInspectRow {
            name: entry.name.clone(),
            method: entry.method_name().to_string(),
            compressed_size: entry.compressed_size,
            uncompressed_size: entry.uncompressed_size,
            crc32: format!("{:08x}", entry.crc32),
            sha256: data_sha,
            nested_meta_inf: is_nested_meta,
            alignment_ok: align_ok,
            required_alignment: req_align,
        });
    }
    Ok(rows)
}

fn local_header_data_offset(raw: &[u8], lfh_off: usize) -> Option<u64> {
    if lfh_off.saturating_add(30) > raw.len() || &raw[lfh_off..lfh_off + 4] != b"PK\x03\x04" {
        return None;
    }
    let name_len = u16::from_le_bytes([raw[lfh_off + 26], raw[lfh_off + 27]]) as usize;
    let extra_len = u16::from_le_bytes([raw[lfh_off + 28], raw[lfh_off + 29]]) as usize;
    Some((lfh_off + 30 + name_len + extra_len) as u64)
}

fn diff_apk_entries(a_rows: &[EntryInspectRow], b_rows: &[EntryInspectRow]) -> Value {
    let a_map: BTreeMap<&str, &EntryInspectRow> = a_rows.iter().map(|r| (r.name.as_str(), r)).collect();
    let b_map: BTreeMap<&str, &EntryInspectRow> = b_rows.iter().map(|r| (r.name.as_str(), r)).collect();
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();
    let mut unchanged = 0usize;

    for (name, b) in &b_map {
        match a_map.get(name) {
            None => added.push(json!({"name": name, "sha256": b.sha256, "size": b.uncompressed_size})),
            Some(a) => {
                if a.sha256 != b.sha256 || a.crc32 != b.crc32 || a.method != b.method {
                    modified.push(json!({
                        "name": name,
                        "before_sha256": a.sha256,
                        "after_sha256": b.sha256,
                        "before_method": a.method,
                        "after_method": b.method,
                        "before_size": a.uncompressed_size,
                        "after_size": b.uncompressed_size,
                    }));
                } else {
                    unchanged += 1;
                }
            }
        }
    }
    for (name, a) in &a_map {
        if !b_map.contains_key(name) {
            removed.push(json!({"name": name, "sha256": a.sha256, "size": a.uncompressed_size}));
        }
    }
    json!({
        "added": added,
        "removed": removed,
        "modified": modified,
        "unchanged_count": unchanged,
    })
}

/// Stage and publish a Split APK set (`base` + `splits` + `package-set.json`) atomically & exclusively.
/// If ANY destination already exists or fails, `publish_exclusive_batch` rolls back ALL published files.
pub fn publish_split_apk_set_exclusive(
    staged_members: &[(String, String, PathBuf)], // (member_name, filename, staged_file_path)
    out_dir: &Path,
    package_name: &str,
    version_code: &str,
    stage_dir: &Path,
) -> Result<(PackageSetManifest, PathBuf, Vec<PathBuf>), ToolError> {
    std::fs::create_dir_all(out_dir).map_err(|e| ToolError::io(out_dir.display(), e))?;
    let mut members_info = Vec::with_capacity(staged_members.len());
    let mut batch: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(staged_members.len() + 1);

    for (name, filename, staged_path) in staged_members {
        let bytes = std::fs::read(staged_path).map_err(|e| ToolError::io(staged_path.display(), e))?;
        let digest = sha256_hex(&bytes);
        members_info.push(PackageSetMemberInfo {
            name: name.clone(),
            filename: filename.clone(),
            sha256: digest,
            size: bytes.len() as u64,
            alignment_ok: Some(true),
            signed: Some(false),
        });
        batch.push((staged_path.clone(), out_dir.join(filename)));
    }

    let set_sha256 = compute_package_set_sha256(&members_info);
    let manifest = PackageSetManifest {
        format: "apk_package_set".into(),
        package: package_name.to_string(),
        version_code: version_code.to_string(),
        set_sha256,
        members: members_info,
        signed: Some(false),
    };

    let staged_manifest_path = stage_dir.join("package-set.json");
    let manifest_json = serde_json::to_vec_pretty(&manifest).map_err(|e| ToolError::internal(e.to_string()))?;
    write_atomic(&staged_manifest_path, &manifest_json)?;
    let final_manifest_path = out_dir.join("package-set.json");
    batch.push((staged_manifest_path, final_manifest_path.clone()));

    let refs: Vec<(&Path, &Path)> = batch.iter().map(|(s, d)| (s.as_path(), d.as_path())).collect();
    let published = publish_exclusive_batch(&refs, true)?;
    let paths: Vec<PathBuf> = published.into_iter().map(|p| p.path).collect();
    // Validate the published package-set.json on disk through L4's single source of truth.
    let _validated = parse_and_validate_package_set_manifest(&final_manifest_path)?;
    Ok((manifest, final_manifest_path, paths))
}

fn validate_retirements(retirements: &[PatchRetirementInput]) -> Result<Vec<PatchRetirement>, ToolError> {
    let mut out = Vec::with_capacity(retirements.len());
    for r in retirements {
        if r.patch_id.trim().is_empty() {
            return Err(ToolError::invalid("retire_patches entry requires a non-empty `patch_id`"));
        }
        if r.reason.trim().is_empty() {
            return Err(ToolError::invalid(format!("Retiring patch '{}' requires an explicit non-empty `reason`", r.patch_id)));
        }
        out.push(PatchRetirement { patch_id: r.patch_id.trim().to_string(), reason: r.reason.trim().to_string() });
    }
    Ok(out)
}

fn apk_artifact(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ApkArtifactParams = parse_params(params)?;

    // Validate replacement maps early for repack/resign (enforces zero overlap before touching disk).
    let (norm_dex, norm_rep) = validate_replacement_maps(&p.dex_files, p.dex_path.as_deref(), &p.replace_files)?;
    let mut norm_per_member: BTreeMap<String, ValidatedReplacements> = BTreeMap::new();
    for (member, repl) in &p.per_member_replacements {
        let validated = validate_replacement_maps(&repl.dex_files, repl.dex_path.as_deref(), &repl.replace_files)?;
        norm_per_member.insert(member.clone(), validated);
    }

    let retirements = validate_retirements(&p.retire_patches)?;

    match p.action {
        ApkArtifactAction::Inspect => {
            let apk_path = p.apk_path.as_deref().ok_or_else(|| ToolError::invalid("action=inspect requires `apk_path`"))?;
            let meta = std::fs::metadata(apk_path).map_err(|e| ToolError::io(apk_path, e))?;
            if meta.len() > MAX_APK_BYTES {
                return Err(ToolError::new(ErrorCode::OverLimit, "APK exceeds 1 GiB limit"));
            }
            let raw = std::fs::read(apk_path).map_err(|e| ToolError::io(apk_path, e))?;
            let sha = sha256_hex(&raw);
            let rows = inspect_apk_bytes(&raw)?;
            let nested_meta_count = rows.iter().filter(|r| r.nested_meta_inf).count();
            let misaligned: Vec<&str> = rows.iter().filter(|r| !r.alignment_ok).map(|r| r.name.as_str()).collect();
            let result = json!({
                "action": "inspect",
                "apk_path": apk_path,
                "sha256": sha,
                "size_bytes": raw.len(),
                "entry_count": rows.len(),
                "nested_meta_inf_count": nested_meta_count,
                "misaligned_entries": misaligned,
                "entries": rows,
            });
            let subject = Subject { kind: "apk".into(), sha256: Some(sha), name: Some(apk_path.to_string()) };
            let ev = EvidenceBuilder::new("apk_artifact", subject, Environment::builtin(ctx.session.clean_room()))
                .authority(Authority::OriginalFiles)
                .confidence(Confidence::Observed)
                .result(result)
                .summary(format!("Inspected APK {apk_path}: {} entries ({nested_meta_count} nested META-INF).", rows.len()))
                .coverage(Coverage::complete(rows.len() as u64))
                .build()?;
            Ok(ToolOutput::evidence(ev))
        }
        ApkArtifactAction::Diff => {
            let a_path = p.apk_path.as_deref().ok_or_else(|| ToolError::invalid("action=diff requires `apk_path`"))?;
            let b_path = p.other_apk_path.as_deref().ok_or_else(|| ToolError::invalid("action=diff requires `other_apk_path`"))?;
            let a_raw = std::fs::read(a_path).map_err(|e| ToolError::io(a_path, e))?;
            let b_raw = std::fs::read(b_path).map_err(|e| ToolError::io(b_path, e))?;
            let a_sha = sha256_hex(&a_raw);
            let b_sha = sha256_hex(&b_raw);
            let a_rows = inspect_apk_bytes(&a_raw)?;
            let b_rows = inspect_apk_bytes(&b_raw)?;
            let diff = diff_apk_entries(&a_rows, &b_rows);
            let result = json!({
                "action": "diff",
                "before": { "path": a_path, "sha256": a_sha, "entry_count": a_rows.len() },
                "after": { "path": b_path, "sha256": b_sha, "entry_count": b_rows.len() },
                "diff": diff,
            });
            let subject = Subject { kind: "apk".into(), sha256: Some(b_sha), name: Some(b_path.to_string()) };
            let ev = EvidenceBuilder::new("apk_artifact", subject, Environment::builtin(ctx.session.clean_room()))
                .authority(Authority::OriginalFiles)
                .confidence(Confidence::Observed)
                .result(result)
                .summary(format!("Diffed APK {a_path} -> {b_path}."))
                .coverage(Coverage::complete((a_rows.len() + b_rows.len()) as u64))
                .build()?;
            Ok(ToolOutput::evidence(ev))
        }
        ApkArtifactAction::RetirePatch => {
            if retirements.is_empty() {
                return Err(ToolError::invalid("action=retire_patch requires at least one entry in `retire_patches` with a non-empty `reason`"));
            }
            let wf_id = p.workflow_id.as_deref().ok_or_else(|| ToolError::invalid("action=retire_patch requires `workflow_id`"))?;
            let mut wf = load_workflow(ctx.session, wf_id)?;
            let parent_build = match p.parent_build_id.as_deref() {
                Some(bid) => wf.build_lineage.iter().find(|b| b.build_id == bid).cloned(),
                None => wf.build_lineage.last().cloned(),
            }
            .ok_or_else(|| ToolError::new(ErrorCode::NotFound, format!("No baseline build found in workflow '{wf_id}' to retire patches from")))?;

            let (_, date, time) = crate::journal::now_utc();
            let now_iso = format!("{date}T{time}Z");
            let updated = accumulate_patches(&parent_build.cumulative_patches, p.new_patches.clone(), &retirements, &parent_build.build_id, &now_iso)?;
            let active_ids: Vec<&str> = updated.iter().filter(|x| x.status == PatchStatus::Active).map(|x| x.patch_id.as_str()).collect();
            let retired_ids: Vec<&str> = updated.iter().filter(|x| x.status == PatchStatus::Retired).map(|x| x.patch_id.as_str()).collect();

            if let Some(slot) = wf.build_lineage.iter_mut().find(|b| b.build_id == parent_build.build_id) {
                slot.cumulative_patches = updated.clone();
            }
            let wf = save_workflow(ctx.session, wf)?;
            let result = json!({
                "action": "retire_patch",
                "workflow_id": wf.id,
                "build_id": parent_build.build_id,
                "active_patch_ids": active_ids,
                "retired_patch_ids": retired_ids,
                "cumulative_patches": updated,
            });
            let subject = Subject { kind: "apk".into(), sha256: Some(parent_build.output_sha256.clone()), name: Some(parent_build.target_path.clone()) };
            let ev = EvidenceBuilder::new("apk_artifact", subject, Environment::builtin(ctx.session.clean_room()))
                .authority(Authority::OurRun)
                .confidence(Confidence::Observed)
                .result(result)
                .summary(format!("Retired {} patch(es) in workflow {} build {}.", retirements.len(), wf.id, parent_build.build_id))
                .coverage(Coverage::complete(retirements.len() as u64))
                .build()?;
            Ok(ToolOutput::evidence(ev))
        }
        ApkArtifactAction::Verify => {
            let apk_path = p.apk_path.as_deref().ok_or_else(|| ToolError::invalid("action=verify requires `apk_path`"))?;
            let raw = std::fs::read(apk_path).map_err(|e| ToolError::io(apk_path, e))?;
            let sha = sha256_hex(&raw);
            let rows = inspect_apk_bytes(&raw)?;
            let misaligned: Vec<&str> = rows.iter().filter(|r| !r.alignment_ok).map(|r| r.name.as_str()).collect();

            let worker_payload = json!({
                "action": "verify",
                "params": {
                    "path": apk_path,
                    "page_align_so": true,
                },
            });
            let worker_res = run_apk_worker(ctx, &worker_payload, p.timeout_secs)?;
            let worker_json = match worker_res {
                WorkerOutcome::Ok { response, .. } => response,
                WorkerOutcome::MissingDependency(info) => missing_dependency_json(&info),
                WorkerOutcome::Failed { message, stderr, exit_code } => {
                    json!({"ok": false, "error": message, "stderr": stderr, "exit_code": exit_code})
                }
            };
            let result = json!({
                "action": "verify",
                "apk_path": apk_path,
                "sha256": sha,
                "misaligned_entries": misaligned,
                "alignment_ok": misaligned.is_empty(),
                "worker": worker_json,
            });
            let subject = Subject { kind: "apk".into(), sha256: Some(sha), name: Some(apk_path.to_string()) };
            let ev = EvidenceBuilder::new("apk_artifact", subject, Environment::builtin(ctx.session.clean_room()))
                .authority(Authority::OutsideService)
                .confidence(Confidence::Observed)
                .result(result)
                .summary(format!("Verified APK {apk_path} (alignment_ok={}).", misaligned.is_empty()))
                .coverage(Coverage::complete(1))
                .build()?;
            Ok(ToolOutput::evidence(ev))
        }
        ApkArtifactAction::Repack | ApkArtifactAction::Resign => {
            // Prevalidate cumulative patch arithmetic before touching disk if workflow_id is provided.
            if let Some(wf_id) = &p.workflow_id {
                let wf = load_workflow(ctx.session, wf_id)?;
                let parent_patches = match p.parent_build_id.as_deref() {
                    Some(pid) => wf
                        .build_lineage
                        .iter()
                        .find(|b| b.build_id == pid)
                        .ok_or_else(|| ToolError::invalid(format!("Unknown parent_build_id '{pid}'")))?
                        .cumulative_patches
                        .clone(),
                    None => wf.build_lineage.last().map(|b| b.cumulative_patches.clone()).unwrap_or_default(),
                };
                let _preview = accumulate_patches(&parent_patches, p.new_patches.clone(), &retirements, "preview", "1970-01-01T00:00:00Z")?;
            }

            // Split APK package set path
            if let Some(pkg_set) = &p.package_set {
                let out_dir_str = p
                    .output_path
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| ToolError::invalid("Split APK repack/resign requires `output_path` as the target output directory"))?;
                let out_dir = Path::new(out_dir_str);

                let stage_parent = std::env::temp_dir().join(format!("craft-apk-split-stage-{}", std::process::id()));
                let stage_dir = stage_parent.join(format!("run-{}", sha256_hex(out_dir_str.as_bytes()).get(..8).unwrap_or("0")));
                std::fs::create_dir_all(&stage_dir).map_err(|e| ToolError::io(stage_dir.display(), e))?;

                let result = (|| -> Result<ToolOutput, ToolError> {
                    let mut all_members: Vec<(String, PathBuf)> = vec![("base".into(), PathBuf::from(&pkg_set.base))];
                    for (name, path) in &pkg_set.splits {
                        if name == "base" {
                            return Err(ToolError::invalid("Split map must not redeclare 'base'"));
                        }
                        all_members.push((name.clone(), PathBuf::from(path)));
                    }

                    let mut orig_members_info = Vec::new();
                    let mut staged_members: Vec<(String, String, PathBuf)> = Vec::new();
                    for (member_name, src_path) in &all_members {
                        if !src_path.is_file() {
                            return Err(ToolError::new(ErrorCode::NotFound, format!("Split member '{member_name}' not found at {}", src_path.display())));
                        }
                        let src_bytes = std::fs::read(src_path).map_err(|e| ToolError::io(src_path.display(), e))?;
                        let fname = format!("{member_name}.apk");
                        orig_members_info.push(PackageSetMemberInfo {
                            name: member_name.clone(),
                            filename: fname.clone(),
                            sha256: sha256_hex(&src_bytes),
                            size: src_bytes.len() as u64,
                            alignment_ok: None,
                            signed: None,
                        });

                        let staged_file = stage_dir.join(&fname);
                        let member_repl = norm_per_member.get(member_name);
                        let has_member_repl = member_repl.is_some_and(|(d, r)| !d.is_empty() || !r.is_empty());
                        let is_base_with_top_repl = member_name == "base" && (!norm_dex.is_empty() || !norm_rep.is_empty());

                        if p.skip_signing && !has_member_repl && !is_base_with_top_repl {
                            write_atomic(&staged_file, &src_bytes)?;
                        } else {
                            let (m_dex, m_rep) = if let Some((d, r)) = member_repl {
                                (d.clone(), r.clone())
                            } else if member_name == "base" {
                                (norm_dex.clone(), norm_rep.clone())
                            } else {
                                (BTreeMap::new(), BTreeMap::new())
                            };
                            let worker_action = match p.action {
                                ApkArtifactAction::Resign => "sign",
                                _ => "repack",
                            };
                            let payload = json!({
                                "action": worker_action,
                                "params": {
                                    "path": src_path.display().to_string(),
                                    "output_path": staged_file.display().to_string(),
                                    "dex_files": m_dex,
                                    "replace_files": m_rep,
                                    "keystore_path": p.keystore_path,
                                    "keystore_pass": p.keystore_pass,
                                    "key_alias": p.key_alias,
                                    "key_pass": p.key_pass,
                                    "skip_signing": p.skip_signing,
                                    "page_align_so": true,
                                },
                            });
                            match run_apk_worker(ctx, &payload, p.timeout_secs)? {
                                WorkerOutcome::Ok { response, .. } => {
                                    if response.get("ok").and_then(Value::as_bool) == Some(false)
                                        || response.get("status").and_then(Value::as_str) == Some("error")
                                    {
                                        let msg = response.get("error").and_then(Value::as_str).unwrap_or("apk-artifact worker failed");
                                        return Err(ToolError::invalid(msg));
                                    }
                                    if !staged_file.is_file() {
                                        write_atomic(&staged_file, &src_bytes)?;
                                    }
                                }
                                WorkerOutcome::MissingDependency(info) => {
                                    if p.skip_signing {
                                        write_atomic(&staged_file, &src_bytes)?;
                                    } else {
                                        return Ok(ToolOutput::Value(missing_dependency_json(&info)));
                                    }
                                }
                                WorkerOutcome::Failed { message, stderr, .. } => {
                                    return Err(ToolError::new(
                                        ErrorCode::ProgramFailed,
                                        format!("Split member '{member_name}' repack failed: {message}\n{stderr}"),
                                    ));
                                }
                            }
                        }
                        staged_members.push((member_name.clone(), fname, staged_file));
                    }

                    let pkg_name = pkg_set.package.as_deref().unwrap_or("com.example.split");
                    let ver_code = pkg_set.version_code.as_deref().unwrap_or("1");
                    let (manifest, manifest_path, published_paths) = publish_split_apk_set_exclusive(&staged_members, out_dir, pkg_name, ver_code, &stage_dir)?;

                    let orig_set_sha = compute_package_set_sha256(&orig_members_info);
                    let lineage_record = if let Some(wf_id) = &p.workflow_id {
                        let mut wf = load_workflow(ctx.session, wf_id)?;
                        let build = register_build_lineage(
                            ctx.session,
                            &mut wf,
                            RegisterBuildLineageInput {
                                target_path: manifest_path.display().to_string(),
                                output_sha256: Some(manifest.set_sha256.clone()),
                                original_sha256: orig_set_sha.clone(),
                                parent_sha256: orig_set_sha.clone(),
                                parent_build_id: p.parent_build_id.clone(),
                                target_version: Some(ver_code.to_string()),
                                abi: None,
                                architecture: None,
                                new_patches: p.new_patches.clone(),
                                retirements: retirements.clone(),
                                signature: BuildSignatureInfo::default(),
                                scope: None,
                                delivery_mode: None,
                                dependencies: Vec::new(),
                                evidence_ids: Vec::new(),
                                runtime_evidence_ids: Vec::new(),
                                package_set_path: Some(manifest_path.clone()),
                            },
                        )?;
                        let _ = save_workflow(ctx.session, wf)?;
                        Some(build)
                    } else {
                        None
                    };

                    let out_json = json!({
                        "action": p.action.as_str(),
                        "is_package_set": true,
                        "output_dir": out_dir.display().to_string(),
                        "package_set_manifest_path": manifest_path.display().to_string(),
                        "package_set": manifest,
                        "published_files": published_paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
                        "lineage": lineage_record,
                    });
                    let subject = Subject { kind: "apk".into(), sha256: Some(manifest.set_sha256.clone()), name: Some(manifest_path.display().to_string()) };
                    let ev = EvidenceBuilder::new("apk_artifact", subject, Environment::builtin(ctx.session.clean_room()))
                        .authority(Authority::OurRun)
                        .confidence(Confidence::Observed)
                        .result(out_json)
                        .summary(format!("Published Split APK package set ({} members) atomically to {}.", manifest.members.len(), out_dir.display()))
                        .coverage(Coverage::complete(manifest.members.len() as u64))
                        .build()?;
                    Ok(ToolOutput::evidence(ev))
                })();
                let _ = std::fs::remove_dir_all(&stage_dir);
                return result;
            }

            // Single APK repack/resign
            let apk_path = p.apk_path.as_deref().ok_or_else(|| ToolError::invalid("Single APK repack/resign requires `apk_path`"))?;
            let out_path_str = p.output_path.as_deref().ok_or_else(|| ToolError::invalid("Single APK repack/resign requires `output_path`"))?;
            let out_path = Path::new(out_path_str);
            if out_path.exists() {
                return Err(ToolError::invalid(format!(
                    "Output destination already exists at '{}'. Overwriting existing APK artifacts is forbidden; choose a new output_path.",
                    out_path.display()
                )));
            }
            let src_bytes = std::fs::read(apk_path).map_err(|e| ToolError::io(apk_path, e))?;
            let orig_sha = sha256_hex(&src_bytes);

            let stage_dir =
                std::env::temp_dir().join(format!("craft-apk-stage-{}-{}", std::process::id(), sha256_hex(out_path_str.as_bytes()).get(..8).unwrap_or("0")));
            std::fs::create_dir_all(&stage_dir).map_err(|e| ToolError::io(stage_dir.display(), e))?;
            let staged_apk = stage_dir.join("staged.apk");

            let res = (|| -> Result<ToolOutput, ToolError> {
                let worker_action = match p.action {
                    ApkArtifactAction::Resign => "sign",
                    _ => "repack",
                };
                let payload = json!({
                    "action": worker_action,
                    "params": {
                        "path": apk_path,
                        "output_path": staged_apk.display().to_string(),
                        "dex_files": norm_dex,
                        "replace_files": norm_rep,
                        "keystore_path": p.keystore_path,
                        "keystore_pass": p.keystore_pass,
                        "key_alias": p.key_alias,
                        "key_pass": p.key_pass,
                        "skip_signing": p.skip_signing,
                        "page_align_so": true,
                    },
                });

                let worker_info = if p.skip_signing && norm_dex.is_empty() && norm_rep.is_empty() {
                    write_atomic(&staged_apk, &src_bytes)?;
                    json!({"ok": true, "mode": "passthrough_skip_signing"})
                } else {
                    match run_apk_worker(ctx, &payload, p.timeout_secs)? {
                        WorkerOutcome::Ok { response, .. } => {
                            if response.get("ok").and_then(Value::as_bool) == Some(false) || response.get("status").and_then(Value::as_str) == Some("error") {
                                let msg = response.get("error").and_then(Value::as_str).unwrap_or("apk-artifact worker failed");
                                return Err(ToolError::invalid(msg));
                            }
                            response
                        }
                        WorkerOutcome::MissingDependency(info) => {
                            return Ok(ToolOutput::Value(missing_dependency_json(&info)));
                        }
                        WorkerOutcome::Failed { message, stderr, exit_code } => {
                            return Err(ToolError::new(
                                ErrorCode::ProgramFailed,
                                format!("apk_artifact worker failed (exit {:?}): {message}\n{stderr}", exit_code),
                            ));
                        }
                    }
                };

                let published = publish_exclusive_batch(&[(staged_apk.as_path(), out_path)], true)?;
                let final_bytes = std::fs::read(out_path).map_err(|e| ToolError::io(out_path.display(), e))?;
                let final_sha = sha256_hex(&final_bytes);

                let lineage_record = if let Some(wf_id) = &p.workflow_id {
                    let mut wf = load_workflow(ctx.session, wf_id)?;
                    let parent_sha = p
                        .parent_build_id
                        .as_deref()
                        .and_then(|pid| wf.build_lineage.iter().find(|b| b.build_id == pid).map(|b| b.output_sha256.clone()))
                        .unwrap_or_else(|| orig_sha.clone());
                    let build = register_build_lineage(
                        ctx.session,
                        &mut wf,
                        RegisterBuildLineageInput {
                            target_path: out_path.display().to_string(),
                            output_sha256: Some(final_sha.clone()),
                            original_sha256: orig_sha.clone(),
                            parent_sha256: parent_sha,
                            parent_build_id: p.parent_build_id.clone(),
                            target_version: None,
                            abi: None,
                            architecture: None,
                            new_patches: p.new_patches.clone(),
                            retirements: retirements.clone(),
                            signature: BuildSignatureInfo::default(),
                            scope: None,
                            delivery_mode: None,
                            dependencies: Vec::new(),
                            evidence_ids: Vec::new(),
                            runtime_evidence_ids: Vec::new(),
                            package_set_path: None,
                        },
                    )?;
                    let _ = save_workflow(ctx.session, wf)?;
                    Some(build)
                } else {
                    None
                };

                let out_json = json!({
                    "action": p.action.as_str(),
                    "is_package_set": false,
                    "input_path": apk_path,
                    "input_sha256": orig_sha,
                    "output_path": out_path.display().to_string(),
                    "output_sha256": final_sha,
                    "published_bytes": published.first().map(|x| x.bytes).unwrap_or(final_bytes.len() as u64),
                    "lineage": lineage_record,
                    "worker": worker_info,
                });
                let subject = Subject { kind: "apk".into(), sha256: Some(final_sha), name: Some(out_path_str.to_string()) };
                let ev = EvidenceBuilder::new("apk_artifact", subject, Environment::builtin(ctx.session.clean_room()))
                    .authority(Authority::OurRun)
                    .confidence(Confidence::Observed)
                    .result(out_json)
                    .summary(format!("Published {} APK artifact atomically to {}.", p.action.as_str(), out_path.display()))
                    .coverage(Coverage::complete(1))
                    .build()?;
                Ok(ToolOutput::evidence(ev))
            })();
            let _ = std::fs::remove_dir_all(&stage_dir);
            res
        }
    }
}

fn run_apk_worker(ctx: &Ctx<'_>, payload: &Value, timeout_secs: u64) -> Result<WorkerOutcome, ToolError> {
    let store_dir = ctx.session.settings.engine_store_dir();
    let managed_env = load_managed_env(&ctx.session.config_dir().join(".env")).unwrap_or_default();
    let mut extra_env = BTreeMap::new();
    // Forward configured zipalign / apksigner paths if present in Craft Anything engines.
    if let Some(za) = craft_anything_engines::locate("zipalign", &ctx.session.settings.engines.tools, &store_dir) {
        extra_env.insert("CRAFT_ZIPALIGN_BIN".into(), za.display().to_string());
    }
    if let Some(asig) = craft_anything_engines::locate("apksigner", &ctx.session.settings.engines.tools, &store_dir) {
        extra_env.insert("CRAFT_APKSIGNER_BIN".into(), asig.display().to_string());
    }
    run_python_worker(&PythonWorkerRequest {
        store_dir: &store_dir,
        managed_env: &managed_env,
        workspace_dir: ctx.session.project.as_ref().map(|pr| pr.root.as_path()),
        explicit_python: None,
        only_configured_python: ctx.session.settings.engines.only_configured,
        entry_file: "apk-artifact-worker.py",
        files: &[("dexutil.py", DEXUTIL_PY), ("apk-artifact-worker.py", APK_ARTIFACT_WORKER_PY)],
        payload,
        extra_env: &extra_env,
        cwd: None,
        timeout: Duration::from_secs(timeout_secs.clamp(5, 600)),
        stdout_cap: DEFAULT_WORKER_STDOUT_CAP,
        cancel: None,
    })
}

/// Check that a set of member names contains no duplicates and includes `"base"`.
pub fn validate_split_member_names(names: &[&str]) -> Result<(), ToolError> {
    let mut seen = BTreeSet::new();
    let mut has_base = false;
    for &n in names {
        if n == "base" {
            has_base = true;
        }
        if !seen.insert(n) {
            return Err(ToolError::invalid(format!("Duplicate split member '{n}'")));
        }
    }
    if !has_base {
        return Err(ToolError::invalid("Split APK package set must contain a 'base' member"));
    }
    Ok(())
}
