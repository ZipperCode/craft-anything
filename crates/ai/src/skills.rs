//! Reverse-engineering skill catalog, custom skill discovery, and target-aware routing.
//!
//! Embeds the 7 core reverse-engineering skills and 11 reference manuals at compile time via
//! `include_str!`, discovers external custom Markdown skills from workspace
//! `.agents/skills/*/SKILL.md` and user `~/.craft-anything/skills/*/SKILL.md` with explicit
//! precedence (`Workspace > User > Builtin`), provides bounded system-prompt summaries with
//! reference indexes, and supports on-demand paginated reads via `skill_reference_read`.

use craft_anything_engine::{TargetKind, Toolset};
use craft_anything_evidence::ToolError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use yaml_rust2::{Yaml, YamlLoader};

/// Maximum size of a single user-supplied custom skill or reference file (256 KiB).
const MAX_CUSTOM_SKILL_BYTES: u64 = 256 * 1024;
/// Maximum number of custom skill files scanned from a directory.
const MAX_CUSTOM_SKILLS: usize = 64;
/// Maximum number of reference files scanned under one custom skill directory.
const MAX_CUSTOM_REFERENCES: usize = 32;

/// Default character budget per active skill when rendering the system prompt summary.
pub const DEFAULT_SKILL_PROMPT_BUDGET_CHARS: usize = 2_400;
/// Default total character budget across all active skills in the system prompt.
pub const DEFAULT_TOTAL_SKILLS_PROMPT_BUDGET_CHARS: usize = 9_600;
/// Default number of lines returned per `skill_reference_read` page.
pub const SKILL_READ_DEFAULT_LIMIT_LINES: usize = 120;
/// Maximum number of lines returned per `skill_reference_read` page.
pub const SKILL_READ_MAX_LIMIT_LINES: usize = 400;

const SKILL_REVERSE_LAB: &str = include_str!("../skills/reverse-lab/SKILL.md");
const SKILL_NATIVE_BINARY: &str = include_str!("../skills/native-binary-reverse/SKILL.md");
const SKILL_ANDROID: &str = include_str!("../skills/android-reverse/SKILL.md");
const SKILL_WEB_PROTOCOL: &str = include_str!("../skills/web-protocol-reverse/SKILL.md");
const SKILL_TOOL_GUIDE: &str = include_str!("../skills/reverse-tool-guide/SKILL.md");
const SKILL_VMP: &str = include_str!("../skills/vmp-reverse/SKILL.md");
const SKILL_WINDOWS: &str = include_str!("../skills/windows-reverse/SKILL.md");

const REF_REVERSE_LAB_ANDROID: &str = include_str!("../skills/reverse-lab/references/android.md");
const REF_REVERSE_LAB_EVIDENCE: &str = include_str!("../skills/reverse-lab/references/evidence.md");
const REF_REVERSE_LAB_TARGET_ROUTING: &str = include_str!("../skills/reverse-lab/references/target-routing.md");
const REF_REVERSE_LAB_TOOL_FALLBACK: &str = include_str!("../skills/reverse-lab/references/tool-fallback.md");
const REF_REVERSE_LAB_WEB_PROTOCOL: &str = include_str!("../skills/reverse-lab/references/web-protocol.md");
const REF_REVERSE_LAB_WINDOWS: &str = include_str!("../skills/reverse-lab/references/windows.md");
const REF_TOOL_GUIDE_CLI_TOOLS: &str = include_str!("../skills/reverse-tool-guide/references/cli-tools.md");
const REF_TOOL_GUIDE_MCP_SERVICES: &str = include_str!("../skills/reverse-tool-guide/references/mcp-services.md");
const REF_VMP_DEVIRT_BACKENDS: &str = include_str!("../skills/vmp-reverse/references/devirt-backends.md");
const REF_VMP_DIFFERENTIAL_VERIFICATION: &str = include_str!("../skills/vmp-reverse/references/differential-verification.md");
const REF_VMP_TRACE_FORMAT: &str = include_str!("../skills/vmp-reverse/references/vmp-trace-format.md");

/// Canonical built-in skill IDs.
pub const ID_REVERSE_LAB: &str = "reverse-lab";
pub const ID_NATIVE_BINARY: &str = "native-binary-reverse";
pub const ID_ANDROID: &str = "android-reverse";
pub const ID_WEB_PROTOCOL: &str = "web-protocol-reverse";
pub const ID_TOOL_GUIDE: &str = "reverse-tool-guide";
pub const ID_VMP: &str = "vmp-reverse";
pub const ID_WINDOWS: &str = "windows-reverse";

/// Where a [`SkillDoc`] or [`SkillReference`] came from.
/// Precedence on ID collision is `Workspace > User > Builtin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SkillSource {
    Builtin,
    User { path: PathBuf },
    Workspace { path: PathBuf },
}

impl SkillSource {
    pub fn is_external(&self) -> bool {
        !matches!(self, SkillSource::Builtin)
    }

    pub fn label(&self) -> &'static str {
        match self {
            SkillSource::Builtin => "builtin",
            SkillSource::User { .. } => "user",
            SkillSource::Workspace { .. } => "workspace",
        }
    }
}

/// One reference document attached to a [`SkillDoc`] (`references/<name>.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillReference {
    /// Canonical reference identifier without `.md` extension (e.g. `"android"`).
    pub name: String,
    /// File name on disk (e.g. `"android.md"`).
    pub filename: String,
    /// First H1 heading or fallback display title.
    pub title: String,
    pub body: String,
    pub source: SkillSource,
}

/// Compact serializable summary of a [`SkillDoc`] for UI panels and skill discovery listings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillSummary {
    pub id: String,
    pub name: String,
    pub description: String,
    pub source: SkillSource,
    pub toolsets: Vec<String>,
    pub references: Vec<String>,
    pub triggers: Vec<String>,
    pub always: bool,
}

/// One parsed skill document (frontmatter metadata, Markdown body, and optional references).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillDoc {
    pub id: String,
    pub name: String,
    pub description: String,
    pub body: String,
    pub source: SkillSource,
    pub toolsets: Vec<Toolset>,
    pub capabilities: Vec<String>,
    pub triggers: Vec<String>,
    pub target_kinds: Vec<String>,
    pub always: bool,
    pub references: Vec<SkillReference>,
}

impl SkillDoc {
    /// Build a compact [`SkillSummary`] suitable for UI lists and catalog inspection.
    pub fn summary(&self) -> SkillSummary {
        SkillSummary {
            id: self.id.clone(),
            name: self.name.clone(),
            description: self.description.clone(),
            source: self.source.clone(),
            toolsets: self.toolsets.iter().map(|t| t.id().to_string()).collect(),
            references: self.references.iter().map(|r| r.name.clone()).collect(),
            triggers: self.triggers.clone(),
            always: self.always,
        }
    }

    /// Render a context-budgeted summary for the system prompt, plus an explicit index of all
    /// attached `references/*.md` files readable on demand via `skill_reference_read`.
    pub fn prompt_excerpt(&self, max_chars: usize) -> String {
        let mut out = String::new();
        if !self.description.trim().is_empty() {
            out.push_str(self.description.trim());
            out.push_str("\n\n");
        }
        let budget = max_chars.max(256);
        let total_lines = self.body.lines().count();
        let mut used = 0usize;
        let mut included_lines = 0usize;
        for line in self.body.lines() {
            let line_chars = line.chars().count() + 1;
            if included_lines > 0 && used + line_chars > budget {
                break;
            }
            if included_lines == 0 && line_chars > budget {
                let clipped: String = line.chars().take(budget).collect();
                out.push_str(&clipped);
                out.push('\n');
                included_lines = 1;
                break;
            }
            out.push_str(line);
            out.push('\n');
            used += line_chars;
            included_lines += 1;
        }
        if included_lines < total_lines {
            let next_line = included_lines + 1;
            out.push_str(&format!(
                "\n[Skill excerpt truncated at line {included_lines}/{total_lines} for context budget; call skill_reference_read {{\"skill\": \"{}\", \"start_line\": {next_line}}} for full SKILL.md.]\n",
                self.id
            ));
        }
        if !self.references.is_empty() {
            out.push_str("\nAvailable references (load on demand via `skill_reference_read`):\n");
            for r in &self.references {
                out.push_str(&format!("- `{}` (`references/{}`): {}\n", r.name, r.filename, r.title));
            }
        }
        out.trim_end().to_string()
    }
}

/// Roots scanned for external custom skills in priority order (`Workspace > User > Builtin`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SkillDiscoveryRoots {
    /// Primary user skills directory (typically `~/.craft-anything/skills`).
    pub user_skills_dir: Option<PathBuf>,
    /// Optional secondary app-config skills directory (`<config_dir>/skills`).
    pub config_skills_dir: Option<PathBuf>,
    /// Current workspace root; scans `<workspace_root>/.agents/skills/`.
    pub workspace_root: Option<PathBuf>,
}

/// Signals used for target-aware skill and toolset selection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SkillSelectionContext {
    pub target_kinds: Vec<TargetKind>,
    pub target_names: Vec<String>,
    pub workflow_formats: Vec<String>,
    pub evidence_hints: Vec<String>,
    pub user_intent: String,
    /// True when running a lean local builder: skips reverse skills so unoffered tools are never named.
    pub lean_builder: bool,
}

/// Result of target-aware skill routing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SkillSelection {
    pub skills: Vec<SkillDoc>,
    pub toolsets: BTreeSet<Toolset>,
    pub reasons: Vec<String>,
}

impl SkillSelection {
    pub fn skill_ids(&self) -> Vec<&str> {
        self.skills.iter().map(|s| s.id.as_str()).collect()
    }
}

/// Paginated result returned by [`read_skill_document`] for `skill_reference_read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillReadPage {
    pub skill: String,
    pub document: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    pub source: SkillSource,
    pub start_line: usize,
    pub end_line: usize,
    pub total_lines: usize,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_start_line: Option<usize>,
    pub content: String,
    pub available_references: Vec<String>,
}

/// Default user custom skills directory (`~/.craft-anything/skills`).
pub fn default_user_skills_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).filter(|v| !v.is_empty())?;
    Some(PathBuf::from(home).join(".craft-anything").join("skills"))
}

/// All 7 embedded core reverse-engineering skills (with all 11 embedded references) in deterministic order.
pub fn builtin_skills() -> Vec<SkillDoc> {
    type BuiltinRef<'a> = (&'a str, &'a str);
    type BuiltinSkillEntry<'a> = (&'a str, &'a str, &'a [BuiltinRef<'a>]);
    let entries: [BuiltinSkillEntry<'_>; 7] = [
        (
            ID_REVERSE_LAB,
            SKILL_REVERSE_LAB,
            &[
                ("android", REF_REVERSE_LAB_ANDROID),
                ("evidence", REF_REVERSE_LAB_EVIDENCE),
                ("target-routing", REF_REVERSE_LAB_TARGET_ROUTING),
                ("tool-fallback", REF_REVERSE_LAB_TOOL_FALLBACK),
                ("web-protocol", REF_REVERSE_LAB_WEB_PROTOCOL),
                ("windows", REF_REVERSE_LAB_WINDOWS),
            ],
        ),
        (ID_NATIVE_BINARY, SKILL_NATIVE_BINARY, &[]),
        (ID_ANDROID, SKILL_ANDROID, &[]),
        (ID_WEB_PROTOCOL, SKILL_WEB_PROTOCOL, &[]),
        (ID_TOOL_GUIDE, SKILL_TOOL_GUIDE, &[("cli-tools", REF_TOOL_GUIDE_CLI_TOOLS), ("mcp-services", REF_TOOL_GUIDE_MCP_SERVICES)]),
        (
            ID_VMP,
            SKILL_VMP,
            &[
                ("devirt-backends", REF_VMP_DEVIRT_BACKENDS),
                ("differential-verification", REF_VMP_DIFFERENTIAL_VERIFICATION),
                ("vmp-trace-format", REF_VMP_TRACE_FORMAT),
            ],
        ),
        (ID_WINDOWS, SKILL_WINDOWS, &[]),
    ];
    entries
        .into_iter()
        .map(|(id, raw, refs)| {
            let mut doc = parse_skill_markdown(raw, id, SkillSource::Builtin);
            doc.references = refs.iter().map(|(name, body)| build_reference(name, &format!("{name}.md"), body, SkillSource::Builtin)).collect();
            doc
        })
        .collect()
}

/// Summarize a loaded skill catalog for UI display or `skill_reference_read { list: true }`.
pub fn summarize_catalog(catalog: &[SkillDoc]) -> Vec<SkillSummary> {
    catalog.iter().map(SkillDoc::summary).collect()
}

/// Load built-in skills merged with optional user custom skills from `<config_dir>/skills/`.
/// Kept for isolated callers that specify only a config directory.
pub fn load_skill_catalog(config_dir: Option<&Path>) -> Vec<SkillDoc> {
    load_skill_catalog_with_roots(&SkillDiscoveryRoots { config_skills_dir: config_dir.map(|d| d.join("skills")), ..Default::default() })
}

/// Load built-in skills merged with optional user skills (`<user_skills_dir>`) and workspace skills
/// (`<workspace_root>/.agents/skills/`). Precedence on ID collision is `Workspace > User > Builtin`.
pub fn load_skill_catalog_for(user_skills_dir: Option<&Path>, workspace_root: Option<&Path>) -> Vec<SkillDoc> {
    load_skill_catalog_with_roots(&SkillDiscoveryRoots {
        user_skills_dir: user_skills_dir.map(Path::to_path_buf),
        config_skills_dir: None,
        workspace_root: workspace_root.map(Path::to_path_buf),
    })
}

/// Load built-in, user, and workspace skills using explicit discovery roots.
/// Precedence on same skill ID or reference name: `Workspace > User > Builtin`.
pub fn load_skill_catalog_with_roots(roots: &SkillDiscoveryRoots) -> Vec<SkillDoc> {
    let mut by_id: BTreeMap<String, SkillDoc> = BTreeMap::new();
    for doc in builtin_skills() {
        by_id.insert(doc.id.clone(), doc);
    }
    if let Some(cfg_dir) = &roots.config_skills_dir
        && roots.user_skills_dir.as_deref() != Some(cfg_dir.as_path())
    {
        for doc in load_skills_from_dir(cfg_dir, false) {
            merge_skill_doc(&mut by_id, doc);
        }
    }
    if let Some(user_dir) = &roots.user_skills_dir {
        for doc in load_skills_from_dir(user_dir, false) {
            merge_skill_doc(&mut by_id, doc);
        }
    }
    if let Some(ws_root) = &roots.workspace_root {
        let ws_skills_dir = ws_root.join(".agents").join("skills");
        for doc in load_skills_from_dir(&ws_skills_dir, true) {
            merge_skill_doc(&mut by_id, doc);
        }
    }
    let mut ordered = Vec::with_capacity(by_id.len());
    for builtin_id in [ID_REVERSE_LAB, ID_ANDROID, ID_NATIVE_BINARY, ID_WINDOWS, ID_VMP, ID_WEB_PROTOCOL, ID_TOOL_GUIDE] {
        if let Some(doc) = by_id.remove(builtin_id) {
            ordered.push(doc);
        }
    }
    ordered.extend(by_id.into_values());
    ordered
}

fn merge_skill_doc(by_id: &mut BTreeMap<String, SkillDoc>, mut incoming: SkillDoc) {
    if let Some(existing) = by_id.get(&incoming.id) {
        let mut merged_refs: BTreeMap<String, SkillReference> = existing.references.iter().cloned().map(|r| (r.name.clone(), r)).collect();
        for r in incoming.references {
            merged_refs.insert(r.name.clone(), r);
        }
        incoming.references = merged_refs.into_values().collect();
    }
    by_id.insert(incoming.id.clone(), incoming);
}

/// Load custom Markdown skills from `skills_dir` (`*.md` and `<subdir>/SKILL.md` plus
/// `<subdir>/references/*.md`) as [`SkillSource::User`].
/// Never panics on missing directories, permission errors, invalid UTF-8, or broken frontmatter.
pub fn load_custom_skills(skills_dir: &Path) -> Vec<SkillDoc> {
    load_skills_from_dir(skills_dir, false)
}

fn load_skills_from_dir(skills_dir: &Path, is_workspace: bool) -> Vec<SkillDoc> {
    let entries = match std::fs::read_dir(skills_dir) {
        Ok(e) => e,
        Err(_) => return Vec::new(),
    };
    let mut candidates: Vec<(String, PathBuf, Option<PathBuf>)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else { continue };
        if meta.is_file() {
            if path.extension().and_then(|e| e.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            {
                candidates.push((sanitize_skill_id(stem), path, None));
            }
        } else if meta.is_dir() {
            let nested = path.join("SKILL.md");
            if nested.is_file()
                && let Some(dir_name) = path.file_name().and_then(|s| s.to_str())
            {
                let refs_dir = path.join("references");
                let refs_opt = refs_dir.is_dir().then_some(refs_dir);
                candidates.push((sanitize_skill_id(dir_name), nested, refs_opt));
            }
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut out = Vec::new();
    for (fallback_id, path, refs_dir) in candidates.into_iter().take(MAX_CUSTOM_SKILLS) {
        let Ok(meta) = std::fs::metadata(&path) else { continue };
        if meta.len() > MAX_CUSTOM_SKILL_BYTES {
            log::warn!("skipping custom skill {}: exceeds {} bytes", path.display(), MAX_CUSTOM_SKILL_BYTES);
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&path) else {
            log::warn!("skipping unreadable custom skill {}", path.display());
            continue;
        };
        if raw.trim().is_empty() {
            continue;
        }
        let source = if is_workspace { SkillSource::Workspace { path: path.clone() } } else { SkillSource::User { path: path.clone() } };
        let mut doc = parse_skill_markdown(&raw, &fallback_id, source);
        if let Some(dir) = refs_dir {
            doc.references = load_references_from_dir(&dir, is_workspace);
        }
        out.push(doc);
    }
    out
}

fn load_references_from_dir(refs_dir: &Path, is_workspace: bool) -> Vec<SkillReference> {
    let entries = match std::fs::read_dir(refs_dir) {
        Ok(e) => e,
        Err(_) => return Vec::new(),
    };
    let mut files: Vec<(String, String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_file() {
            continue;
        }
        if !path.extension().and_then(|e| e.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("md")) {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else { continue };
        let Some(filename) = path.file_name().and_then(|s| s.to_str()) else { continue };
        let clean = sanitize_skill_id(stem);
        if !clean.is_empty() {
            files.push((clean, filename.to_string(), path));
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));

    let mut out = Vec::new();
    for (name, filename, path) in files.into_iter().take(MAX_CUSTOM_REFERENCES) {
        let Ok(meta) = std::fs::metadata(&path) else { continue };
        if meta.len() > MAX_CUSTOM_SKILL_BYTES {
            log::warn!("skipping custom skill reference {}: exceeds {} bytes", path.display(), MAX_CUSTOM_SKILL_BYTES);
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&path) else {
            log::warn!("skipping unreadable custom skill reference {}", path.display());
            continue;
        };
        if raw.trim().is_empty() {
            continue;
        }
        let source = if is_workspace { SkillSource::Workspace { path } } else { SkillSource::User { path } };
        out.push(build_reference(&name, &filename, &raw, source));
    }
    out
}

fn build_reference(name: &str, filename: &str, raw: &str, source: SkillSource) -> SkillReference {
    let normalized = raw.replace("\r\n", "\n");
    let trimmed = normalized.trim().to_string();
    let title =
        trimmed.lines().find_map(|l| l.trim().strip_prefix("# ").map(|h| h.trim().to_string())).filter(|h| !h.is_empty()).unwrap_or_else(|| name.to_string());
    SkillReference { name: sanitize_skill_id(name), filename: filename.to_string(), title, body: trimmed, source }
}

/// Read a paginated slice of a skill's full `SKILL.md` or one of its `references/*.md` files.
pub fn read_skill_document(
    catalog: &[SkillDoc],
    skill_id: &str,
    reference: Option<&str>,
    start_line: usize,
    limit_lines: usize,
) -> Result<SkillReadPage, ToolError> {
    let clean_skill = skill_id.trim();
    if clean_skill.is_empty() || clean_skill.contains("..") || clean_skill.contains('/') || clean_skill.contains('\\') {
        return Err(ToolError::invalid(format!("Invalid skill id {skill_id:?}"))
            .with_remediation("Call skill_reference_read with {\"list\": true} to see valid skill ids."));
    }
    let skill = catalog.iter().find(|s| s.id.eq_ignore_ascii_case(clean_skill)).ok_or_else(|| {
        let known: Vec<&str> = catalog.iter().map(|s| s.id.as_str()).collect();
        ToolError::invalid(format!("Unknown skill {clean_skill:?}. Available skills: {}", known.join(", ")))
    })?;

    let available_references: Vec<String> = skill.references.iter().map(|r| r.name.clone()).collect();
    let ref_trimmed = reference.map(str::trim).filter(|s| !s.is_empty());
    let (document, resolved_ref, source, text) = match ref_trimmed {
        None => (format!("{}/SKILL.md", skill.id), None, skill.source.clone(), skill.body.as_str()),
        Some(r) if r.eq_ignore_ascii_case("skill") || r.eq_ignore_ascii_case("skill.md") => {
            (format!("{}/SKILL.md", skill.id), None, skill.source.clone(), skill.body.as_str())
        }
        Some(raw_ref) => {
            if raw_ref.contains("..") || raw_ref.contains('\\') || raw_ref.starts_with('/') {
                return Err(ToolError::invalid(format!("Invalid reference path {raw_ref:?}")));
            }
            let stripped = raw_ref.strip_prefix("references/").unwrap_or(raw_ref);
            if stripped.contains('/') {
                return Err(ToolError::invalid(format!("Invalid reference path {raw_ref:?}")));
            }
            let stem = stripped.strip_suffix(".md").or_else(|| stripped.strip_suffix(".MD")).unwrap_or(stripped);
            let norm = sanitize_skill_id(stem);
            let found = skill.references.iter().find(|r| r.name == norm || r.filename.eq_ignore_ascii_case(stripped)).ok_or_else(|| {
                let avail = if available_references.is_empty() { "none".to_string() } else { available_references.join(", ") };
                ToolError::invalid(format!("Unknown reference {raw_ref:?} for skill `{}`. Available references: {avail}", skill.id))
            })?;
            (format!("{}/references/{}", skill.id, found.filename), Some(found.name.clone()), found.source.clone(), found.body.as_str())
        }
    };

    let lines: Vec<&str> = text.lines().collect();
    let total_lines = lines.len();
    let limit = limit_lines.clamp(1, SKILL_READ_MAX_LIMIT_LINES);
    let start = start_line.max(1);
    if total_lines == 0 || start > total_lines {
        return Ok(SkillReadPage {
            skill: skill.id.clone(),
            document,
            reference: resolved_ref,
            source,
            start_line: start,
            end_line: start.saturating_sub(1),
            total_lines,
            has_more: false,
            next_start_line: None,
            content: String::new(),
            available_references,
        });
    }
    let start_idx = start - 1;
    let end_idx = (start_idx + limit).min(total_lines);
    let content = lines[start_idx..end_idx].join("\n");
    let has_more = end_idx < total_lines;
    let next_start_line = has_more.then_some(end_idx + 1);
    Ok(SkillReadPage {
        skill: skill.id.clone(),
        document,
        reference: resolved_ref,
        source,
        start_line: start,
        end_line: end_idx,
        total_lines,
        has_more,
        next_start_line,
        content,
        available_references,
    })
}
/// Parse a Markdown skill with optional YAML frontmatter delimited by `---`.
/// Malformed frontmatter is tolerated without panicking, keeping the raw body intact.
pub fn parse_skill_markdown(raw: &str, fallback_id: &str, source: SkillSource) -> SkillDoc {
    let normalized = raw.replace("\r\n", "\n");
    let (frontmatter, body) = split_frontmatter(&normalized);
    let mut id = sanitize_skill_id(fallback_id);
    if id.is_empty() {
        id = "custom-skill".to_string();
    }
    let mut name = id.clone();
    let mut description = String::new();
    let mut toolsets = Vec::new();
    let mut capabilities = Vec::new();
    let mut triggers = Vec::new();
    let mut target_kinds = Vec::new();
    let mut always = false;

    if let Some(fm) = frontmatter
        && let Ok(docs) = YamlLoader::load_from_str(fm)
        && let Some(root) = docs.first()
    {
        if let Some(n) = yaml_str(root, "name") {
            let clean = sanitize_skill_id(&n);
            if !clean.is_empty() {
                id = clean;
            }
            name = n;
        }
        if let Some(d) = yaml_str(root, "description") {
            description = d;
        }
        for ts in yaml_string_list(root, "toolsets") {
            if let Some(t) = Toolset::from_id(&ts.to_ascii_lowercase())
                && !toolsets.contains(&t)
            {
                toolsets.push(t);
            }
        }
        capabilities.extend(yaml_string_list(root, "capabilities"));
        if let Some(meta) = yaml_field(root, "metadata") {
            capabilities.extend(yaml_string_list(meta, "capabilities"));
            triggers.extend(yaml_string_list(meta, "triggers"));
            target_kinds.extend(yaml_string_list(meta, "target_kinds"));
        }
        triggers.extend(yaml_string_list(root, "triggers"));
        target_kinds.extend(yaml_string_list(root, "target_kinds"));
        if let Some(a) = yaml_field(root, "always").and_then(Yaml::as_bool) {
            always = a;
        }
    }

    let trimmed_body = body.trim().to_string();
    if description.is_empty() {
        description = trimmed_body
            .lines()
            .find(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with('#')
            })
            .map(|l| l.trim().chars().take(160).collect())
            .unwrap_or_default();
    }
    SkillDoc { id, name, description, body: trimmed_body, source, toolsets, capabilities, triggers, target_kinds, always, references: Vec::new() }
}

/// Select skills and toolsets for the current target context and user intent.
pub fn select_skills(catalog: &[SkillDoc], ctx: &SkillSelectionContext) -> SkillSelection {
    if ctx.lean_builder {
        return SkillSelection::default();
    }

    let by_id: BTreeMap<&str, &SkillDoc> = catalog.iter().map(|s| (s.id.as_str(), s)).collect();
    let intent = ctx.user_intent.to_ascii_lowercase();
    let names_low: Vec<String> = ctx.target_names.iter().map(|s| s.to_ascii_lowercase()).collect();
    let formats_low: Vec<String> = ctx.workflow_formats.iter().map(|s| s.to_ascii_lowercase()).collect();
    let hints_low: Vec<String> = ctx.evidence_hints.iter().map(|s| s.to_ascii_lowercase()).collect();

    let combined_signals =
        [&intent].into_iter().chain(names_low.iter()).chain(formats_low.iter()).chain(hints_low.iter()).map(String::as_str).collect::<Vec<_>>().join("\n");

    let has_apk_or_dex_target = ctx.target_kinds.iter().any(|k| matches!(k, TargetKind::Apk | TargetKind::Dex))
        || names_low.iter().any(|n| has_any_ext(n, &[".apk", ".dex", ".aab", ".apks"]))
        || formats_low.iter().any(|f| matches!(f.as_str(), "apk" | "dex" | "aab" | "apks" | "android"));
    let has_android_intent = contains_any_token(&intent, &["apk", "dex", "smali", "android", "jadx", "apktool", "androidmanifest", "adb"]);
    let is_android = has_apk_or_dex_target || has_android_intent;

    let has_jni_or_so_clue = contains_any_token(
        &combined_signals,
        &["jni", "jni_onload", "registernatives", "libart", ".so", "arm64-v8a", "armeabi", "native library", "native-lib"],
    ) || (is_android && ctx.target_kinds.contains(&TargetKind::Elf));

    let has_windows_pe_target = ctx.target_kinds.iter().any(|k| matches!(k, TargetKind::Pe | TargetKind::Managed))
        || names_low.iter().any(|n| has_any_ext(n, &[".exe", ".dll", ".sys", ".ocx", ".scr", ".mdmp", ".dmp"]))
        || formats_low.iter().any(|f| matches!(f.as_str(), "pe" | "pe32" | "pe64" | "pe32+" | "windows" | "windows_pe" | "dotnet" | "managed" | "minidump"));
    let has_windows_pe_evidence = hints_low.iter().any(|h| {
        contains_any_token(h, &["pe32", "pe64", "windows_pe", "native_pe_", "pe_header", "authenticode", "minidump", "iat", "peb", "kernel32.dll", "ntdll.dll"])
    });
    let has_windows_pe_intent = contains_any_token(
        &intent,
        &[".exe", ".dll", ".sys", "pe32", "pe64", "pe header", "windows pe", "x64dbg", "isdebuggerpresent", "peb", "iat", "minidump", "win32"],
    );
    let is_windows_pe = has_windows_pe_target || has_windows_pe_evidence || has_windows_pe_intent;

    let has_managed = ctx.target_kinds.contains(&TargetKind::Managed)
        || formats_low.iter().any(|f| matches!(f.as_str(), "dotnet" | "managed" | "clr"))
        || contains_any_token(&combined_signals, &[".net", "ilspy", "clr", "cil"]);

    let has_apple_native = ctx.target_kinds.iter().any(|k| matches!(k, TargetKind::MachO | TargetKind::MachOFat | TargetKind::Plist))
        || names_low.iter().any(|n| has_any_ext(n, &[".dylib", ".macho", ".plist"]))
        || formats_low.iter().any(|f| matches!(f.as_str(), "macho" | "mach-o" | "mach_o" | "dylib"));

    let has_native_target =
        ctx.target_kinds.iter().any(|k| matches!(k, TargetKind::Elf | TargetKind::MachO | TargetKind::MachOFat | TargetKind::RawBinary | TargetKind::DosCom))
            || names_low.iter().any(|n| has_any_ext(n, &[".elf", ".so", ".dylib", ".o", ".bin", ".fw"]))
            || formats_low.iter().any(|f| matches!(f.as_str(), "elf" | "macho" | "mach-o" | "native" | "raw" | "firmware"));
    let has_native_intent = contains_any_token(
        &intent,
        &["elf", "mach-o", "macho", "dylib", "disassemble", "disassembly", "decompile", "ghidra", "rizin", "gdb", "firmware", "binary"],
    );
    let is_native = has_native_target || has_native_intent || has_jni_or_so_clue || is_windows_pe;

    let has_web_target = ctx.target_kinds.iter().any(|k| matches!(k, TargetKind::NetworkCapture | TargetKind::Script | TargetKind::Asar | TargetKind::Wasm))
        || names_low.iter().any(|n| has_any_ext(n, &[".har", ".pcap", ".pcapng", ".js", ".mjs", ".cjs", ".map", ".wasm", ".asar", ".html"]))
        || formats_low.iter().any(|f| matches!(f.as_str(), "har" | "pcap" | "pcapng" | "js" | "javascript" | "web" | "wasm" | "asar" | "http" | "protocol"));
    let has_web_intent = contains_any_token(
        &intent,
        &[
            "har",
            "http",
            "https",
            "api",
            "websocket",
            "protocol",
            "javascript",
            "sourcemap",
            "webpack",
            "bundle.js",
            "cdp",
            "browser",
            "pcap",
            "wasm",
            "electron",
            "asar",
        ],
    );
    let is_web = has_web_target || has_web_intent;

    let is_vmp = contains_any_token(&combined_signals, &["vmprotect", "vmp", ".vmp0", ".vmp1", "devirt", "devirtualize", "oep", "triton", "virtualized"]);

    let wants_tool_guide = contains_any_token(
        &intent,
        &["setup", "install", "capability", "capabilities", "missing tool", "missing engine", "fallback", "toolset", "toolchain", "which tool"],
    );

    let has_sqlite = ctx.target_kinds.contains(&TargetKind::Sqlite)
        || names_low.iter().any(|n| has_any_ext(n, &[".db", ".sqlite", ".sqlite3"]))
        || contains_any_token(&intent, &["sqlite"]);

    let has_java = ctx.target_kinds.iter().any(|k| matches!(k, TargetKind::Jar | TargetKind::JavaClass))
        || names_low.iter().any(|n| has_any_ext(n, &[".jar", ".class", ".war"]));

    let mut chosen_ids: Vec<String> = Vec::new();
    let mut toolsets = BTreeSet::new();
    let mut reasons = Vec::new();
    let mut add_skill = |id: &str, reason: &str| {
        if by_id.contains_key(id) && !chosen_ids.iter().any(|x| x == id) {
            chosen_ids.push(id.to_string());
            reasons.push(format!("{id}: {reason}"));
        }
    };

    let any_domain = is_android || is_native || is_web || is_vmp || is_windows_pe || wants_tool_guide;
    if any_domain {
        add_skill(ID_REVERSE_LAB, "reverse engineering investigation active");
        toolsets.insert(Toolset::Core);
    }

    if is_android {
        add_skill(ID_ANDROID, "Android APK/DEX target or intent detected");
        toolsets.insert(Toolset::Android);
        if contains_any_token(&combined_signals, &["adb", "device", "emulator", "logcat", "phone", "install"]) {
            toolsets.insert(Toolset::Adb);
        }
        if contains_any_token(&combined_signals, &["frida", "hook", "registernatives", "trace"]) {
            toolsets.insert(Toolset::Frida);
        }
        if has_jni_or_so_clue {
            add_skill(ID_NATIVE_BINARY, "JNI/native .so clue detected in Android context");
            toolsets.insert(Toolset::Native);
        }
    }

    if is_native {
        add_skill(ID_NATIVE_BINARY, "native binary target or intent detected");
        toolsets.insert(Toolset::Native);
        toolsets.insert(Toolset::Formats);
        if has_apple_native {
            toolsets.insert(Toolset::Apple);
        }
        if contains_any_token(&combined_signals, &["frida", "hook"]) {
            toolsets.insert(Toolset::Frida);
        }
        if contains_any_token(&combined_signals, &["gdb", "rizin", "debug", "runtime_session", "breakpoint"]) {
            toolsets.insert(Toolset::Runtime);
        }
    }

    if is_windows_pe {
        add_skill(ID_WINDOWS, "Windows PE target/evidence/intent detected");
        toolsets.insert(Toolset::Native);
        toolsets.insert(Toolset::Formats);
        if has_managed {
            toolsets.insert(Toolset::Managed);
        }
    }

    if is_vmp {
        add_skill(ID_VMP, "VMProtect/virtualization indicators detected");
        toolsets.insert(Toolset::Native);
        toolsets.insert(Toolset::Formats);
    }

    if is_web {
        add_skill(ID_WEB_PROTOCOL, "Web/HAR/JS/WASM/protocol target or intent detected");
        toolsets.insert(Toolset::Browser);
        toolsets.insert(Toolset::Javascript);
        toolsets.insert(Toolset::Formats);
    }

    if has_sqlite {
        toolsets.insert(Toolset::Database);
    }
    if has_java {
        toolsets.insert(Toolset::Java);
    }

    if wants_tool_guide {
        add_skill(ID_TOOL_GUIDE, "capability discovery or tool setup intent detected");
        toolsets.insert(Toolset::Setup);
    }

    // Match user-defined custom skills by `always`, `target_kinds`, or `triggers`.
    let target_kind_strings: BTreeSet<String> =
        ctx.target_kinds.iter().filter_map(|k| serde_json::to_value(k).ok().and_then(|v| v.as_str().map(str::to_ascii_lowercase))).collect();
    for doc in catalog {
        if !doc.source.is_external() {
            continue;
        }
        let kind_hit = doc.target_kinds.iter().any(|tk| target_kind_strings.contains(&tk.to_ascii_lowercase()));
        let trigger_hit = doc.triggers.iter().any(|tr| !tr.trim().is_empty() && combined_signals.contains(&tr.to_ascii_lowercase()));
        if doc.always || kind_hit || trigger_hit {
            if !chosen_ids.iter().any(|x| x == &doc.id) {
                chosen_ids.push(doc.id.clone());
                reasons.push(format!("{}: custom skill matched", doc.id));
            }
            for ts in &doc.toolsets {
                toolsets.insert(*ts);
            }
        }
    }

    let mut skills = Vec::with_capacity(chosen_ids.len());
    for id in chosen_ids {
        if let Some(doc) = by_id.get(id.as_str()) {
            for ts in &doc.toolsets {
                // Only add a skill's declared toolsets if it was selected (keeps Core/Setup/domain aligned).
                toolsets.insert(*ts);
            }
            skills.push((*doc).clone());
        }
    }

    SkillSelection { skills, toolsets, reasons }
}

fn split_frontmatter(text: &str) -> (Option<&str>, &str) {
    let trimmed = text.trim_start_matches('\u{feff}');
    let Some(rest) = trimmed.strip_prefix("---\n") else {
        return (None, text);
    };
    if let Some(end) = rest.find("\n---\n") {
        let fm = &rest[..end];
        let body = &rest[end + 5..];
        (Some(fm), body)
    } else if let Some(end) = rest.find("\n---")
        && rest[end + 4..].trim().is_empty()
    {
        (Some(&rest[..end]), "")
    } else {
        (None, text)
    }
}

fn yaml_field<'a>(doc: &'a Yaml, key: &str) -> Option<&'a Yaml> {
    match doc {
        Yaml::Hash(map) => map.get(&Yaml::String(key.to_string())),
        _ => None,
    }
}

fn yaml_str(doc: &Yaml, key: &str) -> Option<String> {
    yaml_field(doc, key).and_then(Yaml::as_str).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn yaml_string_list(doc: &Yaml, key: &str) -> Vec<String> {
    match yaml_field(doc, key) {
        Some(Yaml::Array(arr)) => arr.iter().filter_map(Yaml::as_str).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        Some(Yaml::String(s)) => s.split(',').map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect(),
        _ => Vec::new(),
    }
}

fn sanitize_skill_id(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if (ch == '-' || ch == '_' || ch == ' ') && !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches('-').to_string()
}

fn has_any_ext(name: &str, exts: &[&str]) -> bool {
    exts.iter().any(|ext| name.ends_with(ext))
}

fn contains_any_token(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| {
        if needle.contains('.') || needle.contains(' ') || needle.contains('-') || needle.contains('_') {
            haystack.contains(needle)
        } else {
            contains_word_boundary(haystack, needle)
        }
    })
}

fn contains_word_boundary(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let before_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric();
        let after = abs + nlen;
        let after_ok = after >= bytes.len() || !bytes[after].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
        if start >= haystack.len() {
            break;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embeds_all_seven_core_skills_with_craft_tool_ids() {
        let skills = builtin_skills();
        assert_eq!(skills.len(), 7);
        let ids: Vec<&str> = skills.iter().map(|s| s.id.as_str()).collect();
        for expected in [ID_REVERSE_LAB, ID_NATIVE_BINARY, ID_ANDROID, ID_WEB_PROTOCOL, ID_TOOL_GUIDE, ID_VMP, ID_WINDOWS] {
            assert!(ids.contains(&expected), "missing skill {expected}: {ids:?}");
        }
        for s in &skills {
            assert!(!s.body.is_empty(), "empty body for {}", s.id);
            assert!(!s.body.contains(".reverse/"), "skill {} still mentions .reverse/", s.id);
            assert!(!s.body.contains("reverse setup reverse"), "skill {} still mentions rev setup command", s.id);
            assert!(!s.body.contains("xd://"), "skill {} still mentions xd://", s.id);
        }
    }

    #[test]
    fn custom_skills_parse_fault_tolerantly_without_panic() {
        let dir = tempfile::tempdir().unwrap();
        let skills_dir = dir.path().join("skills");
        std::fs::create_dir_all(skills_dir.join("my-custom")).unwrap();
        std::fs::write(
            skills_dir.join("my-custom/SKILL.md"),
            "---\nname: my-custom\ndescription: Custom firmware helper\ntoolsets: [formats]\ntriggers: [bootloader]\n---\nCheck bootloader header.\n",
        )
        .unwrap();
        std::fs::write(skills_dir.join("broken.md"), "---\n: : invalid: [yaml\n---\nStill loads body safely.\n").unwrap();

        let catalog = load_skill_catalog(Some(dir.path()));
        assert!(catalog.iter().any(|s| s.id == "my-custom" && s.triggers == vec!["bootloader"]));
        assert!(catalog.iter().any(|s| s.id == "broken" && s.body.contains("Still loads body safely.")));

        let selected = select_skills(&catalog, &SkillSelectionContext { user_intent: "Inspect the bootloader".into(), ..Default::default() });
        assert!(selected.skill_ids().contains(&"my-custom"));
        assert!(selected.toolsets.contains(&Toolset::Formats));
    }

    #[test]
    fn apk_routes_android_and_appends_native_on_jni_without_windows() {
        let catalog = builtin_skills();
        let apk_only = select_skills(
            &catalog,
            &SkillSelectionContext {
                target_kinds: vec![TargetKind::Apk],
                target_names: vec!["sample.apk".into()],
                user_intent: "Find how login token is constructed".into(),
                ..Default::default()
            },
        );
        assert!(apk_only.skill_ids().contains(&ID_REVERSE_LAB));
        assert!(apk_only.skill_ids().contains(&ID_ANDROID));
        assert!(!apk_only.skill_ids().contains(&ID_NATIVE_BINARY), "no JNI clue yet");
        assert!(!apk_only.skill_ids().contains(&ID_WINDOWS), "no Windows PE evidence");
        assert!(apk_only.toolsets.contains(&Toolset::Android));

        let apk_jni = select_skills(
            &catalog,
            &SkillSelectionContext {
                target_kinds: vec![TargetKind::Apk],
                target_names: vec!["sample.apk".into()],
                evidence_hints: vec!["JNI_OnLoad in lib/arm64-v8a/libcrypto.so".into()],
                user_intent: "Analyze native sign() method".into(),
                ..Default::default()
            },
        );
        assert!(apk_jni.skill_ids().contains(&ID_ANDROID));
        assert!(apk_jni.skill_ids().contains(&ID_NATIVE_BINARY));
        assert!(!apk_jni.skill_ids().contains(&ID_WINDOWS));
        assert!(apk_jni.toolsets.contains(&Toolset::Android));
        assert!(apk_jni.toolsets.contains(&Toolset::Native));
    }

    #[test]
    fn web_and_native_routing_never_auto_loads_windows_without_pe_evidence() {
        let catalog = builtin_skills();
        let web = select_skills(
            &catalog,
            &SkillSelectionContext {
                target_kinds: vec![TargetKind::NetworkCapture],
                target_names: vec!["session.har".into()],
                user_intent: "Trace API signature header".into(),
                ..Default::default()
            },
        );
        assert!(web.skill_ids().contains(&ID_REVERSE_LAB));
        assert!(web.skill_ids().contains(&ID_WEB_PROTOCOL));
        assert!(!web.skill_ids().contains(&ID_WINDOWS));
        assert!(web.toolsets.contains(&Toolset::Browser));
        assert!(web.toolsets.contains(&Toolset::Javascript));

        let elf = select_skills(
            &catalog,
            &SkillSelectionContext {
                target_kinds: vec![TargetKind::Elf],
                target_names: vec!["daemon.elf".into()],
                user_intent: "Analyze auth check".into(),
                ..Default::default()
            },
        );
        assert!(elf.skill_ids().contains(&ID_NATIVE_BINARY));
        assert!(!elf.skill_ids().contains(&ID_WINDOWS));

        let pe = select_skills(
            &catalog,
            &SkillSelectionContext {
                target_kinds: vec![TargetKind::Pe],
                target_names: vec!["app.exe".into()],
                user_intent: "Audit IAT".into(),
                ..Default::default()
            },
        );
        assert!(pe.skill_ids().contains(&ID_WINDOWS));
        assert!(pe.skill_ids().contains(&ID_NATIVE_BINARY));
    }

    #[test]
    fn all_seven_skills_and_eleven_references_are_indexed_and_readable() {
        let catalog = builtin_skills();
        assert_eq!(catalog.len(), 7);

        let summaries = summarize_catalog(&catalog);
        assert_eq!(summaries.len(), 7);
        let total_refs: usize = summaries.iter().map(|s| s.references.len()).sum();
        assert_eq!(total_refs, 11, "expected exactly 11 embedded references across builtin skills");

        let expected_refs: &[(&str, &[&str])] = &[
            (ID_REVERSE_LAB, &["android", "evidence", "target-routing", "tool-fallback", "web-protocol", "windows"]),
            (ID_TOOL_GUIDE, &["cli-tools", "mcp-services"]),
            (ID_VMP, &["devirt-backends", "differential-verification", "vmp-trace-format"]),
        ];
        for (skill_id, refs) in expected_refs {
            let summary = summaries.iter().find(|s| s.id == *skill_id).expect("missing skill summary");
            assert_eq!(summary.source, SkillSource::Builtin);
            for r in *refs {
                assert!(summary.references.iter().any(|name| name == r), "missing reference {r} in {skill_id}");
                let page = read_skill_document(&catalog, skill_id, Some(r), 1, 25).expect("reference should be readable");
                assert!(!page.content.trim().is_empty(), "empty reference content for {skill_id}/{r}");
                assert!(page.total_lines >= page.end_line);
            }
        }

        // Full SKILL.md pagination + bounded prompt excerpt check.
        let rev_lab = catalog.iter().find(|s| s.id == ID_REVERSE_LAB).unwrap();
        let page1 = read_skill_document(&catalog, ID_REVERSE_LAB, None, 1, 30).unwrap();
        assert_eq!(page1.start_line, 1);
        assert_eq!(page1.end_line, 30);
        assert!(page1.has_more);
        let excerpt = rev_lab.prompt_excerpt(1200);
        assert!(excerpt.len() < rev_lab.body.len(), "prompt_excerpt must bound large SKILL.md bodies");
        assert!(excerpt.contains("skill_reference_read"), "excerpt must direct model to skill_reference_read");
        assert!(excerpt.contains("target-routing"), "excerpt must list available references");
    }

    #[test]
    fn external_skill_discovery_applies_workspace_over_user_over_builtin_precedence() {
        let user_tmp = tempfile::tempdir().unwrap();
        let ws_tmp = tempfile::tempdir().unwrap();

        // User skill overrides builtin `vmp-reverse` and adds a user-only skill with a reference.
        let user_vmp = user_tmp.path().join("vmp-reverse");
        std::fs::create_dir_all(&user_vmp).unwrap();
        std::fs::write(user_vmp.join("SKILL.md"), "---\nname: vmp-reverse\ndescription: User VMP override\ntoolsets: [native]\n---\nUser-level VMP body.\n")
            .unwrap();

        let user_only = user_tmp.path().join("user-crypto");
        std::fs::create_dir_all(user_only.join("references")).unwrap();
        std::fs::write(user_only.join("SKILL.md"), "---\nname: user-crypto\ndescription: User crypto notes\ntriggers: [whitebox]\n---\nUser crypto guide.\n")
            .unwrap();
        std::fs::write(user_only.join("references/tables.md"), "# Whitebox Tables\nLookup table analysis.\n").unwrap();

        // Workspace `.agents/skills/` overrides `vmp-reverse` again (must beat User and Builtin)
        // and adds a workspace-only skill with its own reference.
        let ws_vmp = ws_tmp.path().join(".agents/skills/vmp-reverse");
        std::fs::create_dir_all(ws_vmp.join("references")).unwrap();
        std::fs::write(
            ws_vmp.join("SKILL.md"),
            "---\nname: vmp-reverse\ndescription: Workspace VMP override\ntoolsets: [native]\n---\nWorkspace-level VMP body.\n",
        )
        .unwrap();
        std::fs::write(ws_vmp.join("references/custom-vm.md"), "# Workspace VM Notes\nCustom opcode table.\n").unwrap();

        let roots = SkillDiscoveryRoots {
            user_skills_dir: Some(user_tmp.path().to_path_buf()),
            config_skills_dir: None,
            workspace_root: Some(ws_tmp.path().to_path_buf()),
        };
        let catalog = load_skill_catalog_with_roots(&roots);
        let summaries = summarize_catalog(&catalog);

        // Workspace overrides User overrides Builtin for `vmp-reverse`.
        let vmp = catalog.iter().find(|s| s.id == ID_VMP).expect("vmp-reverse must exist");
        assert!(matches!(vmp.source, SkillSource::Workspace { .. }), "expected Workspace source, got {:?}", vmp.source);
        assert!(vmp.body.contains("Workspace-level VMP body."));
        // Merged references preserve builtin references plus workspace additions.
        assert!(vmp.references.iter().any(|r| r.name == "custom-vm"));
        assert!(vmp.references.iter().any(|r| r.name == "vmp-trace-format"));

        // User-only skill has SkillSource::User and readable reference.
        let user_skill = summaries.iter().find(|s| s.id == "user-crypto").expect("user-crypto must be discovered");
        assert!(matches!(user_skill.source, SkillSource::User { .. }));
        assert_eq!(user_skill.references, vec!["tables"]);
        let ref_page = read_skill_document(&catalog, "user-crypto", Some("tables"), 1, 20).unwrap();
        assert!(ref_page.content.contains("Lookup table analysis."));

        // Builtin skills not overridden remain SkillSource::Builtin.
        let android = summaries.iter().find(|s| s.id == ID_ANDROID).unwrap();
        assert_eq!(android.source, SkillSource::Builtin);
    }
}
