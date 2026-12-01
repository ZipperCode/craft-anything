//! Reverse-engineering skill catalog, custom skill discovery, and target-aware routing.
//!
//! Embeds the 7 core reverse-engineering skills at compile time via `include_str!`, loads optional
//! user-defined Markdown skills from `<config_dir>/skills/` fault-tolerantly, and selects the
//! minimal skill set and [`Toolset`]s matching the current session targets, workflows, evidence,
//! and user intent.

use craft_anything_engine::{TargetKind, Toolset};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use yaml_rust2::{Yaml, YamlLoader};

/// Maximum size of a single user-supplied custom skill file (256 KiB).
const MAX_CUSTOM_SKILL_BYTES: u64 = 256 * 1024;
/// Maximum number of custom skill files scanned from a user directory.
const MAX_CUSTOM_SKILLS: usize = 64;

const SKILL_REVERSE_LAB: &str = include_str!("../skills/reverse-lab.md");
const SKILL_NATIVE_BINARY: &str = include_str!("../skills/native-binary-reverse.md");
const SKILL_ANDROID: &str = include_str!("../skills/android-reverse.md");
const SKILL_WEB_PROTOCOL: &str = include_str!("../skills/web-protocol-reverse.md");
const SKILL_TOOL_GUIDE: &str = include_str!("../skills/reverse-tool-guide.md");
const SKILL_VMP: &str = include_str!("../skills/vmp-reverse.md");
const SKILL_WINDOWS: &str = include_str!("../skills/windows-reverse.md");

/// Canonical built-in skill IDs.
pub const ID_REVERSE_LAB: &str = "reverse-lab";
pub const ID_NATIVE_BINARY: &str = "native-binary-reverse";
pub const ID_ANDROID: &str = "android-reverse";
pub const ID_WEB_PROTOCOL: &str = "web-protocol-reverse";
pub const ID_TOOL_GUIDE: &str = "reverse-tool-guide";
pub const ID_VMP: &str = "vmp-reverse";
pub const ID_WINDOWS: &str = "windows-reverse";

/// Where a [`SkillDoc`] came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SkillSource {
    Builtin,
    Custom { path: PathBuf },
}

/// One parsed skill document (frontmatter metadata + Markdown body).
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

/// All 7 embedded core reverse-engineering skills in deterministic order.
pub fn builtin_skills() -> Vec<SkillDoc> {
    let entries: [(&str, &str); 7] = [
        (ID_REVERSE_LAB, SKILL_REVERSE_LAB),
        (ID_NATIVE_BINARY, SKILL_NATIVE_BINARY),
        (ID_ANDROID, SKILL_ANDROID),
        (ID_WEB_PROTOCOL, SKILL_WEB_PROTOCOL),
        (ID_TOOL_GUIDE, SKILL_TOOL_GUIDE),
        (ID_VMP, SKILL_VMP),
        (ID_WINDOWS, SKILL_WINDOWS),
    ];
    entries.into_iter().map(|(id, raw)| parse_skill_markdown(raw, id, SkillSource::Builtin)).collect()
}

/// Load built-in skills merged with optional user custom skills from `<config_dir>/skills/`.
/// Custom skills with the same `id` override built-in skills; unreadable or malformed files are
/// skipped or parsed safely without panicking.
pub fn load_skill_catalog(config_dir: Option<&Path>) -> Vec<SkillDoc> {
    let mut by_id: BTreeMap<String, SkillDoc> = BTreeMap::new();
    for doc in builtin_skills() {
        by_id.insert(doc.id.clone(), doc);
    }
    if let Some(dir) = config_dir {
        for doc in load_custom_skills(&dir.join("skills")) {
            by_id.insert(doc.id.clone(), doc);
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

/// Load custom Markdown skills from `skills_dir` (`*.md` and `<subdir>/SKILL.md`).
/// Never panics on missing directories, permission errors, invalid UTF-8, or broken frontmatter.
pub fn load_custom_skills(skills_dir: &Path) -> Vec<SkillDoc> {
    let entries = match std::fs::read_dir(skills_dir) {
        Ok(e) => e,
        Err(_) => return Vec::new(),
    };
    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else { continue };
        if meta.is_file() {
            if path.extension().and_then(|e| e.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            {
                candidates.push((sanitize_skill_id(stem), path));
            }
        } else if meta.is_dir() {
            let nested = path.join("SKILL.md");
            if nested.is_file()
                && let Some(dir_name) = path.file_name().and_then(|s| s.to_str())
            {
                candidates.push((sanitize_skill_id(dir_name), nested));
            }
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut out = Vec::new();
    for (fallback_id, path) in candidates.into_iter().take(MAX_CUSTOM_SKILLS) {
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
        out.push(parse_skill_markdown(&raw, &fallback_id, SkillSource::Custom { path }));
    }
    out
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

    SkillDoc { id, name, description, body: trimmed_body, source, toolsets, capabilities, triggers, target_kinds, always }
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
        if !matches!(doc.source, SkillSource::Custom { .. }) {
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
}
