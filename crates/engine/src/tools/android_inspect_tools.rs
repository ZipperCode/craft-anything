//! Deep Android package manifest, Deep Link, Network Security Config, and static JNI export inspection.
//!
//! Unifies plaintext XML and Android binary AXML into a single normalized tree so component
//! permission inheritance, explicit empty permission overrides, exported/enabled tri-state
//! semantics, Deep Link data constraints, Network Security Config inheritance, and ELF static
//! JNI symbol visibility follow the exact same rules regardless of input encoding.

use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Authority, Confidence, Coverage, Environment, ErrorCode, EvidenceBuilder, Limitation, Subject, ToolError, sha256_hex};
use craft_anything_formats::axml::{self, Node as AxmlNode};
use craft_anything_formats::dex;
use craft_anything_formats::zip;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
const MAX_PACKAGE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_XML_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SO_ENTRY_BYTES: u64 = 128 * 1024 * 1024;
const MAX_DEX_ENTRY_BYTES: u64 = 128 * 1024 * 1024;
const MAX_NSC_DEPTH: usize = 16;
const MAX_SAMPLE_URIS_PER_FILTER: usize = 8;

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: "android_package_inspect",
        title: "Inspect Android package manifest, NSC & static JNI",
        summary: "Unified parser for APK, binary AXML, and plaintext AndroidManifest.xml. Preserves component permission inheritance (including explicit empty permission override and activity-alias non-inheritance), exported/enabled tri-state (Unknown on resource references or truncated data), Deep Link constraints, Network Security Config inheritance, and strict ELF static JNI export matching (unobserved dynamic registrations stay unresolved).",
        beginner: "Deeply inspect an Android APK or manifest for exported components, permissions, Deep Links, network security rules, and JNI native bindings.",
        toolset: Toolset::Android,
        effects: Effects::READ_ONLY,
        requires: Requires::Nothing,
        input_schema: schema_of::<AndroidPackageInspectParams>,
        run: android_package_inspect,
    }]
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AndroidPackageInspectParams {
    /// Path to an `.apk` archive, binary/plaintext `AndroidManifest.xml`, or directory containing an unpacked APK.
    #[serde(default)]
    pub path: Option<String>,
    /// Optional inline plaintext `AndroidManifest.xml` content for direct offline inspection.
    #[serde(default)]
    pub manifest_xml: Option<String>,
    /// Optional inline plaintext Network Security Config XML (overrides APK lookup when supplied).
    #[serde(default)]
    pub network_security_config_xml: Option<String>,
    /// Include static JNI method -> ELF export matching across DEX and `lib/<abi>/*.so` (default true).
    #[serde(default = "d_true")]
    pub include_jni: bool,
    /// Optional filter on component kind (`activity`, `activity-alias`, `service`, `receiver`, `provider`).
    #[serde(default)]
    pub component_kind: Option<String>,
}

fn d_true() -> bool {
    true
}

// ---------------------------------------------------------------------------
// Unified XML Node (Plaintext XML + Binary AXML)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttrVal {
    Str(String),
    Bool(bool),
    Int(i64),
    ResourceRef(String),
}

impl AttrVal {
    fn is_resource_ref(&self) -> bool {
        match self {
            AttrVal::ResourceRef(_) => true,
            AttrVal::Str(s) => {
                let t = s.trim();
                t.starts_with('@') || t.starts_with('?')
            }
            _ => false,
        }
    }

    fn as_tri_bool(&self) -> TriState {
        match self {
            AttrVal::Bool(true) => TriState::True,
            AttrVal::Bool(false) => TriState::False,
            AttrVal::Int(n) => {
                if *n != 0 {
                    TriState::True
                } else {
                    TriState::False
                }
            }
            AttrVal::ResourceRef(_) => TriState::Unknown,
            AttrVal::Str(s) => {
                let t = s.trim();
                if t.starts_with('@') || t.starts_with('?') {
                    TriState::Unknown
                } else if t.eq_ignore_ascii_case("true") || t == "1" {
                    TriState::True
                } else if t.eq_ignore_ascii_case("false") || t == "0" {
                    TriState::False
                } else {
                    TriState::Unknown
                }
            }
        }
    }

    fn as_u32_opt(&self) -> Option<u32> {
        match self {
            AttrVal::Int(n) => u32::try_from(*n).ok(),
            AttrVal::Str(s) => {
                let t = s.trim();
                if t.starts_with('@') || t.starts_with('?') {
                    None
                } else if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                    u32::from_str_radix(h, 16).ok()
                } else {
                    t.parse::<u32>().ok()
                }
            }
            _ => None,
        }
    }

    fn display_string(&self) -> String {
        match self {
            AttrVal::Str(s) => s.clone(),
            AttrVal::Bool(b) => b.to_string(),
            AttrVal::Int(n) => n.to_string(),
            AttrVal::ResourceRef(r) => r.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenericXmlNode {
    pub tag: String,
    pub attrs: Vec<(String, AttrVal)>,
    pub children: Vec<GenericXmlNode>,
    pub truncated: bool,
}

impl GenericXmlNode {
    fn attr(&self, name: &str) -> Option<&AttrVal> {
        // Match exact local name (after stripping `android:` or similar prefix when stored).
        self.attrs.iter().find(|(k, _)| k == name || k.rsplit_once(':').is_some_and(|(_, local)| local == name)).map(|(_, v)| v)
    }

    fn children_by_tag<'a>(&'a self, tag: &'a str) -> impl Iterator<Item = &'a GenericXmlNode> {
        self.children.iter().filter(move |c| c.tag == tag)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriState {
    True,
    False,
    Unknown,
}

impl TriState {
    fn combine_enabled(app: TriState, comp: TriState) -> TriState {
        match (app, comp) {
            (TriState::False, _) | (_, TriState::False) => TriState::False,
            (TriState::Unknown, _) | (_, TriState::Unknown) => TriState::Unknown,
            (TriState::True, TriState::True) => TriState::True,
        }
    }
}

/// Build a `GenericXmlNode` tree from `craft_anything_formats::axml::Document`'s flat node stream.
fn from_axml_document(doc: &axml::Document) -> Result<GenericXmlNode, ToolError> {
    let mut truncated = doc.truncated || !doc.warnings.is_empty();
    let mut stack: Vec<GenericXmlNode> = Vec::new();
    let mut root: Option<GenericXmlNode> = None;

    for n in &doc.nodes {
        match n {
            AxmlNode::Start { name, attributes, .. } => {
                let mut attrs = Vec::with_capacity(attributes.len());
                for a in attributes {
                    let val = match a.raw.data_type {
                        0x01 => AttrVal::ResourceRef(if a.value.starts_with('@') { a.value.clone() } else { format!("@0x{:08x}", a.raw.data) }),
                        0x02 => AttrVal::ResourceRef(if a.value.starts_with('?') { a.value.clone() } else { format!("?0x{:08x}", a.raw.data) }),
                        0x12 => AttrVal::Bool(a.raw.data != 0),
                        0x10 | 0x11 => AttrVal::Int(i64::from(a.raw.data as i32)),
                        _ => {
                            if a.value.starts_with('@') || a.value.starts_with('?') {
                                AttrVal::ResourceRef(a.value.clone())
                            } else {
                                AttrVal::Str(a.value.clone())
                            }
                        }
                    };
                    attrs.push((a.name.clone(), val));
                }
                stack.push(GenericXmlNode { tag: name.clone(), attrs, children: Vec::new(), truncated });
            }
            AxmlNode::End { .. } => {
                if let Some(done_node) = stack.pop() {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(done_node);
                    } else if root.is_none() {
                        root = Some(done_node);
                    }
                }
            }
            _ => {}
        }
    }
    if !stack.is_empty() {
        truncated = true;
        while let Some(mut node) = stack.pop() {
            node.truncated = true;
            if let Some(parent) = stack.last_mut() {
                parent.children.push(node);
            } else if root.is_none() {
                root = Some(node);
            }
        }
    }
    let mut out = root.ok_or_else(|| ToolError::new(ErrorCode::GarbledOutput, "Binary AXML document has no root element"))?;
    if truncated {
        mark_truncated_recursive(&mut out);
    }
    Ok(out)
}

/// Decode XML entities in attribute values.
fn unescape_xml_entities(raw: &str) -> String {
    raw.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'")
}

/// Clean pure-Rust plaintext XML parser for `AndroidManifest.xml` and `network_security_config.xml`.
/// Handles XML prologs (`<?...?>`), comments (`<!--...-->`), self-closing tags, attributes with
/// single or double quotes, and marks `truncated = true` if the input ends mid-tag or with unclosed tags.
pub fn parse_plaintext_xml(xml: &str) -> Result<GenericXmlNode, ToolError> {
    let bytes = xml.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut stack: Vec<GenericXmlNode> = Vec::new();
    let mut root: Option<GenericXmlNode> = None;
    let mut truncated = false;

    while i < len {
        // Find next '<'
        let Some(rel) = xml[i..].find('<') else {
            break;
        };
        i += rel;
        if i + 1 >= len {
            truncated = true;
            break;
        }
        // Comments <!-- ... -->
        if xml[i..].starts_with("<!--") {
            if let Some(end) = xml[i + 4..].find("-->") {
                i = i + 4 + end + 3;
                continue;
            }
            truncated = true;
            break;
        }
        // Processing instructions <? ... ?> or <!DOCTYPE ...>
        if xml[i..].starts_with("<?") {
            if let Some(end) = xml[i + 2..].find("?>") {
                i = i + 2 + end + 2;
                continue;
            }
            truncated = true;
            break;
        }
        if xml[i..].starts_with("<!") {
            if let Some(end) = xml[i + 2..].find('>') {
                i = i + 2 + end + 1;
                continue;
            }
            truncated = true;
            break;
        }
        // Closing tag </tag>
        if xml[i..].starts_with("</") {
            let Some(end) = xml[i + 2..].find('>') else {
                truncated = true;
                break;
            };
            let close_tag = xml[i + 2..i + 2 + end].trim();
            i = i + 2 + end + 1;
            if let Some(done_node) = stack.pop() {
                if done_node.tag != close_tag {
                    truncated = true;
                }
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(done_node);
                } else if root.is_none() {
                    root = Some(done_node);
                }
            }
            continue;
        }

        // Opening tag <tag attr="val" ... [/]>
        i += 1; // skip '<'
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let tag_start = i;
        while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' && bytes[i] != b'/' {
            i += 1;
        }
        let tag = xml[tag_start..i].to_string();
        if tag.is_empty() {
            truncated = true;
            break;
        }

        let mut attrs = Vec::new();
        let mut self_closing = false;
        let mut closed_bracket = false;

        while i < len {
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= len {
                truncated = true;
                break;
            }
            if bytes[i] == b'>' {
                i += 1;
                closed_bracket = true;
                break;
            }
            if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'>' {
                self_closing = true;
                i += 2;
                closed_bracket = true;
                break;
            }
            let name_start = i;
            while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' && bytes[i] != b'>' && bytes[i] != b'/' {
                i += 1;
            }
            let attr_name = xml[name_start..i].to_string();
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < len && bytes[i] == b'=' {
                i += 1;
                while i < len && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < len && (bytes[i] == b'"' || bytes[i] == b'\'') {
                    let quote = bytes[i];
                    i += 1;
                    let val_start = i;
                    while i < len && bytes[i] != quote {
                        i += 1;
                    }
                    let raw_val = unescape_xml_entities(&xml[val_start..i]);
                    if i < len {
                        i += 1;
                    } else {
                        truncated = true;
                    }
                    let parsed_val =
                        if raw_val.trim().starts_with('@') || raw_val.trim().starts_with('?') { AttrVal::ResourceRef(raw_val) } else { AttrVal::Str(raw_val) };
                    attrs.push((attr_name, parsed_val));
                } else {
                    truncated = true;
                    break;
                }
            } else {
                // Skip stray token cleanly
                if i < len && bytes[i] != b'>' && bytes[i] != b'/' {
                    i += 1;
                }
            }
        }

        if !closed_bracket {
            truncated = true;
        }
        let node = GenericXmlNode { tag, attrs, children: Vec::new(), truncated };
        if self_closing {
            if let Some(parent) = stack.last_mut() {
                parent.children.push(node);
            } else if root.is_none() {
                root = Some(node);
            }
        } else {
            stack.push(node);
        }
    }

    if !stack.is_empty() {
        truncated = true;
        while let Some(mut node) = stack.pop() {
            node.truncated = true;
            if let Some(parent) = stack.last_mut() {
                parent.children.push(node);
            } else if root.is_none() {
                root = Some(node);
            }
        }
    }

    let mut out = root.ok_or_else(|| ToolError::invalid("XML input did not contain a root element"))?;
    if truncated {
        mark_truncated_recursive(&mut out);
    }
    Ok(out)
}

fn mark_truncated_recursive(node: &mut GenericXmlNode) {
    node.truncated = true;
    for child in &mut node.children {
        mark_truncated_recursive(child);
    }
}

/// Parse either binary AXML (`RES_XML` magic `0x0003`) or plaintext UTF-8 XML into `GenericXmlNode`.
pub fn parse_xml_bytes(data: &[u8]) -> Result<(GenericXmlNode, &'static str), ToolError> {
    if data.len() >= 4 && data[0] == 0x03 && data[1] == 0x00 {
        let doc = axml::parse(data).map_err(|e| ToolError::new(ErrorCode::GarbledOutput, format!("Binary AXML decode failed: {e}")))?;
        return Ok((from_axml_document(&doc)?, "binary_axml"));
    }
    let text = std::str::from_utf8(data).map_err(|e| ToolError::new(ErrorCode::GarbledOutput, format!("Manifest is neither valid AXML nor UTF-8 XML: {e}")))?;
    let node = parse_plaintext_xml(text)?;
    Ok((node, "plaintext_xml"))
}

// ---------------------------------------------------------------------------
// Manifest Semantic Extraction
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeepLinkDataSpec {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_suffix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_advanced_pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InspectedIntentFilter {
    pub actions: Vec<String>,
    pub categories: Vec<String>,
    pub data: Vec<DeepLinkDataSpec>,
    pub auto_verify: bool,
    pub is_browsable: bool,
    pub sample_uris: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InspectedComponent {
    pub kind: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_activity: Option<String>,
    pub exported: TriState,
    pub exported_reason: String,
    pub enabled: TriState,
    pub enabled_reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_permission: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_permission: Option<String>,
    pub permission_reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_permission: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub write_permission: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorities: Option<String>,
    pub grant_uri_permissions: bool,
    pub intent_filters: Vec<InspectedIntentFilter>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DomainSecurityConfig {
    pub domains: Vec<String>,
    pub include_subdomains: bool,
    pub cleartext_traffic_permitted: TriState,
    pub cleartext_inherited: bool,
    pub trust_anchors: Vec<String>,
    pub pin_set_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NetworkSecurityConfigSummary {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_ref: Option<String>,
    pub base_cleartext_permitted: TriState,
    pub base_trust_anchors: Vec<String>,
    pub domain_configs: Vec<DomainSecurityConfig>,
    pub debug_trust_anchors: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplicationInspection {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission: Option<String>,
    pub enabled: TriState,
    pub debuggable: TriState,
    pub allow_backup: TriState,
    pub uses_cleartext_traffic: TriState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_security_config_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ManifestInspection {
    pub package: Option<String>,
    pub version_code: Option<String>,
    pub version_name: Option<String>,
    pub min_sdk: Option<u32>,
    pub target_sdk: Option<u32>,
    pub compile_sdk: Option<u32>,
    pub truncated: bool,
    pub uses_permissions: Vec<String>,
    pub application: ApplicationInspection,
    pub components: Vec<InspectedComponent>,
}

fn qualify_component_name(package: Option<&str>, raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(pkg) = package {
        if trimmed.starts_with('.') {
            return format!("{pkg}{trimmed}");
        }
        if !trimmed.contains('.') {
            return format!("{pkg}.{trimmed}");
        }
    }
    trimmed.to_string()
}

fn build_sample_uris(data_specs: &[DeepLinkDataSpec]) -> Vec<String> {
    let mut schemes = Vec::new();
    let mut hosts: Vec<(String, Option<String>)> = Vec::new();
    let mut paths = Vec::new();
    for d in data_specs {
        if let Some(s) = &d.scheme
            && !s.is_empty()
            && !schemes.contains(s)
        {
            schemes.push(s.clone());
        }
        if let Some(h) = &d.host
            && !h.is_empty()
        {
            let pair = (h.clone(), d.port.clone());
            if !hosts.contains(&pair) {
                hosts.push(pair);
            }
        }
        if let Some(p) = &d.path {
            paths.push(p.clone());
        } else if let Some(p) = &d.path_prefix {
            paths.push(format!("{p}*"));
        } else if let Some(p) = &d.path_pattern {
            paths.push(p.clone());
        } else if let Some(p) = &d.path_suffix {
            paths.push(format!("*{p}"));
        }
    }
    let mut out = Vec::new();
    if schemes.is_empty() {
        return out;
    }
    for s in &schemes {
        if hosts.is_empty() {
            out.push(format!("{s}://"));
        } else {
            for (h, port) in &hosts {
                let authority = match port {
                    Some(p) => format!("{h}:{p}"),
                    None => h.clone(),
                };
                if paths.is_empty() {
                    out.push(format!("{s}://{authority}"));
                } else {
                    for p in &paths {
                        let norm_p = if p.starts_with('/') { p.clone() } else { format!("/{p}") };
                        out.push(format!("{s}://{authority}{norm_p}"));
                        if out.len() >= MAX_SAMPLE_URIS_PER_FILTER {
                            return out;
                        }
                    }
                }
                if out.len() >= MAX_SAMPLE_URIS_PER_FILTER {
                    return out;
                }
            }
        }
        if out.len() >= MAX_SAMPLE_URIS_PER_FILTER {
            return out;
        }
    }
    out
}

fn parse_intent_filter(node: &GenericXmlNode) -> InspectedIntentFilter {
    let mut actions = Vec::new();
    let mut categories = Vec::new();
    let mut data = Vec::new();
    let auto_verify = node.attr("autoVerify").is_some_and(|v| v.as_tri_bool() == TriState::True);

    for child in &node.children {
        match child.tag.as_str() {
            "action" => {
                if let Some(v) = child.attr("name") {
                    actions.push(v.display_string());
                }
            }
            "category" => {
                if let Some(v) = child.attr("name") {
                    categories.push(v.display_string());
                }
            }
            "data" => {
                data.push(DeepLinkDataSpec {
                    scheme: child.attr("scheme").map(AttrVal::display_string),
                    host: child.attr("host").map(AttrVal::display_string),
                    port: child.attr("port").map(AttrVal::display_string),
                    path: child.attr("path").map(AttrVal::display_string),
                    path_prefix: child.attr("pathPrefix").map(AttrVal::display_string),
                    path_pattern: child.attr("pathPattern").map(AttrVal::display_string),
                    path_suffix: child.attr("pathSuffix").map(AttrVal::display_string),
                    path_advanced_pattern: child.attr("pathAdvancedPattern").map(AttrVal::display_string),
                    mime_type: child.attr("mimeType").map(AttrVal::display_string),
                });
            }
            _ => {}
        }
    }

    let is_browsable = categories.iter().any(|c| c == "android.intent.category.BROWSABLE") && actions.iter().any(|a| a == "android.intent.action.VIEW");
    let sample_uris = build_sample_uris(&data);

    InspectedIntentFilter { actions, categories, data, auto_verify, is_browsable, sample_uris }
}

fn compute_effective_exported(
    kind: &str,
    exported_attr: Option<&AttrVal>,
    has_intent_filters: bool,
    min_sdk: Option<u32>,
    target_sdk: Option<u32>,
    truncated: bool,
) -> (TriState, String) {
    if truncated {
        return (TriState::Unknown, "manifest_truncated".into());
    }
    if let Some(attr) = exported_attr {
        if attr.is_resource_ref() {
            return (TriState::Unknown, format!("exported_resource_reference:{}", attr.display_string()));
        }
        return match attr.as_tri_bool() {
            TriState::True => (TriState::True, "explicit_exported_true".into()),
            TriState::False => (TriState::False, "explicit_exported_false".into()),
            TriState::Unknown => (TriState::Unknown, "exported_unparseable".into()),
        };
    }

    if has_intent_filters {
        return match target_sdk {
            Some(sdk) if sdk >= 31 => (TriState::Unknown, "api31_requires_explicit_exported_with_intent_filter".into()),
            Some(_) => (TriState::True, "implicit_exported_due_to_intent_filter".into()),
            None => (TriState::Unknown, "target_sdk_unknown_with_intent_filter".into()),
        };
    }

    if kind == "provider" {
        return match (min_sdk, target_sdk) {
            (Some(min), _) if min < 17 => (TriState::True, "legacy_provider_default_exported_min_sdk_lt_17".into()),
            (_, Some(tgt)) if tgt < 17 => (TriState::True, "legacy_provider_default_exported_target_sdk_lt_17".into()),
            (None, None) => (TriState::Unknown, "provider_sdk_unknown".into()),
            _ => (TriState::False, "default_provider_not_exported".into()),
        };
    }

    (TriState::False, "default_not_exported".into())
}

/// Extract full Android manifest semantics from a unified `GenericXmlNode`.
pub fn inspect_manifest_node(root: &GenericXmlNode) -> Result<ManifestInspection, ToolError> {
    if root.tag != "manifest" {
        return Err(ToolError::invalid(format!("Expected root <manifest>, found <{}>", root.tag)));
    }
    let truncated = root.truncated;
    let package = root.attr("package").map(AttrVal::display_string);
    let version_code = root.attr("versionCode").map(AttrVal::display_string);
    let version_name = root.attr("versionName").map(AttrVal::display_string);
    let compile_sdk = root.attr("compileSdkVersion").and_then(AttrVal::as_u32_opt);

    let mut min_sdk = None;
    let mut target_sdk = None;
    for sdk_node in root.children_by_tag("uses-sdk") {
        if let Some(v) = sdk_node.attr("minSdkVersion").and_then(AttrVal::as_u32_opt) {
            min_sdk = Some(v);
        }
        if let Some(v) = sdk_node.attr("targetSdkVersion").and_then(AttrVal::as_u32_opt) {
            target_sdk = Some(v);
        }
    }

    let mut uses_permissions = Vec::new();
    for p in root.children_by_tag("uses-permission").chain(root.children_by_tag("uses-permission-sdk-23")) {
        if let Some(v) = p.attr("name") {
            uses_permissions.push(v.display_string());
        }
    }

    let app_node = root.children_by_tag("application").next();
    let app_permission = app_node.and_then(|a| a.attr("permission")).map(AttrVal::display_string);
    let app_enabled = if truncated { TriState::Unknown } else { app_node.and_then(|a| a.attr("enabled")).map(AttrVal::as_tri_bool).unwrap_or(TriState::True) };
    let app_debuggable = app_node.and_then(|a| a.attr("debuggable")).map(AttrVal::as_tri_bool).unwrap_or(TriState::False);
    let app_allow_backup = app_node.and_then(|a| a.attr("allowBackup")).map(AttrVal::as_tri_bool).unwrap_or(TriState::True);
    let app_cleartext = app_node.and_then(|a| a.attr("usesCleartextTraffic")).map(AttrVal::as_tri_bool).unwrap_or_else(|| match target_sdk {
        Some(sdk) if sdk >= 28 => TriState::False,
        Some(_) => TriState::True,
        None => TriState::Unknown,
    });
    let app_nsc_ref = app_node.and_then(|a| a.attr("networkSecurityConfig")).map(AttrVal::display_string);

    let application = ApplicationInspection {
        name: app_node.and_then(|a| a.attr("name")).map(|v| qualify_component_name(package.as_deref(), &v.display_string())),
        permission: app_permission.clone(),
        enabled: app_enabled,
        debuggable: app_debuggable,
        allow_backup: app_allow_backup,
        uses_cleartext_traffic: app_cleartext,
        network_security_config_ref: app_nsc_ref,
    };

    let mut components = Vec::new();
    if let Some(app) = app_node {
        for child in &app.children {
            let kind = child.tag.as_str();
            if !matches!(kind, "activity" | "activity-alias" | "service" | "receiver" | "provider") {
                continue;
            }
            let name = child.attr("name").map(|v| qualify_component_name(package.as_deref(), &v.display_string())).unwrap_or_default();
            let target_activity = child.attr("targetActivity").map(|v| qualify_component_name(package.as_deref(), &v.display_string()));

            let intent_filters: Vec<InspectedIntentFilter> = child.children_by_tag("intent-filter").map(parse_intent_filter).collect();
            let has_filters = !intent_filters.is_empty();

            let (exported, exported_reason) =
                compute_effective_exported(kind, child.attr("exported"), has_filters, min_sdk, target_sdk, truncated || child.truncated);

            let comp_enabled_raw =
                if truncated || child.truncated { TriState::Unknown } else { child.attr("enabled").map(AttrVal::as_tri_bool).unwrap_or(TriState::True) };
            let enabled = TriState::combine_enabled(app_enabled, comp_enabled_raw);
            let enabled_reason = if truncated || child.truncated {
                "manifest_truncated".into()
            } else if app_enabled == TriState::False {
                "disabled_by_application".into()
            } else if app_enabled == TriState::Unknown {
                "application_enabled_unknown".into()
            } else if comp_enabled_raw == TriState::Unknown {
                "component_enabled_resource_reference".into()
            } else if comp_enabled_raw == TriState::False {
                "explicit_component_disabled".into()
            } else {
                "enabled".into()
            };

            // Permission inheritance contract:
            // 1. `activity-alias` NEVER inherits `application.permission`.
            // 2. Explicit `android:permission` (including explicit empty `""`) overrides `application.permission`.
            // 3. Otherwise, inherit `application.permission`.
            let declared_permission = child.attr("permission").map(AttrVal::display_string);
            let (effective_permission, permission_reason) = if kind == "activity-alias" {
                (None, "activity_alias_does_not_inherit_application_permission".into())
            } else if let Some(ref decl) = declared_permission {
                if decl.is_empty() {
                    (Some(String::new()), "explicit_empty_overrides_application".into())
                } else {
                    (Some(decl.clone()), "explicit_component_permission".into())
                }
            } else if let Some(ref app_p) = app_permission {
                (Some(app_p.clone()), "inherited_from_application".into())
            } else {
                (None, "none".into())
            };

            let read_permission = child.attr("readPermission").map(AttrVal::display_string);
            let write_permission = child.attr("writePermission").map(AttrVal::display_string);
            let authorities = child.attr("authorities").map(AttrVal::display_string);
            let grant_uri_permissions = child.attr("grantUriPermissions").is_some_and(|v| v.as_tri_bool() == TriState::True);

            components.push(InspectedComponent {
                kind: kind.to_string(),
                name,
                target_activity,
                exported,
                exported_reason,
                enabled,
                enabled_reason,
                declared_permission,
                effective_permission,
                permission_reason,
                read_permission,
                write_permission,
                authorities,
                grant_uri_permissions,
                intent_filters,
            });
        }
    }

    Ok(ManifestInspection { package, version_code, version_name, min_sdk, target_sdk, compile_sdk, truncated, uses_permissions, application, components })
}

// ---------------------------------------------------------------------------
// Network Security Config Inheritance Parser
// ---------------------------------------------------------------------------

fn collect_trust_anchors(node: &GenericXmlNode) -> Vec<String> {
    let mut anchors = Vec::new();
    for ta in node.children_by_tag("trust-anchors") {
        for cert in ta.children_by_tag("certificates") {
            let src = cert.attr("src").map(AttrVal::display_string).unwrap_or_else(|| "unknown".into());
            let override_pins = cert.attr("overridePins").is_some_and(|v| v.as_tri_bool() == TriState::True);
            if override_pins {
                anchors.push(format!("{src}(overridePins=true)"));
            } else {
                anchors.push(src);
            }
        }
    }
    anchors
}

fn walk_domain_configs(node: &GenericXmlNode, parent_cleartext: TriState, parent_anchors: &[String], depth: usize, out: &mut Vec<DomainSecurityConfig>) {
    if depth >= MAX_NSC_DEPTH {
        return;
    }
    for dc in node.children_by_tag("domain-config") {
        let (cleartext, inherited) = match dc.attr("cleartextTrafficPermitted") {
            Some(v) => (v.as_tri_bool(), false),
            None => (parent_cleartext, true),
        };
        let own_anchors = collect_trust_anchors(dc);
        let eff_anchors = if own_anchors.is_empty() { parent_anchors.to_vec() } else { own_anchors };
        let pin_set_count: usize = dc.children_by_tag("pin-set").map(|ps| ps.children_by_tag("pin").count()).sum();
        let mut domains = Vec::new();
        let mut include_subdomains = false;
        for d in dc.children_by_tag("domain") {
            if let Some(sub) = d.attr("includeSubdomains")
                && sub.as_tri_bool() == TriState::True
            {
                include_subdomains = true;
            }
            if let Some(name) = d.attr("name").or_else(|| d.attr("value")) {
                domains.push(name.display_string());
            }
        }
        out.push(DomainSecurityConfig {
            domains,
            include_subdomains,
            cleartext_traffic_permitted: cleartext,
            cleartext_inherited: inherited,
            trust_anchors: eff_anchors.clone(),
            pin_set_count,
        });
        walk_domain_configs(dc, cleartext, &eff_anchors, depth + 1, out);
    }
}

/// Extract plaintext domain inner text when `<domain>example.com</domain>` uses XML text nodes.
fn extract_domain_text_tags(xml: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(pos) = rest.find("<domain") {
        let after = &rest[pos + 7..];
        let Some(gt) = after.find('>') else { break };
        let open_attrs = &after[..gt];
        let include_sub = open_attrs.contains("includeSubdomains=\"true\"") || open_attrs.contains("includeSubdomains='true'");
        let body_start = &after[gt + 1..];
        let Some(close) = body_start.find("</domain>") else { break };
        let text = body_start[..close].trim().to_string();
        if !text.is_empty() {
            out.push((text, include_sub));
        }
        rest = &body_start[close + 9..];
    }
    out
}

pub fn parse_network_security_config(raw_bytes: &[u8], resource_ref: Option<String>, default_cleartext: TriState) -> NetworkSecurityConfigSummary {
    let Ok((root, _kind)) = parse_xml_bytes(raw_bytes) else {
        return NetworkSecurityConfigSummary {
            status: "unknown".into(),
            resource_ref,
            base_cleartext_permitted: TriState::Unknown,
            base_trust_anchors: Vec::new(),
            domain_configs: Vec::new(),
            debug_trust_anchors: Vec::new(),
            note: Some("Failed to decode Network Security Config XML".into()),
        };
    };

    if root.truncated {
        return NetworkSecurityConfigSummary {
            status: "unknown".into(),
            resource_ref,
            base_cleartext_permitted: TriState::Unknown,
            base_trust_anchors: Vec::new(),
            domain_configs: Vec::new(),
            debug_trust_anchors: Vec::new(),
            note: Some("Network Security Config XML is truncated".into()),
        };
    }

    let base_node = root.children_by_tag("base-config").next();
    let base_cleartext = base_node.and_then(|b| b.attr("cleartextTrafficPermitted")).map(AttrVal::as_tri_bool).unwrap_or(default_cleartext);
    let base_anchors = base_node.map(collect_trust_anchors).unwrap_or_else(|| vec!["system".into()]);
    let debug_anchors = root.children_by_tag("debug-overrides").next().map(collect_trust_anchors).unwrap_or_default();

    let mut domain_configs = Vec::new();
    walk_domain_configs(&root, base_cleartext, &base_anchors, 0, &mut domain_configs);

    // Populate plaintext `<domain>example.com</domain>` text nodes if present.
    if let Ok(text) = std::str::from_utf8(raw_bytes) {
        let extracted = extract_domain_text_tags(text);
        if !extracted.is_empty() && !domain_configs.is_empty() && domain_configs.iter().all(|d| d.domains.is_empty()) {
            domain_configs[0].domains = extracted.iter().map(|(d, _)| d.clone()).collect();
            domain_configs[0].include_subdomains = extracted.iter().any(|(_, s)| *s);
        }
    }

    NetworkSecurityConfigSummary {
        status: "parsed".into(),
        resource_ref,
        base_cleartext_permitted: base_cleartext,
        base_trust_anchors: base_anchors,
        domain_configs,
        debug_trust_anchors: debug_anchors,
        note: None,
    }
}

// ---------------------------------------------------------------------------
// Strict ELF Defined/Visible Dynamic Symbol Reader + JNI Matching
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StaticJniBinding {
    pub class_name: String,
    pub method_name: String,
    pub descriptor: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abi: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

/// Escape an identifier according to JNI Specification ("Resolving Native Method Names").
pub fn jni_mangle_part(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '_' => out.push_str("_1"),
            ';' => out.push_str("_2"),
            '[' => out.push_str("_3"),
            '/' | '.' => out.push('_'),
            c if c.is_ascii_alphanumeric() => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for u in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("_0{u:04x}"));
                }
            }
        }
    }
    out
}

/// Compute short and overloaded (long) canonical JNI export names for a Dalvik native method.
pub fn jni_export_candidates(class_descriptor: &str, method_name: &str, descriptor: &str) -> (String, String) {
    let cls = class_descriptor.trim_start_matches('L').trim_end_matches(';');
    let short = format!("Java_{}_{}", jni_mangle_part(cls), jni_mangle_part(method_name));
    let param_sig = descriptor.strip_prefix('(').and_then(|s| s.split(')').next()).unwrap_or("");
    let long = format!("{short}__{}", jni_mangle_part(param_sig));
    (short, long)
}

/// Extract strictly defined (`st_shndx != 0`) and externally visible (`STB_GLOBAL | STB_WEAK`,
/// `STV_DEFAULT | STV_PROTECTED`) symbols from an ELF32 or ELF64 `.dynsym` table.
pub fn extract_defined_visible_elf_exports(elf: &[u8]) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    if elf.len() < 64 || &elf[0..4] != b"\x7fELF" {
        return out;
    }
    let class = elf[4]; // 1 = ELF32, 2 = ELF64
    let data_enc = elf[5]; // 1 = LE, 2 = BE
    if !matches!(class, 1 | 2) || !matches!(data_enc, 1 | 2) {
        return out;
    }
    let le = data_enc == 1;
    let r_u16 = |off: usize| -> Option<u16> {
        let b: [u8; 2] = elf.get(off..off.checked_add(2)?)?.try_into().ok()?;
        Some(if le { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) })
    };
    let r_u32 = |off: usize| -> Option<u32> {
        let b: [u8; 4] = elf.get(off..off.checked_add(4)?)?.try_into().ok()?;
        Some(if le { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) })
    };
    let r_u64 = |off: usize| -> Option<u64> {
        let b: [u8; 8] = elf.get(off..off.checked_add(8)?)?.try_into().ok()?;
        Some(if le { u64::from_le_bytes(b) } else { u64::from_be_bytes(b) })
    };

    let (shoff, shentsize, shnum) = if class == 2 {
        (r_u64(40).unwrap_or(0) as usize, r_u16(58).unwrap_or(0) as usize, r_u16(60).unwrap_or(0) as usize)
    } else {
        (r_u32(32).unwrap_or(0) as usize, r_u16(46).unwrap_or(0) as usize, r_u16(48).unwrap_or(0) as usize)
    };
    if shoff == 0 || shentsize == 0 || shnum == 0 || shnum > 4096 {
        return out;
    }

    // Collect section header metadata: (sh_type, sh_offset, sh_size, sh_link, sh_entsize)
    let mut sections = Vec::with_capacity(shnum);
    for idx in 0..shnum {
        let Some(base) = shoff.checked_add(idx.saturating_mul(shentsize)) else { break };
        if base.saturating_add(shentsize) > elf.len() {
            break;
        }
        let meta = if class == 2 {
            (
                r_u32(base + 4).unwrap_or(0),
                r_u64(base + 24).unwrap_or(0) as usize,
                r_u64(base + 32).unwrap_or(0) as usize,
                r_u32(base + 40).unwrap_or(0) as usize,
                r_u64(base + 56).unwrap_or(0) as usize,
            )
        } else {
            (
                r_u32(base + 4).unwrap_or(0),
                r_u32(base + 16).unwrap_or(0) as usize,
                r_u32(base + 20).unwrap_or(0) as usize,
                r_u32(base + 24).unwrap_or(0) as usize,
                r_u32(base + 36).unwrap_or(0) as usize,
            )
        };
        sections.push(meta);
    }

    // SHT_DYNSYM == 11
    for &(sh_type, sym_off, sym_size, str_link, entsize) in &sections {
        if sh_type != 11 {
            continue;
        }
        let Some(&(_, str_off, str_size, _, _)) = sections.get(str_link) else { continue };
        let Some(strtab) = elf.get(str_off..str_off.saturating_add(str_size)) else { continue };
        let esz = if entsize > 0 {
            entsize
        } else if class == 2 {
            24
        } else {
            16
        };
        if esz == 0 || sym_off.saturating_add(sym_size) > elf.len() {
            continue;
        }
        let count = (sym_size / esz).min(100_000);
        for k in 0..count {
            let entry = sym_off + k * esz;
            let (st_name, st_info, st_other, st_shndx, st_value) = if class == 2 {
                (
                    r_u32(entry).unwrap_or(0) as usize,
                    elf.get(entry + 4).copied().unwrap_or(0),
                    elf.get(entry + 5).copied().unwrap_or(0),
                    r_u16(entry + 6).unwrap_or(0),
                    r_u64(entry + 8).unwrap_or(0),
                )
            } else {
                (
                    r_u32(entry).unwrap_or(0) as usize,
                    elf.get(entry + 12).copied().unwrap_or(0),
                    elf.get(entry + 13).copied().unwrap_or(0),
                    r_u16(entry + 14).unwrap_or(0),
                    u64::from(r_u32(entry + 4).unwrap_or(0)),
                )
            };
            // Strictly defined (st_shndx != SHN_UNDEF)
            if st_shndx == 0 {
                continue;
            }
            // Binding must be STB_GLOBAL (1) or STB_WEAK (2)
            let bind = st_info >> 4;
            if bind != 1 && bind != 2 {
                continue;
            }
            // Visibility must be STV_DEFAULT (0) or STV_PROTECTED (3) (exclude STV_INTERNAL=1, STV_HIDDEN=2)
            let vis = st_other & 0x03;
            if vis != 0 && vis != 3 {
                continue;
            }
            if st_name < strtab.len() {
                let tail = &strtab[st_name..];
                let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
                if let Ok(name) = std::str::from_utf8(&tail[..end])
                    && !name.is_empty()
                {
                    out.insert(name.to_string(), st_value);
                }
            }
        }
    }
    out
}

/// Match Dalvik `native` methods against defined, visible ELF dynamic exports.
/// Any native method without a matching visible export strictly stays `status: "unresolved"`.
pub fn match_static_jni_methods(
    dex_buffers: &[Vec<u8>],
    so_entries: &[(String, String, Vec<u8>)], // (abi, filename, bytes)
) -> Vec<StaticJniBinding> {
    let mut exports_by_sym: BTreeMap<String, (String, String, u64)> = BTreeMap::new();
    for (abi, lib_name, bytes) in so_entries {
        for (sym, addr) in extract_defined_visible_elf_exports(bytes) {
            if sym.starts_with("Java_") {
                exports_by_sym.entry(sym).or_insert_with(|| (abi.clone(), lib_name.clone(), addr));
            }
        }
    }

    let mut seen = BTreeSet::new();
    let mut bindings = Vec::new();
    for buf in dex_buffers {
        let Ok(parsed) = dex::parse(buf) else { continue };
        for cls in &parsed.classes {
            let class_desc = parsed.type_desc(cls.class_idx);
            let class_java = dex::java_name(&class_desc);
            let cd = parsed.class_data(cls);
            for m in cd.direct_methods.iter().chain(cd.virtual_methods.iter()) {
                // ACC_NATIVE == 0x0100
                if (m.access & 0x0100) == 0 {
                    continue;
                }
                let method_name = parsed.method_name(m.method_idx).to_string();
                let desc = parsed.method_signature(m);
                let key = format!("{class_java}::{method_name}{desc}");
                if !seen.insert(key) {
                    continue;
                }
                let (short_sym, long_sym) = jni_export_candidates(&class_desc, &method_name, &desc);
                if let Some((abi, lib, addr)) = exports_by_sym.get(&long_sym) {
                    bindings.push(StaticJniBinding {
                        class_name: class_java.clone(),
                        method_name,
                        descriptor: desc,
                        status: "static_export".into(),
                        library: Some(lib.clone()),
                        abi: Some(abi.clone()),
                        symbol: Some(long_sym),
                        address: Some(format!("0x{addr:x}")),
                    });
                } else if let Some((abi, lib, addr)) = exports_by_sym.get(&short_sym) {
                    bindings.push(StaticJniBinding {
                        class_name: class_java.clone(),
                        method_name,
                        descriptor: desc,
                        status: "static_export".into(),
                        library: Some(lib.clone()),
                        abi: Some(abi.clone()),
                        symbol: Some(short_sym),
                        address: Some(format!("0x{addr:x}")),
                    });
                } else {
                    bindings.push(StaticJniBinding {
                        class_name: class_java.clone(),
                        method_name,
                        descriptor: desc,
                        status: "unresolved".into(),
                        library: None,
                        abi: None,
                        symbol: None,
                        address: None,
                    });
                }
            }
        }
    }
    bindings
}

// ---------------------------------------------------------------------------
// Tool Entrypoint
// ---------------------------------------------------------------------------

fn android_package_inspect(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: AndroidPackageInspectParams = parse_params(params)?;
    let (manifest_bytes, source_label, source_sha256, nsc_bytes, dex_buffers, so_entries) = if let Some(inline_xml) = &p.manifest_xml {
        let bytes = inline_xml.as_bytes().to_vec();
        let sha = sha256_hex(&bytes);
        let nsc = p.network_security_config_xml.as_ref().map(|s| s.as_bytes().to_vec());
        (bytes, "inline:AndroidManifest.xml".to_string(), sha, nsc, Vec::new(), Vec::new())
    } else {
        let path_str = match p.path.as_deref() {
            Some(s) => s.to_string(),
            None => ctx
                .session
                .active()
                .ok()
                .map(|t| t.target.path.display().to_string())
                .ok_or_else(|| ToolError::invalid("Provide `path` (APK/manifest) or `manifest_xml`, or open an active target first"))?,
        };
        let path = Path::new(&path_str);
        let meta = std::fs::metadata(path).map_err(|e| ToolError::io(path.display(), e))?;
        if meta.is_file() {
            if meta.len() > MAX_PACKAGE_BYTES {
                return Err(ToolError::new(ErrorCode::OverLimit, format!("File exceeds 512 MiB cap ({} bytes)", meta.len())));
            }
            let raw = std::fs::read(path).map_err(|e| ToolError::io(path.display(), e))?;
            let sha = sha256_hex(&raw);
            if zip::looks_like_zip(&raw) {
                let archive = zip::parse(&raw, 65_536).map_err(|e| ToolError::new(ErrorCode::GarbledOutput, format!("ZIP parse failed: {e}")))?;
                let mf_entry = archive
                    .entries
                    .iter()
                    .find(|e| e.name == "AndroidManifest.xml")
                    .ok_or_else(|| ToolError::new(ErrorCode::NotFound, "APK archive has no AndroidManifest.xml"))?;
                let mf_bytes = zip::read_entry(&raw, mf_entry, MAX_XML_ENTRY_BYTES)
                    .map_err(|e| ToolError::new(ErrorCode::GarbledOutput, format!("Failed to read AndroidManifest.xml: {e}")))?;

                let mut nsc_found = p.network_security_config_xml.as_ref().map(|s| s.as_bytes().to_vec());
                if nsc_found.is_none() {
                    for e in &archive.entries {
                        if e.name.starts_with("res/xml/")
                            && e.name.contains("network_security")
                            && e.name.ends_with(".xml")
                            && let Ok(b) = zip::read_entry(&raw, e, MAX_XML_ENTRY_BYTES)
                        {
                            nsc_found = Some(b);
                            break;
                        }
                    }
                }

                let mut dex_bufs = Vec::new();
                let mut so_list = Vec::new();
                if p.include_jni {
                    for e in &archive.entries {
                        if e.name.ends_with(".dex") && !e.name.contains('/') {
                            if let Ok(b) = zip::read_entry(&raw, e, MAX_DEX_ENTRY_BYTES) {
                                dex_bufs.push(b);
                            }
                        } else if e.name.starts_with("lib/") && e.name.ends_with(".so") {
                            let parts: Vec<&str> = e.name.split('/').collect();
                            if parts.len() == 3
                                && let Ok(b) = zip::read_entry(&raw, e, MAX_SO_ENTRY_BYTES)
                            {
                                so_list.push((parts[1].to_string(), parts[2].to_string(), b));
                            }
                        }
                    }
                }
                (mf_bytes, path_str, sha, nsc_found, dex_bufs, so_list)
            } else {
                let nsc = p.network_security_config_xml.as_ref().map(|s| s.as_bytes().to_vec());
                (raw, path_str, sha, nsc, Vec::new(), Vec::new())
            }
        } else {
            let mf_path = path.join("AndroidManifest.xml");
            let mf_bytes = std::fs::read(&mf_path).map_err(|e| ToolError::io(mf_path.display(), e))?;
            let sha = sha256_hex(&mf_bytes);
            let nsc = p.network_security_config_xml.as_ref().map(|s| s.as_bytes().to_vec());
            (mf_bytes, path_str, sha, nsc, Vec::new(), Vec::new())
        }
    };

    let (root, manifest_encoding) = parse_xml_bytes(&manifest_bytes)?;
    let mut manifest = inspect_manifest_node(&root)?;

    if let Some(kind_filter) = &p.component_kind {
        manifest.components.retain(|c| c.kind.eq_ignore_ascii_case(kind_filter));
    }

    let nsc_summary = match (&manifest.application.network_security_config_ref, nsc_bytes.as_deref()) {
        (res_ref, Some(bytes)) => Some(parse_network_security_config(bytes, res_ref.clone(), manifest.application.uses_cleartext_traffic)),
        (Some(res_ref), None) => Some(NetworkSecurityConfigSummary {
            status: "unknown".into(),
            resource_ref: Some(res_ref.clone()),
            base_cleartext_permitted: TriState::Unknown,
            base_trust_anchors: Vec::new(),
            domain_configs: Vec::new(),
            debug_trust_anchors: Vec::new(),
            note: Some(format!("Unresolved networkSecurityConfig resource reference '{res_ref}' (matching XML entry not present).")),
        }),
        (None, None) => None,
    };

    let jni_bindings = if p.include_jni && !dex_buffers.is_empty() { match_static_jni_methods(&dex_buffers, &so_entries) } else { Vec::new() };
    let static_matched = jni_bindings.iter().filter(|b| b.status == "static_export").count();
    let unresolved_jni = jni_bindings.iter().filter(|b| b.status == "unresolved").count();
    let exported_count = manifest.components.iter().filter(|c| c.exported == TriState::True).count();
    let unknown_exported_count = manifest.components.iter().filter(|c| c.exported == TriState::Unknown).count();

    let result = json!({
        "source": source_label,
        "sha256": source_sha256,
        "manifest_encoding": manifest_encoding,
        "manifest": manifest,
        "network_security_config": nsc_summary,
        "jni_bindings": jni_bindings,
        "jni_summary": {
            "total_native_methods": jni_bindings.len(),
            "static_export_matched": static_matched,
            "unresolved": unresolved_jni,
        },
        "component_summary": {
            "total": manifest.components.len(),
            "exported_true": exported_count,
            "exported_unknown": unknown_exported_count,
        }
    });

    let summary = format!(
        "Inspected {} ({manifest_encoding}): {} component(s) ({exported_count} exported, {unknown_exported_count} unknown), {} native JNI method(s) ({static_matched} static_export, {unresolved_jni} unresolved).",
        manifest.package.as_deref().unwrap_or(&source_label),
        manifest.components.len(),
        jni_bindings.len(),
    );

    let subject = Subject { kind: "apk".into(), sha256: Some(source_sha256.clone()), name: Some(source_label.clone()) };
    let mut builder = EvidenceBuilder::new("android_package_inspect", subject, Environment::builtin(ctx.session.clean_room()))
        .authority(Authority::OriginalFiles)
        .confidence(Confidence::Observed)
        .result(result)
        .summary(summary)
        .coverage(Coverage::complete(manifest.components.len() as u64));

    if unresolved_jni > 0 {
        builder = builder.limitation(Limitation::new(
            "unresolved_dynamic_jni",
            format!("{unresolved_jni} native method(s) have no defined visible ELF export; dynamic RegisterNatives bindings remain unresolved until observed via `frida_jni_register`."),
        ));
    }
    if manifest.truncated {
        builder =
            builder.limitation(Limitation::new("truncated_manifest", "Manifest XML was truncated; affected exported/enabled attributes are kept as unknown."));
    }

    let ev = builder.build()?;
    Ok(ToolOutput::evidence(ev))
}
