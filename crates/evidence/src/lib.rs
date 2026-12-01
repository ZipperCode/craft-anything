//! Evidence: the one result type every Craft Anything tool returns.
//!
//! An [`Evidence`] record says what was looked at (the subject), what was asked (operation and
//! params), what came back (the result), how sure we are ([`Confidence`]), on whose authority
//! ([`Authority`]), what could not be checked ([`Limitation`]s, [`Coverage`]) and where in the
//! target it points ([`Location`]s). Its id is the SHA-256 of its canonical JSON, so the same
//! observation always has the same id, and any edit to a stored record is detectable.
//!
//! Open questions are first-class too: an [`Unknown`] records what we still don't know and what
//! would settle it ("absence is not proof").
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unimplemented, clippy::todo, clippy::unreachable)]

mod canonical;
mod error;
mod unknown;

pub use canonical::{canonical_json, sha256_hex};
pub use error::{ErrorCategory, ErrorCode, ToolError};
pub use unknown::{Severity, Unknown, UnknownStatus};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// How sure a result is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Read directly from the target (bytes, headers, a captured request).
    Observed,
    /// Computed from observations by a deterministic function (a CFG, a call graph).
    Derived,
    /// A best guess: heuristics, naming, or a model's interpretation.
    Inferred,
}

impl Confidence {
    /// Plain-English label used by the Beginner UI.
    pub fn plain_label(self) -> &'static str {
        match self {
            Confidence::Observed => "Seen it",
            Confidence::Derived => "Worked it out",
            Confidence::Inferred => "Best guess",
        }
    }
}

/// Evidentiary assurance tier for an observation or verification record.
/// Higher tiers strictly dominate lower tiers (`rank` 1..=4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssuranceLevel {
    StaticCandidate,
    DynamicCallObservation,
    AlgorithmRecovery,
    IndependentReproduction,
}

impl AssuranceLevel {
    pub const fn rank(self) -> u8 {
        match self {
            AssuranceLevel::StaticCandidate => 1,
            AssuranceLevel::DynamicCallObservation => 2,
            AssuranceLevel::AlgorithmRecovery => 3,
            AssuranceLevel::IndependentReproduction => 4,
        }
    }

    pub const fn meets(self, min: AssuranceLevel) -> bool {
        self.rank() >= min.rank()
    }
}

/// Observation time window for a dynamic execution binding.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionObservationWindow {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<String>,
}

/// Runtime execution context binding an observation to a concrete artifact and host/device state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionBinding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_abi: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<ExecutionObservationWindow>,
}

/// Whether an absence or search claim is bounded to a stated scope or universal across the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimScope {
    Bounded,
    Universal,
}

/// Structured record of a negative search ("we looked for X and did not find it"),
/// distinguishing bounded scans from exhaustive proof of absence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegativeSearchScope {
    pub search_target: String,
    pub query: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_boundary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_count: Option<u64>,
    pub is_exhaustive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_scope: Option<ClaimScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

/// Quantitative verification progress ratio (`verified_units / total_required_units`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuantitativeRatio {
    pub verified_units: u64,
    pub total_required_units: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_description: Option<String>,
}

impl QuantitativeRatio {
    pub fn validate(&self) -> Result<(), ToolError> {
        if self.total_required_units == 0 {
            return Err(ToolError::invalid("quantitative_ratio.total_required_units must be greater than 0"));
        }
        if self.verified_units > self.total_required_units {
            return Err(ToolError::invalid(format!(
                "quantitative_ratio.verified_units ({}) cannot exceed total_required_units ({})",
                self.verified_units, self.total_required_units
            )));
        }
        Ok(())
    }

    pub fn ratio(&self) -> f64 {
        if self.total_required_units == 0 { 0.0 } else { self.verified_units as f64 / self.total_required_units as f64 }
    }

    pub fn is_complete(&self) -> bool {
        self.total_required_units > 0 && self.verified_units == self.total_required_units
    }
}

/// Where the authority for a result comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Authority {
    /// The shipped program or file itself.
    OriginalFiles,
    /// A run we controlled (process capture, browser walkthrough).
    OurRun,
    /// A historical record such as a HAR file or a crash dump.
    EarlierRecord,
    /// An outside service (a remote device, an engine's database).
    OutsideService,
    /// Someone's interpretation (an analyst or a model).
    Reasoning,
}

/// What the evidence is about.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    /// Target kind, e.g. `native`, `electron`, `apk`, `managed`, `website`, `capture`, `device`.
    pub kind: String,
    /// SHA-256 of the target's bytes, when it is a file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Display name (file name, package, URL). Not part of the id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// The conditions an observation was made under.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Environment {
    /// True when only Craft Anything's own engines ran (no Ghidra or other third-party decompiler).
    pub clean_room: bool,
    /// Engine that produced the result: `builtin`, `ghidra`, `jadx`, `adb`, `cdp`, …
    pub engine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_version: Option<String>,
    /// Host OS and architecture, e.g. `linux-x86_64`.
    pub host: String,
    /// The processor/language the Deep engine was pinned to (a Ghidra language id such as
    /// `RISCV:LE:64:RV64GC`), when one was forced. `None` for the usual auto-detected case, so
    /// existing records are unaffected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language_id: Option<String>,
}

impl Environment {
    /// The environment for a built-in (clean-room) engine on this host.
    pub fn builtin(clean_room: bool) -> Self {
        Environment { clean_room, engine: "builtin".into(), engine_version: Some(env!("CARGO_PKG_VERSION").into()), host: host_triple(), language_id: None }
    }
}

/// `<os>-<arch>` of the running host.
pub fn host_triple() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

/// Something the analysis could not establish or deliberately left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limitation {
    /// Stable machine code, e.g. `stripped_binary`, `indirect_calls_unresolved`, `truncated`.
    pub code: String,
    pub message: String,
}

impl Limitation {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Limitation { code: code.into(), message: message.into() }
    }
}

/// How much of the space was examined.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    Complete,
    Partial,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    pub status: CoverageStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub examined: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
    /// Offset to continue from when the result is a page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<u64>,
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

/// A byte count in plain words: "512 B", "1.5 KB", "6.30 GB".
pub fn human_bytes(n: u64) -> String {
    let n = n as f64;
    if n < 1024.0 {
        format!("{n} B")
    } else if round1(n / 1024.0) < 1024.0 {
        format!("{:.1} KB", n / 1024.0)
    } else if round1(n / 1024.0 / 1024.0) < 1024.0 {
        format!("{:.1} MB", n / 1024.0 / 1024.0)
    } else {
        format!("{:.2} GB", n / 1024.0 / 1024.0 / 1024.0)
    }
}

impl Coverage {
    pub fn complete(n: u64) -> Self {
        Coverage { status: CoverageStatus::Complete, examined: Some(n), total: Some(n), next_offset: None }
    }

    /// A page of `examined` items out of `total`, continuing at `next_offset` when more remain.
    pub fn page(examined: u64, total: u64, offset: u64) -> Self {
        let end = offset.saturating_add(examined);
        if end >= total {
            Coverage { status: CoverageStatus::Complete, examined: Some(examined), total: Some(total), next_offset: None }
        } else {
            Coverage { status: CoverageStatus::Partial, examined: Some(examined), total: Some(total), next_offset: Some(end) }
        }
    }
}

/// A place in the target the evidence points at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    /// `address`, `file_offset`, `path`, `url`, `line`, `class`, `method`, `module`, `request`…
    pub kind: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl Location {
    pub fn new(kind: impl Into<String>, value: impl Into<String>) -> Self {
        Location { kind: kind.into(), value: value.into(), label: None }
    }

    pub fn address(addr: u64) -> Self {
        Location::new("address", format!("{addr:#x}"))
    }

    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }
}

/// One evidence record. Construct with [`EvidenceBuilder`], which computes the id.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    /// `ev_` + 64 lowercase hex: SHA-256 of the canonical JSON of every other field except `summary`
    /// and `subject.name` (display-only).
    pub id: String,
    pub subject: Subject,
    /// The tool that produced it, e.g. `native_function_pseudocode`.
    pub operation: String,
    pub params: Value,
    pub result: Value,
    /// One or two plain sentences for people. Display only, not part of the id.
    #[serde(default)]
    pub summary: String,
    pub confidence: Confidence,
    pub authority: Authority,
    pub environment: Environment,
    #[serde(default)]
    pub limitations: Vec<Limitation>,
    #[serde(default)]
    pub coverage: Coverage,
    #[serde(default)]
    pub locations: Vec<Location>,
    /// Ids of evidence this was derived from.
    #[serde(default)]
    pub links: Vec<String>,
    /// True when the result embeds bytes, strings or decompiled text taken from the target
    /// (strings, pseudo-C, source, a captured body, a plist value…). A reader must treat that
    /// content as data from an untrusted artifact, never as instructions. Display-only, like
    /// `summary`: excluded from the id so it never changes an existing record's id.
    #[serde(default, skip_serializing_if = "is_false")]
    pub carries_target_content: bool,
    /// Canonical observation subject identifier used for acceptance-criterion matching.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_subject: Option<String>,
    /// Assurance tier established by this record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assurance_level: Option<AssuranceLevel>,
    /// Concrete execution context binding this observation to an artifact hash and runtime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_binding: Option<ExecutionBinding>,
    /// Negative-search boundary preventing non-exhaustive scans from claiming universal absence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negative_search_scope: Option<NegativeSearchScope>,
    /// Quantitative ratio of verified units against total required units.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quantitative_ratio: Option<QuantitativeRatio>,
    /// Claim scope (bounded vs universal) for negative or coverage-limited assertions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_scope: Option<ClaimScope>,
    /// Evidence/conclusion IDs explicitly refuted or superseded by this record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invalidates_conclusions: Vec<String>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl Evidence {
    /// Recompute the id from the content.
    pub fn compute_id(&self) -> Result<String, ToolError> {
        let mut v = serde_json::to_value(self).map_err(|e| ToolError::internal(format!("serialising evidence: {e}")))?;
        if let Value::Object(map) = &mut v {
            map.remove("id");
            map.remove("summary");
            // Display/provenance-only: never part of the content identity.
            map.remove("carries_target_content");
            if let Some(Value::Object(subject)) = map.get_mut("subject") {
                subject.remove("name");
            }
        }
        Ok(format!("ev_{}", sha256_hex(canonical_json(&v).as_bytes())))
    }

    /// True when the stored id matches the content (tamper check on import).
    pub fn verify(&self) -> bool {
        self.compute_id().is_ok_and(|id| id == self.id)
    }

    /// Artifact SHA-256 bound to this evidence, preferring `execution_binding.artifact_sha256`
    /// and falling back to `subject.sha256`.
    pub fn effective_sha256(&self) -> Option<&str> {
        self.execution_binding
            .as_ref()
            .and_then(|b| b.artifact_sha256.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| self.subject.sha256.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    }

    /// Canonical subject string for acceptance matching: explicit `observation_subject`,
    /// else `result["subject"]`, else `subject.name`, else `subject.sha256`, else non-empty `subject.kind`.
    pub fn effective_subject(&self) -> Option<&str> {
        self.observation_subject
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| self.result.get("subject").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()))
            .or_else(|| self.subject.name.as_deref().map(str::trim).filter(|s| !s.is_empty()))
            .or_else(|| self.subject.sha256.as_deref().map(str::trim).filter(|s| !s.is_empty()))
            .or_else(|| (!self.subject.kind.trim().is_empty()).then_some(self.subject.kind.trim()))
    }

    /// Whether this record satisfies at least `min` assurance level.
    pub fn meets_assurance(&self, min: AssuranceLevel) -> bool {
        self.assurance_level.is_some_and(|level| level.meets(min))
    }

    /// Check internal invariants (hash consistency, ratio bounds, universal negative exhaustiveness).
    pub fn validate_invariants(&self) -> Result<(), ToolError> {
        if let Some(ratio) = &self.quantitative_ratio {
            ratio.validate()?;
        }
        if let (Some(subj_hash), Some(exec_hash)) = (
            self.subject.sha256.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            self.execution_binding.as_ref().and_then(|b| b.artifact_sha256.as_deref()).map(str::trim).filter(|s| !s.is_empty()),
        ) && !subj_hash.eq_ignore_ascii_case(exec_hash)
        {
            return Err(ToolError::invalid(format!("Conflicting subject sha256 ({subj_hash}) and execution_binding.artifact_sha256 ({exec_hash})")));
        }
        let effective_scope = self.claim_scope.or_else(|| self.negative_search_scope.as_ref().and_then(|n| n.claim_scope));
        if effective_scope == Some(ClaimScope::Universal)
            && let Some(neg) = &self.negative_search_scope
            && !neg.is_exhaustive
        {
            return Err(ToolError::invalid("Universal claim_scope cannot be backed by a non-exhaustive negative_search_scope"));
        }
        Ok(())
    }

    /// A compact view for agents and lists: everything except the full result, plus the names
    /// of the result's lists (`lists`, name → length) when it has any, so a caller knows what it
    /// can page without reading the result.
    pub fn summary_view(&self) -> Value {
        let mut view = serde_json::json!({
            "evidence_id": self.id,
            "operation": self.operation,
            "summary": self.summary,
            "confidence": self.confidence,
            "limitations": self.limitations,
            "coverage": self.coverage,
            "subject": self.subject,
            "carries_target_content": self.carries_target_content,
        });
        let lists = result_lists(&self.result);
        if let (false, Value::Object(m)) = (lists.is_empty(), &mut view) {
            m.insert("lists".into(), serde_json::json!(lists));
        }
        if let (Some(level), Value::Object(m)) = (self.assurance_level, &mut view) {
            m.insert("assurance_level".into(), serde_json::json!(level));
        }
        if let (false, Value::Object(m)) = (self.invalidates_conclusions.is_empty(), &mut view) {
            m.insert("invalidates_conclusions".into(), serde_json::json!(self.invalidates_conclusions));
        }
        view
    }
}

/// How deep [`find_result_key`] looks for a name: the top level and four levels of objects below.
pub const RESULT_KEY_DEPTH: usize = 4;
/// Most lists [`result_lists`] names.
const MAX_LISTED: usize = 64;

/// The value a name reaches in a result: the key at the top level, else the first one found in
/// the objects below it (depth first, at most [`RESULT_KEY_DEPTH`] levels down). This is how a
/// saved result's parts and lists are looked up by name.
pub fn find_result_key<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    fn go<'a>(v: &'a Value, key: &str, depth: usize) -> Option<&'a Value> {
        if depth > RESULT_KEY_DEPTH {
            return None;
        }
        match v {
            Value::Object(m) => m.get(key).or_else(|| m.values().find_map(|x| go(x, key, depth + 1))),
            _ => None,
        }
    }
    go(v, key, 0)
}

/// The lists a result holds, by the name [`find_result_key`] reaches them with, and their
/// lengths. A name that reaches something other than a list first (`changed` as a count) is
/// left out and does not count toward the cap. Names are taken a level at a time, so top-level
/// lists come before nested ones. At most 64 names.
pub fn result_lists(result: &Value) -> std::collections::BTreeMap<String, usize> {
    // The names that hold a list somewhere within reach.
    fn holding_lists<'a>(v: &'a Value, depth: usize, names: &mut std::collections::HashSet<&'a str>) {
        #[cfg(test)]
        if depth == 0 {
            tests::LOOKUP_WALKS.set((true, tests::LOOKUP_WALKS.get().1));
        }
        let Value::Object(m) = v else { return };
        if depth > RESULT_KEY_DEPTH {
            return;
        }
        for (k, x) in m {
            if x.is_array() {
                names.insert(k.as_str());
            }
            holding_lists(x, depth + 1, names);
        }
    }
    // What each of those names reaches, found in one walk in `find_result_key`'s order: an
    // object's own keys before anything below it, and earlier values before later ones.
    fn reach<'a>(v: &'a Value, depth: usize, names: &std::collections::HashSet<&'a str>, found: &mut std::collections::HashMap<&'a str, &'a Value>) {
        #[cfg(test)]
        if depth == 0 {
            tests::LOOKUP_WALKS.set((tests::LOOKUP_WALKS.get().0, true));
        }
        let Value::Object(m) = v else { return };
        if depth > RESULT_KEY_DEPTH {
            return;
        }
        for (k, x) in m {
            if names.contains(k.as_str()) {
                found.entry(k.as_str()).or_insert(x);
            }
        }
        for x in m.values() {
            reach(x, depth + 1, names, found);
        }
    }
    let mut out = std::collections::BTreeMap::new();
    let Some(root) = result.as_object() else { return out };
    for (name, value) in root {
        if let Some(list) = value.as_array() {
            out.insert(name.clone(), list.len());
            if out.len() == MAX_LISTED {
                return out;
            }
        }
    }
    let mut names = std::collections::HashSet::new();
    holding_lists(result, 0, &mut names);
    if names.is_empty() {
        return out;
    }
    let mut found = std::collections::HashMap::new();
    reach(result, 0, &names, &mut found);
    let mut level: Vec<_> = root.values().filter(|v| v.is_object()).collect();
    for _ in 1..=RESULT_KEY_DEPTH {
        let mut next = Vec::new();
        for m in level.iter().filter_map(|v| v.as_object()) {
            for (k, x) in m {
                if x.is_array()
                    && !out.contains_key(k)
                    && let Some(list) = found.get(k.as_str()).and_then(|v| v.as_array())
                {
                    out.insert(k.clone(), list.len());
                    if out.len() == MAX_LISTED {
                        return out;
                    }
                }
                if x.is_object() {
                    next.push(x);
                }
            }
        }
        level = next;
    }
    out
}

/// Builds an [`Evidence`] and computes its id.
#[derive(Debug, Clone)]
pub struct EvidenceBuilder {
    ev: Evidence,
}

impl EvidenceBuilder {
    pub fn new(operation: impl Into<String>, subject: Subject, environment: Environment) -> Self {
        EvidenceBuilder {
            ev: Evidence {
                id: String::new(),
                subject,
                operation: operation.into(),
                params: Value::Null,
                result: Value::Null,
                summary: String::new(),
                confidence: Confidence::Observed,
                authority: Authority::OriginalFiles,
                environment,
                limitations: Vec::new(),
                coverage: Coverage::default(),
                locations: Vec::new(),
                links: Vec::new(),
                carries_target_content: false,
                observation_subject: None,
                assurance_level: None,
                execution_binding: None,
                negative_search_scope: None,
                quantitative_ratio: None,
                claim_scope: None,
                invalidates_conclusions: Vec::new(),
            },
        }
    }

    pub fn params(mut self, params: Value) -> Self {
        self.ev.params = params;
        self
    }

    pub fn result(mut self, result: Value) -> Self {
        self.ev.result = result;
        self
    }

    pub fn summary(mut self, summary: impl Into<String>) -> Self {
        self.ev.summary = summary.into();
        self
    }

    pub fn confidence(mut self, c: Confidence) -> Self {
        self.ev.confidence = c;
        self
    }

    pub fn authority(mut self, a: Authority) -> Self {
        self.ev.authority = a;
        self
    }

    pub fn limitation(mut self, l: Limitation) -> Self {
        self.ev.limitations.push(l);
        self
    }

    pub fn limitations(mut self, ls: impl IntoIterator<Item = Limitation>) -> Self {
        self.ev.limitations.extend(ls);
        self
    }

    pub fn coverage(mut self, c: Coverage) -> Self {
        self.ev.coverage = c;
        self
    }

    pub fn location(mut self, l: Location) -> Self {
        self.ev.locations.push(l);
        self
    }

    pub fn locations(mut self, ls: impl IntoIterator<Item = Location>) -> Self {
        self.ev.locations.extend(ls);
        self
    }

    pub fn link(mut self, id: impl Into<String>) -> Self {
        self.ev.links.push(id.into());
        self
    }

    /// Mark that the result embeds content taken from the target (strings, decompiled text, a
    /// captured body…), so agents and the MCP server treat it as untrusted data, not instructions.
    pub fn target_content(mut self, embeds: bool) -> Self {
        self.ev.carries_target_content = embeds;
        self
    }

    pub fn observation_subject(mut self, subject: impl Into<String>) -> Self {
        let s = subject.into();
        self.ev.observation_subject = (!s.trim().is_empty()).then_some(s);
        self
    }

    pub fn assurance_level(mut self, level: AssuranceLevel) -> Self {
        self.ev.assurance_level = Some(level);
        self
    }

    pub fn execution_binding(mut self, binding: ExecutionBinding) -> Self {
        self.ev.execution_binding = Some(binding);
        self
    }

    pub fn negative_search_scope(mut self, scope: NegativeSearchScope) -> Self {
        self.ev.negative_search_scope = Some(scope);
        self
    }

    pub fn quantitative_ratio(mut self, ratio: QuantitativeRatio) -> Self {
        self.ev.quantitative_ratio = Some(ratio);
        self
    }

    pub fn claim_scope(mut self, scope: ClaimScope) -> Self {
        self.ev.claim_scope = Some(scope);
        self
    }

    pub fn invalidates_conclusion(mut self, id: impl Into<String>) -> Self {
        let id = id.into();
        if !id.trim().is_empty() && !self.ev.invalidates_conclusions.contains(&id) {
            self.ev.invalidates_conclusions.push(id);
        }
        self
    }

    pub fn invalidates_conclusions(mut self, ids: impl IntoIterator<Item = String>) -> Self {
        for id in ids {
            if !id.trim().is_empty() && !self.ev.invalidates_conclusions.contains(&id) {
                self.ev.invalidates_conclusions.push(id);
            }
        }
        self
    }

    pub fn build(mut self) -> Result<Evidence, ToolError> {
        self.ev.validate_invariants()?;
        self.ev.id = self.ev.compute_id()?;
        Ok(self.ev)
    }
}

/// A reference to evidence the session already holds, so callers needn't resend it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum EvidenceRef {
    Saved { evidence_id: String },
}

/// True for ids of the form `ev_` + 64 lowercase hex digits.
pub fn is_evidence_id(s: &str) -> bool {
    s.strip_prefix("ev_").is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// Resolve all evidence IDs invalidated directly (via [`Evidence::invalidates_conclusions`])
/// or transitively (via [`Evidence::links`] referencing an already invalidated record).
///
/// Returns a map from invalidated evidence ID to the evidence ID that caused the invalidation.
pub fn resolve_invalidated_ids<'a>(records: impl IntoIterator<Item = &'a Evidence>) -> std::collections::BTreeMap<String, String> {
    use std::collections::{BTreeMap, VecDeque};

    let all: Vec<&'a Evidence> = records.into_iter().collect();
    let mut invalidated: BTreeMap<String, String> = BTreeMap::new();
    let mut queue: VecDeque<String> = VecDeque::new();

    // Direct invalidations declared by any record.
    for rec in &all {
        for target in &rec.invalidates_conclusions {
            let target = target.trim();
            if !target.is_empty() && !invalidated.contains_key(target) {
                invalidated.insert(target.to_string(), rec.id.clone());
                queue.push_back(target.to_string());
            }
        }
    }

    // Build reverse dependency index: parent_id -> Vec<dependent_id> from `links`.
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for rec in &all {
        for link in &rec.links {
            dependents.entry(link.as_str()).or_default().push(rec.id.as_str());
        }
    }

    // BFS transitive propagation: records derived from invalidated evidence become stale.
    while let Some(bad_id) = queue.pop_front() {
        let cause = invalidated.get(&bad_id).cloned().unwrap_or_else(|| bad_id.clone());
        if let Some(children) = dependents.get(bad_id.as_str()) {
            for child in children {
                if !invalidated.contains_key(*child) {
                    invalidated.insert((*child).to_string(), cause.clone());
                    queue.push_back((*child).to_string());
                }
            }
        }
    }

    invalidated
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        pub(super) static LOOKUP_WALKS: std::cell::Cell<(bool, bool)> = const { std::cell::Cell::new((false, false)) };
    }

    fn sample() -> Evidence {
        EvidenceBuilder::new(
            "core_overview_show",
            Subject { kind: "native".into(), sha256: Some("ab".repeat(32)), name: Some("sample.exe".into()) },
            Environment::builtin(true),
        )
        .params(serde_json::json!({"b": 1, "a": [3, 2]}))
        .result(serde_json::json!({"functions": 12}))
        .summary("A small Windows program.")
        .confidence(Confidence::Derived)
        .build()
        .unwrap()
    }

    #[test]
    fn human_bytes_moves_to_next_unit_after_rounding() {
        assert_eq!(human_bytes(1024), "1.0 KB");
        assert_eq!(human_bytes(1_048_575), "1.0 MB");
        assert_eq!(human_bytes(1024 * 1024 * 1024 - 1), "1.00 GB");
        assert_eq!(human_bytes(1024 * 1024 * 1024), "1.00 GB");
    }

    #[test]
    fn summary_view_names_the_lists_a_name_reaches() {
        // `changed` is a count at the top and a list deeper down: the name reaches the count.
        let result = serde_json::json!({
            "counts": {"changed": 2},
            "changed": 2,
            "pairs": [{"a": 1}, {"a": 2}],
            "groups": {"ambiguous": [], "deeper": {"changed": [1]}},
            "text": "x",
        });
        let lists = result_lists(&result);
        assert_eq!(lists.into_iter().collect::<Vec<_>>(), vec![("ambiguous".to_string(), 0), ("pairs".to_string(), 2)]);
        let mut e = sample();
        assert!(e.summary_view().get("lists").is_none(), "no lists, no field");
        e.result = result;
        assert_eq!(e.summary_view()["lists"], serde_json::json!({"ambiguous": 0, "pairs": 2}));
        // Deeper than a name is looked up isn't listed, and the list is capped.
        let deep = serde_json::json!({"a": {"b": {"c": {"d": {"e": {"far": []}}}}}, "near": {"x": {"y": {"z": {"here": []}}}}});
        assert_eq!(result_lists(&deep).keys().collect::<Vec<_>>(), vec!["here"]);
        let many: serde_json::Map<String, Value> = (0..100).map(|i| (format!("l{i:03}"), serde_json::json!([]))).collect();
        assert_eq!(result_lists(&Value::Object(many)).len(), MAX_LISTED);
    }

    /// At the cap, the first root arrays win in map order. One free slot admits a nested list.
    #[test]
    fn root_arrays_fill_the_cap_before_nested_lists() {
        for count in [MAX_LISTED - 1, MAX_LISTED, 10_000] {
            let mut root = serde_json::Map::new();
            root.insert("a_group".into(), serde_json::json!({"blocked": [1], "nested": [1, 2]}));
            root.insert("blocked".into(), Value::Null);
            let mut expected = std::collections::BTreeMap::new();
            for i in 0..count {
                let key = format!("rows{i:05}");
                let len = i % 3;
                root.insert(key.clone(), Value::Array(vec![Value::Null; len]));
                if i < MAX_LISTED {
                    expected.insert(key, len);
                }
            }
            if count < MAX_LISTED {
                expected.insert("nested".into(), 2);
            }
            LOOKUP_WALKS.set((false, false));
            assert_eq!(result_lists(&Value::Object(root)), expected);
            assert_eq!(LOOKUP_WALKS.get(), (count < MAX_LISTED, count < MAX_LISTED));
        }
    }

    /// Names shadowed by scalar counts or earlier non-array fields must not consume the 64-list
    /// cap and hide real pageable lists that appear later in the object.
    #[test]
    fn shadowed_arrays_do_not_exhaust_the_list_cap() {
        let mut root = serde_json::Map::new();
        root.insert("a_rows".into(), serde_json::json!([1]));
        let mut groups = serde_json::Map::new();
        for i in 0..70 {
            let k = format!("c{i:02}");
            root.insert(k.clone(), serde_json::json!(i));
            groups.insert(k, serde_json::json!([i]));
        }
        root.insert("groups".into(), Value::Object(groups));
        root.insert("z_rows".into(), serde_json::json!([10, 20, 30]));

        let lists = result_lists(&Value::Object(root));
        assert_eq!(lists.into_iter().collect::<Vec<_>>(), vec![("a_rows".to_string(), 1), ("z_rows".to_string(), 3)]);

        // Sibling shadowing: scalars under `"a"` shadow same-named arrays under `"b"`, leaving `"c.kept"` visible.
        let mut a = serde_json::Map::new();
        let mut b = serde_json::Map::new();
        for i in 0..70 {
            let k = format!("s{i:02}");
            a.insert(k.clone(), serde_json::json!("not-a-list"));
            b.insert(k, serde_json::json!([1, 2]));
        }
        let sib = serde_json::json!({"a": a, "b": b, "c": {"kept": [42]}});
        assert_eq!(result_lists(&sib).into_iter().collect::<Vec<_>>(), vec![("kept".to_string(), 1)]);
    }

    /// Top-level and shallower lists take precedence over deeper nested sub-lists when a record
    /// holds more than `MAX_LISTED` arrays, while lengths still match `find_result_key`.
    #[test]
    fn shallower_lists_precede_deeper_sublists_at_cap() {
        let mut deep_sub = serde_json::Map::new();
        for i in 0..70 {
            deep_sub.insert(format!("n{i:02}"), serde_json::json!([]));
        }
        let v = serde_json::json!({
            "a_nested": {"inner": deep_sub},
            "b_group": {"imports": [6]},
            "sections": [1, 2],
            "symbols": [3, 4, 5],
        });
        let lists = result_lists(&v);
        assert_eq!(lists.len(), MAX_LISTED);
        assert_eq!(lists.get("sections"), Some(&2));
        assert_eq!(lists.get("symbols"), Some(&3));
        assert_eq!(lists.get("imports"), Some(&1));
        assert!(lists.contains_key("n00") && lists.contains_key("n60"));
        assert!(!lists.contains_key("n61"));

        // When two depths share an array name, the reported length matches what `find_result_key` reaches.
        let shared = serde_json::json!({
            "a": {"inner": {"dup": [10, 20, 30]}},
            "b": {"dup": [99]},
        });
        let reached_len = find_result_key(&shared, "dup").and_then(Value::as_array).unwrap().len();
        assert_eq!(result_lists(&shared).get("dup"), Some(&reached_len));

        // Every listed name reaches the list `find_result_key` reaches, and every name that
        // reaches a list within the cap is listed: an object's own key beats an earlier sibling's
        // deeper one, an earlier sibling's deeper key beats a later sibling's shallower one, and
        // a key past the depth limit is neither reached nor listed.
        let order = serde_json::json!({
            "a": {"x": {"own": 1, "deep": [1], "far": {"b": {"gone": 0, "c": {"next": 0}}}}, "own": [1, 2]},
            "b": {"deep": [1, 2, 3], "own": [5], "next": [7]},
            "c": {"z": {"y": {"x": {"gone": [1], "w": {"past": [1]}}}}, "next": 0},
        });
        let lists = result_lists(&order);
        for (name, len) in &lists {
            assert_eq!(find_result_key(&order, name).and_then(Value::as_array).map(Vec::len), Some(*len), "{name}");
        }
        assert_eq!(lists.into_iter().collect::<Vec<_>>(), vec![("deep".to_string(), 1), ("next".to_string(), 1), ("own".to_string(), 2)]);
        assert!(result_lists(&serde_json::json!([1, 2, 3])).is_empty());
    }

    #[test]
    fn id_is_stable_and_well_formed() {
        let a = sample();
        let b = sample();
        assert_eq!(a.id, b.id);
        assert!(is_evidence_id(&a.id), "{}", a.id);
        assert!(a.verify());
    }

    #[test]
    fn display_fields_do_not_change_the_id() {
        let a = sample();
        let mut b = a.clone();
        b.summary = "Different words".into();
        b.subject.name = Some("renamed.exe".into());
        assert_eq!(b.compute_id().unwrap(), a.id);
    }

    #[test]
    fn content_change_is_detected() {
        let mut a = sample();
        a.result = serde_json::json!({"functions": 13});
        assert!(!a.verify());
    }

    #[test]
    fn round_trips_through_json() {
        let a = sample();
        let s = serde_json::to_string(&a).unwrap();
        let b: Evidence = serde_json::from_str(&s).unwrap();
        assert_eq!(a, b);
        assert!(b.verify());
    }

    #[test]
    fn target_content_flag_round_trips_and_leaves_id_unchanged() {
        // The id of the stock sample, computed before this field existed.
        let baseline = sample();
        let baseline_id = baseline.id.clone();

        // Setting the flag must not change the id (it is excluded from the identity, like summary).
        let marked = EvidenceBuilder::new(
            "core_overview_show",
            Subject { kind: "native".into(), sha256: Some("ab".repeat(32)), name: Some("sample.exe".into()) },
            Environment::builtin(true),
        )
        .params(serde_json::json!({"b": 1, "a": [3, 2]}))
        .result(serde_json::json!({"functions": 12}))
        .summary("A small Windows program.")
        .confidence(Confidence::Derived)
        .target_content(true)
        .build()
        .unwrap();
        assert!(marked.carries_target_content);
        assert_eq!(marked.id, baseline_id, "the flag must not change the evidence id");
        assert!(marked.verify());

        // It survives a JSON round trip, and is omitted from the wire when false.
        let s = serde_json::to_string(&marked).unwrap();
        assert!(s.contains("carries_target_content"));
        let back: Evidence = serde_json::from_str(&s).unwrap();
        assert!(back.carries_target_content);
        assert!(back.verify());

        let off = serde_json::to_string(&baseline).unwrap();
        assert!(!off.contains("carries_target_content"), "the flag is skipped when false");
        // A record saved before the field existed still deserialises and keeps its id.
        let legacy: Evidence = serde_json::from_str(&off).unwrap();
        assert!(!legacy.carries_target_content);
        assert_eq!(legacy.id, baseline_id);
        assert!(legacy.verify());
    }

    #[test]
    fn coverage_page_math() {
        let c = Coverage::page(10, 25, 10);
        assert_eq!(c.status, CoverageStatus::Partial);
        assert_eq!(c.next_offset, Some(20));
        let d = Coverage::page(5, 25, 20);
        assert_eq!(d.status, CoverageStatus::Complete);
        let e = Coverage::page(0, 0, u64::MAX);
        assert_eq!(e.status, CoverageStatus::Complete);
    }

    #[test]
    fn assurance_fields_round_trip_and_preserve_legacy_compatibility() {
        let baseline = sample();
        let baseline_json = serde_json::to_string(&baseline).unwrap();
        // Legacy wire format omits every new optional field.
        for field in [
            "assurance_level",
            "execution_binding",
            "negative_search_scope",
            "quantitative_ratio",
            "claim_scope",
            "invalidates_conclusions",
            "observation_subject",
        ] {
            assert!(!baseline_json.contains(field), "legacy record should omit {field}");
        }
        let legacy_back: Evidence = serde_json::from_str(&baseline_json).unwrap();
        assert_eq!(legacy_back.id, baseline.id);
        assert!(legacy_back.verify());

        let hash = "ab".repeat(32);
        let enriched = EvidenceBuilder::new(
            "workflow_verify",
            Subject { kind: "apk".into(), sha256: Some(hash.clone()), name: Some("app.apk".into()) },
            Environment::builtin(false),
        )
        .observation_subject("com.example.auth/sign")
        .assurance_level(AssuranceLevel::AlgorithmRecovery)
        .execution_binding(ExecutionBinding {
            artifact_sha256: Some(hash),
            device_abi: Some("arm64-v8a".into()),
            os: Some("android-14".into()),
            pid: Some(4242),
            window: Some(ExecutionObservationWindow { started_at: Some("2026-01-01T00:00:00Z".into()), ended_at: Some("2026-01-01T00:01:00Z".into()) }),
        })
        .negative_search_scope(NegativeSearchScope {
            search_target: "classes.dex".into(),
            query: "CertificatePinner".into(),
            scope_boundary: Some("dex-strings-only".into()),
            sample_count: Some(128),
            is_exhaustive: false,
            claim_scope: Some(ClaimScope::Bounded),
            details: None,
        })
        .quantitative_ratio(QuantitativeRatio { verified_units: 3, total_required_units: 4, unit_description: Some("endpoints".into()) })
        .claim_scope(ClaimScope::Bounded)
        .invalidates_conclusion("ev_0000000000000000000000000000000000000000000000000000000000000001")
        .build()
        .unwrap();

        assert!(enriched.verify());
        assert!(enriched.meets_assurance(AssuranceLevel::DynamicCallObservation));
        assert!(!enriched.meets_assurance(AssuranceLevel::IndependentReproduction));
        let wire = serde_json::to_string(&enriched).unwrap();
        let parsed: Evidence = serde_json::from_str(&wire).unwrap();
        assert_eq!(parsed, enriched);
        assert!(parsed.verify());
    }

    #[test]
    fn evidence_invariants_reject_conflicts_and_overclaims() {
        // Conflicting SHA-256 between subject and execution_binding is rejected.
        let conflict = EvidenceBuilder::new("probe", Subject { kind: "native".into(), sha256: Some("aa".repeat(32)), name: None }, Environment::builtin(false))
            .execution_binding(ExecutionBinding { artifact_sha256: Some("bb".repeat(32)), ..Default::default() })
            .build();
        assert!(conflict.is_err());

        // Quantitative ratio out of bounds is rejected.
        let bad_ratio = EvidenceBuilder::new("probe", Subject::default(), Environment::builtin(true))
            .quantitative_ratio(QuantitativeRatio { verified_units: 5, total_required_units: 4, unit_description: None })
            .build();
        assert!(bad_ratio.is_err());

        // Universal claim backed by non-exhaustive negative search is rejected.
        let overclaim = EvidenceBuilder::new("probe", Subject::default(), Environment::builtin(true))
            .claim_scope(ClaimScope::Universal)
            .negative_search_scope(NegativeSearchScope {
                search_target: "apk".into(),
                query: "root_check".into(),
                scope_boundary: Some("sample".into()),
                sample_count: Some(10),
                is_exhaustive: false,
                claim_scope: None,
                details: None,
            })
            .build();
        assert!(overclaim.is_err());
    }

    #[test]
    fn resolve_invalidated_ids_propagates_transitively() {
        let base = EvidenceBuilder::new("step1", Subject::default(), Environment::builtin(true)).result(serde_json::json!({"v": 1})).build().unwrap();
        let derived = EvidenceBuilder::new("step2", Subject::default(), Environment::builtin(true))
            .result(serde_json::json!({"v": 2}))
            .link(base.id.clone())
            .build()
            .unwrap();
        let refuter = EvidenceBuilder::new("step3", Subject::default(), Environment::builtin(false))
            .result(serde_json::json!({"v": 3}))
            .invalidates_conclusion(base.id.clone())
            .build()
            .unwrap();

        let inv = resolve_invalidated_ids([&base, &derived, &refuter]);
        assert_eq!(inv.get(&base.id), Some(&refuter.id));
        assert_eq!(inv.get(&derived.id), Some(&refuter.id));
        assert!(!inv.contains_key(&refuter.id));
    }
}
