//! Scenario-oriented capability catalog, five-layer observable readiness status
//! (`Installed -> Configured -> TransportConnected -> TargetMatched -> ExecutedVerified`),
//! fallback-chain resolution, and read-only batch install planning.
//!
//! Everything in this module is strictly read-only: probing capabilities and generating install
//! plans never downloads files, never mutates `.env` or disk state, and never spawns subprocesses.

use crate::table::{AccessKind, ENGINES, ExternalEngine, Install, PlatformSupport};
use crate::{ToolPathLookup, engine, locate, locate_configured};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::runtime_env::{ManagedEnv, resolve_default_jdk, resolve_python_runtime, resolve_unidbg_jdk8, venv_python_bin};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Functional domain of a reverse-engineering capability scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityCategory {
    Android,
    Binary,
    Decompiler,
    Web,
    Network,
    MobileRuntime,
}

impl CapabilityCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Android => "android",
            Self::Binary => "binary",
            Self::Decompiler => "decompiler",
            Self::Web => "web",
            Self::Network => "network",
            Self::MobileRuntime => "mobile_runtime",
        }
    }
}

/// Static descriptor for one reverse-engineering capability scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityDescriptor {
    pub id: &'static str,
    pub name: &'static str,
    pub category: CapabilityCategory,
    pub scenario: &'static str,
    pub description: &'static str,
    /// Built-in Craft Anything tool id recommended as the primary or zero-dependency entry point.
    pub recommended_native_tool: Option<&'static str>,
    /// External engines (ids in [`ENGINES`]) that power this capability.
    pub external_tools: &'static [&'static str],
    /// Engine ids that must be satisfied for full capability configuration.
    pub prerequisites: &'static [&'static str],
    /// Ordered external engine ids usable as fallbacks when primary tools are absent.
    pub fallback_engines: &'static [&'static str],
    /// Built-in Craft Anything tool ids always available offline as clean fallbacks.
    pub builtin_fallbacks: &'static [&'static str],
    /// Whether this capability normally attaches to a live transport/runtime session (layers 3–5).
    pub uses_runtime_transport: bool,
}

/// Canonical scenario catalog (14 scenarios covering Android, APK/DEX, Browser, WS, Native, JS, Traffic, VMP/Symbolic, ELF, Protection, Protocol, Mobile Runtime).
pub const CAPABILITIES: &[CapabilityDescriptor] = &[
    CapabilityDescriptor {
        id: "android_native_emulation",
        name: "Android Native Emulation",
        category: CapabilityCategory::Android,
        scenario: "Emulate Android ARM32/ARM64 JNI .so libraries offline with Unidbg",
        description: "Run isolated Android native library calls via Unidbg on a dedicated JDK 8 runtime.",
        recommended_native_tool: None,
        external_tools: &["unidbg"],
        prerequisites: &["jdk8"],
        fallback_engines: &["frida", "rizin", "objdump"],
        builtin_fallbacks: &["native_disasm"],
        uses_runtime_transport: true,
    },
    CapabilityDescriptor {
        id: "apk_unpacking",
        name: "APK Unpacking & Decompilation",
        category: CapabilityCategory::Android,
        scenario: "Unpack APK resources, decode manifests, and decompile DEX bytecode to Java/Smali",
        description: "Combines built-in APK/DEX inspection with Apktool, JADX, baksmali, and dexdump.",
        recommended_native_tool: Some("android_apk_overview"),
        external_tools: &["apktool", "jadx", "baksmali", "dexdump"],
        prerequisites: &["java"],
        fallback_engines: &["vineflower"],
        builtin_fallbacks: &["android_apk_overview", "android_dex_classes"],
        uses_runtime_transport: false,
    },
    CapabilityDescriptor {
        id: "dex_patching",
        name: "DEX Bytecode Patching",
        category: CapabilityCategory::Android,
        scenario: "Modify Dalvik bytecode, reassemble DEX, and validate instruction semantics",
        description: "Uses isolated Python workers plus baksmali/JADX for reproducible DEX patching.",
        recommended_native_tool: Some("android_dex_classes"),
        external_tools: &["python", "baksmali", "jadx"],
        prerequisites: &["python"],
        fallback_engines: &["dexdump"],
        builtin_fallbacks: &["android_dex_classes"],
        uses_runtime_transport: false,
    },
    CapabilityDescriptor {
        id: "apk_artifact_generation",
        name: "APK Artifact Rebuilding & Signing",
        category: CapabilityCategory::Android,
        scenario: "Repack, zipalign, sign, and verify modified APK deliverables atomically",
        description: "Aligns, signs, and installs rebuilt APKs using zipalign, apksigner, Java, and adb.",
        recommended_native_tool: None,
        external_tools: &["python", "zipalign", "apksigner", "java", "adb"],
        prerequisites: &["python", "java"],
        fallback_engines: &["apktool"],
        builtin_fallbacks: &["android_apk_overview"],
        uses_runtime_transport: false,
    },
    CapabilityDescriptor {
        id: "browser_debugger",
        name: "Browser Live Debugging",
        category: CapabilityCategory::Web,
        scenario: "Inspect DOM, scripts, storage, and breakpoints over loopback CDP or jshookmcp",
        description: "Connects to Chromium/Edge/Brave via CDP and optional jshookmcp instrumentation.",
        recommended_native_tool: Some("web_site_open"),
        external_tools: &["chromium", "jshookmcp"],
        prerequisites: &["chromium"],
        fallback_engines: &["mitmproxy"],
        builtin_fallbacks: &["web_site_capture"],
        uses_runtime_transport: true,
    },
    CapabilityDescriptor {
        id: "websocket_capture",
        name: "WebSocket Frame Capture",
        category: CapabilityCategory::Network,
        scenario: "Record and decode live WebSocket handshakes and bidirectional message frames",
        description: "Captures live WebSocket traffic through CDP, jshookmcp, mitmproxy, or tshark.",
        recommended_native_tool: Some("packets_summary"),
        external_tools: &["chromium", "jshookmcp", "mitmproxy", "tshark"],
        prerequisites: &[],
        fallback_engines: &["mitmdump"],
        builtin_fallbacks: &["packets_summary"],
        uses_runtime_transport: true,
    },
    CapabilityDescriptor {
        id: "native_debugger",
        name: "Native Binary Debugging & Decompilation",
        category: CapabilityCategory::Binary,
        scenario: "Debug, trace, and decompile native ELF/PE/Mach-O programs",
        description: "Orchestrates GDB, LLDB, Frida, Ghidra/Ghidra-MCP, IDA, radare2/r2mcp, and x64dbg-mcp.",
        recommended_native_tool: Some("native_disasm"),
        external_tools: &["gdb", "lldb", "frida", "ghidra", "ghidra-mcp", "ida", "radare2", "r2mcp", "x64dbg-mcp", "rizin"],
        prerequisites: &[],
        fallback_engines: &["objdump"],
        builtin_fallbacks: &["native_disasm", "native_strings"],
        uses_runtime_transport: true,
    },
    CapabilityDescriptor {
        id: "js_deobfuscation",
        name: "JavaScript & Hermes Deobfuscation",
        category: CapabilityCategory::Web,
        scenario: "Deobfuscate packed web JS bundles, sourcemaps, and React Native Hermes bytecode",
        description: "Pairs Craft Anything's built-in oxc JS analyzer with jshookmcp (webcrack), hbctool, and hermes-dec.",
        recommended_native_tool: Some("js_bundle_inspect"),
        external_tools: &["jshookmcp", "hbctool", "hermes-dec"],
        prerequisites: &[],
        fallback_engines: &["node", "python"],
        builtin_fallbacks: &["js_bundle_inspect", "js_sourcemap_read"],
        uses_runtime_transport: false,
    },
    CapabilityDescriptor {
        id: "traffic_interception",
        name: "Network Traffic Interception",
        category: CapabilityCategory::Network,
        scenario: "Intercept, replay, and compare HTTP/HTTPS/PCAP/MITM traffic",
        description: "Uses mitmproxy/mitmdump, tshark, and jshookmcp alongside built-in PCAP/HAR inspection.",
        recommended_native_tool: Some("packets_summary"),
        external_tools: &["mitmproxy", "mitmdump", "tshark", "jshookmcp"],
        prerequisites: &[],
        fallback_engines: &["chromium"],
        builtin_fallbacks: &["packets_summary"],
        uses_runtime_transport: true,
    },
    CapabilityDescriptor {
        id: "vmp_symbolic_analysis",
        name: "VMP Devirtualization & Symbolic Analysis",
        category: CapabilityCategory::Binary,
        scenario: "Perform symbolic execution, MBA simplification, and VMProtect dumping/lifting",
        description: "Combines Triton, TritonDSE, msynth, Mergen, NoVmp, and Windows-only VMPDump.",
        recommended_native_tool: Some("native_disasm"),
        external_tools: &["triton", "tritondse", "msynth", "vmpdump", "mergen", "novmp", "d810-ng"],
        prerequisites: &[],
        fallback_engines: &["ghidra", "rizin", "radare2"],
        builtin_fallbacks: &["native_disasm"],
        uses_runtime_transport: false,
    },
    CapabilityDescriptor {
        id: "native_elf_repair",
        name: "Native ELF Inspection & Dump Repair",
        category: CapabilityCategory::Binary,
        scenario: "Inspect binary structures with LIEF and rebuild dumped Android .so ELF headers with SoFixer",
        description: "Uses isolated LIEF Python runtime and arch-matched SoFixer32/SoFixer64.",
        recommended_native_tool: Some("native_elf_info"),
        external_tools: &["lief", "sofixer"],
        prerequisites: &["python"],
        fallback_engines: &["objdump", "rizin"],
        builtin_fallbacks: &["native_elf_info"],
        uses_runtime_transport: false,
    },
    CapabilityDescriptor {
        id: "android_protection_analysis",
        name: "Android Unpacking, DBI & Structural Search",
        category: CapabilityCategory::Android,
        scenario: "Unpack runtime DEX, search obfuscated DEX structures, and trace instructions via QBDI",
        description: "Integrates DexKit, frida-dexdump, BlackDex, Simplify, and QBDI.",
        recommended_native_tool: Some("android_dex_classes"),
        external_tools: &["dexkit", "frida-dexdump", "blackdex", "simplify", "qbdi"],
        prerequisites: &[],
        fallback_engines: &["jadx", "frida", "adb"],
        builtin_fallbacks: &["android_dex_classes", "android_apk_overview"],
        uses_runtime_transport: true,
    },
    CapabilityDescriptor {
        id: "protocol_capability_analysis",
        name: "Protocol Format & Capability Detection",
        category: CapabilityCategory::Binary,
        scenario: "Detect malware/program capabilities with capa and parse custom binary formats with Kaitai Struct",
        description: "Pairs Mandiant capa + capa-rules with Kaitai Struct compiler and isolated Python runtime.",
        recommended_native_tool: Some("native_strings"),
        external_tools: &["capa", "kaitaistruct"],
        prerequisites: &[],
        fallback_engines: &["ghidra", "rizin"],
        builtin_fallbacks: &["native_strings", "native_disasm"],
        uses_runtime_transport: false,
    },
    CapabilityDescriptor {
        id: "mobile_runtime_re",
        name: "Flutter & Unity Runtime Reverse Engineering",
        category: CapabilityCategory::MobileRuntime,
        scenario: "Analyze Flutter libapp.so AOT snapshots and Unity IL2CPP metadata/binaries",
        description: "Extends built-in Flutter/IL2CPP metadata parsers with Blutter and Il2CppDumper.",
        recommended_native_tool: Some("il2cpp_metadata_overview"),
        external_tools: &["blutter", "il2cppdumper"],
        prerequisites: &[],
        fallback_engines: &["ghidra", "radare2"],
        builtin_fallbacks: &["il2cpp_metadata_overview", "android_flutter_inspect"],
        uses_runtime_transport: false,
    },
];

/// Look up a capability descriptor by id.
pub fn capability(id: &str) -> Option<&'static CapabilityDescriptor> {
    CAPABILITIES.iter().find(|c| c.id == id)
}

/// Three-valued state for dynamic runtime layers (TransportConnected, TargetMatched, ExecutedVerified).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerState {
    /// Positively observed in the current session.
    Verified,
    /// Explicitly observed as not satisfied (e.g., disconnected or target mismatch).
    False,
    /// Not observed yet (read-only static check without an active matching runtime session).
    #[default]
    Unknown,
}

/// Ordered 5-layer readiness stage (`Installed -> Configured -> TransportConnected -> TargetMatched -> ExecutedVerified`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadinessStage {
    PlatformUnsupported,
    Missing,
    Installed,
    Configured,
    TransportConnected,
    TargetMatched,
    ExecutedVerified,
}

/// Five-layer observable readiness breakdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservableLayers {
    /// Layer 1: executable/JAR/venv physically present on disk and supported on this host.
    pub installed: bool,
    /// Layer 2: runtime/toolchain prerequisites & version constraints satisfied (e.g., JDK 8 for Unidbg).
    pub configured: bool,
    /// Layer 3: active transport/bridge connected in the current session.
    pub transport_connected: LayerState,
    /// Layer 4: active target bound and verified compatible with the connected transport.
    pub target_matched: LayerState,
    /// Layer 5: concrete execution succeeded on the matched target with observable evidence.
    pub executed_verified: LayerState,
}

impl ObservableLayers {
    /// Highest verified readiness stage reached across the 5 layers.
    pub fn highest_stage(&self, platform_supported: bool) -> ReadinessStage {
        if !platform_supported {
            return ReadinessStage::PlatformUnsupported;
        }
        if !self.installed {
            return ReadinessStage::Missing;
        }
        if !self.configured {
            return ReadinessStage::Installed;
        }
        if self.transport_connected != LayerState::Verified {
            return ReadinessStage::Configured;
        }
        if self.target_matched != LayerState::Verified {
            return ReadinessStage::TransportConnected;
        }
        if self.executed_verified != LayerState::Verified {
            return ReadinessStage::TargetMatched;
        }
        ReadinessStage::ExecutedVerified
    }
}

/// Dynamic runtime observation fed in from an active session (e.g., `RuntimeSessionRegistry`)
/// so layers 3–5 reflect real observed state without coupling L3 to L4.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeObservation {
    pub transport_connected: LayerState,
    pub target_matched: LayerState,
    pub executed_verified: LayerState,
    pub session_id: Option<String>,
    pub target_label: Option<String>,
    pub evidence_count: usize,
}

/// Read-only probe inputs so discovery is deterministic and testable across synthetic OS/arch targets.
pub struct CapabilityProbeContext<'a> {
    pub os: &'a str,
    pub arch: &'a str,
    pub store_dir: &'a Path,
    pub overrides: &'a dyn ToolPathLookup,
    pub managed_env: &'a ManagedEnv,
    pub process_env: &'a BTreeMap<String, String>,
    pub workspace_dir: Option<&'a Path>,
    pub only_configured: bool,
    /// Runtime observations keyed by capability id (e.g., `"android_native_emulation"`, `"browser_debugger"`).
    pub runtime_observations: BTreeMap<String, RuntimeObservation>,
}

/// Availability state for one external tool entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolAvailability {
    Ready,
    InstalledMissingPrerequisites,
    Missing,
    PlatformUnsupported,
}

/// Read-only discovery report for one entry in [`ENGINES`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolProbeReport {
    pub id: String,
    pub name: String,
    pub needed_for: String,
    pub availability: ToolAvailability,
    pub stage: ReadinessStage,
    pub platform_support: PlatformSupport,
    pub platform_supported: bool,
    pub platform_reason: Option<String>,
    pub access: AccessKind,
    pub found_path: Option<String>,
    pub install_kind: String,
    pub pinned_sha256: Option<String>,
    pub installable_here: bool,
    pub prerequisites: Vec<String>,
    pub missing_prerequisites: Vec<String>,
    pub env_vars: Vec<String>,
    pub notes: String,
}

/// Overall scenario availability after evaluating primary tools, platform limits, and fallbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityAvailability {
    Ready,
    AvailableWithFallbacks,
    DegradedPlatformLimited,
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackKind {
    PrimaryExternal,
    FallbackExternal,
    BuiltinNative,
}

/// One resolved option in a capability's fallback chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackOption {
    pub id: String,
    pub kind: FallbackKind,
    pub ready: bool,
    pub reason: Option<String>,
}

/// Resolved fallback chain for a capability scenario.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackResolution {
    pub selected_tool: Option<String>,
    pub selected_kind: Option<FallbackKind>,
    pub chain: Vec<FallbackOption>,
    pub unavailable_on_platform: Vec<String>,
}

/// Complete read-only report for one capability scenario.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityReport {
    pub id: String,
    pub name: String,
    pub category: CapabilityCategory,
    pub scenario: String,
    pub description: String,
    pub availability: CapabilityAvailability,
    pub stage: ReadinessStage,
    pub layers: ObservableLayers,
    pub recommended_native_tool: Option<String>,
    pub external_tools: Vec<ToolProbeReport>,
    pub missing_prerequisites: Vec<String>,
    pub fallback_resolution: FallbackResolution,
    pub runtime_session_id: Option<String>,
}

/// Probe a single external tool strictly read-only. Never downloads or spawns processes.
pub fn probe_tool(e: &ExternalEngine, ctx: &CapabilityProbeContext<'_>) -> ToolProbeReport {
    let platform_supported = e.platform.is_supported_on(ctx.os, ctx.arch);
    let platform_reason = e.platform.unavailable_reason(ctx.os, ctx.arch).map(str::to_string);
    let pin = e.pin_for(ctx.os, ctx.arch);
    let install_kind = match e.install {
        Install::Manual => "manual",
        Install::Pinned(_) => "pinned",
        Install::Guided { .. } => "guided",
    }
    .to_string();

    if !platform_supported {
        return ToolProbeReport {
            id: e.id.to_string(),
            name: e.name.to_string(),
            needed_for: e.needed_for.to_string(),
            availability: ToolAvailability::PlatformUnsupported,
            stage: ReadinessStage::PlatformUnsupported,
            platform_support: e.platform,
            platform_supported: false,
            platform_reason,
            access: e.access,
            found_path: None,
            install_kind,
            pinned_sha256: None,
            installable_here: false,
            prerequisites: e.prerequisites.iter().map(|s| (*s).to_string()).collect(),
            missing_prerequisites: Vec::new(),
            env_vars: e.env_vars.iter().map(|s| (*s).to_string()).collect(),
            notes: e.notes.to_string(),
        };
    }

    let found = find_tool_read_only(e, ctx);
    let mut missing_prerequisites = Vec::new();
    for prereq_id in e.prerequisites {
        if let Some(prereq_engine) = engine(prereq_id) {
            if !prereq_engine.platform.is_supported_on(ctx.os, ctx.arch) || find_tool_read_only(prereq_engine, ctx).is_none() {
                missing_prerequisites.push((*prereq_id).to_string());
            }
        } else {
            missing_prerequisites.push((*prereq_id).to_string());
        }
    }

    let (availability, stage) = match (&found, missing_prerequisites.is_empty()) {
        (Some(_), true) => (ToolAvailability::Ready, ReadinessStage::Configured),
        (Some(_), false) => (ToolAvailability::InstalledMissingPrerequisites, ReadinessStage::Installed),
        (None, _) => (ToolAvailability::Missing, ReadinessStage::Missing),
    };

    ToolProbeReport {
        id: e.id.to_string(),
        name: e.name.to_string(),
        needed_for: e.needed_for.to_string(),
        availability,
        stage,
        platform_support: e.platform,
        platform_supported: true,
        platform_reason: None,
        access: e.access,
        found_path: found.map(|p| p.display().to_string()),
        install_kind,
        pinned_sha256: pin.map(|p| p.sha256.to_string()),
        installable_here: pin.is_some() && !matches!(e.access, AccessKind::CommercialManual),
        prerequisites: e.prerequisites.iter().map(|s| (*s).to_string()).collect(),
        missing_prerequisites,
        env_vars: e.env_vars.iter().map(|s| (*s).to_string()).collect(),
        notes: e.notes.to_string(),
    }
}

fn find_tool_read_only(e: &ExternalEngine, ctx: &CapabilityProbeContext<'_>) -> Option<PathBuf> {
    // Specialized runtime-isolated resolvers first.
    match e.id {
        "jdk8" => {
            return resolve_unidbg_jdk8(ctx.store_dir, ctx.managed_env, None, ctx.process_env, ctx.only_configured).ok().map(|j| j.java_bin);
        }
        "java" => {
            if let Some(info) = resolve_default_jdk(ctx.store_dir, ctx.managed_env, None, ctx.process_env, ctx.only_configured) {
                return Some(info.java_bin);
            }
        }
        "python" => {
            if let Some(rt) = resolve_python_runtime(ctx.store_dir, ctx.managed_env, ctx.workspace_dir, None, ctx.process_env, ctx.only_configured) {
                return Some(rt.python_bin);
            }
        }
        "unidbg" => {
            if let Some(home) = &ctx.managed_env.unidbg_home
                && let Some(p) = probe_unidbg_path(Path::new(home))
            {
                return Some(p);
            }
            let store_unidbg = ctx.store_dir.join("unidbg");
            if let Some(p) = probe_unidbg_path(&store_unidbg) {
                return Some(p);
            }
        }
        _ => {}
    }

    // Standard engine locate (overrides + managed store, then PATH/known locations if !only_configured).
    let std_found = if ctx.only_configured { locate_configured(e.id, ctx.overrides, ctx.store_dir) } else { locate(e.id, ctx.overrides, ctx.store_dir) };
    if std_found.is_some() {
        return std_found;
    }

    // Check managed per-tool venv (`<store>/venvs/<id>`).
    let tool_venv = ctx.store_dir.join("venvs").join(e.id);
    if tool_venv.is_dir() {
        if let Some(found) = crate::in_managed(&tool_venv, exes_for_os(e, ctx.os)) {
            return Some(found);
        }
        if matches!(e.id, "triton" | "lief" | "kaitaistruct" | "msynth" | "d810-ng" | "tritondse")
            && let Some(py) = venv_python_bin(&tool_venv)
        {
            return Some(py);
        }
    }

    // Check managed CRAFT_TOOL_PATHS entries.
    let exes = exes_for_os(e, ctx.os);
    for dir_str in &ctx.managed_env.craft_tool_paths {
        let dir = Path::new(dir_str);
        if let Some(found) = crate::in_managed(dir, exes) {
            return Some(found);
        }
    }

    // Check tool-specific env vars (skipping process env when only_configured is set).
    if !ctx.only_configured {
        for var in e.env_vars {
            if let Some(raw) = ctx.process_env.get(*var).filter(|v| !v.is_empty()) {
                let path = Path::new(raw);
                if e.id == "unidbg"
                    && let Some(u) = probe_unidbg_path(path)
                {
                    return Some(u);
                }
                if path.is_file() {
                    return Some(path.to_path_buf());
                }
                if path.is_dir()
                    && let Some(found) = crate::in_managed(path, exes)
                {
                    return Some(found);
                }
            }
        }
    }

    None
}

fn exes_for_os(e: &ExternalEngine, os: &str) -> &'static [&'static str] {
    if os == "windows" { e.exes_windows } else { e.exes }
}

fn probe_unidbg_path(path: &Path) -> Option<PathBuf> {
    if path.is_file() && path.extension().and_then(|s| s.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("jar")) {
        return Some(path.to_path_buf());
    }
    if path.is_dir() && path.join("unidbg-api").is_dir() && path.join("unidbg-android").is_dir() {
        return Some(path.to_path_buf());
    }
    None
}

/// Probe every external engine in [`ENGINES`] read-only.
pub fn probe_all_tools(ctx: &CapabilityProbeContext<'_>) -> Vec<ToolProbeReport> {
    ENGINES.iter().map(|e| probe_tool(e, ctx)).collect()
}

/// Probe one capability scenario read-only, computing its 5-layer observable status and fallback chain.
pub fn probe_capability(desc: &CapabilityDescriptor, ctx: &CapabilityProbeContext<'_>) -> CapabilityReport {
    let tool_reports: Vec<ToolProbeReport> = desc.external_tools.iter().filter_map(|id| engine(id).map(|e| probe_tool(e, ctx))).collect();

    let mut missing_prerequisites = Vec::new();
    for prereq_id in desc.prerequisites {
        let ok = engine(prereq_id).is_some_and(|e| probe_tool(e, ctx).availability == ToolAvailability::Ready);
        if !ok {
            missing_prerequisites.push((*prereq_id).to_string());
        }
    }

    let any_primary_installed =
        tool_reports.iter().any(|t| matches!(t.availability, ToolAvailability::Ready | ToolAvailability::InstalledMissingPrerequisites));
    let any_primary_configured = tool_reports.iter().any(|t| t.availability == ToolAvailability::Ready) && missing_prerequisites.is_empty();
    let any_supported_primary = tool_reports.is_empty() || tool_reports.iter().any(|t| t.platform_supported);

    let (transport_connected, target_matched, executed_verified, runtime_session_id) = match ctx.runtime_observations.get(desc.id) {
        Some(o) => (o.transport_connected, o.target_matched, o.executed_verified, o.session_id.clone()),
        None => (LayerState::Unknown, LayerState::Unknown, LayerState::Unknown, None),
    };

    let layers =
        ObservableLayers { installed: any_primary_installed, configured: any_primary_configured, transport_connected, target_matched, executed_verified };
    let stage = layers.highest_stage(any_supported_primary);

    // Resolve fallback chain: primary ready externals -> fallback ready externals -> builtin native tools.
    let mut chain = Vec::new();
    let mut unavailable_on_platform = Vec::new();
    let mut selected_tool: Option<String> = None;
    let mut selected_kind: Option<FallbackKind> = None;

    for t in &tool_reports {
        if !t.platform_supported {
            unavailable_on_platform.push(t.id.clone());
            chain.push(FallbackOption { id: t.id.clone(), kind: FallbackKind::PrimaryExternal, ready: false, reason: t.platform_reason.clone() });
            continue;
        }
        let is_ready = t.availability == ToolAvailability::Ready && missing_prerequisites.is_empty();
        if is_ready && selected_tool.is_none() {
            selected_tool = Some(t.id.clone());
            selected_kind = Some(FallbackKind::PrimaryExternal);
        }
        let reason = if is_ready {
            None
        } else if !t.missing_prerequisites.is_empty() {
            Some(format!("Missing prerequisites: {}", t.missing_prerequisites.join(", ")))
        } else if !missing_prerequisites.is_empty() {
            Some(format!("Capability prerequisites missing: {}", missing_prerequisites.join(", ")))
        } else if t.access == AccessKind::CommercialManual {
            Some("Commercial/manual installation required.".to_string())
        } else {
            Some("Not installed.".to_string())
        };
        chain.push(FallbackOption { id: t.id.clone(), kind: FallbackKind::PrimaryExternal, ready: is_ready, reason });
    }

    for fb_id in desc.fallback_engines {
        let Some(fb_engine) = engine(fb_id) else {
            continue;
        };
        let rep = probe_tool(fb_engine, ctx);
        let is_ready = rep.availability == ToolAvailability::Ready;
        if is_ready && selected_tool.is_none() {
            selected_tool = Some(rep.id.clone());
            selected_kind = Some(FallbackKind::FallbackExternal);
        }
        chain.push(FallbackOption {
            id: rep.id,
            kind: FallbackKind::FallbackExternal,
            ready: is_ready,
            reason: if is_ready { None } else { rep.platform_reason.or_else(|| Some("Fallback external tool not installed.".to_string())) },
        });
    }

    for builtin_id in desc.builtin_fallbacks {
        if selected_tool.is_none() {
            selected_tool = Some((*builtin_id).to_string());
            selected_kind = Some(FallbackKind::BuiltinNative);
        }
        chain.push(FallbackOption { id: (*builtin_id).to_string(), kind: FallbackKind::BuiltinNative, ready: true, reason: None });
    }

    let availability = if any_primary_configured {
        CapabilityAvailability::Ready
    } else if !any_supported_primary {
        CapabilityAvailability::DegradedPlatformLimited
    } else if selected_tool.is_some() {
        CapabilityAvailability::AvailableWithFallbacks
    } else {
        CapabilityAvailability::Missing
    };

    CapabilityReport {
        id: desc.id.to_string(),
        name: desc.name.to_string(),
        category: desc.category,
        scenario: desc.scenario.to_string(),
        description: desc.description.to_string(),
        availability,
        stage,
        layers,
        recommended_native_tool: desc.recommended_native_tool.map(str::to_string),
        external_tools: tool_reports,
        missing_prerequisites,
        fallback_resolution: FallbackResolution { selected_tool, selected_kind, chain, unavailable_on_platform },
        runtime_session_id,
    }
}

/// Probe all capability scenarios (optionally filtered by capability id or category).
pub fn probe_capabilities(
    ctx: &CapabilityProbeContext<'_>,
    capability_filter: Option<&str>,
    category_filter: Option<CapabilityCategory>,
) -> Result<Vec<CapabilityReport>, ToolError> {
    if let Some(id) = capability_filter {
        let desc = capability(id).ok_or_else(|| {
            let valid: Vec<&str> = CAPABILITIES.iter().map(|c| c.id).collect();
            ToolError::invalid(format!("Unknown capability '{id}'. Known capabilities: {}", valid.join(", ")))
        })?;
        return Ok(vec![probe_capability(desc, ctx)]);
    }
    Ok(CAPABILITIES.iter().filter(|c| category_filter.is_none_or(|cat| c.category == cat)).map(|c| probe_capability(c, ctx)).collect())
}

// ---------------------------------------------------------------------------
// Read-only batch install planner (with prerequisites, risks & plan digest)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallStepKind {
    /// Download a SHA-256 pinned archive/file from [`ENGINES`].
    PinnedDownload,
    /// Run a guided setup flow (Ghidra + its Java).
    GuidedInstall,
    /// Create an isolated managed Python virtual environment under `<store>/venvs/`.
    ManagedVenvCreate,
    /// Persist managed keys (`JAVA_HOME`, `UNIDBG_JAVA_HOME`, `UNIDBG_HOME`, `CRAFT_PYTHON_VENV`, `CRAFT_TOOL_PATHS`) to `<config_dir>/.env`.
    EnvPersist,
    /// Cannot be installed automatically (commercial license, manual native build, or OS package manager).
    ManualRequired,
    /// Unsupported on the current OS/architecture (e.g. Windows x64-only tool on macOS/Linux).
    PlatformUnsupported,
    /// Already present and configured on this machine.
    AlreadyInstalled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

/// One step in a batch installation plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallPlanStep {
    pub id: String,
    pub name: String,
    pub kind: InstallStepKind,
    pub is_dependency: bool,
    pub prerequisites: Vec<String>,
    pub platform_supported: bool,
    pub sha256: Option<String>,
    pub download_url: Option<String>,
    pub risk_level: RiskLevel,
    pub risk_notes: Vec<String>,
    pub manual_instructions: Option<String>,
    pub found_path: Option<String>,
}

/// Input request for [`build_install_plan`].
#[derive(Debug, Clone, Default)]
pub struct InstallPlanRequest {
    pub capabilities: Vec<String>,
    pub tools: Vec<String>,
    pub include_managed_python: bool,
    pub include_env_persist: bool,
    pub force: bool,
}

/// Complete read-only installation plan with deterministic SHA-256 digest for approval binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallPlan {
    pub plan_digest: String,
    pub host_os: String,
    pub host_arch: String,
    pub requested_capabilities: Vec<String>,
    pub requested_tools: Vec<String>,
    pub steps: Vec<InstallPlanStep>,
    pub executable_step_count: usize,
    pub manual_step_count: usize,
    pub blocked_platform_count: usize,
    pub already_installed_count: usize,
    pub requires_approval: bool,
    pub will_mutate_global_path: bool,
    pub will_mutate_shell_rc: bool,
}

/// Build a deterministic, topologically ordered installation plan without performing any I/O writes
/// or network requests.
pub fn build_install_plan(req: &InstallPlanRequest, ctx: &CapabilityProbeContext<'_>) -> Result<InstallPlan, ToolError> {
    let mut requested_tool_ids: Vec<String> = Vec::new();
    let mut requested_set: BTreeSet<String> = BTreeSet::new();

    for cap_id in &req.capabilities {
        let desc = capability(cap_id).ok_or_else(|| {
            let valid: Vec<&str> = CAPABILITIES.iter().map(|c| c.id).collect();
            ToolError::invalid(format!("Unknown capability '{cap_id}'. Known capabilities: {}", valid.join(", ")))
        })?;
        for prereq in desc.prerequisites {
            if requested_set.insert((*prereq).to_string()) {
                requested_tool_ids.push((*prereq).to_string());
            }
        }
        for tool_id in desc.external_tools {
            if requested_set.insert((*tool_id).to_string()) {
                requested_tool_ids.push((*tool_id).to_string());
            }
        }
    }

    for tool_id in &req.tools {
        if engine(tool_id).is_none() {
            return Err(ToolError::invalid(format!("Unknown engine/tool id '{tool_id}'.")));
        }
        if requested_set.insert(tool_id.clone()) {
            requested_tool_ids.push(tool_id.clone());
        }
    }

    if requested_tool_ids.is_empty() && !req.include_managed_python && !req.include_env_persist {
        return Err(ToolError::invalid("Specify at least one capability, tool, include_managed_python, or include_env_persist to plan."));
    }

    // Topological DFS with cycle detection so prerequisites always precede dependents.
    let mut ordered: Vec<(String, bool)> = Vec::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut in_progress: BTreeSet<String> = BTreeSet::new();

    fn visit(id: &str, is_dep: bool, visited: &mut BTreeSet<String>, in_progress: &mut BTreeSet<String>, ordered: &mut Vec<(String, bool)>) {
        if visited.contains(id) || in_progress.contains(id) {
            return;
        }
        in_progress.insert(id.to_string());
        if let Some(e) = engine(id) {
            for prereq in e.prerequisites {
                visit(prereq, true, visited, in_progress, ordered);
            }
        }
        in_progress.remove(id);
        visited.insert(id.to_string());
        ordered.push((id.to_string(), is_dep));
    }

    for id in &requested_tool_ids {
        visit(id, false, &mut visited, &mut in_progress, &mut ordered);
    }

    let mut steps: Vec<InstallPlanStep> = Vec::new();

    if req.include_managed_python {
        let managed_venv = ctx.store_dir.join("venvs").join("default");
        let existing = venv_python_bin(&managed_venv);
        let (kind, risk_level, risk_notes) = if existing.is_some() && !req.force {
            (InstallStepKind::AlreadyInstalled, RiskLevel::Low, vec!["Managed Python venv already exists.".to_string()])
        } else {
            (
                InstallStepKind::ManagedVenvCreate,
                RiskLevel::Low,
                vec![
                    "Creates an isolated Python venv inside Craft Anything's engine store.".to_string(),
                    "Does not modify system Python, PATH, or shell rc files.".to_string(),
                ],
            )
        };
        steps.push(InstallPlanStep {
            id: "managed_python_venv".to_string(),
            name: "Managed Python venv (default)".to_string(),
            kind,
            is_dependency: false,
            prerequisites: vec!["python".to_string()],
            platform_supported: true,
            sha256: None,
            download_url: None,
            risk_level,
            risk_notes,
            manual_instructions: None,
            found_path: existing.map(|p| p.display().to_string()),
        });
    }

    for (tool_id, is_dep) in ordered {
        let Some(e) = engine(&tool_id) else {
            continue;
        };
        let probe = probe_tool(e, ctx);
        let pin = e.pin_for(ctx.os, ctx.arch);

        let (kind, risk_level, mut risk_notes, manual_instructions) = if !probe.platform_supported {
            (
                InstallStepKind::PlatformUnsupported,
                RiskLevel::Low,
                vec![probe.platform_reason.clone().unwrap_or_else(|| "Unsupported on this host OS/architecture.".to_string())],
                Some(e.notes.to_string()),
            )
        } else if probe.availability == ToolAvailability::Ready && !req.force {
            (InstallStepKind::AlreadyInstalled, RiskLevel::Low, vec!["Already installed and configured.".to_string()], None)
        } else if e.access == AccessKind::CommercialManual {
            (
                InstallStepKind::ManualRequired,
                RiskLevel::Medium,
                vec!["Commercial license or vendor-manual setup required; Craft Anything will never auto-download it.".to_string()],
                Some(if e.notes.is_empty() { format!("Install {} manually and configure its path.", e.name) } else { e.notes.to_string() }),
            )
        } else {
            match e.install {
                Install::Pinned(_) if pin.is_some() => (
                    InstallStepKind::PinnedDownload,
                    RiskLevel::Low,
                    vec!["Downloads a pinned release archive and verifies its SHA-256 digest before unpacking into the isolated engine store.".to_string()],
                    None,
                ),
                Install::Guided { how, .. } if pin.is_some() => (
                    InstallStepKind::GuidedInstall,
                    RiskLevel::Medium,
                    vec!["Downloads pinned SHA-256 verified archives via guided setup into the isolated engine store.".to_string(), how.to_string()],
                    None,
                ),
                _ => {
                    let risk =
                        if e.access == AccessKind::ManualBuildRequired || e.access == AccessKind::DeviceApk { RiskLevel::Medium } else { RiskLevel::Low };
                    let instr = if e.notes.is_empty() {
                        format!("Install {} manually and ensure it is discoverable via managed .env or PATH.", e.name)
                    } else {
                        e.notes.to_string()
                    };
                    (
                        InstallStepKind::ManualRequired,
                        risk,
                        vec!["No pinned automated download on this host; manual or package-manager installation required.".to_string()],
                        Some(instr),
                    )
                }
            }
        };

        if e.platform == PlatformSupport::WindowsX64PrebuiltOrManualBuild && ctx.os != "windows" {
            risk_notes.push("Prebuilt binary is Windows x64-only; requires manual native build on macOS/Linux.".to_string());
        } else if e.platform == PlatformSupport::CrossPlatformBridgeLocalWindows && ctx.os != "windows" {
            risk_notes.push("MCP bridge works cross-platform, but local x64dbg debugging requires a Windows host.".to_string());
        }

        steps.push(InstallPlanStep {
            id: e.id.to_string(),
            name: e.name.to_string(),
            kind,
            is_dependency: is_dep,
            prerequisites: e.prerequisites.iter().map(|s| (*s).to_string()).collect(),
            platform_supported: probe.platform_supported,
            sha256: pin.map(|p| p.sha256.to_string()),
            download_url: pin.map(|p| p.url.to_string()),
            risk_level,
            risk_notes,
            manual_instructions,
            found_path: probe.found_path,
        });
    }

    let has_executable =
        steps.iter().any(|s| matches!(s.kind, InstallStepKind::PinnedDownload | InstallStepKind::GuidedInstall | InstallStepKind::ManagedVenvCreate));
    if req.include_env_persist || has_executable {
        steps.push(InstallPlanStep {
            id: "isolated_env_persist".to_string(),
            name: "Persist isolated runtime .env".to_string(),
            kind: InstallStepKind::EnvPersist,
            is_dependency: false,
            prerequisites: Vec::new(),
            platform_supported: true,
            sha256: None,
            download_url: None,
            risk_level: RiskLevel::Low,
            risk_notes: vec![
                "Atomically writes managed keys to Craft Anything's isolated .env (0600 on Unix).".to_string(),
                "Preserves Windows path literals; never mutates system PATH or shell rc files.".to_string(),
            ],
            manual_instructions: None,
            found_path: None,
        });
    }

    let executable_step_count = steps
        .iter()
        .filter(|s| {
            matches!(
                s.kind,
                InstallStepKind::PinnedDownload | InstallStepKind::GuidedInstall | InstallStepKind::ManagedVenvCreate | InstallStepKind::EnvPersist
            )
        })
        .count();
    let manual_step_count = steps.iter().filter(|s| s.kind == InstallStepKind::ManualRequired).count();
    let blocked_platform_count = steps.iter().filter(|s| s.kind == InstallStepKind::PlatformUnsupported).count();
    let already_installed_count = steps.iter().filter(|s| s.kind == InstallStepKind::AlreadyInstalled).count();

    let canonical_json = serde_json::to_vec(&steps).map_err(|e| ToolError::new(ErrorCode::Internal, format!("Plan digest error: {e}")))?;
    let plan_digest = hex::encode(Sha256::digest(&canonical_json));

    Ok(InstallPlan {
        plan_digest,
        host_os: ctx.os.to_string(),
        host_arch: ctx.arch.to_string(),
        requested_capabilities: req.capabilities.clone(),
        requested_tools: req.tools.clone(),
        steps,
        executable_step_count,
        manual_step_count,
        blocked_platform_count,
        already_installed_count,
        requires_approval: true,
        will_mutate_global_path: false,
        will_mutate_shell_rc: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoOverrides;
    impl ToolPathLookup for NoOverrides {
        fn override_for(&self, _: &str) -> Option<PathBuf> {
            None
        }
    }

    #[test]
    fn capability_catalog_covers_required_scenarios_and_valid_engine_ids() {
        assert!(CAPABILITIES.len() >= 10, "expected >= 10 capability scenarios");
        let required = [
            "android_native_emulation",
            "apk_unpacking",
            "dex_patching",
            "apk_artifact_generation",
            "browser_debugger",
            "websocket_capture",
            "native_debugger",
            "js_deobfuscation",
            "traffic_interception",
            "vmp_symbolic_analysis",
        ];
        for id in required {
            assert!(capability(id).is_some(), "missing required capability {id}");
        }
        let mut seen = BTreeSet::new();
        for cap in CAPABILITIES {
            assert!(seen.insert(cap.id), "duplicate capability id {}", cap.id);
            for tool in cap.external_tools {
                assert!(engine(tool).is_some(), "{} references unknown engine {tool}", cap.id);
            }
            for prereq in cap.prerequisites {
                assert!(engine(prereq).is_some(), "{} references unknown prerequisite {prereq}", cap.id);
            }
            for fb in cap.fallback_engines {
                assert!(engine(fb).is_some(), "{} references unknown fallback {fb}", cap.id);
            }
        }
    }

    #[test]
    fn windows_only_tools_report_platform_unsupported_on_macos_and_linux_without_downloads() {
        let store = tempfile::tempdir().unwrap();
        let managed_env = ManagedEnv::default();
        let empty_env = BTreeMap::new();
        let vmpdump = engine("vmpdump").unwrap();

        for (os, arch) in [("macos", "aarch64"), ("linux", "x86_64")] {
            let ctx = CapabilityProbeContext {
                os,
                arch,
                store_dir: store.path(),
                overrides: &NoOverrides,
                managed_env: &managed_env,
                process_env: &empty_env,
                workspace_dir: None,
                only_configured: true,
                runtime_observations: BTreeMap::new(),
            };
            let report = probe_tool(vmpdump, &ctx);
            assert_eq!(report.availability, ToolAvailability::PlatformUnsupported);
            assert_eq!(report.stage, ReadinessStage::PlatformUnsupported);
            assert!(!report.platform_supported);
            assert!(!report.installable_here);
            assert!(report.platform_reason.as_deref().is_some_and(|r| r.contains("Windows")));

            let vmp_cap = probe_capability(capability("vmp_symbolic_analysis").unwrap(), &ctx);
            assert!(vmp_cap.fallback_resolution.unavailable_on_platform.contains(&"vmpdump".to_string()));
            assert_eq!(vmp_cap.fallback_resolution.selected_kind, Some(FallbackKind::BuiltinNative));
            assert_eq!(vmp_cap.availability, CapabilityAvailability::AvailableWithFallbacks);
        }

        // Verify probing wrote zero files into the store (strictly read-only).
        assert_eq!(std::fs::read_dir(store.path()).unwrap().count(), 0);
    }

    #[test]
    fn five_layer_observable_status_progresses_honestly_with_jdk8_and_runtime_observations() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        std::fs::create_dir_all(store.join("unidbg").join("unidbg-api")).unwrap();
        std::fs::create_dir_all(store.join("unidbg").join("unidbg-android")).unwrap();

        let empty_env = BTreeMap::new();
        let managed_no_jdk = ManagedEnv::default();

        // Layer 1 only: unidbg present, but JDK 8 missing -> Installed (not Configured).
        let ctx1 = CapabilityProbeContext {
            os: "macos",
            arch: "aarch64",
            store_dir: &store,
            overrides: &NoOverrides,
            managed_env: &managed_no_jdk,
            process_env: &empty_env,
            workspace_dir: None,
            only_configured: true,
            runtime_observations: BTreeMap::new(),
        };
        let rep1 = probe_capability(capability("android_native_emulation").unwrap(), &ctx1);
        assert!(rep1.layers.installed);
        assert!(!rep1.layers.configured);
        assert_eq!(rep1.stage, ReadinessStage::Installed);
        assert!(rep1.missing_prerequisites.contains(&"jdk8".to_string()));

        // Add isolated JDK 8 -> Layer 2 Configured.
        let jdk8 = dir.path().join("jdk8");
        std::fs::create_dir_all(jdk8.join("bin")).unwrap();
        let java_exe = if cfg!(windows) { "java.exe" } else { "java" };
        let javac_exe = if cfg!(windows) { "javac.exe" } else { "javac" };
        std::fs::write(jdk8.join("bin").join(java_exe), b"stub").unwrap();
        std::fs::write(jdk8.join("bin").join(javac_exe), b"stub").unwrap();
        std::fs::write(jdk8.join("release"), "JAVA_VERSION=\"1.8.0_422\"\n").unwrap();

        let managed_with_jdk8 = ManagedEnv { unidbg_java_home: Some(jdk8.display().to_string()), ..Default::default() };

        let mut obs = BTreeMap::new();
        obs.insert(
            "android_native_emulation".to_string(),
            RuntimeObservation {
                transport_connected: LayerState::Verified,
                target_matched: LayerState::Verified,
                executed_verified: LayerState::Verified,
                session_id: Some("rs_unidbg_1".to_string()),
                target_label: Some("libnative.so".to_string()),
                evidence_count: 2,
            },
        );
        let ctx5 = CapabilityProbeContext {
            os: "macos",
            arch: "aarch64",
            store_dir: &store,
            overrides: &NoOverrides,
            managed_env: &managed_with_jdk8,
            process_env: &empty_env,
            workspace_dir: None,
            only_configured: true,
            runtime_observations: obs,
        };
        let rep5 = probe_capability(capability("android_native_emulation").unwrap(), &ctx5);
        assert!(rep5.layers.installed && rep5.layers.configured);
        assert_eq!(rep5.layers.transport_connected, LayerState::Verified);
        assert_eq!(rep5.layers.target_matched, LayerState::Verified);
        assert_eq!(rep5.layers.executed_verified, LayerState::Verified);
        assert_eq!(rep5.stage, ReadinessStage::ExecutedVerified);
        assert_eq!(rep5.availability, CapabilityAvailability::Ready);
    }

    #[test]
    fn install_plan_orders_prerequisites_marks_commercial_and_platform_blocks_and_hashes_deterministically() {
        let store = tempfile::tempdir().unwrap();
        let managed = ManagedEnv::default();
        let empty_env = BTreeMap::new();
        let ctx = CapabilityProbeContext {
            os: "macos",
            arch: "aarch64",
            store_dir: store.path(),
            overrides: &NoOverrides,
            managed_env: &managed,
            process_env: &empty_env,
            workspace_dir: None,
            only_configured: true,
            runtime_observations: BTreeMap::new(),
        };

        let req = InstallPlanRequest {
            capabilities: Vec::new(),
            tools: vec!["jadx".to_string(), "ida".to_string(), "vmpdump".to_string()],
            include_managed_python: false,
            include_env_persist: false,
            force: false,
        };
        let plan = build_install_plan(&req, &ctx).unwrap();
        assert!(plan.requires_approval);
        assert!(!plan.will_mutate_global_path);
        assert!(!plan.will_mutate_shell_rc);
        assert_eq!(plan.plan_digest.len(), 64);

        // Prerequisite `java` must precede `jadx`.
        let java_pos = plan.steps.iter().position(|s| s.id == "java").unwrap();
        let jadx_pos = plan.steps.iter().position(|s| s.id == "jadx").unwrap();
        assert!(java_pos < jadx_pos, "java prerequisite must precede jadx");
        assert!(plan.steps[java_pos].is_dependency);
        assert_eq!(plan.steps[jadx_pos].kind, InstallStepKind::PinnedDownload);
        assert!(plan.steps[jadx_pos].sha256.is_some());

        let ida_step = plan.steps.iter().find(|s| s.id == "ida").unwrap();
        assert_eq!(ida_step.kind, InstallStepKind::ManualRequired);

        let vmp_step = plan.steps.iter().find(|s| s.id == "vmpdump").unwrap();
        assert_eq!(vmp_step.kind, InstallStepKind::PlatformUnsupported);
        assert_eq!(plan.blocked_platform_count, 1);

        // Deterministic digest across repeated calls.
        let plan2 = build_install_plan(&req, &ctx).unwrap();
        assert_eq!(plan.plan_digest, plan2.plan_digest);
    }
}
