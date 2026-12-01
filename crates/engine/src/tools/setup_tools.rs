//! Engines and settings as tools, so a computer can be set up without the app: what's installed,
//! installing Ghidra, Godot or a pinned engine, and reading or changing settings. Ids follow
//! docs/tool-ids.md.

use crate::runtime_sessions::{RuntimeSessionKind, RuntimeSessionRegistry, RuntimeSessionStatus};
use crate::settings::Settings;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_engines::capabilities::{
    CapabilityCategory, CapabilityProbeContext, InstallPlanRequest, InstallStepKind, LayerState, RuntimeObservation, build_install_plan, probe_all_tools,
    probe_capabilities,
};
use craft_anything_engines::game::{self, Builder};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::runtime_env::{
    ManagedEnv, ManagedEnvUpdate, create_managed_venv, current_process_env, load_managed_env, managed_venv_dir, persist_managed_env, resolve_default_jdk,
    resolve_python_runtime, resolve_unidbg_jdk8,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: "engines_list",
            title: "List engines",
            summary: "What's on this computer: each external engine (where it was found, what it's for, whether it can be installed for you), Ghidra for Deep mode, and the game engines that can build games (Unity, Unreal, Godot, Rust) with whether each is ready.",
            beginner: "Shows which helper programs are installed.",
            toolset: Toolset::Setup,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<NoParams>,
            run: engines_list,
        },
        ToolSpec {
            id: "engines_install",
            title: "Install an engine",
            summary: "Download and install an engine into Craft Anything's own folder: `ghidra` (Deep mode, with its Java), `godot`, or any engine with a pinned download (`adb`, `jadx`…). Every download is checked against its published SHA-256. Unity and Unreal need their vendors' installers and accounts: on Windows the installer (Unity Hub, the Epic Games Launcher) is downloaded, its publisher checked, and opened for the person; elsewhere they get the download page.",
            beginner: "Installs a helper program for you.",
            toolset: Toolset::Setup,
            effects: Effects::ACCESSES_NETWORK.union(Effects::WRITES_FILESYSTEM).union(Effects::LAUNCHES_PROCESS),
            requires: Requires::Nothing,
            input_schema: schema_of::<InstallParams>,
            run: engines_install,
        },
        ToolSpec {
            id: "settings_show",
            title: "Show settings",
            summary: "The current settings as JSON (mode, Auto mode, Deep mode/Ghidra, engine paths, projects folder, asset budget and picture model, AI backends). API keys are never in settings.",
            beginner: "Shows your settings.",
            toolset: Toolset::Setup,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<NoParams>,
            run: settings_show,
        },
        ToolSpec {
            id: "settings_set",
            title: "Change a setting",
            summary: "Set one setting by its dotted key from settings_show (`auto_mode`, `deep_mode`, `projects_dir`, `assets.budget_usd`…) to a JSON value, then save. Unknown keys and values of the wrong type are refused, and nothing is written.",
            beginner: "Changes one of your settings.",
            toolset: Toolset::Setup,
            effects: Effects::WRITES_FILESYSTEM.union(Effects::MUTATES_SESSION),
            requires: Requires::Nothing,
            input_schema: schema_of::<SetParams>,
            run: settings_set,
        },
        ToolSpec {
            id: "plugins_list",
            title: "List plugins",
            summary: "The external MCP servers configured as plugins ([[plugins.mcp]] in config.toml): id, command, whether it's on and asks before each call, and the tools cached from its last refresh.",
            beginner: "Shows the add-ons you've set up.",
            toolset: Toolset::Setup,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<NoParams>,
            run: plugins_list,
        },
        ToolSpec {
            id: "plugins_refresh",
            title: "Refresh plugins",
            summary: "Start a plugin's MCP server (or every enabled one), read its tool list and cache it. New or changed tools are offered from the next start of the app or CLI. It runs the plugin's program, so it needs consent.",
            beginner: "Reads which tools an add-on offers.",
            toolset: Toolset::Setup,
            effects: Effects::LAUNCHES_PROCESS.union(Effects::WRITES_FILESYSTEM).union(Effects::EXECUTES_FOREIGN_CODE),
            requires: Requires::Nothing,
            input_schema: schema_of::<RefreshParams>,
            run: plugins_refresh,
        },
        ToolSpec {
            id: "plugins_add",
            title: "Add a plugin",
            summary: "Add an external MCP server as a plugin ([[plugins.mcp]] in config.toml): an id, and either a command (a local server, with args, env and cwd) or a url (a remote https server, with headers). A command's program must be on this computer (on PATH, or a path, relative to cwd if given), or nothing is saved. A plugin added here always asks before each call. replace overwrites a plugin with the same id. plugins_test checks that it answers first; run plugins_refresh next to read its tools.",
            beginner: "Adds an add-on: another program or server whose tools Craft Anything can use.",
            toolset: Toolset::Setup,
            effects: Effects::WRITES_FILESYSTEM.union(Effects::MUTATES_SESSION),
            requires: Requires::Nothing,
            input_schema: schema_of::<AddPluginParams>,
            run: plugins_add,
        },
        ToolSpec {
            id: "plugins_test",
            title: "Test a plugin",
            summary: "Before adding an MCP server as a plugin, check that it works: takes the same fields as plugins_add, looks for a command's program, starts the server (or reaches the url), completes the handshake and lists its tools, then stops it. Nothing is saved or cached. It runs the plugin's program, so it needs consent. It doesn't call any of the tools.",
            beginner: "Checks that an add-on starts and answers, before you add it.",
            toolset: Toolset::Setup,
            // A url is a remote server it connects to.
            effects: Effects::LAUNCHES_PROCESS.union(Effects::WRITES_FILESYSTEM).union(Effects::EXECUTES_FOREIGN_CODE).union(Effects::ACCESSES_NETWORK),
            requires: Requires::Nothing,
            input_schema: schema_of::<AddPluginParams>,
            run: plugins_test,
        },
        ToolSpec {
            id: "plugins_remove",
            title: "Remove a plugin",
            summary: "Remove a plugin from config.toml by its id. Its tools stop being offered from the next start.",
            beginner: "Removes an add-on.",
            toolset: Toolset::Setup,
            effects: Effects::WRITES_FILESYSTEM.union(Effects::MUTATES_SESSION),
            requires: Requires::Nothing,
            input_schema: schema_of::<RemovePluginParams>,
            run: plugins_remove,
        },
        ToolSpec {
            id: "engines_app_open",
            title: "Open an engine's app",
            summary: "Open Unity Hub or the Epic Games Launcher (to sign in and install the Unity Editor or Unreal Engine), found on this computer. Only those two; nothing else is started.",
            beginner: "Opens Unity Hub or the Epic Games Launcher.",
            toolset: Toolset::Setup,
            effects: Effects::LAUNCHES_PROCESS,
            requires: Requires::Nothing,
            input_schema: schema_of::<AppOpenParams>,
            run: engines_app_open,
        },
        ToolSpec {
            id: "engines_analysis_stop",
            title: "Stop Ghidra's analysis",
            summary: "Stop Ghidra's analysis for a project's Deep-mode builds and keep the project (pausing lets it go on, so nothing is lost). Ghidra then stays off for that project, its builder's own decompiles included, until a new request, which starts the analysis again from the beginning. Another project's build that needs the same program isn't stopped: it starts the analysis again for itself. Answers whether this process had one under way.",
            beginner: "Stops Ghidra studying the program for this project.",
            toolset: Toolset::Setup,
            effects: Effects::WRITES_FILESYSTEM.union(Effects::MAY_DISCARD_DATA).union(Effects::IDEMPOTENT),
            requires: Requires::Nothing,
            input_schema: schema_of::<AnalysisStopParams>,
            run: engines_analysis_stop,
        },
        ToolSpec {
            id: "setup_capabilities_show",
            title: "Show reverse-engineering capabilities",
            summary: "Read-only probe of scenario capabilities (Android emulation, APK/DEX, Browser, WS, Native debug, JS deobfuscation, Traffic, VMP/symbolic…), five-layer observable readiness (Installed → Configured → TransportConnected → TargetMatched → ExecutedVerified), fallback chains, isolated Python/JDK8 runtime status, and platform constraints. Never downloads or modifies files.",
            beginner: "Shows which reverse-engineering capabilities and helper tools are ready on this computer.",
            toolset: Toolset::Setup,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<CapabilitiesShowParams>,
            run: setup_capabilities_show,
        },
        ToolSpec {
            id: "setup_install_plan",
            title: "Plan reverse-engineering tool installation",
            summary: "Read-only batch installation planner for capabilities and external tools. Topologically resolves prerequisites, flags Windows-only or commercial/manual items, surfaces SHA-256 download pins and risk notes, and returns a deterministic plan_digest for approval. Never downloads or modifies files.",
            beginner: "Previews what would be installed and its risks before making any changes.",
            toolset: Toolset::Setup,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<InstallPlanParams>,
            run: setup_install_plan,
        },
        ToolSpec {
            id: "setup_install_run",
            title: "Run approved tool installation plan",
            summary: "Executes an explicitly approved setup_install_plan (requires approved=true and user consent): installs SHA-256 pinned/guided engines, optionally creates an isolated managed Python venv, persists Craft Anything's isolated .env (never mutating global PATH or shell rc files), and refreshes capability status. Refuses silent auto-install.",
            beginner: "Installs the tools you approved into Craft Anything's isolated folder.",
            toolset: Toolset::Setup,
            effects: Effects::ACCESSES_NETWORK
                .union(Effects::WRITES_FILESYSTEM)
                .union(Effects::LAUNCHES_PROCESS)
                .union(Effects::MUTATES_SESSION)
                .union(Effects::EXECUTES_FOREIGN_CODE),
            requires: Requires::Nothing,
            input_schema: schema_of::<InstallRunParams>,
            run: setup_install_run,
        },
    ]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AnalysisStopParams {
    /// The project's folder (the one holding craft.json).
    pub project: std::path::PathBuf,
}

fn engines_analysis_stop(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: AnalysisStopParams = parse_params(params)?;
    let stopped = crate::tools::deep::stop_for(&p.project)?;
    Ok(ToolOutput::Value(json!({"project": p.project, "stopped": stopped})))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppOpenParams {
    /// `unity_hub` or `epic_launcher`.
    pub app: String,
}

fn engines_app_open(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: AppOpenParams = parse_params(params)?;
    let inv = game::inventory(&game::Places::here(ctx.session.settings.engine_store_dir()));
    let path = match p.app.as_str() {
        "unity_hub" => inv.unity_hub,
        "epic_launcher" => inv.epic_launcher,
        other => return Err(ToolError::invalid(format!("{other:?} isn't an app this can open.")).with_remediation("Use unity_hub or epic_launcher.")),
    };
    let Some(path) = path else {
        return Err(ToolError::new(ErrorCode::NotFound, format!("{} isn't installed on this computer.", p.app))
            .with_remediation("Install it first (engines_install unity or unreal)."));
    };
    let launch = if path.extension().is_some_and(|e| e == "app") {
        craft_anything_platform::Launch::new("open").arg(&path)
    } else {
        craft_anything_platform::Launch::new(&path)
    };
    launch.label(p.app.clone()).start()?;
    Ok(ToolOutput::Value(json!({"opened": path.display().to_string()})))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddPluginParams {
    /// Toolset id and tool-id prefix: lower-case letters, digits and `_`.
    pub id: String,
    /// The name people see (default: the id).
    #[serde(default)]
    pub name: Option<String>,
    /// The program of a local server.
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub cwd: Option<std::path::PathBuf>,
    /// A remote server's address: `https://…`, or `http://` to this computer.
    #[serde(default)]
    pub url: Option<String>,
    /// Sent with every request to a remote server (e.g. `Authorization`).
    #[serde(default)]
    pub headers: std::collections::BTreeMap<String, String>,
    /// A WASM component plugin's file (full path to a `.wasm`), instead of a command or url. Its
    /// tools load from the next start, in a build with the `wasm-plugins` feature.
    #[serde(default)]
    pub wasm: Option<std::path::PathBuf>,
    /// Overwrite a plugin with the same id.
    #[serde(default)]
    pub replace: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemovePluginParams {
    pub id: String,
}

fn save_settings(ctx: &mut Ctx<'_>, next: Settings) -> Result<String, ToolError> {
    let path = ctx.session.config_dir().join("config.toml");
    next.save_to(&path)?;
    ctx.session.settings = next;
    Ok(path.display().to_string())
}

/// Whether a plugin of either kind already has this id (ids name toolsets, so they're shared).
fn plugin_id_taken(settings: &crate::Settings, id: &str) -> bool {
    settings.plugins.mcp.iter().any(|x| x.id == id) || settings.plugins.wasm.iter().any(|x| x.id == id)
}

fn add_wasm_plugin(ctx: &mut Ctx<'_>, p: AddPluginParams, path: std::path::PathBuf) -> Result<ToolOutput, ToolError> {
    if !p.command.trim().is_empty() || p.url.as_deref().is_some_and(|u| !u.trim().is_empty()) {
        return Err(ToolError::invalid("A plugin is a .wasm file, a command or a url: give one."));
    }
    let plugin = crate::wasm_plugins::WasmPluginConfig { id: p.id.trim().to_string(), name: p.name.filter(|n| !n.trim().is_empty()), path, enabled: true };
    if let Some(problem) = plugin.problem() {
        return Err(ToolError::invalid(problem));
    }
    let mut next = ctx.session.settings.clone();
    if plugin_id_taken(&next, &plugin.id) && !p.replace {
        return Err(
            ToolError::invalid(format!("There's already a plugin called {}.", plugin.id)).with_remediation("Pick another id, or pass replace to overwrite it.")
        );
    }
    next.plugins.mcp.retain(|x| x.id != plugin.id);
    match next.plugins.wasm.iter_mut().find(|x| x.id == plugin.id) {
        Some(slot) => *slot = plugin.clone(),
        None => next.plugins.wasm.push(plugin.clone()),
    }
    let path = save_settings(ctx, next)?;
    Ok(ToolOutput::Value(json!({
        "added": plugin.id,
        "kind": "wasm",
        "file": plugin.path.display().to_string(),
        "path": path,
        "next": "its tools load from the next start, in a build with the wasm-plugins feature",
    })))
}

/// The MCP server plugins_add and plugins_test are given. Added from here, a plugin always asks
/// before each call; only config.toml can turn that off.
fn mcp_plugin(p: AddPluginParams) -> crate::plugins::McpPlugin {
    crate::plugins::McpPlugin {
        id: p.id.trim().to_string(),
        name: p.name.filter(|n| !n.trim().is_empty()),
        command: p.command.trim().to_string(),
        args: p.args,
        env: p.env,
        cwd: p.cwd,
        url: p.url.map(|u| u.trim().to_string()).filter(|u| !u.is_empty()),
        headers: p.headers,
        enabled: true,
        consent: true,
    }
}

fn plugins_add(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let mut p: AddPluginParams = parse_params(params)?;
    if let Some(path) = p.wasm.take() {
        return add_wasm_plugin(ctx, p, path);
    }
    let replace = p.replace;
    let plugin = mcp_plugin(p);
    if let Some(problem) = plugin.problem() {
        return Err(ToolError::invalid(problem));
    }
    let mut next = ctx.session.settings.clone();
    if next.plugins.wasm.iter().any(|x| x.id == plugin.id) {
        if !replace {
            return Err(ToolError::invalid(format!("There's already a plugin called {}.", plugin.id))
                .with_remediation("Pick another id, or pass replace to overwrite it."));
        }
        next.plugins.wasm.retain(|x| x.id != plugin.id);
    }
    match next.plugins.mcp.iter().position(|x| x.id == plugin.id) {
        Some(_) if !replace => {
            return Err(ToolError::invalid(format!("There's already a plugin called {}.", plugin.id))
                .with_remediation("Pick another id, or pass replace to overwrite it."));
        }
        Some(i) => {
            if let Some(slot) = next.plugins.mcp.get_mut(i) {
                *slot = plugin.clone();
            }
        }
        None => next.plugins.mcp.push(plugin.clone()),
    }
    // A program that isn't there is refused now, not found out at its first refresh (#2153).
    plugin.program()?;
    let path = save_settings(ctx, next)?;
    Ok(ToolOutput::Value(
        json!({"added": plugin.id, "runs": plugin.place(), "asks_before_each_call": true, "path": path, "next": "plugins_refresh reads its tools"}),
    ))
}

fn plugins_test(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: AddPluginParams = parse_params(params)?;
    if p.wasm.is_some() {
        return Err(ToolError::invalid("Only an MCP server (a command or a url) can be tested; a .wasm plugin's tools are read when it loads."));
    }
    let plugin = mcp_plugin(p);
    ctx.report(None, format!("Starting the {} plugin…", plugin.display_name()));
    let tools = crate::plugins::test(&plugin, &ctx.session.config_dir())?;
    Ok(ToolOutput::Value(json!({
        "id": plugin.id,
        "answered": true,
        "program": plugin.program()?.map(|p| p.display().to_string()),
        "tools": tools.iter().map(|t| t.name.clone()).collect::<Vec<_>>(),
        "saved": false,
    })))
}

fn plugins_remove(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: RemovePluginParams = parse_params(params)?;
    let mut next = ctx.session.settings.clone();
    let before = next.plugins.mcp.len() + next.plugins.wasm.len();
    next.plugins.mcp.retain(|x| x.id != p.id);
    next.plugins.wasm.retain(|x| x.id != p.id);
    if next.plugins.mcp.len() + next.plugins.wasm.len() == before {
        return Err(ToolError::new(ErrorCode::NotFound, format!("No plugin called {}.", p.id)).with_remediation("See plugins_list for the ids."));
    }
    let path = save_settings(ctx, next)?;
    Ok(ToolOutput::Value(json!({"removed": p.id, "path": path})))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RefreshParams {
    /// One plugin's id (default: every enabled plugin).
    #[serde(default)]
    pub id: Option<String>,
}

fn plugins_list(ctx: &mut Ctx<'_>, _params: Value) -> Result<ToolOutput, ToolError> {
    let config = ctx.session.config_dir();
    let list: Vec<Value> = ctx
        .session
        .settings
        .plugins
        .mcp
        .iter()
        .map(|p| {
            let tools: Vec<String> = p.cached_tools(&config).into_iter().map(|t| t.name).collect();
            json!({
                "id": p.id,
                "kind": "mcp",
                "name": p.display_name(),
                "runs": p.place(),
                "remote": p.url.is_some(),
                "env": p.env.keys().collect::<Vec<_>>(),
                "headers": p.headers.keys().collect::<Vec<_>>(),
                "problem": p.problem(),
                "enabled": p.enabled,
                "asks_before_each_call": p.consent,
                "cached_tools": tools,
                "cache": p.cache_path(&config).display().to_string(),
            })
        })
        .chain(ctx.session.settings.plugins.wasm.iter().map(|p| {
            json!({
                "id": p.id,
                "kind": "wasm",
                "name": p.display_name(),
                "file": p.path.display().to_string(),
                "problem": p.problem(),
                "enabled": p.enabled,
                // No files, network or programs, and limited work and memory per call.
                "asks_before_each_call": false,
            })
        }))
        .collect();
    Ok(ToolOutput::Value(json!({"plugins": list})))
}

fn plugins_refresh(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: RefreshParams = parse_params(params)?;
    let chosen: Vec<crate::plugins::McpPlugin> = ctx
        .session
        .settings
        .plugins
        .mcp
        .iter()
        .filter(|x| match &p.id {
            Some(id) => &x.id == id,
            None => x.enabled,
        })
        .cloned()
        .collect();
    if chosen.is_empty() {
        return Err(ToolError::new(ErrorCode::NotFound, "No plugin to refresh.")
            .with_remediation("Add one with plugins_add (or under [[plugins.mcp]] in config.toml), or check its id."));
    }
    let config = ctx.session.config_dir();
    let mut out = Vec::new();
    for plugin in chosen {
        ctx.report(None, format!("Reading the {} plugin's tools…", plugin.display_name()));
        let r = match crate::plugins::refresh(&plugin, &config) {
            Ok(tools) => json!({"id": plugin.id, "tools": tools.iter().map(|t| t.name.clone()).collect::<Vec<_>>()}),
            Err(e) => json!({"id": plugin.id, "error": e.message, "remediation": e.remediation}),
        };
        out.push(r);
    }
    Ok(ToolOutput::Value(json!({"refreshed": out, "note": "New tools are offered from the next start."})))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NoParams {}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InstallParams {
    /// `ghidra`, `godot`, `unity`, `unreal`, or an engine id from engines_list.
    pub engine: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetParams {
    /// A dotted key from settings_show, e.g. `deep_mode`.
    pub key: String,
    /// The new value as JSON (`true`, `5`, `"C:/Projects"`, `null`).
    pub value: Value,
}

/// The state of the Ghidra engine, as `engines_list` shows it.
fn ghidra_state_name(s: &craft_anything_engines::ghidra::get::GhidraState) -> &'static str {
    use craft_anything_engines::ghidra::get::GhidraState as S;
    match s {
        S::Ready => "ready",
        S::Legacy => "legacy",
        S::UnsupportedVersion => "unsupported_version",
        S::Incomplete => "incomplete",
        S::JavaTooOld => "java_too_old",
        S::NotFound => "not_found",
    }
}

/// The Java Ghidra will run on, as `engines_list` shows it (`kind` names the branch; `found`/`needed`
/// carry the versions when the Java is known to be too old).
fn ghidra_java_json(j: &craft_anything_engines::ghidra::get::GhidraJava) -> Value {
    use craft_anything_engines::ghidra::get::GhidraJava as J;
    match j {
        J::Override(d) => json!({"kind": "override", "dir": d.display().to_string()}),
        J::Home { dir, configured } => json!({"kind": if *configured { "set" } else { "inherited" }, "dir": dir.display().to_string()}),
        J::OnPath(p) => json!({"kind": "path", "dir": p.display().to_string()}),
        J::NotJava(d) => json!({"kind": "not_java", "dir": d.display().to_string()}),
        J::TooOld { dir, found, needed } => json!({"kind": "too_old", "dir": dir.display().to_string(), "found": found, "needed": needed}),
        J::Unknown(d) => json!({"kind": "unknown", "dir": d.display().to_string()}),
        J::Missing => json!({"kind": "missing"}),
    }
}

fn engines_list(ctx: &mut Ctx<'_>, _params: Value) -> Result<ToolOutput, ToolError> {
    use craft_anything_engines::ghidra::get::{self as ghidra_get, GhidraState};
    let s = &ctx.session.settings;
    let store = s.engine_store_dir();
    let ghidra_st = s.ghidra_status();
    // Ghidra's path comes from the verdict, not a second lookup: a release that appears in the
    // store between the two would otherwise be named beside the other one's version and state.
    let ghidra_launcher = ghidra_st.install.as_ref().map(|i| i.launcher.display().to_string());
    let engines: Vec<Value> = craft_anything_engines::ENGINES
        .iter()
        .map(|e| {
            let found = if e.id == ghidra_get::ID { ghidra_launcher.clone() } else { s.engine_path(e.id).map(|p| p.display().to_string()) };
            let mut entry = json!({
                "id": e.id,
                "name": e.name,
                "needed_for": e.needed_for,
                "found": found,
                "installable_here": e.host_pin().is_some(),
            });
            // Ghidra's verdict is richer than a path: the state says whether Deep mode can use it,
            // and where it was found and which Java it will run on.
            if e.id == ghidra_get::ID
                && let Some(obj) = entry.as_object_mut()
            {
                obj.insert("state".into(), json!(ghidra_state_name(&ghidra_st.state)));
                obj.insert("source".into(), json!(ghidra_st.install.as_ref().map(|i| i.source.label())));
                obj.insert("version".into(), json!(ghidra_st.install.as_ref().and_then(|i| i.version_hint.as_ref()).map(|v| v.to_string())));
                obj.insert("upgrade_available".into(), json!(ghidra_st.state == GhidraState::Legacy));
                obj.insert("java".into(), ghidra_java_json(&ghidra_st.java));
            }
            entry
        })
        .collect();
    let inv = game::inventory(&game::Places::here(store.clone()));
    let builders: Vec<Value> = Builder::ALL
        .into_iter()
        .map(|b| {
            json!({
                "id": format!("{b:?}").to_lowercase(),
                "name": b.name(),
                "ready": inv.ready(b),
                "found": inv.best(b).map(|i| json!({"version": i.version, "program": i.program.display().to_string()})),
                "needs": b.needs(),
            })
        })
        .collect();
    Ok(ToolOutput::Value(json!({
        "engine_store": store.display().to_string(),
        "engines": engines,
        "deep_mode": {"enabled": s.deep_mode, "ghidra": ghidra_st.install.as_ref().map(|i| i.launcher.display().to_string()), "ghidra_state": ghidra_state_name(&ghidra_st.state)},
        "game_engines": builders,
    })))
}

fn engines_install(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: InstallParams = parse_params(params)?;
    let id = p.engine.trim().to_ascii_lowercase();
    let store = ctx.session.settings.engine_store_dir();
    // The Java folder set for Ghidra in Settings, not the managed fallback resolved for the
    // Ghidra selected now: each candidate the setup may reuse is judged on the Java its own
    // version would get. An outside Ghidra that would run on a too-old Java isn't reused, so the
    // setup can bring Java 25.
    let explicit_java = ctx.session.settings.engines.ghidra.java_home.clone();
    // The Ghidra folder set in Settings: a copy there that already holds this release is used as
    // it is, and the setting that selects it stays (#2524).
    let install_dir = ctx.session.settings.engines.ghidra.install_dir.clone();
    let c = ctx.cancel.clone();
    let cancel: craft_anything_platform::process::Cancel = Arc::new(move || c.is_cancelled());
    let mb = |n: u64| n / (1024 * 1024);
    let path = match id.as_str() {
        "ghidra" => {
            let progress = |what: &str, got: u64, total: Option<u64>| {
                let fraction = total.filter(|t| *t > 0).map(|t| got as f32 / t as f32);
                ctx.report(fraction, format!("{what}: {} of {} MB", mb(got), total.map_or("?".into(), |t| mb(t).to_string())));
            };
            craft_anything_engines::ghidra::get::install(&store, install_dir.as_deref(), explicit_java.as_deref(), Some(cancel), &progress)?
        }
        "godot" => {
            let progress = |got: u64, total: Option<u64>| {
                let fraction = total.filter(|t| *t > 0).map(|t| got as f32 / t as f32);
                ctx.report(fraction, format!("Godot: {} of {} MB", mb(got), total.map_or("?".into(), |t| mb(t).to_string())));
            };
            game::install_godot(&store, Some(cancel), &progress)?
        }
        "unity" | "unreal" if game::installer(if id == "unity" { Builder::Unity } else { Builder::Unreal }).is_some() => {
            let b = if id == "unity" { Builder::Unity } else { Builder::Unreal };
            let progress = |got: u64, total: Option<u64>| {
                let fraction = total.filter(|t| *t > 0).map(|t| got as f32 / t as f32);
                ctx.report(fraction, format!("{} installer: {} of {} MB", b.name(), mb(got), total.map_or("?".into(), |t| mb(t).to_string())));
            };
            let file = game::download_installer(b, &store.join("installers"), Some(cancel), &progress)?;
            game::run_installer(&file)?;
            return Ok(ToolOutput::Value(json!({"installer_opened": file.display().to_string(), "engine": id})));
        }
        "unity" | "unreal" => {
            let b = if id == "unity" { Builder::Unity } else { Builder::Unreal };
            return Err(ToolError::new(
                ErrorCode::NotSupported,
                format!("{} needs its own installer and account, so it can't be installed for you.", b.name()),
            )
            .with_remediation(format!("Get it from {} ({}), then run engines_list.", game::download_page(b), b.needs())));
        }
        other => {
            let report = |m: &str| ctx.report(None, m.to_string());
            craft_anything_engines::install::install(other, &store, None, Some(cancel), &report)?.install_dir
        }
    };
    // The release just set up is the one to use now: a folder saved in Settings that selects
    // another install would still win discovery, so it no longer selects it. The other copy stays
    // on disk. The app's Ghidra dialog asks the same when its setup finishes.
    if id == "ghidra" {
        // The session's own file, as every other settings change here: an isolated session must
        // never write the person's real config.toml.
        let config = ctx.session.config_dir().join("config.toml");
        let s = &mut ctx.session.settings;
        if s.ghidra_folder_selects_other(&path) {
            s.engines.ghidra.install_dir = None;
            s.save_to(&config)?;
        }
    }
    Ok(ToolOutput::Value(json!({"installed": id, "path": path.display().to_string()})))
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityCategoryParam {
    Android,
    Binary,
    Decompiler,
    Web,
    Network,
    MobileRuntime,
}

impl From<CapabilityCategoryParam> for CapabilityCategory {
    fn from(value: CapabilityCategoryParam) -> Self {
        match value {
            CapabilityCategoryParam::Android => CapabilityCategory::Android,
            CapabilityCategoryParam::Binary => CapabilityCategory::Binary,
            CapabilityCategoryParam::Decompiler => CapabilityCategory::Decompiler,
            CapabilityCategoryParam::Web => CapabilityCategory::Web,
            CapabilityCategoryParam::Network => CapabilityCategory::Network,
            CapabilityCategoryParam::MobileRuntime => CapabilityCategory::MobileRuntime,
        }
    }
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CapabilitiesShowParams {
    /// Optional single capability id to inspect (e.g. `android_native_emulation`, `vmp_symbolic_analysis`).
    #[serde(default)]
    pub capability: Option<String>,
    /// Optional category filter (`android`, `binary`, `decompiler`, `web`, `network`, `mobile_runtime`).
    #[serde(default)]
    pub category: Option<CapabilityCategoryParam>,
    /// Whether to include the full per-tool inventory (default: true).
    #[serde(default)]
    pub include_tools: Option<bool>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InstallPlanParams {
    /// Capability ids to plan for.
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Explicit external engine/tool ids to plan for.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Include creating Craft Anything's isolated default Python venv.
    #[serde(default)]
    pub include_managed_python: bool,
    /// Include persisting isolated `.env` entries even if no download steps are needed.
    #[serde(default)]
    pub include_env_persist: bool,
    /// Plan reinstalls even for items already present.
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InstallRunParams {
    /// Capability ids to install.
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Explicit external engine/tool ids to install.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Create Craft Anything's isolated default Python venv.
    #[serde(default)]
    pub include_managed_python: bool,
    /// Persist isolated `.env` updates.
    #[serde(default)]
    pub include_env_persist: bool,
    /// Reinstall items even if already detected.
    #[serde(default)]
    pub force: bool,
    /// Explicit user approval flag; must be true or execution is refused without touching disk/network.
    #[serde(default)]
    pub approved: bool,
    /// Optional plan_digest from `setup_install_plan` to guard against stale plans.
    #[serde(default)]
    pub expected_plan_digest: Option<String>,
    /// Optional default `JAVA_HOME` to persist in isolated `.env`.
    #[serde(default)]
    pub java_home: Option<String>,
    /// Optional isolated JDK 8 `UNIDBG_JAVA_HOME` to persist in isolated `.env`.
    #[serde(default)]
    pub unidbg_java_home: Option<String>,
    /// Optional `UNIDBG_HOME` directory or JAR to persist in isolated `.env`.
    #[serde(default)]
    pub unidbg_home: Option<String>,
    /// Optional managed Python venv path (`CRAFT_PYTHON_VENV`) to persist in isolated `.env`.
    #[serde(default)]
    pub craft_python_venv: Option<String>,
    /// Additional tool directories appended to `CRAFT_TOOL_PATHS` in isolated `.env` (never mutates global `PATH`).
    #[serde(default)]
    pub extra_tool_paths: Vec<String>,
}

fn isolated_env_path(session: &crate::Session) -> PathBuf {
    session.config_dir().join(".env")
}

fn runtime_observations_for_session(session: &crate::Session) -> BTreeMap<String, RuntimeObservation> {
    let mut out: BTreeMap<String, RuntimeObservation> = BTreeMap::new();
    let Ok(records) = RuntimeSessionRegistry::list_read_only(session, None) else {
        return out;
    };
    for rec in records {
        let caps: &[&str] = match rec.kind {
            RuntimeSessionKind::Unidbg => &["android_native_emulation"],
            RuntimeSessionKind::Browser => &["browser_debugger", "websocket_capture"],
            RuntimeSessionKind::Frida => &["native_debugger", "android_protection_analysis"],
            RuntimeSessionKind::Dap | RuntimeSessionKind::Ida | RuntimeSessionKind::Ghidra => &["native_debugger"],
            RuntimeSessionKind::Generic => &[],
        };
        let connected = matches!(rec.status, RuntimeSessionStatus::Active | RuntimeSessionStatus::Idle);
        let target_ok = connected && !rec.target_summary.trim().is_empty();
        let executed_ok = target_ok && !rec.events.is_empty();
        let candidate = RuntimeObservation {
            transport_connected: if connected { LayerState::Verified } else { LayerState::False },
            target_matched: if target_ok { LayerState::Verified } else { LayerState::False },
            executed_verified: if executed_ok { LayerState::Verified } else { LayerState::Unknown },
            session_id: Some(rec.id.clone()),
            target_label: (!rec.target_summary.trim().is_empty()).then(|| rec.target_summary.clone()),
            evidence_count: rec.events.len(),
        };
        for cap_id in caps {
            let replace = match out.get(*cap_id) {
                None => true,
                Some(prev) => observation_rank(&candidate) > observation_rank(prev),
            };
            if replace {
                out.insert((*cap_id).to_string(), candidate.clone());
            }
        }
    }
    out
}

fn observation_rank(obs: &RuntimeObservation) -> u8 {
    let mut r = 0u8;
    if obs.transport_connected == LayerState::Verified {
        r += 1;
    }
    if obs.target_matched == LayerState::Verified {
        r += 2;
    }
    if obs.executed_verified == LayerState::Verified {
        r += 4;
    }
    r
}

struct ProbeInputs {
    store: PathBuf,
    env_file: PathBuf,
    managed_env: ManagedEnv,
    process_env: BTreeMap<String, String>,
    observations: BTreeMap<String, RuntimeObservation>,
}

fn load_probe_inputs(session: &crate::Session) -> Result<ProbeInputs, ToolError> {
    let store = session.settings.engine_store_dir();
    let env_file = isolated_env_path(session);
    let managed_env = load_managed_env(&env_file)?;
    let process_env = if session.settings.engines.only_configured { BTreeMap::new() } else { current_process_env() };
    let observations = runtime_observations_for_session(session);
    Ok(ProbeInputs { store, env_file, managed_env, process_env, observations })
}

fn setup_capabilities_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: CapabilitiesShowParams = parse_params(params)?;
    let s = &ctx.session.settings;
    let ProbeInputs { store, env_file, managed_env, process_env, observations } = load_probe_inputs(ctx.session)?;
    let workspace_dir = ctx.session.project.as_ref().map(|proj| proj.root.clone());

    let probe_ctx = CapabilityProbeContext {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        store_dir: &store,
        overrides: &s.engines.tools,
        managed_env: &managed_env,
        process_env: &process_env,
        workspace_dir: workspace_dir.as_deref(),
        only_configured: s.engines.only_configured,
        runtime_observations: observations,
    };
    let capabilities = probe_capabilities(&probe_ctx, p.capability.as_deref(), p.category.map(Into::into))?;
    let include_tools = p.include_tools.unwrap_or(true);
    let tools = if include_tools { Some(probe_all_tools(&probe_ctx)) } else { None };

    let python = resolve_python_runtime(&store, &managed_env, workspace_dir.as_deref(), None, &process_env, s.engines.only_configured);
    let default_jdk = resolve_default_jdk(&store, &managed_env, s.engines.ghidra.java_home.as_deref(), &process_env, s.engines.only_configured);
    let unidbg_jdk8 = resolve_unidbg_jdk8(&store, &managed_env, None, &process_env, s.engines.only_configured);

    let ready_count = capabilities.iter().filter(|c| c.availability == craft_anything_engines::capabilities::CapabilityAvailability::Ready).count();
    let fallback_count =
        capabilities.iter().filter(|c| c.availability == craft_anything_engines::capabilities::CapabilityAvailability::AvailableWithFallbacks).count();

    Ok(ToolOutput::Value(json!({
        "read_only": true,
        "host": { "os": std::env::consts::OS, "arch": std::env::consts::ARCH },
        "engine_store": store.display().to_string(),
        "managed_runtime": {
            "env_file": env_file.display().to_string(),
            "env_exists": env_file.is_file(),
            "managed_env": managed_env,
            "python": python,
            "default_jdk": default_jdk,
            "unidbg_jdk8": unidbg_jdk8.as_ref().ok(),
            "unidbg_jdk8_error": unidbg_jdk8.as_ref().err().map(|e| e.message.clone()),
        },
        "summary": {
            "total_capabilities": capabilities.len(),
            "ready": ready_count,
            "available_with_fallbacks": fallback_count,
        },
        "capabilities": capabilities,
        "tools": tools,
    })))
}

fn setup_install_plan(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: InstallPlanParams = parse_params(params)?;
    let s = &ctx.session.settings;
    let ProbeInputs { store, env_file, managed_env, process_env, observations } = load_probe_inputs(ctx.session)?;
    let workspace_dir = ctx.session.project.as_ref().map(|proj| proj.root.clone());

    let probe_ctx = CapabilityProbeContext {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        store_dir: &store,
        overrides: &s.engines.tools,
        managed_env: &managed_env,
        process_env: &process_env,
        workspace_dir: workspace_dir.as_deref(),
        only_configured: s.engines.only_configured,
        runtime_observations: observations,
    };
    let req = InstallPlanRequest {
        capabilities: p.capabilities,
        tools: p.tools,
        include_managed_python: p.include_managed_python,
        include_env_persist: p.include_env_persist,
        force: p.force,
    };
    let plan = build_install_plan(&req, &probe_ctx)?;

    Ok(ToolOutput::Value(json!({
        "read_only": true,
        "engine_store": store.display().to_string(),
        "env_file": env_file.display().to_string(),
        "plan": plan,
        "next_step": "Review steps, SHA-256 digests, and risk_notes, then call setup_install_run with approved=true and expected_plan_digest.",
    })))
}

fn setup_install_run(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: InstallRunParams = parse_params(params)?;
    let has_env_fields =
        p.java_home.is_some() || p.unidbg_java_home.is_some() || p.unidbg_home.is_some() || p.craft_python_venv.is_some() || !p.extra_tool_paths.is_empty();
    let include_env_persist = p.include_env_persist || has_env_fields;

    let ProbeInputs { store, env_file, managed_env, process_env, observations } = load_probe_inputs(ctx.session)?;
    let workspace_dir = ctx.session.project.as_ref().map(|proj| proj.root.clone());
    let only_configured = ctx.session.settings.engines.only_configured;

    let plan = {
        let probe_ctx = CapabilityProbeContext {
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            store_dir: &store,
            overrides: &ctx.session.settings.engines.tools,
            managed_env: &managed_env,
            process_env: &process_env,
            workspace_dir: workspace_dir.as_deref(),
            only_configured,
            runtime_observations: observations,
        };
        let req = InstallPlanRequest {
            capabilities: p.capabilities.clone(),
            tools: p.tools.clone(),
            include_managed_python: p.include_managed_python,
            include_env_persist,
            force: p.force,
        };
        build_install_plan(&req, &probe_ctx)?
    };

    // Never allow silent auto-download or unapproved environment mutation.
    if !p.approved {
        return Err(ToolError::new(
            ErrorCode::ConsentRequired,
            "setup_install_run requires explicit approval (approved=true); no downloads or environment changes were executed.",
        )
        .with_remediation("Inspect the returned plan and re-run setup_install_run with approved=true and expected_plan_digest.")
        .with_details(json!({ "plan": plan })));
    }

    if let Some(expected) = &p.expected_plan_digest
        && expected != &plan.plan_digest
    {
        return Err(ToolError::new(ErrorCode::StaleRevision, format!("Plan digest mismatch: expected {expected}, current plan is {}.", plan.plan_digest))
            .with_remediation("Re-run setup_install_plan to review the updated steps before approving.")
            .with_details(json!({ "expected": expected, "actual": plan.plan_digest, "plan": plan })));
    }

    let c = ctx.cancel.clone();
    let cancel: craft_anything_platform::process::Cancel = Arc::new(move || c.is_cancelled());
    let mb = |n: u64| n / (1024 * 1024);

    let mut executed: Vec<Value> = Vec::new();
    let mut already_installed: Vec<String> = Vec::new();
    let mut skipped_manual: Vec<Value> = Vec::new();
    let mut blocked_platform: Vec<Value> = Vec::new();
    let mut created_venv_path: Option<String> = None;
    let mut discovered_tool_dirs: Vec<String> = p.extra_tool_paths.clone();

    for step in &plan.steps {
        match step.kind {
            InstallStepKind::AlreadyInstalled => {
                already_installed.push(step.id.clone());
            }
            InstallStepKind::PlatformUnsupported => {
                blocked_platform.push(json!({
                    "id": step.id,
                    "name": step.name,
                    "reason": step.risk_notes,
                }));
            }
            InstallStepKind::ManualRequired => {
                skipped_manual.push(json!({
                    "id": step.id,
                    "name": step.name,
                    "instructions": step.manual_instructions,
                    "risk_notes": step.risk_notes,
                }));
            }
            InstallStepKind::PinnedDownload => {
                let report = |m: &str| ctx.report(None, m.to_string());
                let installed = craft_anything_engines::install::install(&step.id, &store, step.sha256.as_deref(), Some(cancel.clone()), &report)?;
                discovered_tool_dirs.push(installed.install_dir.display().to_string());
                executed.push(json!({
                    "id": step.id,
                    "kind": "pinned_download",
                    "path": installed.install_dir.display().to_string(),
                    "sha256": installed.sha256,
                }));
            }
            InstallStepKind::GuidedInstall => {
                if step.id == "ghidra" {
                    let explicit_java = ctx.session.settings.engines.ghidra.java_home.clone();
                    let install_dir = ctx.session.settings.engines.ghidra.install_dir.clone();
                    let progress = |what: &str, got: u64, total: Option<u64>| {
                        let fraction = total.filter(|t| *t > 0).map(|t| got as f32 / t as f32);
                        ctx.report(fraction, format!("{what}: {} of {} MB", mb(got), total.map_or("?".into(), |t| mb(t).to_string())));
                    };
                    let path = craft_anything_engines::ghidra::get::install(
                        &store,
                        install_dir.as_deref(),
                        explicit_java.as_deref(),
                        Some(cancel.clone()),
                        &progress,
                    )?;
                    executed.push(json!({
                        "id": step.id,
                        "kind": "guided_install",
                        "path": path.display().to_string(),
                    }));
                } else {
                    skipped_manual.push(json!({
                        "id": step.id,
                        "name": step.name,
                        "instructions": step.manual_instructions.clone().unwrap_or_else(|| "Run guided setup for this engine.".to_string()),
                    }));
                }
            }
            InstallStepKind::ManagedVenvCreate => {
                let base_py = resolve_python_runtime(&store, &managed_env, workspace_dir.as_deref(), None, &process_env, false).ok_or_else(|| {
                    ToolError::new(ErrorCode::EngineMissing, "No base Python 3 interpreter found to create managed venv.")
                        .with_remediation("Install Python 3 (>= 3.9) and re-run setup_install_run.")
                })?;
                let venv_path = managed_venv_dir(&store, "default")?;
                let rt = create_managed_venv(&venv_path, &base_py.python_bin, Some(cancel.clone()))?;
                let venv_str = venv_path.display().to_string();
                created_venv_path = Some(venv_str.clone());
                executed.push(json!({
                    "id": step.id,
                    "kind": "managed_venv_create",
                    "venv_dir": venv_str,
                    "python_bin": rt.python_bin.display().to_string(),
                }));
            }
            InstallStepKind::EnvPersist => {
                let update = ManagedEnvUpdate {
                    java_home: p.java_home.as_ref().map(|v| Some(v.clone())),
                    unidbg_java_home: p.unidbg_java_home.as_ref().map(|v| Some(v.clone())),
                    unidbg_home: p.unidbg_home.as_ref().map(|v| Some(v.clone())),
                    craft_python_venv: p.craft_python_venv.as_ref().cloned().or_else(|| created_venv_path.clone()).map(Some),
                    extra_tool_paths: discovered_tool_dirs.clone(),
                };
                let persisted = persist_managed_env(&env_file, &update)?;
                executed.push(json!({
                    "id": step.id,
                    "kind": "env_persist",
                    "env_file": env_file.display().to_string(),
                    "managed_env": persisted,
                }));
            }
        }
    }

    // Refresh capabilities read-only after executing approved steps.
    let ProbeInputs { managed_env: refreshed_env, process_env: refreshed_proc, observations: refreshed_obs, .. } = load_probe_inputs(ctx.session)?;
    let refreshed_ctx = CapabilityProbeContext {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        store_dir: &store,
        overrides: &ctx.session.settings.engines.tools,
        managed_env: &refreshed_env,
        process_env: &refreshed_proc,
        workspace_dir: workspace_dir.as_deref(),
        only_configured,
        runtime_observations: refreshed_obs,
    };
    let refreshed_caps = if p.capabilities.len() == 1 {
        probe_capabilities(&refreshed_ctx, Some(&p.capabilities[0]), None)?
    } else {
        probe_capabilities(&refreshed_ctx, None, None)?
    };

    Ok(ToolOutput::Value(json!({
        "plan_digest": plan.plan_digest,
        "executed": executed,
        "already_installed": already_installed,
        "skipped_manual": skipped_manual,
        "blocked_platform": blocked_platform,
        "env_file": env_file.display().to_string(),
        "managed_env": refreshed_env,
        "capabilities": refreshed_caps,
    })))
}

fn settings_show(ctx: &mut Ctx<'_>, _params: Value) -> Result<ToolOutput, ToolError> {
    let mut settings = serde_json::to_value(&ctx.session.settings).map_err(|e| ToolError::internal(e.to_string()))?;
    // Plugins' environment and headers may hold keys: their names are shown, never their values.
    for p in settings.pointer_mut("/plugins/mcp").and_then(Value::as_array_mut).into_iter().flatten() {
        for field in ["env", "headers"] {
            for v in p.get_mut(field).and_then(Value::as_object_mut).into_iter().flat_map(|m| m.values_mut()) {
                *v = json!("(hidden)");
            }
        }
    }
    Ok(ToolOutput::Value(json!({"path": ctx.session.config_dir().join("config.toml").display().to_string(), "settings": settings})))
}

/// `settings` with `key` (dotted) set to `value`, checked by reading the result back as
/// settings. Only keys that exist can be set; `version` belongs to the file format.
pub fn with_setting(settings: &Settings, key: &str, value: Value) -> Result<Settings, ToolError> {
    let parts: Vec<&str> = key.split('.').map(str::trim).collect();
    if parts.iter().any(|p| p.is_empty()) || parts.first() == Some(&"version") {
        return Err(ToolError::invalid(format!("{key:?} isn't a setting you can change.")).with_remediation("Use a dotted key from settings_show."));
    }
    let mut doc = serde_json::to_value(settings).map_err(|e| ToolError::internal(e.to_string()))?;
    let mut pointer = String::new();
    for (i, part) in parts.iter().enumerate() {
        let Some(obj) = doc.pointer(&pointer).and_then(Value::as_object) else {
            return Err(ToolError::invalid(format!("{} has no settings inside it.", parts.get(..i).unwrap_or_default().join("."))));
        };
        if !obj.contains_key(*part) {
            let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
            keys.sort_unstable();
            return Err(ToolError::invalid(format!("There's no setting {key:?}.")).with_remediation(format!("Keys here: {}.", keys.join(", "))));
        }
        pointer.push('/');
        pointer.push_str(&part.replace('~', "~0").replace('/', "~1"));
    }
    if let Some(slot) = doc.pointer_mut(&pointer) {
        *slot = value;
    }
    let mut next: Settings = serde_json::from_value(doc)
        .map_err(|e| ToolError::invalid(format!("That value doesn't fit {key}: {e}")).with_remediation("Check the type in settings_show."))?;
    // Not part of the saved settings, so the round trip above drops them: keep this session's.
    next.engines.only_configured = settings.engines.only_configured;
    next.not_loaded.clone_from(&settings.not_loaded);
    Ok(next)
}

fn settings_set(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SetParams = parse_params(params)?;
    let next = with_setting(&ctx.session.settings, &p.key, p.value)?;
    let path = ctx.session.config_dir().join("config.toml");
    next.save_to(&path)?;
    ctx.session.settings = next;
    Ok(ToolOutput::Value(json!({"set": p.key, "path": path.display().to_string()})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CallOptions, Caller, Engine};

    #[test]
    fn a_setting_is_changed_by_its_dotted_key_and_checked() {
        let s = Settings::default();
        let on = with_setting(&s, "deep_mode", json!(true)).unwrap();
        assert!(on.deep_mode);
        assert!(!with_setting(&s, "auto_mode", json!(false)).unwrap().auto_mode);
        assert!(with_setting(&s, "auto_mode", json!("yes")).is_err(), "wrong type");
        let e = with_setting(&s, "engines.ghidra.memry_gb", json!(8)).unwrap_err();
        assert!(e.remediation.unwrap_or_default().contains("memory_gb"), "unknown keys list what's there");
        assert!(with_setting(&s, "version", json!(9)).is_err());
        assert!(with_setting(&s, "auto_mode.inner", json!(1)).is_err());
        assert!(with_setting(&s, "", json!(1)).is_err());
    }

    /// Changing a setting rebuilds the settings from their saved form, which has no room for why
    /// config.toml wasn't loaded; dropping that would let defaults be saved over the unread file.
    #[test]
    fn a_setting_changed_on_settings_that_werent_loaded_is_not_saved_over_the_file() {
        let mut s = crate::testing::session();
        let config = s.config_dir().join("config.toml");
        std::fs::create_dir(&config).unwrap(); // Something in config.toml's place that can't be read.
        let test_session = s.settings.clone();
        s.settings = Settings::load_from(&config);
        assert!(s.settings.not_loaded.is_some());
        (s.settings.deep_mode, s.settings.engines.only_configured) = (test_session.deep_mode, test_session.engines.only_configured);
        assert_eq!(with_setting(&s.settings, "auto_mode", json!(false)).unwrap().not_loaded, s.settings.not_loaded);
        let e = Engine::new(s);
        let call = |id: &str, p: Value| e.call(id, p, CallOptions::new(Caller::Cli)).map(|o| o.to_json()["result"].clone());
        for (tool, params) in
            [("settings_set", json!({"key": "auto_mode", "value": false})), ("plugins_add", json!({"id": "docs", "url": "https://mcp.example.com/mcp"}))]
        {
            let err = call(tool, params).unwrap_err();
            assert_eq!(err.code, craft_anything_evidence::ErrorCode::BadSettings, "{tool}: {err:?}");
        }
        assert!(config.is_dir(), "what was in config.toml's place is still there");
        let session = e.session();
        assert!(session.settings.auto_mode && session.settings.plugins == test_session.plugins, "a save that fails changes nothing in memory");
    }

    #[test]
    fn plugins_are_added_and_removed_through_tools() {
        let s = crate::testing::session();
        let config = s.config_dir().join("config.toml");
        let e = Engine::new(s);
        let call = |id: &str, p: Value| e.call(id, p, CallOptions::new(Caller::Cli)).map(|o| o.to_json()["result"].clone());
        let r = call("plugins_add", json!({"id": "docs", "url": "https://mcp.example.com/mcp", "headers": {"Authorization": "Bearer sk-9"}})).unwrap();
        assert_eq!(r["asks_before_each_call"], true);
        let saved = std::fs::read_to_string(&config).unwrap();
        assert!(saved.contains("docs") && saved.contains("https://mcp.example.com/mcp"), "{saved}");
        let list = call("plugins_list", json!({})).unwrap();
        assert_eq!(list["plugins"][0]["id"], "docs");
        assert!(!list.to_string().contains("sk-9"), "keys are never shown");

        // Same id again needs replace; bad shapes are refused before anything is written.
        let program = std::env::current_exe().unwrap().display().to_string();
        assert!(call("plugins_add", json!({"id": "docs", "command": program})).unwrap_err().message.contains("already"));
        // #2153: a program that isn't on this computer is refused, and nothing is saved.
        let missing = call("plugins_add", json!({"id": "docs", "command": "craft-anything-no-such-plugin-server", "replace": true})).unwrap_err();
        assert!(missing.message.contains("isn't on this computer"), "{missing:?}");
        assert!(!std::fs::read_to_string(&config).unwrap().contains("craft-anything-no-such-plugin-server"));
        assert!(call("plugins_add", json!({"id": "docs", "command": program, "replace": true})).is_ok());
        assert!(call("plugins_add", json!({"id": "Bad-Id", "command": "x"})).is_err());
        assert!(call("plugins_add", json!({"id": "both", "command": "x", "url": "https://a.example.com"})).is_err());
        assert!(call("plugins_add", json!({"id": "plain", "url": "http://example.com/mcp"})).is_err(), "remote needs https");
        assert!(call("plugins_add", json!({"id": "x", "command": "y", "consent": false})).is_err(), "no way to turn asking off here");

        call("plugins_remove", json!({"id": "docs"})).unwrap();
        assert_eq!(call("plugins_list", json!({})).unwrap()["plugins"], json!([]));
        assert!(call("plugins_remove", json!({"id": "docs"})).is_err());
    }

    /// plugins_test answers for a server it was given, never for a saved one, and saves nothing.
    #[test]
    fn a_plugin_is_tested_through_its_tool_without_being_added() {
        let s = crate::testing::session();
        let config = s.config_dir().join("config.toml");
        let e = Engine::new(s);
        let call =
            |p: Value| e.call("plugins_test", p, CallOptions::new(Caller::Cli).with_consent(crate::Consent::Granted)).map(|o| o.to_json()["result"].clone());
        let missing = call(json!({"id": "docs", "command": "craft-anything-no-such-plugin-server"})).unwrap_err();
        assert_eq!(missing.code, ErrorCode::NotFound, "{missing:?}");
        assert!(call(json!({"id": "words", "wasm": "/plugins/words.wasm"})).unwrap_err().message.contains("Only an MCP server"));
        #[cfg(unix)]
        {
            let answers = r#"while read -r line; do case "$line" in
                *'"initialize"'*) echo '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}';;
                *'"tools/list"'*) echo '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"search"},{"name":"read"}]}}';;
                esac; done"#;
            let r = call(json!({"id": "docs", "command": "sh", "args": ["-c", answers]})).unwrap();
            assert_eq!((r["answered"].clone(), r["tools"].clone(), r["saved"].clone()), (json!(true), json!(["search", "read"]), json!(false)), "{r}");
            assert!(r["program"].as_str().is_some_and(|p| p.ends_with("sh")), "{r}");
        }
        assert!(!config.exists(), "nothing is saved");
        assert!(e.session().settings.plugins.mcp.is_empty());
    }

    #[test]
    fn wasm_plugins_are_added_listed_and_removed_through_tools() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("words.wasm");
        std::fs::write(&file, b"\0asm").unwrap();
        let s = crate::testing::session();
        let config = s.config_dir().join("config.toml");
        let e = Engine::new(s);
        let call = |id: &str, p: Value| e.call(id, p, CallOptions::new(Caller::Cli)).map(|o| o.to_json()["result"].clone());
        let r = call("plugins_add", json!({"id": "words", "wasm": file})).unwrap();
        assert_eq!(r["kind"], "wasm");
        assert!(std::fs::read_to_string(&config).unwrap().contains("[[plugins.wasm]]"));
        let list = call("plugins_list", json!({})).unwrap();
        assert_eq!((&list["plugins"][0]["kind"], &list["plugins"][0]["problem"]), (&json!("wasm"), &Value::Null));

        // One id across both kinds; a .wasm is a file, not also a command; the file must be there.
        assert!(call("plugins_add", json!({"id": "words", "command": "x"})).unwrap_err().message.contains("already"));
        assert!(call("plugins_add", json!({"id": "other", "wasm": file, "command": "x"})).is_err());
        assert!(call("plugins_add", json!({"id": "gone", "wasm": dir.path().join("gone.wasm")})).unwrap_err().message.contains("isn't there"));
        assert!(call("plugins_add", json!({"id": "rel", "wasm": "words.wasm"})).unwrap_err().message.contains("full path"));

        call("plugins_remove", json!({"id": "words"})).unwrap();
        assert_eq!(call("plugins_list", json!({})).unwrap()["plugins"], json!([]));
    }

    #[test]
    fn plugin_keys_are_never_shown() {
        let mut s = crate::testing::session();
        let toml =
            "[[mcp]]\nid = \"docs\"\nurl = \"https://mcp.example.com/mcp\"\nheaders = { Authorization = \"Bearer sk-1\" }\nenv = { API_KEY = \"sk-2\" }\n";
        s.settings.plugins = toml::from_str(toml).unwrap();
        let e = Engine::new(s);
        for tool in ["settings_show", "plugins_list"] {
            let out = e.call(tool, json!({}), CallOptions::new(Caller::Cli)).unwrap().to_json().to_string();
            assert!(!out.contains("sk-1") && !out.contains("sk-2"), "{tool}: {out}");
            assert!(out.contains("Authorization") && out.contains("API_KEY"), "{tool} still names them");
        }
    }

    #[test]
    fn engines_are_listed_and_vendor_installs_get_their_page() {
        let e = Engine::new(crate::testing::session());
        let out = e.call("engines_list", json!({}), CallOptions::new(Caller::Cli)).unwrap().to_json();
        let ids: Vec<&str> = out["result"]["engines"].as_array().unwrap().iter().filter_map(|v| v["id"].as_str()).collect();
        assert!(ids.contains(&"adb") && ids.contains(&"ghidra"), "{ids:?}");
        assert_eq!(out["result"]["game_engines"].as_array().map(Vec::len), Some(4));
        // Never a real download in tests: an engine nobody knows is refused before any network use.
        // (Unity/Unreal would download and open the vendor's installer on Windows.)
        assert!(e.call("engines_install", json!({"engine": "no-such-engine"}), CallOptions::new(Caller::Cli)).is_err());
    }

    /// A Ghidra chosen through its own folder setting is what Deep mode runs, so the listing says
    /// it's there (it once said "not found" while `native_function_pseudocode` used it).
    #[test]
    fn a_ghidra_folder_setting_shows_in_engines_list() {
        let dir = tempfile::tempdir().unwrap();
        let exe = if cfg!(windows) { "analyzeHeadless.bat" } else { "analyzeHeadless" };
        let launcher = dir.path().join("support").join(exe);
        std::fs::create_dir_all(launcher.parent().unwrap()).unwrap();
        std::fs::write(&launcher, b"x").unwrap();
        let mut s = crate::testing::session();
        s.settings.engines.ghidra.install_dir = Some(dir.path().to_path_buf());
        assert_eq!(s.settings.engine_path("ghidra"), Some(launcher.clone()));
        let e = Engine::new(s);
        let out = e.call("engines_list", json!({}), CallOptions::new(Caller::Cli)).unwrap().to_json();
        let ghidra = out["result"]["engines"].as_array().unwrap().iter().find(|v| v["id"] == "ghidra").unwrap();
        assert_eq!(ghidra["found"].as_str(), Some(launcher.display().to_string().as_str()));
        assert_eq!(out["result"]["deep_mode"]["ghidra"], ghidra["found"]);
    }

    /// `engines_install` keeps a Ghidra folder set in Settings that already holds this release:
    /// nothing is downloaded and the folder stays selected, instead of the same release landing in
    /// the store and the setting being cleared (#2524).
    #[test]
    fn engines_install_keeps_a_settings_folder_that_already_holds_ghidra() {
        let dir = tempfile::tempdir().unwrap();
        let exe = if cfg!(windows) { "analyzeHeadless.bat" } else { "analyzeHeadless" };
        let launcher = dir.path().join("ghidra_12.2_PUBLIC").join("support").join(exe);
        std::fs::create_dir_all(launcher.parent().unwrap()).unwrap();
        std::fs::write(&launcher, b"x").unwrap();
        let java = dir.path().join("jdk-25");
        std::fs::create_dir_all(java.join("bin")).unwrap();
        std::fs::write(java.join("bin").join(if cfg!(windows) { "java.exe" } else { "java" }), b"x").unwrap();
        std::fs::write(java.join("release"), "JAVA_VERSION=\"25.0\"\n").unwrap();
        let mut s = crate::testing::session();
        s.settings.engines.ghidra.install_dir = Some(dir.path().to_path_buf());
        s.settings.engines.ghidra.java_home = Some(java);
        let store = s.settings.engine_store_dir();
        let e = Engine::new(s);
        let out = e.call("engines_install", json!({"engine": "ghidra"}), CallOptions::new(Caller::Cli)).unwrap().to_json();
        assert_eq!(out["result"]["path"].as_str(), Some(launcher.display().to_string().as_str()));
        assert_eq!(e.session().settings.engines.ghidra.install_dir.as_deref(), Some(dir.path()), "the folder stays selected");
        assert!(!store.join("ghidra").exists(), "nothing was downloaded into the store");
    }

    #[test]
    fn an_isolated_session_keeps_settings_in_its_own_folder() {
        let s = crate::testing::session();
        let dir = s.config_dir();
        let e = Engine::new(s);
        let out = e.call("settings_set", json!({"key": "auto_mode", "value": false}), CallOptions::new(Caller::Cli)).unwrap().to_json();
        let path = std::path::PathBuf::from(out["result"]["path"].as_str().unwrap());
        assert!(path.starts_with(&dir), "{} is under {}", path.display(), dir.display());
        assert!(std::fs::read_to_string(&path).unwrap().contains("auto_mode = false"));
        assert_ne!(dir, crate::settings::config_dir(), "never the computer's own folder");
        assert!(e.session().settings.engines.only_configured, "changing a setting keeps the test session from finding this computer's engines");
        assert_eq!(e.session().settings.ghidra_launcher(), None);
    }

    #[test]
    fn setup_capabilities_show_is_strictly_read_only_and_reports_platform_limits() {
        let s = crate::testing::session();
        let store = s.settings.engine_store_dir();
        let env_file = s.config_dir().join(".env");
        let e = Engine::new(s);

        let out = e.call("setup_capabilities_show", json!({}), CallOptions::new(Caller::Cli)).unwrap().to_json();
        let res = &out["result"];
        assert_eq!(res["read_only"], true);
        assert!(!env_file.exists(), "read-only capability probe must not create .env");
        assert!(!store.exists() || std::fs::read_dir(&store).unwrap().count() == 0, "read-only probe must not download into engine store");

        let caps = res["capabilities"].as_array().unwrap();
        assert!(caps.len() >= 10, "expected >= 10 capability scenarios, got {}", caps.len());

        // On macOS / Linux, Windows-only vmpdump must honestly report platform_unsupported.
        if cfg!(not(all(target_os = "windows", target_arch = "x86_64"))) {
            let tools = res["tools"].as_array().unwrap();
            let vmpdump = tools.iter().find(|t| t["id"] == "vmpdump").unwrap();
            assert_eq!(vmpdump["availability"], "platform_unsupported");
            assert_eq!(vmpdump["platform_supported"], false);
            assert_eq!(vmpdump["installable_here"], false);
        }
    }

    #[test]
    fn setup_install_plan_and_run_enforce_approval_persist_isolated_env_and_refresh_status() {
        let dir = tempfile::tempdir().unwrap();
        let jdk8 = dir.path().join("jdk8");
        std::fs::create_dir_all(jdk8.join("bin")).unwrap();
        let java_exe = if cfg!(windows) { "java.exe" } else { "java" };
        let javac_exe = if cfg!(windows) { "javac.exe" } else { "javac" };
        std::fs::write(jdk8.join("bin").join(java_exe), b"stub").unwrap();
        std::fs::write(jdk8.join("bin").join(javac_exe), b"stub").unwrap();
        std::fs::write(jdk8.join("release"), "JAVA_VERSION=\"1.8.0_422\"\n").unwrap();

        let unidbg_dir = dir.path().join("unidbg-repo");
        std::fs::create_dir_all(unidbg_dir.join("unidbg-api")).unwrap();
        std::fs::create_dir_all(unidbg_dir.join("unidbg-android")).unwrap();

        let s = crate::testing::session();
        let env_file = s.config_dir().join(".env");
        let e = Engine::new(s);

        // 1. Read-only plan surfaces prerequisites and produces a deterministic digest.
        let plan_out = e
            .call(
                "setup_install_plan",
                json!({
                    "capabilities": ["android_native_emulation"],
                    "include_env_persist": true
                }),
                CallOptions::new(Caller::Cli),
            )
            .unwrap()
            .to_json();
        let digest = plan_out["result"]["plan"]["plan_digest"].as_str().unwrap().to_string();
        assert_eq!(digest.len(), 64);
        assert!(!env_file.exists(), "planning must not write .env");

        // 2. Unapproved setup_install_run is refused even with Consent::Granted.
        let unapproved = e
            .call(
                "setup_install_run",
                json!({
                    "capabilities": ["android_native_emulation"],
                    "include_env_persist": true,
                    "approved": false
                }),
                CallOptions::new(Caller::Cli).with_consent(crate::Consent::Granted),
            )
            .unwrap_err();
        assert_eq!(unapproved.code, ErrorCode::ConsentRequired);
        assert!(!env_file.exists(), "refused run must not write .env");

        // 3. Stale plan digest is refused.
        let stale = e
            .call(
                "setup_install_run",
                json!({
                    "capabilities": ["android_native_emulation"],
                    "include_env_persist": true,
                    "approved": true,
                    "expected_plan_digest": "0000000000000000000000000000000000000000000000000000000000000000"
                }),
                CallOptions::new(Caller::Cli).with_consent(crate::Consent::Granted),
            )
            .unwrap_err();
        assert_eq!(stale.code, ErrorCode::StaleRevision);

        // 4. Approved run persists isolated .env and refreshes android_native_emulation to Configured/Ready.
        let run_out = e
            .call(
                "setup_install_run",
                json!({
                    "capabilities": ["android_native_emulation"],
                    "include_env_persist": true,
                    "approved": true,
                    "expected_plan_digest": digest,
                    "unidbg_java_home": jdk8.display().to_string(),
                    "unidbg_home": unidbg_dir.display().to_string()
                }),
                CallOptions::new(Caller::Cli).with_consent(crate::Consent::Granted),
            )
            .unwrap()
            .to_json();
        assert!(env_file.is_file(), "approved run persisted isolated .env");
        let raw_env = std::fs::read_to_string(&env_file).unwrap();
        assert!(raw_env.contains("UNIDBG_JAVA_HOME="));
        assert!(!raw_env.contains("PATH="), "never mutates global PATH");
        let cap = &run_out["result"]["capabilities"][0];
        assert_eq!(cap["id"], "android_native_emulation");
        assert_eq!(cap["stage"], "configured");
        assert_eq!(cap["availability"], "ready");
    }

    #[test]
    fn setup_capabilities_show_reflects_live_runtime_session_five_layer_status() {
        let dir = tempfile::tempdir().unwrap();
        let jdk8 = dir.path().join("jdk8");
        std::fs::create_dir_all(jdk8.join("bin")).unwrap();
        std::fs::write(jdk8.join("bin").join(if cfg!(windows) { "java.exe" } else { "java" }), b"stub").unwrap();
        std::fs::write(jdk8.join("bin").join(if cfg!(windows) { "javac.exe" } else { "javac" }), b"stub").unwrap();
        std::fs::write(jdk8.join("release"), "JAVA_VERSION=\"1.8.0_422\"\n").unwrap();

        let unidbg_dir = dir.path().join("unidbg");
        std::fs::create_dir_all(unidbg_dir.join("unidbg-api")).unwrap();
        std::fs::create_dir_all(unidbg_dir.join("unidbg-android")).unwrap();

        let mut s = crate::testing::session();
        let env_file = s.config_dir().join(".env");
        persist_managed_env(
            &env_file,
            &ManagedEnvUpdate {
                unidbg_java_home: Some(Some(jdk8.display().to_string())),
                unidbg_home: Some(Some(unidbg_dir.display().to_string())),
                ..Default::default()
            },
        )
        .unwrap();

        // Register a live Unidbg runtime session and append one verified dynamic event.
        let rec = RuntimeSessionRegistry::register(
            &mut s,
            crate::runtime_sessions::RegisterRuntimeSessionInput {
                id: Some("unidbg_live_1".to_string()),
                name: Some("libnative".to_string()),
                kind: RuntimeSessionKind::Unidbg,
                target_summary: "libnative.so!sign".to_string(),
                target_details: json!({"arch": "arm64"}),
                connection: json!({"transport": "jni"}),
                recovery_hints: None,
                stale_timeout_sec: Some(300),
                workflow_id: None,
                step_id: None,
                metadata: None,
                max_event_capacity: None,
            },
            None,
        )
        .unwrap();
        RuntimeSessionRegistry::push_events(
            &mut s,
            &rec.id,
            vec![crate::runtime_sessions::DynamicEventInput {
                source: crate::runtime_sessions::DynamicEventSource::Unidbg,
                kind: crate::runtime_sessions::DynamicEventKind::Trace,
                channel: Some("jni".to_string()),
                target: Some("sign".to_string()),
                payload: Some(json!({"ok": true})),
                raw: Some("JNI sign() returned deterministic token".to_string()),
                metadata: None,
            }],
            None,
        )
        .unwrap();

        let e = Engine::new(s);
        let out = e
            .call("setup_capabilities_show", json!({"capability": "android_native_emulation", "include_tools": false}), CallOptions::new(Caller::Cli))
            .unwrap()
            .to_json();
        let cap = &out["result"]["capabilities"][0];
        assert_eq!(cap["stage"], "executed_verified");
        assert_eq!(cap["layers"]["installed"], true);
        assert_eq!(cap["layers"]["configured"], true);
        assert_eq!(cap["layers"]["transport_connected"], "verified");
        assert_eq!(cap["layers"]["target_matched"], "verified");
        assert_eq!(cap["layers"]["executed_verified"], "verified");
        assert_eq!(cap["runtime_session_id"], "unidbg_live_1");
    }
}
