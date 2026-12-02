//! Visual Reverse-Engineering Toolbox panel (`RailKind::Toolbox`) and its schema-driven tool form modal.
//!
//! Organizes the 40 specialized Goal 5–10 reverse-engineering tools into four domain groups with
//! keyword search, Clean Room / Deep Mode indicators, and one-click schema form launch that routes
//! execution directly into the center `Result` tab.

use crate::i18n::{tr, trf};
use crate::state::CenterTab;
use crate::theme::{self, Tokens};
use crate::{CraftApp, Route, icons, schema_form, widgets};
use craft_anything_engine::Consent;
use egui::{RichText, Ui};
use serde_json::json;
use std::collections::BTreeMap;

/// One curated reverse-engineering tool entry in the visual Toolbox.
#[derive(Debug, Clone, Copy)]
pub struct ToolboxEntry {
    pub id: &'static str,
    pub label: &'static str,
    pub icon: &'static str,
}

/// One scenario group displayed in the visual Toolbox.
#[derive(Debug, Clone, Copy)]
pub struct ToolboxGroup {
    pub id: &'static str,
    pub title: &'static str,
    pub icon: &'static str,
    pub tools: &'static [ToolboxEntry],
}

/// All 40 specialized Goal 5–10 reverse-engineering tools grouped by investigation domain.
pub const TOOLBOX_GROUPS: &[ToolboxGroup] = &[
    ToolboxGroup {
        id: "triage",
        title: "Triage & security",
        icon: "shield-check",
        tools: &[
            ToolboxEntry { id: "triage", label: "Target triage", icon: "scan-search" },
            ToolboxEntry { id: "security_scan", label: "Security & secret scan", icon: "shield" },
            ToolboxEntry { id: "droidasc", label: "Android packer & protection scan", icon: "smartphone" },
            ToolboxEntry { id: "crashdump_inspect", label: "Crashdump / minidump inspect", icon: "triangle-alert" },
            ToolboxEntry { id: "capability_capa_inspect", label: "Behavior capabilities (capa)", icon: "radar" },
        ],
    },
    ToolboxGroup {
        id: "android",
        title: "Android / DEX / Frida / Unidbg",
        icon: "smartphone",
        tools: &[
            ToolboxEntry { id: "android_package_inspect", label: "Android package & manifest", icon: "package" },
            ToolboxEntry { id: "apk_artifact", label: "APK repackage & artifact", icon: "layers" },
            ToolboxEntry { id: "dex_unpack", label: "DEX runtime unpack", icon: "download" },
            ToolboxEntry { id: "dex_search", label: "DEX class & call search", icon: "search" },
            ToolboxEntry { id: "dex_repair", label: "DEX CodeItem repair", icon: "wrench" },
            ToolboxEntry { id: "dex_patch", label: "DEX bytecode patch", icon: "binary" },
            ToolboxEntry { id: "frida_jni_register", label: "Frida JNI RegisterNatives", icon: "activity" },
            ToolboxEntry { id: "frida_jni_trace", label: "Frida JNI API trace", icon: "activity" },
            ToolboxEntry { id: "frida_native_functions", label: "Frida native functions", icon: "cpu" },
            ToolboxEntry { id: "jni_enrich", label: "JNI cross-reference enrich", icon: "sparkles" },
            ToolboxEntry { id: "unidbg_emulate", label: "Unidbg native emulation", icon: "cpu" },
            ToolboxEntry { id: "android_native_workflow", label: "Android native workflow plan", icon: "workflow" },
            ToolboxEntry { id: "reverse_dynamic_evidence", label: "Record dynamic evidence", icon: "shield-check" },
        ],
    },
    ToolboxGroup {
        id: "native",
        title: "Native / IDA / VMP / Symbolic",
        icon: "cpu",
        tools: &[
            ToolboxEntry { id: "elf_lief_inspect", label: "ELF / LIEF inspect", icon: "binary" },
            ToolboxEntry { id: "so_dump_repair", label: "SO memory dump & repair", icon: "wrench" },
            ToolboxEntry { id: "ida_inspect", label: "IDA Pro inspect", icon: "code" },
            ToolboxEntry { id: "native_mcp_session", label: "Native debugger / MCP session", icon: "terminal" },
            ToolboxEntry { id: "r2_inspect", label: "Radare2 / Rizin inspect", icon: "code" },
            ToolboxEntry { id: "vmp_dump", label: "VMProtect dump & IAT repair", icon: "shield" },
            ToolboxEntry { id: "native_devirtualize", label: "Native devirtualize (Mergen/NoVmp)", icon: "cpu" },
            ToolboxEntry { id: "triton_analyze", label: "Triton symbolic replay", icon: "sparkles" },
            ToolboxEntry { id: "instruction_trace", label: "Instruction trace capture", icon: "activity" },
            ToolboxEntry { id: "native_recover", label: "Native algorithm recovery", icon: "wand-sparkles" },
            ToolboxEntry { id: "deobfuscate_run", label: "Binary & script deobfuscate", icon: "wand-sparkles" },
            ToolboxEntry { id: "windows_observe", label: "Windows live observation", icon: "radar" },
        ],
    },
    ToolboxGroup {
        id: "web",
        title: "Web / Protocol / Format / Sandbox",
        icon: "globe",
        tools: &[
            ToolboxEntry { id: "js_hook_preset", label: "JavaScript hook presets", icon: "code" },
            ToolboxEntry { id: "browser_reverse_session", label: "Browser reverse session", icon: "globe" },
            ToolboxEntry { id: "websocket_observe", label: "WebSocket traffic observe", icon: "activity" },
            ToolboxEntry { id: "format_kaitai_inspect", label: "Kaitai binary format inspect", icon: "file-code" },
            ToolboxEntry { id: "app_experiment", label: "App traffic experiment", icon: "flask-conical" },
            ToolboxEntry { id: "network_replay", label: "HTTP network replay", icon: "refresh-cw" },
            ToolboxEntry { id: "protocol_sequence", label: "Multi-step protocol sequence", icon: "workflow" },
            ToolboxEntry { id: "algorithm_verify", label: "Algorithm differential verify", icon: "shield-check" },
            ToolboxEntry { id: "runtime_analyze", label: "Hermes / IL2CPP / Dart analyze", icon: "cpu" },
            ToolboxEntry { id: "reverse_python", label: "Python analysis sandbox", icon: "terminal" },
        ],
    },
];

/// State owned by `CraftApp` for the Workbench Toolbox rail and its parameter form modal.
#[derive(Debug, Clone, Default)]
pub struct ToolboxPanelState {
    pub query: String,
    pub selected_group: Option<String>,
    pub form_values: BTreeMap<String, String>,
    pub form_error: Option<String>,
}

/// Filter `TOOLBOX_GROUPS` by optional group id and case-insensitive keyword query (matching tool id,
/// English/localized label, engine title, or group title).
pub fn filter_toolbox_groups<'a>(
    query: &str,
    selected_group: Option<&str>,
    registry: &craft_anything_engine::Registry,
) -> Vec<(&'a ToolboxGroup, Vec<&'a ToolboxEntry>)> {
    let q = query.trim().to_ascii_lowercase();
    let mut out = Vec::new();
    for group in TOOLBOX_GROUPS {
        if let Some(sel) = selected_group
            && group.id != sel
        {
            continue;
        }
        let group_title_low = group.title.to_ascii_lowercase();
        let group_tr_low = tr(group.title).to_ascii_lowercase();
        let mut matched = Vec::new();
        for entry in group.tools {
            if q.is_empty() {
                matched.push(entry);
                continue;
            }
            let engine_title = registry.get(entry.id).map(|s| s.title.to_ascii_lowercase()).unwrap_or_default();
            let entry_tr = tr(entry.label).to_ascii_lowercase();
            if entry.id.to_ascii_lowercase().contains(&q)
                || entry.label.to_ascii_lowercase().contains(&q)
                || entry_tr.contains(&q)
                || engine_title.contains(&q)
                || group_title_low.contains(&q)
                || group_tr_low.contains(&q)
            {
                matched.push(entry);
            }
        }
        if !matched.is_empty() {
            out.push((group, matched));
        }
    }
    out
}

/// Total number of curated reverse-engineering tools exposed in [`TOOLBOX_GROUPS`].
pub fn total_toolbox_tools() -> usize {
    TOOLBOX_GROUPS.iter().map(|g| g.tools.len()).sum()
}

/// Render the Toolbox inside the Workbench left rail.
pub fn show(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    ui.horizontal(|ui| {
        icons::show(ui, "wrench", theme::icon::SM, t.accent_ink);
        ui.label(theme::label_text(&tr("Toolbox"), theme::LABEL).color(t.text));
        widgets::pill(ui, &total_toolbox_tools().to_string(), t.text_dim, t.raised);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let mode_lbl = if app.view.clean_room { "Clean room" } else { "Deep" };
            let mode_col = if app.view.clean_room { t.success } else { t.accent_ink };
            widgets::pill(ui, mode_lbl, mode_col, t.raised);
        });
    });
    ui.add_space(theme::space::XS);
    widgets::named(
        ui.add(
            egui::TextEdit::singleline(&mut app.toolbox.query)
                .desired_width(ui.available_width())
                .hint_text(tr("Search reverse tools..."))
                .frame(widgets::text_field_frame_compact(&t)),
        ),
        "Search reverse tools",
    );
    ui.add_space(theme::space::XS);

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = theme::space::XXS;
        if widgets::selectable_pill(ui, &tr("All"), app.toolbox.selected_group.is_none(), &t) {
            app.toolbox.selected_group = None;
        }
        for group in TOOLBOX_GROUPS {
            let active = app.toolbox.selected_group.as_deref() == Some(group.id);
            let short = match group.id {
                "triage" => "Triage",
                "android" => "Android",
                "native" => "Native",
                "web" => "Web",
                _ => group.title,
            };
            if widgets::selectable_pill(ui, &tr(short), active, &t) {
                app.toolbox.selected_group = if active { None } else { Some(group.id.to_string()) };
            }
        }
    });
    ui.add_space(theme::space::XS);

    let clean_room = app.view.clean_room;
    let filtered = filter_toolbox_groups(&app.toolbox.query, app.toolbox.selected_group.as_deref(), app.engine.registry());
    let mut launch_id: Option<&'static str> = None;

    egui::ScrollArea::vertical().id_salt("toolbox-scroll").auto_shrink([false; 2]).show(ui, |ui| {
        if filtered.is_empty() {
            widgets::empty_state(ui, "search", "No matching tools", "Try another keyword or clear the group filter.");
            return;
        }
        for (group, entries) in &filtered {
            let header = format!("{} ({})", tr(group.title), entries.len());
            egui::CollapsingHeader::new(RichText::new(header).font(theme::semibold(theme::CAPTION)).color(t.text))
                .id_salt(("toolbox-group", group.id))
                .default_open(true)
                .icon(widgets::disclosure_icon)
                .show(ui, |ui| {
                    for entry in entries {
                        let allowed_clean = craft_anything_engine::clean_room::allows(entry.id);
                        let desc = app.engine.registry().get(entry.id).map(|s| s.title).unwrap_or(entry.label);
                        egui::Frame::new()
                            .fill(t.card)
                            .stroke(egui::Stroke::new(1.0, t.card_border))
                            .corner_radius(t.r_sm())
                            .inner_margin(theme::pad::FIELD_COMPACT)
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal_wrapped(|ui| {
                                    icons::show(ui, entry.icon, theme::icon::SM, t.accent_ink);
                                    let btn = ui
                                        .add(egui::Button::new(RichText::new(tr(entry.label)).font(theme::medium(theme::SMALL)).color(t.text)).frame(false))
                                        .on_hover_text(format!("{} — {}", entry.id, tr(desc)));
                                    if btn.clicked() {
                                        launch_id = Some(entry.id);
                                    }
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        if allowed_clean {
                                            widgets::pill(ui, "Clean room", t.success, t.raised);
                                        } else {
                                            let badge_col = if clean_room { t.warning } else { t.accent_ink };
                                            widgets::pill(ui, "Deep", badge_col, t.accent_soft).on_hover_text(tr("Requires Deep mode to run."));
                                        }
                                    });
                                });
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(entry.id).font(theme::mono(theme::TINY)).color(t.text_faint));
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        if widgets::link(ui, "Configure").clicked() {
                                            launch_id = Some(entry.id);
                                        }
                                    });
                                });
                            });
                        ui.add_space(theme::space::XXS);
                    }
                });
            ui.add_space(theme::space::XS);
        }
    });

    if let Some(tool_id) = launch_id {
        app.open_toolbox_tool(tool_id);
    }
}

/// Modal: fill parameters generated from a tool's JSON schema and run it directly into `CenterTab::Result`.
pub fn tool_form_modal(app: &mut CraftApp, ui: &mut Ui, tool_id: &str, close: &mut bool) {
    let t = Tokens::get(ui.ctx());
    let Some(spec) = app.engine.registry().get(tool_id) else {
        ui.colored_label(t.danger, trf("Unknown tool: {id}", &[("id", tool_id)]));
        if widgets::secondary(ui, None, "Close").clicked() {
            *close = true;
        }
        return;
    };
    let title = spec.title;
    let schema = (spec.input_schema)();
    let allowed_clean = craft_anything_engine::clean_room::allows(tool_id);
    let needs_deep = app.view.clean_room && !allowed_clean;
    let fields = schema_form::fields(&schema);
    ui.horizontal_wrapped(|ui| {
        icons::show(ui, "wrench", theme::icon::MD, t.accent_ink);
        ui.label(theme::heading(tr(title), theme::SECTION));
        if allowed_clean {
            widgets::pill(ui, "Clean room", t.success, t.raised);
        } else {
            widgets::pill(ui, "Deep", if needs_deep { t.warning } else { t.accent_ink }, t.accent_soft);
        }
    });
    ui.label(RichText::new(tool_id).font(theme::mono(theme::TINY)).color(t.text_faint));

    if needs_deep {
        ui.add_space(theme::space::XS);
        egui::Frame::new().fill(t.raised).stroke(egui::Stroke::new(1.0, t.warning)).corner_radius(t.r_sm()).inner_margin(theme::pad::FIELD_COMPACT).show(
            ui,
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    icons::show(ui, "lock", theme::icon::SM, t.warning);
                    ui.label(
                        RichText::new(tr("This tool requires Deep mode. Switch to Deep mode in the title bar before running."))
                            .size(theme::CAPTION)
                            .color(t.warning),
                    );
                });
            },
        );
    }

    ui.add_space(theme::space::SM);
    egui::ScrollArea::vertical().id_salt(("toolbox-form", tool_id)).max_height(380.0).show(ui, |ui| {
        schema_form::show(ui, &fields, &mut app.toolbox.form_values);
    });

    if let Some(err) = &app.toolbox.form_error {
        ui.add_space(theme::space::XS);
        ui.colored_label(t.danger, err);
    }

    ui.add_space(theme::space::MD);
    ui.horizontal(|ui| {
        let can_run = !needs_deep;
        if widgets::primary_icon(ui, Some("play"), "Run tool", can_run).clicked() && can_run {
            let built = if fields.is_empty() { Ok(json!({})) } else { schema_form::build(&fields, &app.toolbox.form_values) };
            match built {
                Ok(params) => {
                    app.toolbox.form_error = None;
                    app.state.center = CenterTab::Result;
                    app.run_tool(tool_id, params, Route::Palette, Consent::NotAsked);
                    *close = true;
                }
                Err(msg) => {
                    app.toolbox.form_error = Some(msg);
                }
            }
        }
        if widgets::secondary(ui, None, "Cancel").clicked() {
            app.toolbox.form_error = None;
            *close = true;
        }
    });
}
