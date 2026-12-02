//! The conversation: turning agent events into chat items, and drawing them (Beginner Ask screen
//! and the Experienced agent console share the renderer).

use crate::i18n::{tr, trf};
use crate::state::{CenterTab, ChatItem, ConsentAnswer, RightTab, SubagentTrack};
use crate::theme::{self, Tokens};
use crate::{CraftApp, evidence_ui, glossary, icons, widgets};
use craft_anything_ai::raw::RawKind;
use craft_anything_ai::receipt::{AcceptanceAuditStatus, DeliveryReceipt};
use craft_anything_ai::{AgentEvent, PromptKind, PromptResponse};
use craft_anything_engine::TargetKind;
use egui::{Margin, RichText, Ui, Vec2};
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

/// Default number of lines fetched per page when previewing a spilled tool output artifact.
pub const ARTIFACT_PREVIEW_PAGE_LINES: usize = 200;
/// Maximum UTF-8 bytes loaded into a single artifact preview page to keep rendering responsive.
pub const ARTIFACT_PREVIEW_MAX_BYTES: usize = 24 * 1024;

/// One paginated slice read from a spilled tool output file on a background worker thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactPage {
    pub path: PathBuf,
    pub start_line: usize,
    pub end_line: usize,
    pub total_lines: usize,
    pub total_bytes: u64,
    pub has_more: bool,
    pub truncated_page: bool,
    pub content: String,
}

/// UI state for the paginated spilled-artifact preview modal.
#[derive(Debug, Clone, Default)]
pub struct ArtifactPreviewState {
    pub path: Option<PathBuf>,
    pub tool: String,
    pub start_line: usize,
    pub end_line: usize,
    pub total_lines: usize,
    pub total_bytes: u64,
    pub has_more: bool,
    pub truncated_page: bool,
    pub content: String,
    pub loading: bool,
    pub error: Option<String>,
}

/// Extract a spilled `artifact_path` from a `RawKind::ToolResult` JSON payload.
pub fn extract_artifact_path(raw_text: &str) -> Option<PathBuf> {
    let val: Value = serde_json::from_str(raw_text).ok()?;
    let path = val.get("artifact_path").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())?;
    Some(PathBuf::from(path))
}

/// Read one bounded page of lines from a spilled tool artifact on disk (run off the UI thread).
pub fn read_artifact_page(path: &Path, start_line: usize, limit_lines: usize) -> Result<ArtifactPage, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("Not a file: {}", path.display()));
    }
    let total_bytes = meta.len();
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let reader = BufReader::new(file);
    let start = start_line.max(1);
    let limit = limit_lines.clamp(1, 500);
    let mut total_lines = 0usize;
    let mut end_line = start.saturating_sub(1);
    let mut content = String::new();
    let mut truncated_page = false;
    let mut page_full = false;

    for line_res in reader.lines() {
        let line = line_res.map_err(|e| format!("{}: {e}", path.display()))?;
        total_lines = total_lines.saturating_add(1);
        if total_lines < start || page_full {
            continue;
        }
        if total_lines >= start.saturating_add(limit) {
            page_full = true;
            continue;
        }
        let extra = line.len().saturating_add(usize::from(!content.is_empty()));
        if !content.is_empty() && content.len().saturating_add(extra) > ARTIFACT_PREVIEW_MAX_BYTES {
            truncated_page = true;
            page_full = true;
            continue;
        }
        if !content.is_empty() {
            content.push('\n');
        }
        if line.len() > ARTIFACT_PREVIEW_MAX_BYTES {
            let mut cut = ARTIFACT_PREVIEW_MAX_BYTES.min(line.len());
            while cut > 0 && !line.is_char_boundary(cut) {
                cut -= 1;
            }
            content.push_str(&line[..cut]);
            truncated_page = true;
            page_full = true;
        } else {
            content.push_str(&line);
        }
        end_line = total_lines;
    }

    let has_more = end_line < total_lines;
    Ok(ArtifactPage { path: path.to_path_buf(), start_line: start, end_line, total_lines, total_bytes, has_more, truncated_page, content })
}
/// Fold one agent event into the conversation.
pub fn apply_event(chat: &mut Vec<ChatItem>, e: AgentEvent) {
    match e {
        AgentEvent::TextDelta { text } => {
            if let Some(ChatItem::Assistant { text: t, streaming: true, .. }) = chat.last_mut() {
                t.push_str(&text);
            } else {
                // Status lines from this turn are superseded once the answer starts.
                if matches!(chat.last(), Some(ChatItem::Status(_))) {
                    chat.pop();
                }
                chat.push(ChatItem::Assistant { text, backend: None, streaming: true });
            }
        }
        // For logs and the Raw tab; ToolResult envelopes also carry spilled `artifact_path` handles.
        AgentEvent::Raw { kind: RawKind::ToolResult, call_id: Some(cid), text } => {
            if let Some(path) = extract_artifact_path(&text)
                && let Some(ChatItem::Tool { artifact_path, .. }) =
                    chat.iter_mut().rev().find(|i| matches!(i, ChatItem::Tool { call_id, .. } if *call_id == cid))
            {
                *artifact_path = Some(path);
            }
        }
        AgentEvent::Output { .. } | AgentEvent::Raw { .. } => {}
        AgentEvent::Status { text } => {
            if let Some(ChatItem::Status(s)) = chat.last_mut() {
                *s = text;
            } else {
                chat.push(ChatItem::Status(text));
            }
        }
        AgentEvent::ToolStarted { call_id, tool, .. } => {
            end_streaming(chat);
            chat.push(ChatItem::Tool { call_id, tool, ok: None, summary: String::new(), evidence_id: None, evidence: None, artifact_path: None });
        }
        AgentEvent::ToolFinished { call_id, tool, ok, summary, evidence_id } => {
            let found = chat.iter_mut().rev().find_map(|i| match i {
                ChatItem::Tool { call_id: c, ok: o, summary: s, evidence_id: e, .. } if *c == call_id => Some((o, s, e)),
                _ => None,
            });
            match found {
                Some((o, s, e)) => {
                    *o = Some(ok);
                    *s = summary;
                    *e = evidence_id;
                }
                None => chat.push(ChatItem::Tool { call_id, tool, ok: Some(ok), summary, evidence_id, evidence: None, artifact_path: None }),
            }
        }
        AgentEvent::ConsentNeeded { call_id, tool, title, explanation, subagent_id } => {
            end_streaming(chat);
            chat.push(ChatItem::Consent { call_id, tool, title, explanation, answer: None, subagent_id });
        }
        AgentEvent::InteractivePrompt { request_id, kind, title, message, options, default_option, subagent_id } => {
            end_streaming(chat);
            chat.push(ChatItem::Prompt { request_id, kind, title, message, options, default_option, subagent_id, response: None });
        }
        AgentEvent::DeliveryReceipt { receipt } => {
            end_streaming(chat);
            chat.push(ChatItem::Receipt(Box::new(receipt)));
        }
        AgentEvent::SubagentStarted { id, name, skills, .. } => {
            let tag = if skills.is_empty() { String::new() } else { format!(" [{}]", skills.join(", ")) };
            chat.push(ChatItem::Status(format!("Subagent {name} ({id}) started{tag}")));
        }
        AgentEvent::SubagentProgress { name, status, .. } => {
            let line = format!("Subagent {name}: {status}");
            if let Some(ChatItem::Status(s)) = chat.last_mut() {
                *s = line;
            } else {
                chat.push(ChatItem::Status(line));
            }
        }
        AgentEvent::SubagentFinished { id, name, ok, summary, .. } => {
            let state = if ok { "finished" } else { "stopped" };
            chat.push(ChatItem::Status(format!("Subagent {name} ({id}) {state}: {summary}")));
        }
        AgentEvent::TurnDone { backend, .. } => {
            if matches!(chat.last(), Some(ChatItem::Status(_))) {
                chat.pop();
            }
            for item in chat.iter_mut().rev() {
                if let ChatItem::Assistant { streaming, backend: b, .. } = item {
                    *streaming = false;
                    if b.is_none() {
                        *b = Some(backend.clone());
                    }
                    break;
                }
                if matches!(item, ChatItem::User(_)) {
                    break;
                }
            }
        }
        AgentEvent::Error { message, remediation, log } => {
            end_streaming(chat);
            if matches!(chat.last(), Some(ChatItem::Status(_))) {
                chat.pop();
            }
            chat.push(ChatItem::Error { message, remediation, log });
        }
    }
}

/// Update the live subagent progress list from an agent event.
pub fn apply_subagent_event(subagents: &mut Vec<SubagentTrack>, e: &AgentEvent) {
    const MAX_TOOL_HISTORY: usize = 64;
    match e {
        AgentEvent::SubagentStarted { id, name, task, skills } => {
            if let Some(existing) = subagents.iter_mut().find(|s| s.id == *id) {
                existing.name = name.clone();
                existing.task = task.clone();
                existing.skills = skills.clone();
                existing.status = "Running".into();
                existing.cancelling = false;
                existing.finished_ok = None;
            } else {
                subagents.push(SubagentTrack {
                    id: id.clone(),
                    name: name.clone(),
                    skills: skills.clone(),
                    task: task.clone(),
                    status: "Running".into(),
                    tool: None,
                    tool_history: Vec::new(),
                    cancelling: false,
                    finished_ok: None,
                    summary: None,
                    evidence_ids: Vec::new(),
                    expanded: false,
                });
            }
        }
        AgentEvent::SubagentProgress { id, name, status, tool } => {
            let entry = match tool {
                Some(t) if !status.is_empty() => format!("{t} — {status}"),
                Some(t) => t.clone(),
                None => status.clone(),
            };
            if let Some(existing) = subagents.iter_mut().find(|s| s.id == *id) {
                existing.status = status.clone();
                existing.tool = tool.clone();
                if !entry.is_empty() && existing.tool_history.last().map(String::as_str) != Some(entry.as_str()) {
                    if existing.tool_history.len() >= MAX_TOOL_HISTORY {
                        existing.tool_history.remove(0);
                    }
                    existing.tool_history.push(entry);
                }
            } else {
                subagents.push(SubagentTrack {
                    id: id.clone(),
                    name: name.clone(),
                    skills: Vec::new(),
                    task: String::new(),
                    status: status.clone(),
                    tool: tool.clone(),
                    tool_history: if entry.is_empty() { Vec::new() } else { vec![entry] },
                    cancelling: false,
                    finished_ok: None,
                    summary: None,
                    evidence_ids: Vec::new(),
                    expanded: false,
                });
            }
        }
        AgentEvent::SubagentFinished { id, name, ok, summary, evidence_ids, .. } => {
            if let Some(existing) = subagents.iter_mut().find(|s| s.id == *id) {
                existing.status = if *ok { "Completed".into() } else { "Stopped".into() };
                existing.cancelling = false;
                existing.finished_ok = Some(*ok);
                existing.summary = Some(summary.clone());
                existing.evidence_ids = evidence_ids.clone();
            } else {
                subagents.push(SubagentTrack {
                    id: id.clone(),
                    name: name.clone(),
                    skills: Vec::new(),
                    task: String::new(),
                    status: if *ok { "Completed".into() } else { "Stopped".into() },
                    tool: None,
                    tool_history: Vec::new(),
                    cancelling: false,
                    finished_ok: Some(*ok),
                    summary: Some(summary.clone()),
                    evidence_ids: evidence_ids.clone(),
                    expanded: false,
                });
            }
        }
        _ => {}
    }
}

fn end_streaming(chat: &mut [ChatItem]) {
    if let Some(ChatItem::Assistant { streaming, .. }) = chat.last_mut() {
        *streaming = false;
    }
}

/// Plain-words rendering of a non-evidence tool result (status values).
pub fn describe_value(v: &Value) -> String {
    match v {
        Value::Object(m) => m
            .iter()
            .take(24)
            .map(|(k, v)| {
                let val = match v {
                    Value::String(s) => s.clone(),
                    Value::Null => "none".into(),
                    Value::Array(a) => crate::i18n::trf("{n} item(s)", &[("n", &a.len().to_string())]),
                    Value::Object(_) => "…".into(),
                    other => other.to_string(),
                };
                format!("- **{}**: {}", k.replace('_', " "), val)
            })
            .collect::<Vec<_>>()
            .join("\n"),
        other => other.to_string(),
    }
}

/// Questions to suggest for a kind of target.
pub fn suggestions(kind: Option<TargetKind>) -> Vec<&'static str> {
    use TargetKind::*;
    match kind {
        None => vec!["What can Craft Anything do?", "How do I open an app?", "Is it safe to look inside programs?"],
        Some(Elf | Pe | MachO | MachOFat | DosCom | RawBinary) => {
            vec!["What does this program do?", "What does it send over the internet?", "Is it safe to run?", "Which files does it read or write?"]
        }
        Some(Managed | Jar | JavaClass) => vec!["What does this program do?", "What are its main parts?", "Does it talk to the internet?"],
        Some(Sqlite) => vec!["What does this app store?", "What tables are in here?", "Is anything sensitive saved in plain text?"],
        Some(Apk | Dex) => vec!["What does this app do?", "What permissions does it ask for?", "Which servers does it talk to?", "Does it track me?"],
        Some(Asar | Script) => vec!["How is this app built?", "Which websites does it load?", "How do the window and the page talk to each other?"],
        Some(Wasm) => vec!["What does this module do?", "What does it need from the page?"],
        Some(Directory) => vec!["What's in this folder?", "Which file is the main program?", "How is this app put together?"],
        Some(Zip) => vec!["What's inside this archive?", "Is anything in here a program?"],
        Some(NetworkCapture) => vec!["Which servers were contacted?", "What data was sent?"],
        Some(Plist) => vec!["What settings are in here?"],
        Some(Evm) => vec!["What does this contract do?", "Who can move funds?"],
        Some(Text) => vec!["What does this text say?", "What is this file for?"],
        Some(Unknown) => vec!["What kind of file is this?", "Is there any readable text inside?"],
    }
}

/// Beginner Ask screen: target card on the left, conversation in the centre.
pub fn ask_screen(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    let side_w = 300.0_f32.min(ui.available_width() * 0.3);
    // What's open sits on the right; the app's sidebar is on the left.
    egui::Panel::right("ask-side").exact_size(side_w).resizable(false).frame(egui::Frame::new().fill(t.canvas).inner_margin(theme::pad::ROOMY)).show(
        ui,
        |ui| {
            target_card(app, ui);
        },
    );
    egui::CentralPanel::default().frame(egui::Frame::new().fill(t.canvas).inner_margin(PANE_MARGIN)).show(ui, |ui| {
        conversation(app, ui, false);
    });
}

fn target_card(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    widgets::card(&t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        match app.view.active_target().cloned() {
            Some(target) => {
                ui.horizontal(|ui| {
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(48.0), egui::Sense::hover());
                    ui.painter().rect_filled(rect, t.radius, t.accent_soft);
                    icons::paint(ui, rect, crate::kind_icon(target.kind), theme::icon::XL, t.accent_ink);
                    ui.vertical(|ui| {
                        ui.add(egui::Label::new(theme::heading(&target.name, theme::CARD)).truncate());
                        ui.label(RichText::new(crate::human_bytes(target.bytes.len())).color(t.text_faint).size(theme::CAPTION));
                    });
                });
                ui.add_space(theme::space::MD);
                widgets::caption(ui, "What is it");
                ui.label(RichText::new(tr(target.kind.plain())).size(theme::BODY));
                ui.add_space(theme::space::MD);
                ui.horizontal_wrapped(|ui| {
                    if app.view.clean_room {
                        widgets::pill(ui, "Clean room", t.success, t.raised).on_hover_text(tr("Nothing inside it is read."));
                    } else {
                        widgets::pill(ui, "Deep", t.accent_ink, t.accent_soft);
                    }
                    widgets::pill(ui, &format!("{} {}", app.view.ledger_len, tr("findings")), t.text_dim, t.raised);
                });
            }
            None => {
                widgets::empty_state(ui, "folder-open", "Nothing open yet", "Drop a file or app anywhere in this window.");
                ui.vertical_centered(|ui| {
                    if widgets::primary_icon(ui, Some("folder-open"), "Open an app or file", true).clicked() {
                        app.pick(crate::Pick::OpenFile);
                    }
                });
            }
        }
    });
    ui.add_space(theme::space::LG);
    widgets::card(&t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::caption(ui, "Try asking");
        ui.add_space(theme::space::XS);
        let kind = app.view.active_target().map(|t| t.kind);
        ui.spacing_mut().item_spacing.y = theme::space::SM;
        ui.with_layout(egui::Layout::top_down_justified(egui::Align::Min), |ui| {
            for q in suggestions(kind) {
                if widgets::suggestion(ui, q).clicked() {
                    app.send(&tr(q), true);
                }
            }
        });
    });
    ui.add_space(theme::space::LG);
    ui.horizontal(|ui| {
        widgets::toggle(ui, &mut app.state.explain_new, "Explain like I'm new")
            .on_hover_text(tr("Plain words, short sentences, and every technical word explained."));
    });
    ui.add_space(theme::space::MD);
    if widgets::secondary(ui, Some("download"), "Export a report").on_hover_text(tr("Everything found so far, as a Markdown file.")).clicked() {
        app.export_report();
    }
}

/// The chat panes' margins: a little more air under the prompt box than at the top.
pub const PANE_MARGIN: Margin = Margin { left: 12, right: 20, top: 12, bottom: 24 };
/// Between the last message and the prompt box.
pub const COMPOSER_GAP: f32 = 16.0;
/// Between messages (on top of the item spacing).
pub const MESSAGE_GAP: f32 = 6.0;

/// The conversation with its composer. `dense` = Experienced agent console.
pub fn conversation(app: &mut CraftApp, ui: &mut Ui, dense: bool) {
    let width = ui.available_width();
    let max_w = if dense { width } else { width.min(720.0) };
    let pad = ((width - max_w) / 2.0).max(0.0);
    // The history gets exactly what the composer leaves (its height is measured last frame), so
    // a panel never grows to fit us.
    let comp_id = ui.id().with(("composer-h", dense));
    // Before the first measure, a guess that isn't short: anything left over on that frame grows
    // the console's panel, and it keeps that size.
    let comp_h = ui.data(|d| d.get_temp::<f32>(comp_id)).unwrap_or(if dense { 125.0 } else { 70.0 });
    // The item spacing after the history counts too. Anything here that comes out taller than the
    // space given makes the agent console's panel grow by that much every frame, until it reaches
    // its maximum and the top of its tab strip is cut off.
    let rest = Vec2::new(width, (ui.available_height() - comp_h - COMPOSER_GAP - ui.spacing().item_spacing.y).max(40.0));
    ui.allocate_ui_with_layout(rest, egui::Layout::top_down(egui::Align::Min), |ui| {
        ui.set_min_height(rest.y);
        ui.set_max_height(rest.y);
        if !app.state.subagents.is_empty() {
            let sub_cap = (rest.y * 0.65).clamp(72.0, 200.0);
            let mut sub_actions = Vec::new();
            ui.horizontal(|ui| {
                ui.add_space(pad);
                ui.vertical(|ui| {
                    ui.set_width(max_w);
                    egui::ScrollArea::vertical().id_salt("subagents-bar-scroll").max_height(sub_cap).show(ui, |ui| {
                        subagents_bar(ui, &app.state.subagents, &mut sub_actions);
                    });
                });
            });
            apply_chat_actions(app, sub_actions);
            ui.add_space(theme::space::XS);
        }
        history(app, ui, dense, pad, max_w)
    });
    ui.add_space(COMPOSER_GAP);
    // Top-aligned: `horizontal` centres in its row, which put the box 12 points below the gap.
    let r = ui.horizontal_top(|ui| {
        ui.add_space(pad);
        composer(app, ui, max_w, dense);
    });
    remember_composer_height(ui, comp_id, comp_h, r.response.rect.height());
    // A guess that was too tall leaves room under the box on that first frame; fill it, or the
    // console's panel shrinks by that much and keeps the size.
    let left = ui.available_height();
    if left > 0.0 {
        ui.add_space(left);
    }
}

/// Keep the prompt box's height for the next frame's layout. When it changed (a line added or
/// removed, a note appeared), this frame was laid out with the old height, so it's thrown away
/// and laid out again before it's shown: otherwise the box and the feed jump while typing.
pub fn remember_composer_height(ui: &mut Ui, id: egui::Id, used: f32, measured: f32) {
    ui.data_mut(|d| d.insert_temp(id, measured));
    if (measured - used).abs() > 0.5 {
        ui.ctx().request_discard("the prompt box changed height");
    }
}

fn history(app: &mut CraftApp, ui: &mut Ui, dense: bool, pad: f32, max_w: f32) {
    egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.add_space(pad);
            ui.vertical(|ui| {
                ui.set_width(max_w);
                let mut actions = Vec::new();
                if app.state.chat.is_empty() {
                    greeting(app, ui, dense);
                }
                let beginner = app.beginner();
                let last_proof = app.state.chat.iter().rposition(|i| matches!(i, ChatItem::Proof { .. }));
                for (i, item) in app.state.chat.iter().enumerate() {
                    let open = !dense && Some(i) == last_proof;
                    ui.push_id(i, |ui| item_ui(ui, item, beginner, dense, open, &mut actions));
                    ui.add_space(if dense { 4.0 } else { MESSAGE_GAP });
                }
                // Only for this conversation: a build or a download elsewhere isn't an answer.
                if app.answering() && !matches!(app.state.chat.last(), Some(ChatItem::Assistant { streaming: true, .. })) {
                    if dense {
                        widgets::thinking(ui);
                    } else {
                        widgets::working(ui, "Working on your answer", None);
                    }
                }
                apply_chat_actions(app, actions);
            });
        });
    });
}

fn apply_chat_actions(app: &mut CraftApp, actions: Vec<ChatAction>) {
    for a in actions {
        match a {
            ChatAction::Consent(id, ans) => app.answer_consent(&id, ans),
            ChatAction::Prompt(id, resp) => app.answer_interactive_prompt(&id, resp),
            ChatAction::CancelSubagent(id) => app.cancel_subagent(&id),
            ChatAction::ToggleSubagentDetail(id) => {
                if let Some(track) = app.state.subagents.iter_mut().find(|s| s.id == id) {
                    track.expanded = !track.expanded;
                }
            }
            ChatAction::SelectEvidence(id) => {
                app.state.selected_evidence = Some(id);
                app.state.right = RightTab::Evidence;
                app.state.views.remove(&CenterTab::Result);
                app.state.center = CenterTab::Result;
            }
            ChatAction::ExpandArtifact(path, tool) => app.open_artifact_preview(path, tool),
            ChatAction::OpenLog(path) => app.open_log(&path),
            ChatAction::AddBrain => {
                app.state.settings_open = true;
                app.state.settings_tab = crate::state::SettingsTab::Ai;
                app.detect_backends();
            }
        }
    }
}

fn greeting(app: &CraftApp, ui: &mut Ui, dense: bool) {
    let t = Tokens::get(ui.ctx());
    if dense {
        ui.label(RichText::new(tr("Ask the agent about this target. It cites evidence for every claim.")).color(t.text_faint));
        return;
    }
    ui.add_space(theme::space::XL);
    let name = app.view.active_target().map(|t| t.name.clone());
    let title = match &name {
        Some(n) => crate::i18n::trf("What would you like to know about {name}?", &[("name", n)]),
        None => tr("What would you like to find out?"),
    };
    ui.label(theme::heading(title, theme::TITLE));
    ui.add_space(theme::space::XS);
    let sub = if app.state.backend.is_some() {
        "Ask in your own words. Every answer shows how sure we are, and the proof."
    } else {
        "No AI brain is set up, so answers come straight from the built-in engines. Add one any time for plain-words explanations."
    };
    ui.label(RichText::new(tr(sub)).color(t.text_dim));
    ui.add_space(theme::space::LG);
}

fn composer(app: &mut CraftApp, ui: &mut Ui, width: f32, dense: bool) {
    let answering = app.answering();
    let hint = if dense { tr("Ask the agent…") } else { tr("Ask anything, e.g. \"What does this program do?\"") };
    ui.allocate_ui_with_layout(Vec2::new(width, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
        if app.conversation.as_ref().is_some_and(|c| c.is_busy()) {
            steering_bar(app, ui);
            ui.add_space(theme::space::XS);
        }
        disabled_backend_recovery(app, ui);
        if let Some(a) = app.state.chat_attachment.clone() {
            attachment_chip(app, ui, &a);
        }
        if std::mem::take(&mut app.state.focus_composer) {
            // The same id the prompt box gives its editor, made in the same place.
            let editor = ui.make_persistent_id(("prompt-box", "Ask a question"));
            ui.memory_mut(|m| m.request_focus(editor));
        }
        let disabled = app.backends.iter().any(|b| Some(&b.name) == app.state.backend.as_ref() && !b.enabled);
        let history = || {
            app.state
                .chat
                .iter()
                .filter_map(|i| if let ChatItem::User(text) = i { Some(crate::prompt_box::Prompt { text: text.clone(), pictures: Vec::new() }) } else { None })
                .collect()
        };
        let out = crate::prompt_box::show(
            ui,
            &mut app.state.input,
            &[],
            crate::prompt_box::PromptBox {
                name: "Ask a question",
                hint,
                min_rows: if dense { 3 } else { 1 },
                viewport_height: if dense { crate::prompt_box::ViewportHeight::Rows(4) } else { crate::prompt_box::ViewportHeight::PaneWithRowFloor(8) },
                text_height_limit: None,
                attach: None,
                previews: &[],
                stop_button: answering.then_some("Stop"),
                stopping: false,
                send: !answering && !disabled,
                recall: false,
                history: Some(&history),
                font_size: if dense { 14.0 } else { 16.0 },
            },
        );
        if out.stop {
            app.stop();
        }
        // One answer at a time; a turned-off choice keeps the question for after recovery too.
        // Enter can request a send even when the prompt box's Send button is hidden.
        if out.send && !answering && !disabled {
            let text = std::mem::take(&mut app.state.input);
            app.send(&text, !dense);
        }
    });
}

/// The saved item the next message is about, with a way to take it off.
fn attachment_chip(app: &mut CraftApp, ui: &mut Ui, a: &crate::state::ChatAttachment) {
    let t = Tokens::get(ui.ctx());
    ui.horizontal(|ui| {
        crate::icons::show(ui, "paperclip", crate::theme::icon::SM, t.text_dim);
        let text = crate::i18n::trf("Attached: {what}", &[("what", &a.label)]);
        ui.add(egui::Label::new(RichText::new(text).color(t.text_dim).size(crate::theme::CAPTION)).truncate());
        if crate::icons::button(ui, "x", crate::theme::ControlSize::Small, false, "Remove the attachment").clicked() {
            app.state.chat_attachment = None;
        }
    });
}

fn disabled_backend_recovery(app: &mut CraftApp, ui: &mut Ui) {
    let Some(name) = app.backends.iter().find(|b| Some(&b.name) == app.state.backend.as_ref() && !b.enabled).map(|b| b.name.clone()) else {
        return;
    };
    let pending_id = ui.id().with(("enable-chat-backend", &name));
    let pending = ui.data(|d| d.get_temp::<u64>(pending_id)).is_some_and(|id| app.jobs.list.iter().any(|j| j.id == id && j.outcome.is_none()));
    if !pending {
        ui.data_mut(|d| d.remove::<u64>(pending_id));
    }
    let t = Tokens::get(ui.ctx());
    ui.add(
        egui::Label::new(RichText::new(crate::i18n::trf("{name} is turned off. Turn it on or choose another AI.", &[("name", &name)])).color(t.text_dim))
            .wrap(),
    );
    ui.horizontal_wrapped(|ui| {
        if widgets::primary_icon(ui, None, "Turn on", !pending).clicked() {
            let job = app.set_backend_enabled(&name, true);
            ui.data_mut(|d| d.insert_temp(pending_id, job));
        }
        let enabled: Vec<_> = app.backends.iter().filter(|b| b.enabled).map(|b| b.name.clone()).collect();
        widgets::dropdown("chat-recovery-backend").selected_text(tr("Choose another AI")).show_ui(ui, |ui| {
            for name in enabled {
                if widgets::menu_item(ui, false, &name).clicked() {
                    app.choose_backend(Some(name));
                    ui.close();
                }
            }
            if widgets::menu_item(ui, false, tr("No AI (built-in engines only)")).clicked() {
                app.choose_backend(None);
                ui.close();
            }
        });
    });
    ui.add_space(theme::space::SM);
}

enum ChatAction {
    Consent(String, ConsentAnswer),
    Prompt(String, PromptResponse),
    CancelSubagent(String),
    ToggleSubagentDetail(String),
    SelectEvidence(String),
    ExpandArtifact(PathBuf, String),
    AddBrain,
    OpenLog(std::path::PathBuf),
}

/// Compact steering bar shown while an agent conversation is actively running, allowing the user
/// to inject mid-run guidance via `Conversation::steer` without stopping the turn.
fn steering_bar(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    egui::Frame::new().fill(t.raised).stroke(egui::Stroke::new(1.0, t.accent_soft)).corner_radius(t.r_sm()).inner_margin(theme::pad::FIELD_COMPACT).show(
        ui,
        |ui| {
            ui.horizontal(|ui| {
                icons::show(ui, "zap", theme::icon::SM, t.accent_ink);
                let edit_w = (ui.available_width() - 96.0).max(80.0);
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut app.state.steering_input)
                        .desired_width(edit_w)
                        .hint_text(tr("Steer running agent…"))
                        .frame(widgets::text_field_frame_compact(&t)),
                );
                let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let can_send = !app.state.steering_input.trim().is_empty();
                if (widgets::primary_icon(ui, Some("send"), "Steer", can_send).clicked() || enter) && can_send {
                    let msg = std::mem::take(&mut app.state.steering_input);
                    app.steer_conversation(&msg);
                }
            });
        },
    );
}

/// Collapsible progress strip for concurrent subagents (name, loaded skills, live status,
/// per-subagent Cancel button, expandable tool call trace, and clickable evidence links).
fn subagents_bar(ui: &mut Ui, subagents: &[SubagentTrack], actions: &mut Vec<ChatAction>) {
    let t = Tokens::get(ui.ctx());
    let running = subagents.iter().filter(|s| s.finished_ok.is_none()).count();
    let title = if running > 0 {
        trf("Subagents ({running} running / {total} total)", &[("running", &running.to_string()), ("total", &subagents.len().to_string())])
    } else {
        trf("Subagents ({total})", &[("total", &subagents.len().to_string())])
    };
    egui::Frame::new().fill(t.card).stroke(egui::Stroke::new(1.0, t.card_border)).corner_radius(t.r_sm()).inner_margin(theme::pad::FIELD_COMPACT).show(
        ui,
        |ui| {
            ui.set_width(ui.available_width());
            egui::CollapsingHeader::new(RichText::new(title).font(theme::medium(theme::CAPTION)).color(t.text))
                .id_salt("subagents-progress-bar")
                .default_open(running > 0)
                .icon(widgets::disclosure_icon)
                .show(ui, |ui| {
                    for s in subagents {
                        ui.push_id(&s.id, |ui| {
                            egui::Frame::new().fill(t.raised).corner_radius(t.r_sm()).inner_margin(theme::pad::FIELD_COMPACT).show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal_wrapped(|ui| {
                                    let (icon, col) = match s.finished_ok {
                                        None if s.cancelling => ("circle-stop", t.warning),
                                        None => ("loader", t.accent),
                                        Some(true) => ("check", t.success),
                                        Some(false) => ("triangle-alert", t.danger),
                                    };
                                    icons::show(ui, icon, theme::icon::SM, col);
                                    ui.label(RichText::new(&s.name).font(theme::semibold(theme::CAPTION)).color(t.text));
                                    let has_details = !s.task.is_empty() || !s.tool_history.is_empty() || !s.evidence_ids.is_empty() || s.summary.is_some();
                                    if has_details {
                                        let icon = if s.expanded { "chevron-down" } else { "chevron-right" };
                                        let resp = ui.add(
                                            widgets::Button::new(widgets::ButtonKind::Secondary, "Subagent details")
                                                .icon(Some(icon))
                                                .size(theme::ControlSize::Small),
                                        );
                                        if resp.clicked() {
                                            actions.push(ChatAction::ToggleSubagentDetail(s.id.clone()));
                                        }
                                    }
                                    if s.finished_ok.is_none() {
                                        let cancel_label = if s.cancelling { "Cancelling…" } else { "Cancel" };
                                        let resp = ui
                                            .add_enabled(
                                                !s.cancelling,
                                                widgets::Button::new(widgets::ButtonKind::Secondary, cancel_label).size(theme::ControlSize::Small),
                                            )
                                            .on_hover_text(trf("Cancel subagent {id}", &[("id", &s.id)]));
                                        if resp.clicked() {
                                            actions.push(ChatAction::CancelSubagent(s.id.clone()));
                                        }
                                    }
                                    widgets::pill(ui, &s.id, t.text_faint, t.card);
                                    for sk in &s.skills {
                                        widgets::pill(ui, sk, t.accent_ink, t.accent_soft);
                                    }
                                    ui.label(RichText::new(tr(&s.status)).size(theme::CAPTION).color(col));
                                    if let Some(tool) = &s.tool {
                                        ui.label(RichText::new(tool).font(theme::mono(theme::TINY)).color(t.text_dim));
                                    }
                                });
                                let has_details = !s.task.is_empty() || !s.tool_history.is_empty() || !s.evidence_ids.is_empty() || s.summary.is_some();
                                if has_details && s.expanded {
                                    ui.indent(("subagent-detail-body", &s.id), |ui| {
                                        if !s.task.is_empty() {
                                            ui.label(RichText::new(tr("Task")).font(theme::medium(theme::TINY)).color(t.text_faint));
                                            ui.add(egui::Label::new(RichText::new(&s.task).size(theme::CAPTION).color(t.text)).wrap());
                                            ui.add_space(theme::space::XXS);
                                        }
                                        if !s.tool_history.is_empty() {
                                            ui.label(
                                                RichText::new(trf("Tool trace ({n})", &[("n", &s.tool_history.len().to_string())]))
                                                    .font(theme::medium(theme::TINY))
                                                    .color(t.text_faint),
                                            );
                                            for (idx, step) in s.tool_history.iter().enumerate() {
                                                ui.label(RichText::new(format!("{}. {step}", idx + 1)).font(theme::mono(theme::TINY)).color(t.text_dim));
                                            }
                                            ui.add_space(theme::space::XXS);
                                        }
                                        if let Some(summary) = &s.summary {
                                            ui.add(egui::Label::new(RichText::new(summary).size(theme::CAPTION).color(t.text_dim)).wrap());
                                            ui.add_space(theme::space::XXS);
                                        }
                                        if !s.evidence_ids.is_empty() {
                                            ui.horizontal_wrapped(|ui| {
                                                ui.label(RichText::new(tr("Evidence:")).size(theme::TINY).color(t.text_faint));
                                                for ev_id in &s.evidence_ids {
                                                    let short = ev_id.get(..16).unwrap_or(ev_id);
                                                    if widgets::link_text(ui, RichText::new(short).font(theme::mono(theme::TINY))).clicked() {
                                                        actions.push(ChatAction::SelectEvidence(ev_id.clone()));
                                                    }
                                                }
                                            });
                                        }
                                    });
                                }
                            });
                            ui.add_space(theme::space::XXS);
                        });
                    }
                });
        },
    );
}

/// The side of a message's copy button.
const COPY: f32 = theme::ControlSize::Small.height();

fn margin(dense: bool) -> Margin {
    if dense { theme::pad::FIELD_COMPACT } else { theme::pad::ROW }
}

pub(crate) fn bubble(t: &Tokens, user: bool, dense: bool) -> egui::Frame {
    let fill = if user { t.accent_soft } else { t.card };
    let stroke = if user { egui::Stroke::NONE } else { egui::Stroke::new(1.0, t.card_border) };
    egui::Frame::new().fill(fill).stroke(stroke).corner_radius(t.r_lg()).inner_margin(margin(dense))
}

/// A button at `at` that copies a whole message (#825: selecting text in the feed is
/// unreliable). Shown while the pointer is over the message (`over`) or the button has keyboard
/// focus; it's always laid out, so Tab reaches it.
fn copy_button(ui: &mut Ui, over: egui::Rect, at: egui::Pos2, text: &str) {
    let at = egui::Rect::from_min_size(at, Vec2::splat(COPY));
    let mut slot = ui.new_child(egui::UiBuilder::new().max_rect(at));
    if !(ui.rect_contains_pointer(over.union(at)) || ui.memory(|m| m.has_focus(slot.next_auto_id()))) {
        slot.set_opacity(0.0);
    }
    if icons::button(&mut slot, "copy", theme::ControlSize::Small, false, "Copy the message").clicked() {
        ui.ctx().copy_text(text.to_owned());
    }
}

/// The person's message on the right, with its copy button beside it. Labels in a right-to-left
/// row don't wrap by themselves, so a long prompt would run off the side: wrap it inside the bubble.
pub(crate) fn user_bubble(ui: &mut Ui, text: &str, dense: bool) {
    let t = Tokens::get(ui.ctx());
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
        let shown = bubble(&t, true, dense).show(ui, |ui| {
            ui.set_max_width((ui.available_width() - COPY - 4.0).min(560.0));
            // The bubble sits on the right; its lines still read from the left.
            ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                ui.add(egui::Label::new(RichText::new(text).color(t.text)).wrap());
            });
        });
        let r = shown.response.rect;
        copy_button(ui, r, egui::pos2(r.left() - COPY - 4.0, r.top() + f32::from(margin(dense).top) - 1.0), text);
    });
}

/// An answer in its bubble, with its copy button in a column of its own on the right, so it
/// never covers the text.
pub(crate) fn answer_bubble(ui: &mut Ui, dense: bool, text: &str, content: impl FnOnce(&mut Ui)) {
    let t = Tokens::get(ui.ctx());
    let shown = bubble(&t, false, dense).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.allocate_ui_with_layout(Vec2::new((ui.available_width() - COPY - 4.0).max(0.0), 0.0), egui::Layout::top_down(egui::Align::Min), content);
    });
    let (r, m) = (shown.response.rect, margin(dense));
    copy_button(ui, r, egui::pos2(r.right() - f32::from(m.right) - COPY, r.top() + f32::from(m.top) - 1.0), text);
}

/// A one-line activity row (icon and text) that wraps instead of running off the side.
pub(crate) fn activity_row(ui: &mut Ui, text: RichText) {
    let t = Tokens::get(ui.ctx());
    ui.horizontal_top(|ui| {
        icons::show(ui, "activity", theme::icon::SM, t.accent);
        ui.add(egui::Label::new(text).wrap());
    });
}

fn item_ui(ui: &mut Ui, item: &ChatItem, beginner: bool, dense: bool, open: bool, actions: &mut Vec<ChatAction>) {
    let t = Tokens::get(ui.ctx());
    match item {
        ChatItem::User(text) => user_bubble(ui, text, dense),
        ChatItem::Assistant { text, backend, streaming } => {
            answer_bubble(ui, dense, text, |ui| {
                rich_text(ui, text, beginner && !dense);
                if *streaming {
                    widgets::thinking(ui);
                }
                if let Some(b) = backend {
                    ui.add_space(theme::space::XS);
                    ui.label(RichText::new(crate::i18n::trf("Answered by {name}", &[("name", b)])).color(t.text_faint).size(theme::CAPTION));
                }
            });
        }
        ChatItem::Status(text) => {
            activity_row(ui, RichText::new(text).italics().color(t.text_dim).size(theme::CAPTION));
        }
        ChatItem::Tool { tool, ok, summary, evidence, artifact_path, .. } => {
            ui.horizontal_wrapped(|ui| {
                let (icon, col) = match ok {
                    None => ("loader", t.text_faint),
                    Some(true) => ("check", t.success),
                    Some(false) => ("triangle-alert", t.danger),
                };
                egui::Frame::new().fill(t.raised).corner_radius(t.r_sm()).inner_margin(theme::pad::CHIP).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        icons::show(ui, icon, theme::icon::SM, col);
                        ui.label(RichText::new(tool.replace('_', " ")).font(theme::mono(theme::CAPTION)).color(t.text_dim));
                    });
                });
                if !summary.is_empty() {
                    ui.label(RichText::new(summary).color(t.text_dim).size(theme::CAPTION));
                }
            });
            if let Some(path) = artifact_path {
                ui.add_space(theme::space::XXS);
                ui.horizontal_wrapped(|ui| {
                    icons::show(ui, "file-code", theme::icon::SM, t.accent_ink);
                    if widgets::secondary(ui, Some("external-link"), "Expand full artifact").clicked() {
                        actions.push(ChatAction::ExpandArtifact(path.clone(), tool.clone()));
                    }
                    if widgets::secondary(ui, Some("copy"), "Copy path").clicked() {
                        ui.ctx().copy_text(path.display().to_string());
                    }
                    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
                    if !name.is_empty() {
                        ui.label(RichText::new(name).font(theme::mono(theme::TINY)).color(t.text_faint));
                    }
                });
            }
            if let Some(e) = evidence {
                ui.add_space(theme::space::XS);
                evidence_ui::proof_card(ui, e, dense, false);
            }
        }
        ChatItem::Proof { intro, evidence } => {
            if !intro.is_empty() {
                ui.label(RichText::new(intro).color(t.text_dim));
                ui.add_space(theme::space::XS);
            }
            evidence_ui::proof_card(ui, evidence, dense, open);
        }
        ChatItem::Consent { call_id, title, explanation, answer, subagent_id, .. } => {
            egui::Frame::new().fill(t.card).stroke(egui::Stroke::new(1.5, t.warning)).corner_radius(t.r_lg()).inner_margin(theme::pad::CARD).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    icons::show(ui, "shield", theme::icon::LG, t.warning);
                    ui.label(RichText::new(trf("May I run \"{title}\"?", &[("title", title)])).font(theme::semibold(theme::BODY)));
                    if let Some(sid) = subagent_id {
                        widgets::pill(ui, &trf("Subagent: {id}", &[("id", sid)]), t.accent_ink, t.accent_soft);
                    }
                });
                ui.label(RichText::new(explanation).color(t.text_dim));
                ui.label(
                    RichText::new(tr("This runs code from the target or changes a device. Nothing runs until you say so."))
                        .color(t.text_faint)
                        .size(theme::CAPTION),
                );
                ui.add_space(theme::space::SM);
                match answer {
                    None => {
                        ui.horizontal(|ui| {
                            if widgets::primary(ui, "Allow once").clicked() {
                                actions.push(ChatAction::Consent(call_id.clone(), ConsentAnswer::Once));
                            }
                            if widgets::secondary(ui, None, "Always for this project").clicked() {
                                actions.push(ChatAction::Consent(call_id.clone(), ConsentAnswer::AlwaysForProject));
                            }
                            if widgets::secondary(ui, None, "Don't allow").clicked() {
                                actions.push(ChatAction::Consent(call_id.clone(), ConsentAnswer::Deny));
                            }
                        });
                    }
                    Some(a) => {
                        let text = match a {
                            ConsentAnswer::Once => "Allowed once.",
                            ConsentAnswer::AlwaysForProject => "Allowed for this project.",
                            ConsentAnswer::Deny => "Not allowed.",
                        };
                        ui.label(RichText::new(tr(text)).color(t.text_faint));
                    }
                }
            });
        }
        ChatItem::Prompt { request_id, kind, title, message, options, default_option, subagent_id, response } => {
            interactive_prompt_card(
                ui,
                request_id,
                *kind,
                title,
                message,
                options,
                default_option.as_deref(),
                subagent_id.as_deref(),
                response.as_ref(),
                actions,
            );
        }
        ChatItem::Receipt(receipt) => {
            delivery_receipt_card(ui, receipt);
        }
        ChatItem::Steering(text) => {
            egui::Frame::new().fill(t.accent_soft).corner_radius(t.r_sm()).inner_margin(theme::pad::FIELD_COMPACT).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    icons::show(ui, "zap", theme::icon::SM, t.accent_ink);
                    widgets::pill(ui, "Steering", t.accent_ink, t.card);
                    ui.add(egui::Label::new(RichText::new(text).color(t.text)).wrap());
                });
            });
        }
        ChatItem::Error { message, remediation, log } => {
            egui::Frame::new().stroke(egui::Stroke::new(1.0, t.danger.gamma_multiply(0.6))).corner_radius(t.r_lg()).inner_margin(theme::pad::PANEL).show(
                ui,
                |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        icons::show(ui, "triangle-alert", theme::icon::MD, t.danger);
                        ui.add(egui::Label::new(RichText::new(message).color(t.text)).wrap());
                    });
                    if let Some(r) = remediation {
                        ui.add(egui::Label::new(RichText::new(r).color(t.text_dim)).wrap());
                    }
                    if let Some(l) = log
                        && widgets::open_log_button(ui, l)
                    {
                        actions.push(ChatAction::OpenLog(l.clone()));
                    }
                },
            );
        }
        ChatItem::AddBrain => {
            egui::Frame::new().fill(t.accent_soft).corner_radius(t.r_lg()).inner_margin(theme::pad::CARD).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    icons::show(ui, "sparkles", theme::icon::LG, t.accent_ink);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(tr("Want answers in plain words?")).font(theme::semibold(theme::BODY)));
                        ui.label(
                            RichText::new(tr("Add an AI brain and I'll read this evidence for you, answer follow-up questions and point at the proof."))
                                .color(t.text_dim),
                        );
                        ui.add_space(theme::space::XS);
                        if widgets::primary_icon(ui, Some("plus"), "Add a brain", true).clicked() {
                            actions.push(ChatAction::AddBrain);
                        }
                    });
                });
            });
        }
    }
}
#[allow(clippy::too_many_arguments)]
fn interactive_prompt_card(
    ui: &mut Ui,
    request_id: &str,
    kind: PromptKind,
    title: &str,
    message: &str,
    options: &[String],
    default_option: Option<&str>,
    subagent_id: Option<&str>,
    response: Option<&PromptResponse>,
    actions: &mut Vec<ChatAction>,
) {
    let t = Tokens::get(ui.ctx());
    let border = if kind == PromptKind::Approval { t.warning } else { t.accent };
    egui::Frame::new().fill(t.card).stroke(egui::Stroke::new(1.5, border)).corner_radius(t.r_lg()).inner_margin(theme::pad::CARD).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            let icon = match kind {
                PromptKind::Approval => "shield",
                PromptKind::Choice => "list-tree",
                PromptKind::Input => "message-square",
            };
            icons::show(ui, icon, theme::icon::LG, border);
            ui.label(RichText::new(title).font(theme::semibold(theme::BODY)).color(t.text));
            if let Some(sid) = subagent_id {
                widgets::pill(ui, &trf("Subagent: {id}", &[("id", sid)]), t.accent_ink, t.accent_soft);
            }
        });
        if !message.is_empty() {
            ui.add(egui::Label::new(RichText::new(message).color(t.text_dim)).wrap());
        }
        ui.add_space(theme::space::SM);
        if let Some(resp) = response {
            let summary = if let Some(opt) = &resp.selected {
                trf("Selected: {opt}", &[("opt", opt)])
            } else if let Some(val) = &resp.text {
                if resp.approved { trf("Submitted: {val}", &[("val", val)]) } else { trf("Denied: {val}", &[("val", val)]) }
            } else if resp.approved {
                tr("Approved.")
            } else {
                tr("Denied.")
            };
            ui.label(RichText::new(summary).color(t.text_faint).size(theme::CAPTION));
            return;
        }
        match kind {
            PromptKind::Approval => {
                ui.horizontal(|ui| {
                    if widgets::primary(ui, "Approve").clicked() {
                        actions.push(ChatAction::Prompt(request_id.to_string(), PromptResponse::approve()));
                    }
                    if widgets::secondary(ui, None, "Deny").clicked() {
                        actions.push(ChatAction::Prompt(request_id.to_string(), PromptResponse::deny("Denied by user")));
                    }
                    if widgets::secondary(ui, None, "Cancel").clicked() {
                        actions.push(ChatAction::Prompt(request_id.to_string(), PromptResponse::deny("Cancelled")));
                    }
                });
            }
            PromptKind::Choice => {
                let sel_id = ui.id().with(("prompt-choice", request_id));
                let mut selected = ui
                    .data(|d| d.get_temp::<String>(sel_id))
                    .or_else(|| default_option.map(str::to_string))
                    .or_else(|| options.first().cloned())
                    .unwrap_or_default();
                for opt in options {
                    ui.radio_value(&mut selected, opt.clone(), opt);
                }
                ui.data_mut(|d| d.insert_temp(sel_id, selected.clone()));
                ui.add_space(theme::space::XS);
                ui.horizontal(|ui| {
                    let ok = !selected.is_empty();
                    if widgets::primary_icon(ui, Some("check"), "Submit choice", ok).clicked() && ok {
                        actions.push(ChatAction::Prompt(request_id.to_string(), PromptResponse::choose(selected)));
                    }
                    if widgets::secondary(ui, None, "Cancel").clicked() {
                        actions.push(ChatAction::Prompt(request_id.to_string(), PromptResponse::deny("Cancelled")));
                    }
                });
            }
            PromptKind::Input => {
                let input_id = ui.id().with(("prompt-input", request_id));
                let mut draft = ui.data(|d| d.get_temp::<String>(input_id)).or_else(|| default_option.map(str::to_string)).unwrap_or_default();
                let r = ui.add(
                    egui::TextEdit::singleline(&mut draft)
                        .desired_width(ui.available_width())
                        .hint_text(tr("Enter your response…"))
                        .frame(widgets::text_field_frame_compact(&t)),
                );
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.data_mut(|d| d.insert_temp(input_id, draft.clone()));
                ui.add_space(theme::space::XS);
                ui.horizontal(|ui| {
                    let ok = !draft.trim().is_empty();
                    if (widgets::primary_icon(ui, Some("send"), "Submit", ok).clicked() || enter) && ok {
                        actions.push(ChatAction::Prompt(
                            request_id.to_string(),
                            PromptResponse { approved: true, selected: None, text: Some(draft.trim().to_string()) },
                        ));
                    }
                    if widgets::secondary(ui, None, "Cancel").clicked() {
                        actions.push(ChatAction::Prompt(request_id.to_string(), PromptResponse::deny("Cancelled")));
                    }
                });
            }
        }
    });
}

fn receipt_chip(ui: &mut Ui, icon: &str, label: &str, count: usize, fg: egui::Color32, t: &Tokens) {
    egui::Frame::new().fill(t.raised).corner_radius(t.r_sm()).inner_margin(theme::pad::CHIP).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 3.0;
            icons::show(ui, icon, theme::icon::SM, fg);
            ui.label(RichText::new(format!("{}: {count}", tr(label))).size(theme::TINY).color(fg));
        });
    });
}

fn delivery_receipt_card(ui: &mut Ui, r: &DeliveryReceipt) {
    let t = Tokens::get(ui.ctx());
    let acc = &r.acceptance;
    let has_issues = !r.blocked.is_empty() || acc.missing > 0 || acc.drifted > 0;
    let border = if has_issues {
        t.warning
    } else if r.workflow_bound {
        t.success
    } else {
        t.card_border
    };
    egui::Frame::new().fill(t.card).stroke(egui::Stroke::new(1.0, border)).corner_radius(t.r_lg()).inner_margin(theme::pad::PANEL).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            icons::show(ui, "clipboard-list", theme::icon::MD, border);
            ui.label(RichText::new(tr("Delivery receipt")).font(theme::semibold(theme::SMALL)).color(t.text));
            if !r.touched_workflow_ids.is_empty() {
                widgets::pill(ui, &r.touched_workflow_ids.join(", "), t.text_faint, t.raised);
            }
            if !r.workflow_bound {
                widgets::pill(ui, "Unbound", t.text_dim, t.raised);
            }
        });
        if !r.summary.is_empty() {
            ui.add(egui::Label::new(RichText::new(&r.summary).size(theme::CAPTION).color(t.text_dim)).wrap());
        }
        ui.add_space(theme::space::XS);
        ui.horizontal_wrapped(|ui| {
            receipt_chip(ui, "check", "Completed", r.completed.len(), t.success, &t);
            receipt_chip(ui, "circle-help", "Pending", r.pending.len(), t.text_dim, &t);
            receipt_chip(ui, "triangle-alert", "Blocked", r.blocked.len(), if r.blocked.is_empty() { t.text_faint } else { t.danger }, &t);
            receipt_chip(ui, "circle-stop", "Abandoned", r.abandoned.len(), t.text_faint, &t);
        });
        ui.add_space(theme::space::XXS);
        ui.horizontal_wrapped(|ui| {
            receipt_chip(ui, "shield-check", "Satisfied", acc.satisfied, t.success, &t);
            receipt_chip(ui, "circle-help", "Missing", acc.missing, if acc.missing > 0 { t.warning } else { t.text_faint }, &t);
            receipt_chip(ui, "triangle-alert", "Drifted", acc.drifted, if acc.drifted > 0 { t.danger } else { t.text_faint }, &t);
            receipt_chip(ui, "triangle-alert", "Proxy verified", acc.proxy_verified, if acc.proxy_verified > 0 { t.warning } else { t.text_faint }, &t);
            receipt_chip(ui, "info", "Waived", acc.waived, t.accent_ink, &t);
            receipt_chip(ui, "circle-help", "Unbound", acc.unbound, t.text_faint, &t);
        });
        egui::CollapsingHeader::new(RichText::new(tr("Acceptance details")).size(theme::CAPTION).color(t.accent_ink))
            .id_salt(("receipt-details", &r.summary, r.touched_workflow_ids.len()))
            .default_open(false)
            .icon(widgets::disclosure_icon)
            .show(ui, |ui| {
                for item in &acc.items {
                    let (icon, label, col) = match item.status {
                        AcceptanceAuditStatus::Satisfied => ("check", "Satisfied", t.success),
                        AcceptanceAuditStatus::Missing => ("circle-help", "Missing", t.warning),
                        AcceptanceAuditStatus::Drifted => ("triangle-alert", "Drifted", t.danger),
                        AcceptanceAuditStatus::ProxyVerified => ("triangle-alert", "Proxy verified", t.warning),
                        AcceptanceAuditStatus::Waived => ("info", "Waived", t.accent_ink),
                        AcceptanceAuditStatus::Unbound => ("circle-help", "Unbound", t.text_faint),
                    };
                    ui.horizontal_wrapped(|ui| {
                        icons::show(ui, icon, theme::icon::SM, col);
                        widgets::pill(ui, label, col, t.raised);
                        ui.label(RichText::new(&item.title).size(theme::CAPTION).color(t.text));
                        ui.label(RichText::new(&item.reason).size(theme::TINY).color(t.text_dim));
                    });
                }
                if let Some(path) = &r.receipt_path {
                    ui.label(RichText::new(path.display().to_string()).font(theme::mono(theme::TINY)).color(t.text_faint));
                }
            });
    });
}

/// Modal: paginated preview of a spilled tool output artifact (chunked off the UI thread).
pub fn artifact_preview_modal(app: &mut CraftApp, ui: &mut Ui, close: &mut bool) {
    let t = Tokens::get(ui.ctx());
    let p = &app.artifact_preview;
    ui.horizontal_wrapped(|ui| {
        icons::show(ui, "file-code", theme::icon::MD, t.accent_ink);
        ui.label(theme::heading(tr("Spilled tool artifact"), theme::SECTION));
        if !p.tool.is_empty() {
            widgets::pill(ui, &p.tool, t.text_dim, t.raised);
        }
    });
    if let Some(path) = &p.path {
        ui.add_space(theme::space::XXS);
        ui.add(egui::Label::new(RichText::new(path.display().to_string()).font(theme::mono(theme::TINY)).color(t.text_faint)).wrap());
    }
    ui.add_space(theme::space::XS);
    if let Some(err) = &p.error {
        ui.colored_label(t.danger, err);
    } else if p.loading {
        ui.horizontal(|ui| {
            ui.add(widgets::Spinner::new().size(14.0).color(t.accent));
            ui.label(RichText::new(tr("Loading…")).color(t.text_dim));
        });
    } else {
        let stats = trf(
            "Lines {start}–{end} of {total} · {size}",
            &[
                ("start", &p.start_line.to_string()),
                ("end", &p.end_line.to_string()),
                ("total", &p.total_lines.to_string()),
                ("size", &crate::human_bytes(p.total_bytes as usize)),
            ],
        );
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(stats).font(theme::mono(theme::TINY)).color(t.text_dim));
            if p.truncated_page {
                widgets::pill(ui, "Page truncated to fit", t.warning, t.raised);
            }
        });
        ui.add_space(theme::space::XS);
        egui::Frame::new().fill(t.code_bg).stroke(egui::Stroke::new(1.0, t.card_border)).corner_radius(t.r()).inner_margin(theme::pad::FIELD_COMPACT).show(
            ui,
            |ui| {
                egui::ScrollArea::both().id_salt("artifact-preview-scroll").max_height(380.0).auto_shrink([false, false]).show(ui, |ui| {
                    ui.add(egui::Label::new(RichText::new(&p.content).font(theme::mono(theme::CAPTION)).color(t.text)).selectable(true));
                });
            },
        );
    }
    ui.add_space(theme::space::SM);
    let path_opt = app.artifact_preview.path.clone();
    let can_prev = !app.artifact_preview.loading && app.artifact_preview.start_line > 1;
    let can_next = !app.artifact_preview.loading && app.artifact_preview.has_more;
    let prev_start = app.artifact_preview.start_line.saturating_sub(ARTIFACT_PREVIEW_PAGE_LINES).max(1);
    let next_start = app.artifact_preview.end_line.saturating_add(1);
    let page_copy = app.artifact_preview.content.clone();
    ui.horizontal_wrapped(|ui| {
        if ui.add_enabled(can_prev, widgets::Button::new(widgets::ButtonKind::Secondary, "Previous page")).clicked()
            && let Some(path) = path_opt.clone()
        {
            app.load_artifact_page(path, prev_start);
        }
        if ui.add_enabled(can_next, widgets::Button::new(widgets::ButtonKind::Secondary, "Next page")).clicked()
            && let Some(path) = path_opt.clone()
        {
            app.load_artifact_page(path, next_start);
        }
        if widgets::secondary(ui, Some("copy"), "Copy page").clicked() {
            ui.ctx().copy_text(page_copy);
        }
        if let Some(path) = path_opt
            && widgets::secondary(ui, Some("copy"), "Copy path").clicked()
        {
            ui.ctx().copy_text(path.display().to_string());
        }
        if widgets::primary(ui, "Close").clicked() {
            *close = true;
        }
    });
}

/// Light Markdown (headings, bullets, code fences, **bold**) with glossary hovers when `glossary`.
pub fn rich_text(ui: &mut Ui, text: &str, with_glossary: bool) {
    let t = Tokens::get(ui.ctx());
    let body = ui.style().text_styles.get(&egui::TextStyle::Body).cloned().unwrap_or_else(|| egui::FontId::proportional(theme::SMALL));
    let mut in_code = false;
    let mut code = String::new();
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            if in_code {
                code_block(ui, &code, &t);
                code.clear();
            }
            in_code = !in_code;
            continue;
        }
        if in_code {
            code.push_str(line);
            code.push('\n');
            continue;
        }
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            ui.add_space(theme::space::XS);
            continue;
        }
        if let Some(h) = trimmed.strip_prefix("### ").or_else(|| trimmed.strip_prefix("## ")).or_else(|| trimmed.strip_prefix("# ")) {
            ui.add(egui::Label::new(RichText::new(h).font(theme::semibold(body.size + 2.0))).wrap());
            continue;
        }
        let (bullet, rest) = match trimmed.strip_prefix("- ").or_else(|| trimmed.strip_prefix("* ")) {
            Some(r) => (true, r),
            None => (false, trimmed),
        };
        paragraph(ui, rest, bullet, with_glossary, &body, &t);
    }
    if in_code && !code.is_empty() {
        code_block(ui, &code, &t);
    }
}

struct GlossarySpan {
    start: usize,
    end: usize,
    word: String,
    meaning: &'static str,
}

fn paragraph(ui: &mut Ui, text: &str, bullet: bool, with_glossary: bool, body: &egui::FontId, t: &Tokens) {
    // Shape the whole paragraph together. Separate wrapping labels interleaved with glossary
    // widgets can move the row's left edge backwards when a later run starts with a long link.
    let mut job = egui::text::LayoutJob::default();
    job.wrap.max_width = ui.available_width().max(1.0);
    job.first_row_min_height = ui.spacing().interact_size.y;
    let mut spans = Vec::new();
    let mut at = 0;
    if bullet {
        let prefix = "  •  ";
        job.append(prefix, 0.0, egui::TextFormat { font_id: body.clone(), color: t.accent, ..Default::default() });
        at += prefix.chars().count();
    }
    // Split on ** and ` markers; alternate plain/bold and plain/code.
    let mut bold = false;
    for (bi, part) in text.split("**").enumerate() {
        if bi > 0 {
            bold = !bold;
        }
        for (ci, piece) in part.split('`').enumerate() {
            let code = ci % 2 == 1;
            if piece.is_empty() {
                continue;
            }
            if code {
                job.append(
                    piece,
                    0.0,
                    egui::TextFormat { font_id: theme::mono(body.size - 1.0), color: t.accent_ink, background: t.code_bg, ..Default::default() },
                );
                at += piece.chars().count();
                continue;
            }
            let font = if bold { theme::semibold(body.size) } else { body.clone() };
            let format = egui::TextFormat { font_id: font, color: t.text, ..Default::default() };
            if with_glossary {
                for (run, meaning) in glossary::segments(piece) {
                    let end = at + run.chars().count();
                    job.append(&run, 0.0, format.clone());
                    if let Some(meaning) = meaning {
                        spans.push(GlossarySpan { start: at, end, word: run, meaning });
                    }
                    at = end;
                }
            } else {
                job.append(piece, 0.0, format);
                at += piece.chars().count();
            }
        }
    }
    let galley = ui.fonts_mut(|fonts| fonts.layout_job(job));
    let response = ui.add(egui::Label::new(galley.clone()));
    if !ui.is_rect_visible(response.rect) {
        return;
    }
    let hover = response.hover_pos();
    let mut meaning = None;
    for span in &spans {
        let mut rows: Vec<egui::Rect> = Vec::new();
        for index in span.start..span.end {
            let from = galley.pos_from_cursor(egui::text::CCursor { index: egui::text::CharIndex(index), prefer_next_row: true });
            let to = galley.pos_from_cursor(egui::text::CCursor { index: egui::text::CharIndex(index + 1), prefer_next_row: false });
            if from.top() != to.top() {
                continue;
            }
            let rect = egui::Rect::from_min_max(from.min, egui::pos2(to.left().max(from.left()), from.bottom()));
            if let Some(last) = rows.last_mut().filter(|last| last.top() == rect.top()) {
                *last = last.union(rect);
            } else {
                rows.push(rect);
            }
        }
        for rect in rows {
            let rect = rect.translate(response.rect.min.to_vec2());
            let mut x = rect.left();
            while x < rect.right() {
                ui.painter().hline(x..=(x + 2.0).min(rect.right()), rect.bottom() - 1.0, egui::Stroke::new(1.0, t.accent));
                x += 4.0;
            }
            if hover.is_some_and(|pos| rect.contains(pos)) {
                meaning = Some(span);
            }
        }
    }
    if let Some(span) = meaning {
        response.on_hover_ui(|ui| {
            ui.label(RichText::new(&span.word).font(theme::semibold(theme::SMALL)));
            ui.label(tr(span.meaning));
        });
    }
}

fn code_block(ui: &mut Ui, code: &str, t: &Tokens) {
    egui::Frame::new().fill(t.code_bg).corner_radius(t.r()).inner_margin(theme::pad::PANEL).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.add(egui::Label::new(RichText::new(code.trim_end()).font(theme::mono(theme::CAPTION)).color(t.text)).wrap());
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #825: the person's message and the answer each have a button that copies all of it.
    #[test]
    fn a_message_is_copied_whole() {
        use egui_kittest::{Harness, kittest::Queryable};
        let text = "Run `cargo build` in the app folder,\nthen open it.";
        for item in [ChatItem::User(text.into()), ChatItem::Assistant { text: text.into(), backend: None, streaming: false }] {
            let mut h = Harness::builder().build_ui(move |ui| {
                theme::install_fonts(ui.ctx());
                item_ui(ui, &item, false, false, false, &mut Vec::new());
            });
            h.get_by_label("Copy the message").click();
            h.step();
            let commands = &h.output().platform_output.commands;
            assert!(commands.iter().any(|c| matches!(c, egui::OutputCommand::CopyText(t) if t == text)), "{commands:?}");
        }
    }

    #[test]
    fn events_fold_into_a_tidy_conversation() {
        let mut chat = vec![ChatItem::User("hi".into())];
        apply_event(&mut chat, AgentEvent::Status { text: "Looking…".into() });
        apply_event(&mut chat, AgentEvent::Status { text: "Still looking…".into() });
        assert_eq!(chat.len(), 2);
        apply_event(&mut chat, AgentEvent::TextDelta { text: "Hel".into() });
        apply_event(&mut chat, AgentEvent::TextDelta { text: "lo".into() });
        assert_eq!(chat.len(), 2, "status replaced by the answer");
        apply_event(&mut chat, AgentEvent::ToolStarted { call_id: "c1".into(), tool: "core_target_triage".into(), input: Value::Null });
        apply_event(
            &mut chat,
            AgentEvent::ToolFinished {
                call_id: "c1".into(),
                tool: "core_target_triage".into(),
                ok: true,
                summary: "done".into(),
                evidence_id: Some("ev".into()),
            },
        );
        apply_event(
            &mut chat,
            AgentEvent::ConsentNeeded { call_id: "c2".into(), tool: "run".into(), title: "Run it".into(), explanation: "runs".into(), subagent_id: None },
        );
        apply_event(
            &mut chat,
            AgentEvent::TurnDone {
                backend: "Claude".into(),
                input_tokens: 1,
                output_tokens: 2,
                tokens_unknown: false,
                cost_usd: None,
                cost_is_estimate: false,
            },
        );
        match &chat[1] {
            ChatItem::Assistant { text, streaming, backend } => {
                assert_eq!(text, "Hello");
                assert!(!streaming);
                assert_eq!(backend.as_deref(), Some("Claude"));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(&chat[2], ChatItem::Tool { ok: Some(true), evidence_id: Some(_), .. }));
        assert!(matches!(&chat[3], ChatItem::Consent { answer: None, .. }));
    }

    #[test]
    fn every_kind_has_suggestions() {
        for k in [TargetKind::Elf, TargetKind::Apk, TargetKind::Asar, TargetKind::Text, TargetKind::Unknown, TargetKind::Directory] {
            assert!(suggestions(Some(k)).len() >= 2);
        }
        assert!(!suggestions(None).is_empty());
        assert!(describe_value(&serde_json::json!({"a_b": 1})).contains("a b"));
    }
}
