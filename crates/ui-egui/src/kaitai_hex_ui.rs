//! Kaitai Struct binary tree <-> Hex viewer bidirectional linkage (`format_kaitai_inspect`).
//!
//! Renders a collapsible Kaitai field tree alongside the Workbench Hex view:
//! - Automatically picks up the latest `format_kaitai_inspect` evidence from the session ledger.
//! - Clicking a tree node highlights its byte range `[start..end)` in both the Hex and ASCII
//!   columns, scrolls the Hex view to `start`, and displays the field path, range and decoded
//!   value in a status bar.
//! - Clicking any byte in the Hex or ASCII columns reverse-looks up the deepest Kaitai field
//!   covering that offset, expands its ancestor chain, and highlights it in the tree.

use crate::i18n::{tr, trf};
use crate::state::{CenterTab, UiState};
use crate::theme::{self, Tokens};
use crate::{CraftApp, icons, widgets};
use craft_anything_engine::evidence::Evidence;
use egui::{RichText, Sense, Stroke, Ui, Vec2};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// One flat parsed Kaitai field record extracted from real `format_kaitai_inspect` JSON output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KaitaiFieldItem {
    pub path: String,
    pub field_type: String,
    pub value_preview: String,
    pub start: Option<usize>,
    pub end: Option<usize>,
}

/// One node in the hierarchical Kaitai structure tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KaitaiTreeNode {
    pub path: String,
    pub name: String,
    pub field_type: Option<String>,
    pub value_preview: Option<String>,
    pub start: Option<usize>,
    pub end: Option<usize>,
    pub children: Vec<KaitaiTreeNode>,
}

impl KaitaiTreeNode {
    /// Byte length of `[start..end)` when both bounds are present and ordered.
    pub fn byte_len(&self) -> Option<usize> {
        match (self.start, self.end) {
            (Some(s), Some(e)) => Some(e.saturating_sub(s)),
            _ => None,
        }
    }

    /// True when `offset` falls inside this node's byte range `[start..end)`.
    pub fn contains_offset(&self, offset: usize) -> bool {
        match (self.start, self.end) {
            (Some(s), Some(e)) if e > s => offset >= s && offset < e,
            (Some(s), Some(e)) if e == s => offset == s,
            (Some(s), None) => offset == s,
            _ => false,
        }
    }

    /// Inclusive start and exclusive end range suitable for Hex highlighting.
    pub fn highlight_range(&self) -> Option<(usize, usize)> {
        match (self.start, self.end) {
            (Some(s), Some(e)) if e > s => Some((s, e)),
            (Some(s), Some(_)) => Some((s, s.saturating_add(1))),
            (Some(s), None) => Some((s, s.saturating_add(1))),
            _ => None,
        }
    }
}

/// One parsed sample inside a `format_kaitai_inspect` evidence record.
#[derive(Debug, Clone, PartialEq)]
pub struct KaitaiParsedSampleView {
    pub label: String,
    pub sample_size: Option<usize>,
    pub consumed_bytes: Option<usize>,
    pub trailing_bytes: Option<usize>,
    pub truncated: bool,
    pub roots: Vec<KaitaiTreeNode>,
    pub field_count: usize,
}

/// Extracted Kaitai inspection snapshot ready for rendering beside Hex.
#[derive(Debug, Clone, PartialEq)]
pub struct KaitaiDocumentView {
    pub evidence_id: String,
    pub schema_name: String,
    pub action: String,
    pub status: String,
    pub samples: Vec<KaitaiParsedSampleView>,
    pub missing_dependency: Option<String>,
}

/// Persistent UI state owned by `CraftApp` for the Hex <-> Kaitai split view.
#[derive(Debug, Clone)]
pub struct KaitaiHexState {
    pub tree_open: bool,
    pub selected_sample_idx: usize,
    pub selected_path: Option<String>,
    pub selected_range: Option<(usize, usize)>,
    pub selected_type: Option<String>,
    pub selected_value: Option<String>,
    pub expanded_paths: BTreeSet<String>,
    pub scroll_tree_to: Option<String>,
    pub filter: String,
}

impl Default for KaitaiHexState {
    fn default() -> Self {
        Self {
            tree_open: true,
            selected_sample_idx: 0,
            selected_path: None,
            selected_range: None,
            selected_type: None,
            selected_value: None,
            expanded_paths: BTreeSet::new(),
            scroll_tree_to: None,
            filter: String::new(),
        }
    }
}

fn format_value_preview(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => {
            if s.chars().count() > 64 {
                let mut out: String = s.chars().take(61).collect();
                out.push('…');
                out
            } else {
                s.clone()
            }
        }
        other => {
            let s = other.to_string();
            if s.chars().count() > 64 {
                let mut out: String = s.chars().take(61).collect();
                out.push('…');
                out
            } else {
                s
            }
        }
    }
}

fn parse_field_array(arr: &[Value]) -> Vec<KaitaiFieldItem> {
    arr.iter()
        .filter_map(|item| {
            let obj = item.as_object()?;
            let path = obj.get("path").and_then(Value::as_str)?.trim().to_string();
            if path.is_empty() {
                return None;
            }
            let field_type = obj.get("type").or_else(|| obj.get("field_type")).and_then(Value::as_str).unwrap_or("unknown").to_string();
            let value_preview = obj.get("value").map(format_value_preview).unwrap_or_default();
            let start = obj.get("start").and_then(Value::as_u64).map(|n| n as usize);
            let end = obj.get("end").and_then(Value::as_u64).map(|n| n as usize);
            Some(KaitaiFieldItem { path, field_type, value_preview, start, end })
        })
        .collect()
}

/// Build an indented hierarchical tree from flat dot-separated Kaitai field paths.
///
/// Container nodes without explicit bounds inherit the enclosing `[min(start)..max(end)]` span
/// of their descendants so clicking a parent struct highlights its full byte span in Hex.
pub fn build_kaitai_tree(fields: &[KaitaiFieldItem]) -> Vec<KaitaiTreeNode> {
    #[derive(Default)]
    struct BuilderNode {
        path: String,
        name: String,
        field_type: Option<String>,
        value_preview: Option<String>,
        start: Option<usize>,
        end: Option<usize>,
        child_order: Vec<String>,
        children: BTreeMap<String, BuilderNode>,
    }

    fn insert_field(map: &mut BTreeMap<String, BuilderNode>, order: &mut Vec<String>, segments: &[&str], prefix: &str, field: &KaitaiFieldItem) {
        let Some((&head, tail)) = segments.split_first() else { return };
        let full_path = if prefix.is_empty() { head.to_string() } else { format!("{prefix}.{head}") };
        if !map.contains_key(head) {
            order.push(head.to_string());
            map.insert(head.to_string(), BuilderNode { path: full_path.clone(), name: head.to_string(), ..Default::default() });
        }
        let Some(entry) = map.get_mut(head) else { return };
        if tail.is_empty() {
            entry.field_type = Some(field.field_type.clone());
            entry.value_preview = Some(field.value_preview.clone());
            entry.start = field.start;
            entry.end = field.end;
        } else {
            insert_field(&mut entry.children, &mut entry.child_order, tail, &full_path, field);
        }
    }

    fn finalize(mut node: BuilderNode) -> KaitaiTreeNode {
        let mut children = Vec::with_capacity(node.child_order.len());
        for key in node.child_order {
            if let Some(child) = node.children.remove(&key) {
                children.push(finalize(child));
            }
        }
        // Derive container byte bounds from children when not explicitly reported.
        if node.start.is_none() || node.end.is_none() {
            let mut min_start: Option<usize> = node.start;
            let mut max_end: Option<usize> = node.end;
            for c in &children {
                if let Some(cs) = c.start {
                    min_start = Some(min_start.map_or(cs, |cur| cur.min(cs)));
                }
                if let Some(ce) = c.end {
                    max_end = Some(max_end.map_or(ce, |cur| cur.max(ce)));
                }
            }
            if node.start.is_none() {
                node.start = min_start;
            }
            if node.end.is_none() {
                node.end = max_end;
            }
        }
        KaitaiTreeNode {
            path: node.path,
            name: node.name,
            field_type: node.field_type,
            value_preview: node.value_preview,
            start: node.start,
            end: node.end,
            children,
        }
    }

    let mut root_map = BTreeMap::new();
    let mut root_order = Vec::new();
    for f in fields {
        let segs: Vec<&str> = f.path.split('.').filter(|s| !s.is_empty()).collect();
        if !segs.is_empty() {
            insert_field(&mut root_map, &mut root_order, &segs, "", f);
        }
    }
    let mut roots = Vec::with_capacity(root_order.len());
    for key in root_order {
        if let Some(node) = root_map.remove(&key) {
            roots.push(finalize(node));
        }
    }
    roots
}

/// Find a node by its exact dotted path.
pub fn find_node_by_path<'a>(roots: &'a [KaitaiTreeNode], path: &str) -> Option<&'a KaitaiTreeNode> {
    for node in roots {
        if node.path == path {
            return Some(node);
        }
        if let Some(found) = find_node_by_path(&node.children, path) {
            return Some(found);
        }
    }
    None
}

/// Reverse-lookup the deepest Kaitai field covering `offset`.
///
/// Returns `(matched_node, ancestor_paths)` so callers can expand every ancestor and highlight
/// the narrowest matching leaf/field.
pub fn deepest_field_for_offset(roots: &[KaitaiTreeNode], offset: usize) -> Option<(&KaitaiTreeNode, Vec<String>)> {
    fn search<'a>(
        nodes: &'a [KaitaiTreeNode],
        offset: usize,
        depth: usize,
        ancestors: &mut Vec<String>,
        best: &mut Option<(&'a KaitaiTreeNode, usize, usize, Vec<String>)>,
    ) {
        for node in nodes {
            let matches_self = node.contains_offset(offset);
            if matches_self {
                let span = node.byte_len().unwrap_or(usize::MAX);
                let better = match best {
                    None => true,
                    Some((_, best_depth, best_span, _)) => depth > *best_depth || (depth == *best_depth && span < *best_span),
                };
                if better {
                    *best = Some((node, depth, span, ancestors.clone()));
                }
            }
            if !node.children.is_empty() {
                ancestors.push(node.path.clone());
                search(&node.children, offset, depth + 1, ancestors, best);
                ancestors.pop();
            }
        }
    }
    let mut ancestors = Vec::new();
    let mut best = None;
    search(roots, offset, 0, &mut ancestors, &mut best);
    best.map(|(node, _, _, chain)| (node, chain))
}

/// Extract a structured `KaitaiDocumentView` from a real `format_kaitai_inspect` evidence record.
pub fn extract_kaitai_document(ev: &Evidence) -> Option<KaitaiDocumentView> {
    if ev.operation != "format_kaitai_inspect" {
        return None;
    }
    let obj = ev.result.as_object()?;
    let action = obj.get("action").and_then(Value::as_str).unwrap_or("parse").to_string();
    let status = obj.get("status").and_then(Value::as_str).unwrap_or("ok").to_string();
    let schema_name = obj
        .get("ksy_meta")
        .or_else(|| obj.get("meta"))
        .and_then(|m| m.get("id").or_else(|| m.get("entry_class")))
        .and_then(Value::as_str)
        .or(ev.subject.name.as_deref())
        .unwrap_or("kaitai")
        .to_string();
    let missing_dependency =
        obj.get("missing_dependency").and_then(|d| d.get("message").or_else(|| d.get("dependency")).and_then(Value::as_str)).map(str::to_string);

    let mut samples = Vec::new();

    // 1. Live worker response shape: `result.worker_response.results[*].fields`
    if let Some(results) = obj.get("worker_response").and_then(|w| w.get("results")).and_then(Value::as_array) {
        for item in results {
            let fields = item.get("fields").and_then(Value::as_array).map(|a| parse_field_array(a)).unwrap_or_default();
            if fields.is_empty() {
                continue;
            }
            let label = item.get("sample_path").or_else(|| item.get("sample_label")).and_then(Value::as_str).unwrap_or("sample").to_string();
            let sample_size = item.get("sample_size").and_then(Value::as_u64).map(|v| v as usize);
            let consumed_bytes = item.get("consumed_bytes").and_then(Value::as_u64).map(|v| v as usize);
            let trailing_bytes = item.get("trailing_bytes").and_then(Value::as_u64).map(|v| v as usize);
            let truncated = item.get("truncated").and_then(Value::as_bool).unwrap_or(false);
            let field_count = fields.len();
            samples.push(KaitaiParsedSampleView {
                label,
                sample_size,
                consumed_bytes,
                trailing_bytes,
                truncated,
                roots: build_kaitai_tree(&fields),
                field_count,
            });
        }
    }

    // 2. Direct `samples` / `parsed_samples` array shape
    if samples.is_empty() {
        for key in ["samples", "parsed_samples"] {
            if let Some(arr) = obj.get(key).and_then(Value::as_array) {
                for item in arr {
                    let fields = item.get("fields").and_then(Value::as_array).map(|a| parse_field_array(a)).unwrap_or_default();
                    if fields.is_empty() {
                        continue;
                    }
                    let label = item.get("sample_label").or_else(|| item.get("sample_path")).and_then(Value::as_str).unwrap_or("sample").to_string();
                    let sample_size = item.get("sample_size").and_then(Value::as_u64).map(|v| v as usize);
                    let consumed_bytes = item.get("consumed_bytes").and_then(Value::as_u64).map(|v| v as usize);
                    let trailing_bytes = item.get("trailing_bytes").and_then(Value::as_u64).map(|v| v as usize);
                    let truncated = item.get("truncated").and_then(Value::as_bool).unwrap_or(false);
                    let field_count = fields.len();
                    samples.push(KaitaiParsedSampleView {
                        label,
                        sample_size,
                        consumed_bytes,
                        trailing_bytes,
                        truncated,
                        roots: build_kaitai_tree(&fields),
                        field_count,
                    });
                }
            }
        }
    }

    // 3. Top-level `fields` array shape (fallback for single-sample parsed payloads)
    if samples.is_empty()
        && let Some(arr) = obj.get("fields").and_then(Value::as_array)
    {
        let fields = parse_field_array(arr);
        if !fields.is_empty() {
            let field_count = fields.len();
            samples.push(KaitaiParsedSampleView {
                label: schema_name.clone(),
                sample_size: obj.get("sample_size").and_then(Value::as_u64).map(|v| v as usize),
                consumed_bytes: obj.get("consumed_bytes").and_then(Value::as_u64).map(|v| v as usize),
                trailing_bytes: obj.get("trailing_bytes").and_then(Value::as_u64).map(|v| v as usize),
                truncated: obj.get("truncated").and_then(Value::as_bool).unwrap_or(false),
                roots: build_kaitai_tree(&fields),
                field_count,
            });
        }
    }

    Some(KaitaiDocumentView { evidence_id: ev.id.clone(), schema_name, action, status, samples, missing_dependency })
}

/// Find the most relevant `format_kaitai_inspect` document in the session ledger (preferring the
/// newest record with parsed fields).
pub fn latest_kaitai_document(ledger: &[Evidence]) -> Option<KaitaiDocumentView> {
    let mut fallback = None;
    for ev in ledger {
        if let Some(doc) = extract_kaitai_document(ev) {
            if !doc.samples.is_empty() {
                return Some(doc);
            }
            if fallback.is_none() {
                fallback = Some(doc);
            }
        }
    }
    fallback
}

/// Select a Kaitai tree node and synchronize Hex highlight + scroll target.
pub fn select_kaitai_node(state: &mut KaitaiHexState, ui_state: &mut UiState, node: &KaitaiTreeNode) {
    state.selected_path = Some(node.path.clone());
    state.selected_range = node.highlight_range();
    state.selected_type = node.field_type.clone();
    state.selected_value = node.value_preview.clone();
    if let Some((start, _)) = state.selected_range {
        ui_state.hex_jump_offset = Some(start as u64);
        ui_state.hex_selected_offset = Some(start as u64);
    }
}

/// Select a byte offset in Hex and reverse-lookup the deepest Kaitai field covering it.
pub fn select_hex_offset(state: &mut KaitaiHexState, ui_state: &mut UiState, roots: &[KaitaiTreeNode], offset: usize) {
    ui_state.hex_selected_offset = Some(offset as u64);
    if let Some((matched, ancestors)) = deepest_field_for_offset(roots, offset) {
        for anc in ancestors {
            state.expanded_paths.insert(anc);
        }
        state.selected_path = Some(matched.path.clone());
        state.selected_range = matched.highlight_range();
        state.selected_type = matched.field_type.clone();
        state.selected_value = matched.value_preview.clone();
        state.scroll_tree_to = Some(matched.path.clone());
    } else {
        state.selected_path = None;
        state.selected_range = None;
        state.selected_type = None;
        state.selected_value = None;
    }
}

/// Render the Hex viewer with its collapsible Kaitai structure tree side panel.
pub fn show_hex_with_kaitai(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    let Some(target) = app.view.active_target().cloned() else { return };
    let bytes = target.bytes.clone();
    if bytes.is_empty() {
        widgets::empty_state(ui, "folder", "A folder has no bytes of its own", "Open one of the files inside it to see its bytes.");
        return;
    }

    let doc = latest_kaitai_document(&app.view.ledger);
    let active_roots: Vec<KaitaiTreeNode> = doc
        .as_ref()
        .and_then(|d| {
            if d.samples.is_empty() {
                None
            } else {
                let idx = app.kaitai_hex.selected_sample_idx.min(d.samples.len().saturating_sub(1));
                Some(d.samples[idx].roots.clone())
            }
        })
        .unwrap_or_default();

    // Top bar: file meta, Kaitai toggle, Run Kaitai button, Go-to-offset input.
    let goto_id = ui.id().with("hex-goto");
    let mut goto: String = ui.data_mut(|d| d.get_temp::<String>(goto_id).unwrap_or_default());
    let mut scroll_to: Option<usize> = None;
    if let Some(off) = app.state.hex_jump_offset.take() {
        let clamped = (off as usize).min(bytes.len().saturating_sub(1));
        scroll_to = Some(clamped / 16);
        app.state.hex_selected_offset = Some(clamped as u64);
        goto = format!("0x{clamped:x}");
        // Keep Kaitai selection aligned when jumping from an external locator.
        if app.kaitai_hex.selected_range.is_none_or(|(s, e)| clamped < s || clamped >= e) && !active_roots.is_empty() {
            select_hex_offset(&mut app.kaitai_hex, &mut app.state, &active_roots, clamped);
        }
    }

    let mut open_kaitai_form = false;
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(format!("{} · {}", target.name, crate::human_bytes(bytes.len()))).font(theme::medium(theme::CAPTION)));
        if widgets::secondary(ui, Some("list-tree"), if app.kaitai_hex.tree_open { "Hide Kaitai tree" } else { "Show Kaitai tree" }).clicked() {
            app.kaitai_hex.tree_open = !app.kaitai_hex.tree_open;
        }
        if widgets::secondary(ui, Some("file-code"), "Run Kaitai inspect").clicked() {
            open_kaitai_form = true;
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let r = widgets::named(
                ui.add(
                    egui::TextEdit::singleline(&mut goto)
                        .hint_text(tr("Go to offset (0x…)"))
                        .desired_width(150.0)
                        .font(theme::mono(theme::CODE))
                        .frame(widgets::text_field_frame_compact(&t)),
                ),
                "Go to offset",
            );
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                let s = goto.trim().trim_start_matches("0x").trim_start_matches("0X");
                if let Ok(off) = usize::from_str_radix(s, 16) {
                    let clamped = off.min(bytes.len().saturating_sub(1));
                    scroll_to = Some(clamped / 16);
                    select_hex_offset(&mut app.kaitai_hex, &mut app.state, &active_roots, clamped);
                }
            }
        });
    });
    ui.data_mut(|d| d.insert_temp(goto_id, goto));

    // Active Kaitai field selection banner.
    if let Some(path) = app.kaitai_hex.selected_path.clone() {
        ui.add_space(theme::space::XS);
        egui::Frame::new().fill(t.accent_soft).stroke(Stroke::new(1.0, t.accent)).corner_radius(t.r_sm()).inner_margin(theme::pad::FIELD_COMPACT).show(
            ui,
            |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    icons::show(ui, "list-tree", theme::icon::SM, t.accent_ink);
                    ui.label(RichText::new(tr("Kaitai field")).color(t.text_dim).size(theme::TINY));
                    ui.label(RichText::new(&path).font(theme::mono(theme::CODE)).color(t.text));
                    if let Some(ft) = &app.kaitai_hex.selected_type {
                        widgets::pill(ui, ft, t.accent_ink, t.card);
                    }
                    if let Some((s, e)) = app.kaitai_hex.selected_range {
                        let len = e.saturating_sub(s);
                        widgets::pill(ui, &format!("[0x{s:x}..0x{e:x}] ({len} B)"), t.text, t.card);
                    }
                    if let Some(val) = &app.kaitai_hex.selected_value
                        && !val.is_empty()
                    {
                        ui.label(RichText::new(format!("= {val}")).font(theme::mono(theme::CODE)).color(t.accent_ink));
                    }
                });
            },
        );
    }

    ui.add_space(theme::space::SM);

    // Split area: optional collapsible Kaitai tree sidebar on the left + Hex dump on the right.
    let mut clicked_node: Option<KaitaiTreeNode> = None;
    let mut clicked_hex_byte: Option<usize> = None;
    let mut hex_action: Option<(crate::workbench::ReQuickAction, u64)> = None;

    let avail = ui.available_size();
    let tree_w = if app.kaitai_hex.tree_open { (avail.x * 0.34).clamp(220.0, 360.0) } else { 0.0 };

    ui.horizontal_top(|ui| {
        if app.kaitai_hex.tree_open {
            ui.allocate_ui_with_layout(Vec2::new(tree_w, avail.y.max(120.0)), egui::Layout::top_down(egui::Align::Min), |ui| {
                render_kaitai_sidebar(ui, &t, doc.as_ref(), &mut app.kaitai_hex, &mut clicked_node, &mut open_kaitai_form);
            });
            ui.add_space(theme::space::SM);
        }

        let hex_w = (avail.x - if app.kaitai_hex.tree_open { tree_w + theme::space::SM } else { 0.0 }).max(240.0);
        ui.allocate_ui_with_layout(Vec2::new(hex_w, avail.y.max(120.0)), egui::Layout::top_down(egui::Align::Min), |ui| {
            render_hex_dump(
                ui,
                &t,
                &bytes,
                HexViewSelection {
                    scroll_to,
                    selected_byte: app.state.hex_selected_offset.map(|o| o as usize),
                    highlight_range: app.kaitai_hex.selected_range,
                },
                &mut clicked_hex_byte,
                &mut hex_action,
            );
        });
    });

    if let Some(node) = clicked_node {
        select_kaitai_node(&mut app.kaitai_hex, &mut app.state, &node);
    }
    if let Some(byte_off) = clicked_hex_byte {
        select_hex_offset(&mut app.kaitai_hex, &mut app.state, &active_roots, byte_off);
    }
    if let Some((action, off)) = hex_action {
        let ctx = crate::workbench::ReActionContext {
            target_name: target.name,
            target_sha256: target.sha256,
            symbol: app.kaitai_hex.selected_path.clone(),
            address: Some(format!("0x{off:x}")),
            tab: CenterTab::Hex,
            evidence_id: doc.map(|d| d.evidence_id),
        };
        app.trigger_re_quick_action(action, ctx);
    }
    if open_kaitai_form {
        app.open_toolbox_tool("format_kaitai_inspect");
    }
}

fn render_kaitai_sidebar(
    ui: &mut Ui,
    t: &Tokens,
    doc: Option<&KaitaiDocumentView>,
    state: &mut KaitaiHexState,
    clicked_node: &mut Option<KaitaiTreeNode>,
    open_kaitai_form: &mut bool,
) {
    widgets::panel(t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.set_min_height(ui.available_height());
        ui.horizontal(|ui| {
            icons::show(ui, "list-tree", theme::icon::SM, t.accent);
            ui.label(theme::label_text(&tr("Kaitai structure tree"), theme::CAPTION).color(t.text));
        });
        ui.add_space(theme::space::XS);

        let Some(doc) = doc else {
            widgets::empty_state(
                ui,
                "file-code",
                "No Kaitai parse yet",
                "Run format_kaitai_inspect with a .ksy definition to inspect binary fields beside the Hex view.",
            );
            ui.vertical_centered(|ui| {
                if widgets::primary_icon(ui, Some("play"), "Run Kaitai inspect", true).clicked() {
                    *open_kaitai_form = true;
                }
            });
            return;
        };

        ui.horizontal_wrapped(|ui| {
            widgets::pill(ui, &doc.schema_name, t.accent_ink, t.raised);
            widgets::pill(ui, &doc.status, if doc.status == "ok" { t.success } else { t.warning }, t.raised);
        });

        if let Some(dep) = &doc.missing_dependency {
            ui.add_space(theme::space::XS);
            ui.label(RichText::new(dep).color(t.warning).size(theme::CAPTION));
        }

        if doc.samples.is_empty() {
            ui.add_space(theme::space::SM);
            ui.label(
                RichText::new(tr("The latest Kaitai record has no parsed field ranges. Run parse or validate on a binary sample."))
                    .color(t.text_dim)
                    .size(theme::CAPTION),
            );
            ui.add_space(theme::space::XS);
            if widgets::secondary(ui, Some("file-code"), "Open Kaitai form").clicked() {
                *open_kaitai_form = true;
            }
            return;
        }

        if doc.samples.len() > 1 {
            ui.add_space(theme::space::XS);
            let cur = state.selected_sample_idx.min(doc.samples.len().saturating_sub(1));
            widgets::combo(ui, widgets::dropdown("kaitai-sample-pick"), ui.available_width(), &doc.samples[cur].label, |ui| {
                for (idx, s) in doc.samples.iter().enumerate() {
                    if ui.selectable_label(idx == cur, &s.label).clicked() {
                        state.selected_sample_idx = idx;
                    }
                }
            });
        }

        let sample_idx = state.selected_sample_idx.min(doc.samples.len().saturating_sub(1));
        let sample = &doc.samples[sample_idx];

        ui.add_space(theme::space::XS);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(trf("{n} fields", &[("n", &sample.field_count.to_string())])).color(t.text_dim).size(theme::TINY));
            if let (Some(consumed), Some(total)) = (sample.consumed_bytes, sample.sample_size) {
                let pct = if total == 0 { 100.0 } else { (consumed.min(total) as f64 / total as f64) * 100.0 };
                widgets::pill(ui, &format!("{consumed}/{total} B ({pct:.0}%)"), t.text_dim, t.raised);
            }
            if sample.trailing_bytes.unwrap_or(0) > 0 {
                widgets::pill(ui, &trf("+{n} trailing", &[("n", &sample.trailing_bytes.unwrap_or(0).to_string())]), t.warning, t.raised);
            }
            if sample.truncated {
                widgets::pill(ui, &tr("Truncated"), t.warning, t.raised);
            }
        });

        ui.add_space(theme::space::XS);
        widgets::named(
            ui.add(
                egui::TextEdit::singleline(&mut state.filter)
                    .hint_text(tr("Filter fields…"))
                    .desired_width(f32::INFINITY)
                    .frame(widgets::text_field_frame_compact(t)),
            ),
            "Filter Kaitai fields",
        );
        ui.add_space(theme::space::XS);

        let filter_lc = state.filter.trim().to_ascii_lowercase();
        let scroll_target = state.scroll_tree_to.take();

        egui::ScrollArea::vertical().id_salt("kaitai-tree-scroll").auto_shrink([false, false]).show(ui, |ui| {
            let mut ctx = TreeRenderCtx { t, filter_lc: &filter_lc, state, scroll_target: scroll_target.as_deref(), clicked_node };
            for node in &sample.roots {
                render_tree_node(ui, &mut ctx, node, 0);
            }
        });
    });
}

fn node_matches_filter(node: &KaitaiTreeNode, filter_lc: &str) -> bool {
    if filter_lc.is_empty() {
        return true;
    }
    if node.path.to_ascii_lowercase().contains(filter_lc)
        || node.field_type.as_deref().unwrap_or("").to_ascii_lowercase().contains(filter_lc)
        || node.value_preview.as_deref().unwrap_or("").to_ascii_lowercase().contains(filter_lc)
    {
        return true;
    }
    node.children.iter().any(|c| node_matches_filter(c, filter_lc))
}

struct TreeRenderCtx<'a> {
    t: &'a Tokens,
    filter_lc: &'a str,
    state: &'a mut KaitaiHexState,
    scroll_target: Option<&'a str>,
    clicked_node: &'a mut Option<KaitaiTreeNode>,
}

fn render_tree_node(ui: &mut Ui, ctx: &mut TreeRenderCtx<'_>, node: &KaitaiTreeNode, depth: usize) {
    if !node_matches_filter(node, ctx.filter_lc) {
        return;
    }
    let t = ctx.t;
    let has_children = !node.children.is_empty();
    let is_expanded = !ctx.filter_lc.is_empty() || ctx.state.expanded_paths.contains(&node.path);
    let is_selected = ctx.state.selected_path.as_deref() == Some(node.path.as_str());

    let indent = (depth as f32) * 14.0;
    let fill = if is_selected { t.accent_soft } else { egui::Color32::TRANSPARENT };
    let stroke = if is_selected { Stroke::new(1.0, t.accent) } else { Stroke::NONE };

    let row_frame = egui::Frame::new().fill(fill).stroke(stroke).corner_radius(t.r_sm()).inner_margin(theme::pad::TIGHT);
    let frame_resp = row_frame.show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            if indent > 0.0 {
                ui.add_space(indent);
            }
            if has_children {
                let icon_name = if is_expanded { "chevron-down" } else { "chevron-right" };
                if icons::button(ui, icon_name, theme::ControlSize::Small, false, if is_expanded { "Collapse field" } else { "Expand field" }).clicked() {
                    if is_expanded {
                        ctx.state.expanded_paths.remove(&node.path);
                    } else {
                        ctx.state.expanded_paths.insert(node.path.clone());
                    }
                }
            } else {
                ui.add_space(theme::space::LG);
            }

            let mut label_text = node.name.clone();
            if let Some((s, e)) = node.start.zip(node.end) {
                label_text.push_str(&format!(" [0x{s:x}..0x{e:x}]"));
            }
            let btn = ui.add(
                egui::Label::new(RichText::new(&node.name).font(theme::mono(theme::CODE)).color(if is_selected { t.accent_ink } else { t.text }))
                    .sense(Sense::click()),
            );
            btn.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, is_selected, label_text.clone()));
            if btn.clicked() {
                *ctx.clicked_node = Some(node.clone());
            }

            if let Some(ft) = &node.field_type {
                ui.label(RichText::new(ft).font(theme::mono(theme::TINY)).color(t.text_faint));
            }
            if let (Some(s), Some(e)) = (node.start, node.end) {
                let len = e.saturating_sub(s);
                ui.label(RichText::new(format!("[{s:#x}..{e:#x}] {len}B")).font(theme::mono(theme::TINY)).color(t.text_dim));
            }
        });
        if let Some(val) = &node.value_preview
            && !val.is_empty()
        {
            ui.horizontal(|ui| {
                ui.add_space(indent + 24.0);
                ui.add(egui::Label::new(RichText::new(val).font(theme::mono(theme::TINY)).color(t.accent_ink)).truncate());
            });
        }
    });

    if ctx.scroll_target == Some(node.path.as_str()) {
        frame_resp.response.scroll_to_me(Some(egui::Align::Center));
    }

    if has_children && is_expanded {
        for child in &node.children {
            render_tree_node(ui, ctx, child, depth + 1);
        }
    }
}

/// Map a horizontal click offset (in monospace character cells from line start) to a byte column
/// `0..chunk_len` for the standard 16-byte hex dump format:
/// `00000000  00 01 02 03 04 05 06 07  08 09 0a 0b 0c 0d 0e 0f  ................`
pub fn hex_line_column_to_byte(char_col: usize, chunk_len: usize) -> Option<usize> {
    if chunk_len == 0 {
        return None;
    }
    // Offset column is 10 chars ("00000000  ").
    if char_col < 10 {
        return Some(0);
    }
    let rel = char_col - 10;
    // First 8 bytes occupy cols 0..24 (3 chars each: "XX "), plus 1 extra gap at col 24.
    if rel < 24 {
        let idx = rel / 3;
        return Some(idx.min(chunk_len.saturating_sub(1)));
    }
    if rel == 24 {
        return Some(7usize.min(chunk_len.saturating_sub(1)));
    }
    // Bytes 8..16 occupy cols 25..49 (3 chars each).
    if rel < 49 {
        let idx = 8 + (rel - 25) / 3;
        return Some(idx.min(chunk_len.saturating_sub(1)));
    }
    // ASCII column starts at rel == 50 (" " + 16 chars).
    if rel >= 50 {
        let idx = rel - 50;
        if idx < chunk_len {
            return Some(idx);
        }
        return Some(chunk_len.saturating_sub(1));
    }
    Some(chunk_len.saturating_sub(1))
}

struct HexViewSelection {
    scroll_to: Option<usize>,
    selected_byte: Option<usize>,
    highlight_range: Option<(usize, usize)>,
}

fn render_hex_dump(
    ui: &mut Ui,
    t: &Tokens,
    bytes: &[u8],
    sel: HexViewSelection,
    clicked_byte: &mut Option<usize>,
    hex_action: &mut Option<(crate::workbench::ReQuickAction, u64)>,
) {
    let HexViewSelection { scroll_to, selected_byte, highlight_range } = sel;
    let rows = bytes.len().div_ceil(16);
    let row_h = 18.0;
    let f = theme::mono(theme::CODE);
    let char_w = ui.fonts_mut(|fonts| fonts.glyph_width(&f, '0')).max(6.0);

    egui::Frame::new().fill(t.code_bg).corner_radius(t.r()).inner_margin(theme::pad::TIGHT).show(ui, |ui| {
        let mut area = egui::ScrollArea::both().id_salt("hex-dump-scroll").auto_shrink([false, false]);
        if let Some(r) = scroll_to {
            area = area.vertical_scroll_offset(r as f32 * (row_h + ui.spacing().item_spacing.y));
        }
        area.show_rows(ui, row_h, rows, |ui, range| {
            for row in range {
                let start = row * 16;
                let Some(chunk) = bytes.get(start..(start + 16).min(bytes.len())) else { continue };
                let row_in_range = highlight_range.is_some_and(|(s, e)| start < e && start + chunk.len() > s);
                let row_has_cursor = selected_byte.is_some_and(|b| b >= start && b < start + chunk.len());

                let mut job = egui::text::LayoutJob::default();
                let addr_col = if row_has_cursor || row_in_range { t.accent_ink } else { t.text_faint };
                job.append(&format!("{start:08x}  "), 0.0, egui::TextFormat { font_id: f.clone(), color: addr_col, ..Default::default() });

                for (i, b) in chunk.iter().enumerate() {
                    let abs = start + i;
                    let is_cursor = selected_byte == Some(abs);
                    let in_field = highlight_range.is_some_and(|(s, e)| abs >= s && abs < e);
                    let (fg, bg) = if is_cursor {
                        (t.on_accent, t.accent)
                    } else if in_field {
                        (t.accent_ink, t.accent_soft)
                    } else {
                        let col = if *b == 0 {
                            t.text_faint
                        } else if b.is_ascii_graphic() {
                            t.text
                        } else {
                            t.accent_ink
                        };
                        (col, egui::Color32::TRANSPARENT)
                    };
                    job.append(&format!("{b:02x}"), 0.0, egui::TextFormat { font_id: f.clone(), color: fg, background: bg, ..Default::default() });
                    let sep = if i == 7 { "  " } else { " " };
                    let sep_bg = if in_field && highlight_range.is_some_and(|(_, e)| abs + 1 < e) { t.accent_soft } else { egui::Color32::TRANSPARENT };
                    job.append(sep, 0.0, egui::TextFormat { font_id: f.clone(), color: t.text_faint, background: sep_bg, ..Default::default() });
                }
                for i in chunk.len()..16 {
                    job.append(if i == 7 { "    " } else { "   " }, 0.0, egui::TextFormat { font_id: f.clone(), color: t.text, ..Default::default() });
                }
                job.append(" ", 0.0, egui::TextFormat { font_id: f.clone(), color: t.text_dim, ..Default::default() });

                // ASCII column with matching per-byte range highlighting.
                for (i, b) in chunk.iter().enumerate() {
                    let abs = start + i;
                    let is_cursor = selected_byte == Some(abs);
                    let in_field = highlight_range.is_some_and(|(s, e)| abs >= s && abs < e);
                    let ch = if b.is_ascii_graphic() || *b == b' ' { *b as char } else { '·' };
                    let (fg, bg) = if is_cursor {
                        (t.on_accent, t.accent)
                    } else if in_field {
                        (t.accent_ink, t.accent_soft)
                    } else {
                        (t.text_dim, egui::Color32::TRANSPARENT)
                    };
                    let mut buf = [0u8; 4];
                    let s = ch.encode_utf8(&mut buf);
                    job.append(s, 0.0, egui::TextFormat { font_id: f.clone(), color: fg, background: bg, ..Default::default() });
                }

                let resp = ui.add(egui::Label::new(job).sense(Sense::click()));
                if resp.clicked() {
                    let local_idx = resp
                        .interact_pointer_pos()
                        .and_then(|pos| {
                            let dx = (pos.x - resp.rect.left()).max(0.0);
                            let col = (dx / char_w).floor() as usize;
                            hex_line_column_to_byte(col, chunk.len())
                        })
                        .unwrap_or(0);
                    *clicked_byte = Some(start + local_idx);
                }
                let mut act = None;
                resp.context_menu(|ui| crate::workbench::show_re_context_menu(ui, &mut act));
                if let Some(a) = act {
                    *hex_action = Some((a, start as u64));
                }
            }
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_engine::evidence::{Confidence, Environment, EvidenceBuilder, Subject};
    use serde_json::json;

    #[test]
    fn tree_builds_parent_spans_and_reverse_looks_up_deepest_field() {
        let fields = vec![
            KaitaiFieldItem { path: "header.magic".into(), field_type: "bytes".into(), value_preview: "43524654".into(), start: Some(0), end: Some(4) },
            KaitaiFieldItem { path: "header.version".into(), field_type: "u2".into(), value_preview: "1".into(), start: Some(4), end: Some(6) },
            KaitaiFieldItem { path: "payload.data".into(), field_type: "bytes".into(), value_preview: "deadbeef".into(), start: Some(6), end: Some(14) },
        ];
        let roots = build_kaitai_tree(&fields);
        assert_eq!(roots.len(), 2);
        assert_eq!(roots[0].name, "header");
        assert_eq!(roots[0].start, Some(0));
        assert_eq!(roots[0].end, Some(6));
        assert_eq!(roots[0].byte_len(), Some(6));

        let (matched, ancestors) = deepest_field_for_offset(&roots, 5).expect("offset 5 matches header.version");
        assert_eq!(matched.path, "header.version");
        assert_eq!(ancestors, vec!["header".to_string()]);

        let mut kh = KaitaiHexState::default();
        let mut ui_state = UiState::default();
        select_hex_offset(&mut kh, &mut ui_state, &roots, 5);
        assert_eq!(kh.selected_path.as_deref(), Some("header.version"));
        assert_eq!(kh.selected_range, Some((4, 6)));
        assert!(kh.expanded_paths.contains("header"));

        select_kaitai_node(&mut kh, &mut ui_state, &roots[0]);
        assert_eq!(kh.selected_path.as_deref(), Some("header"));
        assert_eq!(kh.selected_range, Some((0, 6)));
        assert_eq!(ui_state.hex_jump_offset, Some(0));
    }

    #[test]
    fn extracts_worker_response_and_maps_hex_columns() {
        let ev = EvidenceBuilder::new(
            "format_kaitai_inspect",
            Subject { kind: "format".into(), sha256: None, name: Some("demo_pkt".into()) },
            Environment::builtin(false),
        )
        .summary("Parsed demo_pkt")
        .confidence(Confidence::Derived)
        .result(json!({
            "action": "parse",
            "status": "ok",
            "ksy_meta": { "id": "demo_pkt" },
            "worker_response": {
                "results": [{
                    "sample_path": "sample.bin",
                    "sample_size": 16,
                    "consumed_bytes": 12,
                    "trailing_bytes": 4,
                    "truncated": false,
                    "fields": [
                        { "path": "hdr.tag", "type": "u4", "value": 42, "start": 0, "end": 4 },
                        { "path": "hdr.len", "type": "u2", "value": 6, "start": 4, "end": 6 }
                    ]
                }]
            }
        }))
        .build()
        .unwrap();
        let doc = extract_kaitai_document(&ev).expect("doc");
        assert_eq!(doc.schema_name, "demo_pkt");
        assert_eq!(doc.samples.len(), 1);
        assert_eq!(doc.samples[0].field_count, 2);
        assert_eq!(hex_line_column_to_byte(10, 16), Some(0));
        assert_eq!(hex_line_column_to_byte(13, 16), Some(1));
        assert_eq!(hex_line_column_to_byte(35, 16), Some(8));
        assert_eq!(hex_line_column_to_byte(60, 16), Some(0));
        assert_eq!(hex_line_column_to_byte(65, 16), Some(5));
    }
}
