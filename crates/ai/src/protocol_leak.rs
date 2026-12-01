//! Detection and bounded recovery for tool-protocol leaks in model text output.
//!
//! Models occasionally emit tool-call markup as plain assistant text (for example
//! `[tool_use id=... name=...]`, `<tool_use ...>`, `<tool_call>...</tool_call>`,
//! `<|DSML|invoke ...>`) or malformed tool names instead of structured tool calls.
//!
//! Safety invariants:
//! - Plain-text protocol leaks are NEVER executed as tool calls.
//! - Quoted examples (Markdown fenced code blocks, inline backticks, and blockquotes) are inert.
//! - Malformed tool names or leaked markup produce structured diagnostics with `executed: false`.
//! - Recovery is strictly bounded; persistent leaks fail explicitly instead of looping or
//!   silently stopping as success.

use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

/// Maximum characters included in a diagnostic snippet of leaked protocol text.
const MAX_SNIPPET_CHARS: usize = 240;

/// Kind of leaked tool-protocol artifact detected in assistant text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolLeakKind {
    BracketToolUse,
    BracketFunctionCall,
    XmlToolUse,
    XmlToolCall,
    DsmlInvoke,
    MalformedToolName,
}

/// One detected protocol leak or malformed tool invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolLeak {
    pub kind: ProtocolLeakKind,
    /// Always `false`: leaked markup is never executed.
    pub executed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_name: Option<String>,
    pub raw_snippet: String,
    pub reason: String,
}

static BRACKET_TOOL_USE_RE: LazyLock<Option<regex::Regex>> = LazyLock::new(|| regex::Regex::new(r#"(?i)\[\s*(tool_use|tool_call)\b([^\]]*)\]"#).ok());
static BRACKET_FUNCTION_CALL_RE: LazyLock<Option<regex::Regex>> = LazyLock::new(|| regex::Regex::new(r#"(?i)\[\s*function_call\b([^\]]*)\]"#).ok());
static XML_TOOL_USE_RE: LazyLock<Option<regex::Regex>> = LazyLock::new(|| regex::Regex::new(r#"(?is)<\s*tool_use\b([^>]*)>"#).ok());
static XML_TOOL_CALL_RE: LazyLock<Option<regex::Regex>> = LazyLock::new(|| regex::Regex::new(r#"(?is)<\s*(tool_call|invoke|function_call)\b([^>]*)>"#).ok());
static DSML_INVOKE_RE: LazyLock<Option<regex::Regex>> = LazyLock::new(|| regex::Regex::new(r#"(?is)<[|｜]DSML[|｜]\s*invoke\b([^>]*)>"#).ok());
static ATTR_NAME_RE: LazyLock<Option<regex::Regex>> = LazyLock::new(|| regex::Regex::new(r#"(?i)\bname\s*=\s*["']?([A-Za-z0-9_.:/\-]+)["']?"#).ok());
static JSON_NAME_RE: LazyLock<Option<regex::Regex>> = LazyLock::new(|| regex::Regex::new(r#""name"\s*:\s*"([^"]{1,120})""#).ok());

/// Strip Markdown fenced code blocks, blockquote lines, and inline backtick code spans so quoted
/// prose examples never trigger false-positive protocol leak detection.
pub fn strip_markdown_quoted_regions(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_fence: Option<char> = None;
    let mut fence_len: usize = 0;

    for raw_line in input.split_inclusive('\n') {
        let line_no_nl = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed = line_no_nl.trim_start();

        if let Some(fence_ch) = in_fence {
            let run = trimmed.chars().take_while(|&c| c == fence_ch).count();
            if run >= fence_len && trimmed[run..].trim().is_empty() {
                in_fence = None;
                fence_len = 0;
            }
            out.push('\n');
            continue;
        }

        if let Some(first) = trimmed.chars().next()
            && (first == '`' || first == '~')
        {
            let run = trimmed.chars().take_while(|&c| c == first).count();
            if run >= 3 {
                in_fence = Some(first);
                fence_len = run;
                out.push('\n');
                continue;
            }
        }

        // Ignore Markdown blockquote lines (`> ...`).
        if trimmed.starts_with('>') {
            out.push('\n');
            continue;
        }

        out.push_str(&strip_inline_code_spans(line_no_nl));
        if raw_line.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

fn strip_inline_code_spans(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let mut ticks = 0;
            while i + ticks < bytes.len() && bytes[i + ticks] == b'`' {
                ticks += 1;
            }
            let content_start = i + ticks;
            // Search for a matching closing sequence of exact length `ticks`.
            let mut j = content_start;
            let mut closed = None;
            while j < bytes.len() {
                if bytes[j] == b'`' {
                    let mut close_ticks = 0;
                    while j + close_ticks < bytes.len() && bytes[j + close_ticks] == b'`' {
                        close_ticks += 1;
                    }
                    if close_ticks == ticks {
                        closed = Some(j + close_ticks);
                        break;
                    }
                    j += close_ticks;
                } else {
                    j += 1;
                }
            }
            if let Some(end) = closed {
                out.push(' ');
                i = end;
                continue;
            }
        }
        // Safe UTF-8 step by character.
        if let Some(ch) = line[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Inspect plain assistant text for un-decoded tool-call protocol markup outside quoted Markdown.
pub fn detect_protocol_leak(text: &str) -> Option<ProtocolLeak> {
    if text.trim().is_empty() {
        return None;
    }
    let scrubbed = strip_markdown_quoted_regions(text);
    if scrubbed.trim().is_empty() {
        return None;
    }

    if let Some(m) = DSML_INVOKE_RE.as_ref().and_then(|re| re.captures(&scrubbed)) {
        let full = m.get(0).map(|g| g.as_str()).unwrap_or_default();
        let attrs = m.get(1).map(|g| g.as_str()).unwrap_or_default();
        return Some(ProtocolLeak {
            kind: ProtocolLeakKind::DsmlInvoke,
            executed: false,
            raw_name: extract_name(attrs, &scrubbed),
            raw_snippet: clip_snippet(full),
            reason: "Model emitted raw DSML invoke markup as plain text instead of a structured tool call.".into(),
        });
    }

    if let Some(m) = BRACKET_TOOL_USE_RE.as_ref().and_then(|re| re.captures(&scrubbed)) {
        let full = m.get(0).map(|g| g.as_str()).unwrap_or_default();
        let attrs = m.get(2).map(|g| g.as_str()).unwrap_or_default();
        if looks_like_tool_attr_payload(attrs) {
            return Some(ProtocolLeak {
                kind: ProtocolLeakKind::BracketToolUse,
                executed: false,
                raw_name: extract_name(attrs, &scrubbed),
                raw_snippet: clip_snippet(full),
                reason: "Model emitted bracketed [tool_use]/[tool_call] markup as plain text instead of a structured tool call.".into(),
            });
        }
    }

    if let Some(m) = BRACKET_FUNCTION_CALL_RE.as_ref().and_then(|re| re.captures(&scrubbed)) {
        let full = m.get(0).map(|g| g.as_str()).unwrap_or_default();
        let attrs = m.get(1).map(|g| g.as_str()).unwrap_or_default();
        if looks_like_tool_attr_payload(attrs) {
            return Some(ProtocolLeak {
                kind: ProtocolLeakKind::BracketFunctionCall,
                executed: false,
                raw_name: extract_name(attrs, &scrubbed),
                raw_snippet: clip_snippet(full),
                reason: "Model emitted [function_call] markup as plain text instead of a structured tool call.".into(),
            });
        }
    }

    if let Some(m) = XML_TOOL_USE_RE.as_ref().and_then(|re| re.captures(&scrubbed)) {
        let full = m.get(0).map(|g| g.as_str()).unwrap_or_default();
        let attrs = m.get(1).map(|g| g.as_str()).unwrap_or_default();
        return Some(ProtocolLeak {
            kind: ProtocolLeakKind::XmlToolUse,
            executed: false,
            raw_name: extract_name(attrs, &scrubbed),
            raw_snippet: clip_snippet(full),
            reason: "Model emitted <tool_use> XML markup as plain text instead of a structured tool call.".into(),
        });
    }

    if let Some(m) = XML_TOOL_CALL_RE.as_ref().and_then(|re| re.captures(&scrubbed)) {
        let full = m.get(0).map(|g| g.as_str()).unwrap_or_default();
        let tag = m.get(1).map(|g| g.as_str()).unwrap_or_default();
        let attrs = m.get(2).map(|g| g.as_str()).unwrap_or_default();
        let rest_after = m.get(0).map(|g| &scrubbed[g.end()..]).unwrap_or_default();
        let has_close = rest_after.to_ascii_lowercase().contains(&format!("</{}", tag.to_ascii_lowercase()));
        if has_close || looks_like_tool_attr_payload(attrs) || rest_after.contains("\"name\"") {
            return Some(ProtocolLeak {
                kind: ProtocolLeakKind::XmlToolCall,
                executed: false,
                raw_name: extract_name(attrs, rest_after),
                raw_snippet: clip_snippet(full),
                reason: format!("Model emitted <{tag}> markup as plain text instead of a structured tool call."),
            });
        }
    }

    None
}

/// Validate a structured tool call name: rejects empty names, whitespace, markup delimiters, or
/// control characters (e.g. `"tool_use id=1 name=foo"`).
pub fn validate_tool_call_name(name: &str) -> Result<(), ProtocolLeak> {
    let valid = !name.is_empty() && name.len() <= 128 && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    if valid {
        Ok(())
    } else {
        Err(ProtocolLeak {
            kind: ProtocolLeakKind::MalformedToolName,
            executed: false,
            raw_name: Some(clip_snippet(name)),
            raw_snippet: clip_snippet(name),
            reason: format!(
                "Malformed tool name {:?}: tool names must not contain spaces, markup delimiters, or control characters. The tool was NOT executed.",
                clip_snippet(name)
            ),
        })
    }
}

/// Build the synthetic diagnostic JSON returned to the model / recorded in logs (`executed: false`).
pub fn diagnostic_payload(leak: &ProtocolLeak, attempt: usize, max_attempts: usize) -> serde_json::Value {
    serde_json::json!({
        "ok": false,
        "executed": false,
        "protocol_leak": true,
        "kind": leak.kind,
        "raw_name": leak.raw_name,
        "raw_snippet": leak.raw_snippet,
        "reason": leak.reason,
        "recovery_attempt": attempt,
        "max_recovery_attempts": max_attempts,
    })
}

/// Build a bounded recovery prompt telling the model its leaked text was NOT executed and asking
/// it to re-issue a valid structured tool call (or answer directly without markup).
pub fn format_recovery_prompt(leak: &ProtocolLeak, attempt: usize, max_attempts: usize) -> String {
    let target = leak.raw_name.as_deref().map(|n| format!(" for tool `{n}`")).unwrap_or_default();
    format!(
        "Tool call failed (executed: false; recovery {attempt}/{max_attempts}): your previous response emitted raw tool-protocol markup ({}){target} as plain text instead of a structured tool call. No tool was executed and no state changed. Re-issue your intended tool call using the standard structured tool-calling interface, or reply cleanly without tool markup.",
        leak.raw_snippet
    )
}

fn looks_like_tool_attr_payload(attrs: &str) -> bool {
    let low = attrs.to_ascii_lowercase();
    low.contains("name=") || low.contains("id=") || low.contains("input=") || low.contains("args=") || low.contains("arguments=") || low.contains("tool=")
}

fn extract_name(attrs: &str, body: &str) -> Option<String> {
    if let Some(cap) = ATTR_NAME_RE.as_ref().and_then(|re| re.captures(attrs))
        && let Some(m) = cap.get(1)
    {
        return Some(m.as_str().to_string());
    }
    if let Some(cap) = JSON_NAME_RE.as_ref().and_then(|re| re.captures(body))
        && let Some(m) = cap.get(1)
    {
        return Some(m.as_str().to_string());
    }
    None
}

fn clip_snippet(s: &str) -> String {
    let compact: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.chars().count() <= MAX_SNIPPET_CHARS {
        compact
    } else {
        let mut cut: String = compact.chars().take(MAX_SNIPPET_CHARS).collect();
        cut.push('…');
        cut
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_unquoted_tool_markup_and_marks_executed_false() {
        let leak = detect_protocol_leak("Let me inspect it.\n[tool_use id=call_1 name=native_strings_list input={}]").unwrap();
        assert!(!leak.executed);
        assert_eq!(leak.kind, ProtocolLeakKind::BracketToolUse);
        assert_eq!(leak.raw_name.as_deref(), Some("native_strings_list"));

        let xml = detect_protocol_leak("<tool_call>{\"name\": \"android_classes_find\", \"arguments\": {}}</tool_call>").unwrap();
        assert!(!xml.executed);
        assert_eq!(xml.kind, ProtocolLeakKind::XmlToolCall);
        assert_eq!(xml.raw_name.as_deref(), Some("android_classes_find"));

        let dsml = detect_protocol_leak("<|DSML|invoke name=\"core_target_list\"></|DSML|invoke>").unwrap();
        assert!(!dsml.executed);
        assert_eq!(dsml.kind, ProtocolLeakKind::DsmlInvoke);
    }

    #[test]
    fn ignores_quoted_examples_in_fences_inline_code_and_blockquotes() {
        let prose = "\
Normal prose mentioning `[tool_use id=1 name=foo]` inline.
> <tool_call>{\"name\":\"bar\"}</tool_call>
```xml
<tool_use id=\"1\" name=\"baz\" />
```
Everything above is documentation.";
        assert!(detect_protocol_leak(prose).is_none());
    }

    #[test]
    fn rejects_malformed_tool_names() {
        assert!(validate_tool_call_name("core_workflow_show").is_ok());
        let err = validate_tool_call_name("tool_use id=1 name=core_workflow_show").unwrap_err();
        assert!(!err.executed);
        assert_eq!(err.kind, ProtocolLeakKind::MalformedToolName);
    }
}
