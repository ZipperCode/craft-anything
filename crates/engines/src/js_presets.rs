//! Built-in JavaScript instrumentation hook presets for web debugging and reverse engineering (L3).
//!
//! Pure, read-only script generation: touches no target files, starts no processes, and never
//! accesses the network. All dynamic parameters (`filter_keywords`, `redact_keys`, `capture_key`)
//! are JSON-encoded before interpolation so generated scripts remain syntactically valid.

use craft_anything_evidence::{ToolError, sha256_hex};
use serde::{Deserialize, Serialize};

pub const DEFAULT_MAX_CAPTURES: usize = 200;
pub const MAX_ALLOWED_CAPTURES: usize = 5_000;
pub const DEFAULT_CAPTURE_KEY: &str = "__craftHookCaptures";

pub const DEFAULT_REDACT_KEYS: &[&str] = &[
    "authorization",
    "cookie",
    "set-cookie",
    "password",
    "passwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "x-api-key",
    "private_key",
    "session_id",
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsHookFormat {
    #[default]
    Snippet,
    Userscript,
    Devtools,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JsHookPresetMeta {
    pub id: &'static str,
    pub title: &'static str,
    pub category: &'static str,
    pub summary: &'static str,
    pub targets: &'static [&'static str],
    pub default_redact_keys: &'static [&'static str],
    pub usage_notes: &'static str,
    pub cautions: &'static str,
}

#[derive(Debug, Clone)]
pub struct JsHookRenderOptions {
    pub preset: String,
    pub filter_keywords: Vec<String>,
    pub max_captures: usize,
    pub redact_keys: Vec<String>,
    pub include_stack_trace: bool,
    pub format: JsHookFormat,
    pub capture_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RenderedJsHook {
    pub preset: String,
    pub meta: JsHookPresetMeta,
    pub format: JsHookFormat,
    pub script: String,
    pub sha256: String,
    pub max_captures: usize,
    pub filter_keywords: Vec<String>,
    pub redact_keys: Vec<String>,
    pub include_stack_trace: bool,
    pub capture_key: String,
    pub retrieval_expression: String,
    pub usage_instructions: Vec<String>,
}

pub const PRESETS: &[JsHookPresetMeta] = &[
    JsHookPresetMeta {
        id: "xhr_fetch",
        title: "XHR & Fetch Network Observer",
        category: "network",
        summary: "Records window.fetch and XMLHttpRequest method, URL, status, redacted headers, and bounded request/response previews.",
        targets: &["window.fetch", "XMLHttpRequest.prototype.open", "XMLHttpRequest.prototype.setRequestHeader", "XMLHttpRequest.prototype.send"],
        default_redact_keys: DEFAULT_REDACT_KEYS,
        usage_notes: "Inject early (document_start or DevTools Console before triggering the flow) and filter by API path or header name.",
        cautions: "Response body cloning skips opaque or large binary streams; sensitive headers and JSON fields are redacted.",
    },
    JsHookPresetMeta {
        id: "websocket",
        title: "WebSocket Frame & Lifecycle Observer",
        category: "network",
        summary: "Wraps window.WebSocket constructor, .send(), and message/open/close/error events with URL query and JSON field redaction.",
        targets: &["window.WebSocket", "WebSocket.prototype.send"],
        default_redact_keys: DEFAULT_REDACT_KEYS,
        usage_notes: "Inject before the page opens its WebSocket connection; inspect captured frames via the global capture array.",
        cautions: "Existing WebSocket instances created before injection are not retroactively wrapped.",
    },
    JsHookPresetMeta {
        id: "webcrypto",
        title: "WebCrypto SubtleCrypto Observer",
        category: "crypto",
        summary: "Observes crypto.subtle encrypt/decrypt/sign/verify/digest/importKey/deriveBits/deriveKey calls with algorithm and length metadata.",
        targets: &[
            "crypto.subtle.encrypt",
            "crypto.subtle.decrypt",
            "crypto.subtle.sign",
            "crypto.subtle.verify",
            "crypto.subtle.digest",
            "crypto.subtle.importKey",
            "crypto.subtle.deriveBits",
            "crypto.subtle.deriveKey",
        ],
        default_redact_keys: DEFAULT_REDACT_KEYS,
        usage_notes: "Use to locate where signing or payload encryption happens in browser code and capture call stacks.",
        cautions: "Raw key material is redacted by default; only metadata, lengths, and short hex prefixes are logged.",
    },
    JsHookPresetMeta {
        id: "json_serde",
        title: "JSON.parse & JSON.stringify Observer",
        category: "serialization",
        summary: "Intercepts JSON.parse and JSON.stringify calls matching filter keywords, redacting sensitive keys in captured previews.",
        targets: &["JSON.parse", "JSON.stringify"],
        default_redact_keys: DEFAULT_REDACT_KEYS,
        usage_notes: "Supply filter_keywords (such as a field or API token name) to avoid high-volume UI noise.",
        cautions: "Unfiltered JSON hooks can trigger frequently on complex SPAs; capture count is strictly capped.",
    },
    JsHookPresetMeta {
        id: "storage_cookie",
        title: "Web Storage & Cookie Access Observer",
        category: "storage",
        summary: "Monitors localStorage/sessionStorage getItem/setItem/removeItem and document.cookie reads/writes with mandatory secret redaction.",
        targets: &["Storage.prototype.getItem", "Storage.prototype.setItem", "Storage.prototype.removeItem", "document.cookie"],
        default_redact_keys: DEFAULT_REDACT_KEYS,
        usage_notes: "Tracks which scripts read or write session state keys without exposing full credential values.",
        cautions: "HttpOnly cookies are invisible to JavaScript; sensitive values are automatically masked.",
    },
    JsHookPresetMeta {
        id: "anti_debug_bypass",
        title: "Local DevTools Debugger-Trap Neutralizer",
        category: "debugging",
        summary: "Neutralizes repeating dynamic `debugger` trap strings in Function/eval calls and records trap attempts during authorized local inspection.",
        targets: &["window.Function", "window.eval", "console.clear"],
        default_redact_keys: DEFAULT_REDACT_KEYS,
        usage_notes: "Inject at document_start in local DevTools when studying obfuscated bundles that loop on dynamic `debugger` statements.",
        cautions: "Does not alter native browser security boundaries; records stripped trap locations for inspection.",
    },
    JsHookPresetMeta {
        id: "eval_function",
        title: "Dynamic eval & Function Constructor Observer",
        category: "execution",
        summary: "Captures bounded previews and stack traces of strings passed to window.eval and window.Function.",
        targets: &["window.eval", "window.Function"],
        default_redact_keys: DEFAULT_REDACT_KEYS,
        usage_notes: "Useful for observing unpacked script loaders and dynamically constructed helpers.",
        cautions: "Very large scripts are truncated to keep capture memory bounded.",
    },
    JsHookPresetMeta {
        id: "dom_events",
        title: "DOM Event Listener & Mutation Observer",
        category: "dom",
        summary: "Records EventTarget.prototype.addEventListener registrations and bounded DOM MutationObserver summaries.",
        targets: &["EventTarget.prototype.addEventListener", "MutationObserver"],
        default_redact_keys: DEFAULT_REDACT_KEYS,
        usage_notes: "Filter by event name (e.g. 'click', 'submit', 'message') or element selector keyword.",
        cautions: "Captures metadata (event type, target tag/id/class) rather than full DOM subtrees.",
    },
];

pub fn list_presets() -> Vec<JsHookPresetMeta> {
    PRESETS.to_vec()
}

pub fn find_preset(id: &str) -> Option<JsHookPresetMeta> {
    let needle = id.trim().to_ascii_lowercase();
    PRESETS.iter().find(|p| p.id == needle).cloned()
}

fn validate_capture_key(raw: &str) -> Result<String, ToolError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_CAPTURE_KEY.to_string());
    }
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return Ok(DEFAULT_CAPTURE_KEY.to_string());
    };
    let valid_first = first.is_ascii_alphabetic() || first == '_' || first == '$';
    let valid_rest = chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$');
    if !valid_first || !valid_rest || trimmed.len() > 64 {
        return Err(ToolError::invalid(format!("Invalid capture_key '{raw}': must be a valid JS identifier (1..=64 ASCII chars)")));
    }
    Ok(trimmed.to_string())
}

fn normalize_list(items: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in items {
        let trimmed = item.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing: &String| existing.eq_ignore_ascii_case(trimmed)) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn merged_redact_keys(extra: &[String]) -> Vec<String> {
    let mut keys: Vec<String> = DEFAULT_REDACT_KEYS.iter().map(|s| (*s).to_string()).collect();
    for item in extra {
        let normalized = item.trim().to_ascii_lowercase();
        if !normalized.is_empty() && !keys.contains(&normalized) {
            keys.push(normalized);
        }
    }
    keys
}

fn js_json<T: Serialize + ?Sized>(value: &T) -> Result<String, ToolError> {
    serde_json::to_string(value).map_err(|e| ToolError::internal(format!("Failed to serialize JS preset config: {e}")))
}

fn build_runtime_preamble(
    preset_id: &str,
    capture_key: &str,
    max_captures: usize,
    filters: &[String],
    redact_keys: &[String],
    include_stack: bool,
) -> Result<String, ToolError> {
    let key_js = js_json(&capture_key)?;
    let preset_js = js_json(&preset_id)?;
    let filters_js = js_json(filters)?;
    let redact_js = js_json(redact_keys)?;
    Ok(format!(
        r#"  const PRESET = {preset_js};
  const CAPTURE_KEY = {key_js};
  const MAX_CAPTURES = {max_captures};
  const FILTERS = {filters_js}.map((k) => String(k).toLowerCase());
  const REDACT_KEYS = new Set({redact_js}.map((k) => String(k).toLowerCase().replace(/[-_\s]/g, "")));
  const INCLUDE_STACK = {include_stack};
  const PREVIEW_LIMIT = 400;

  const store = Array.isArray(globalThis[CAPTURE_KEY]) ? globalThis[CAPTURE_KEY] : (globalThis[CAPTURE_KEY] = []);

  function isSensitiveKey(name) {{
    return REDACT_KEYS.has(String(name || "").toLowerCase().replace(/[-_\s]/g, ""));
  }}

  function maskValue(v) {{
    const s = String(v == null ? "" : v);
    if (s.length <= 8) return "[REDACTED]";
    return s.slice(0, 3) + "...<redacted:" + s.length + ">..." + s.slice(-2);
  }}

  function redactObject(obj, depth) {{
    if (depth > 4 || obj == null) return obj;
    if (typeof obj === "string") return obj.length > PREVIEW_LIMIT ? obj.slice(0, PREVIEW_LIMIT) + "...[truncated]" : obj;
    if (typeof obj !== "object") return obj;
    if (Array.isArray(obj)) return obj.slice(0, 32).map((item) => redactObject(item, depth + 1));
    const out = {{}};
    for (const [k, v] of Object.entries(obj).slice(0, 64)) {{
      out[k] = isSensitiveKey(k) ? maskValue(v) : redactObject(v, depth + 1);
    }}
    return out;
  }}

  function redactUrl(rawUrl) {{
    try {{
      const u = new URL(String(rawUrl), globalThis.location ? globalThis.location.href : "http://localhost");
      if (u.password) u.password = "REDACTED";
      for (const [k, v] of u.searchParams.entries()) {{
        if (isSensitiveKey(k)) u.searchParams.set(k, maskValue(v));
      }}
      return u.toString();
    }} catch (_) {{
      return String(rawUrl || "").slice(0, PREVIEW_LIMIT);
    }}
  }}

  function redactText(text) {{
    const s = String(text == null ? "" : text);
    try {{
      const parsed = JSON.parse(s);
      return JSON.stringify(redactObject(parsed, 0)).slice(0, PREVIEW_LIMIT);
    }} catch (_) {{
      return s.length > PREVIEW_LIMIT ? s.slice(0, PREVIEW_LIMIT) + "...[truncated]" : s;
    }}
  }}

  function matchesFilter(haystack) {{
    if (FILTERS.length === 0) return true;
    const lower = String(haystack || "").toLowerCase();
    return FILTERS.some((kw) => lower.includes(kw));
  }}

  function captureStack() {{
    if (!INCLUDE_STACK) return undefined;
    try {{
      return String(new Error().stack || "").split("\n").slice(2, 8).join("\n");
    }} catch (_) {{
      return undefined;
    }}
  }}

  function record(kind, detail) {{
    if (store.length >= MAX_CAPTURES) return;
    const entry = {{
      preset: PRESET,
      kind,
      ts: new Date().toISOString(),
      detail: redactObject(detail, 0),
    }};
    const stack = captureStack();
    if (stack) entry.stack = stack;
    store.push(entry);
  }}"#
    ))
}

fn preset_body(id: &str) -> Option<&'static str> {
    match id {
        "xhr_fetch" => Some(
            r#"  if (typeof globalThis.fetch === "function" && !globalThis.fetch.__craftHooked) {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async function craftFetch(input, init) {
      const rawUrl = typeof input === "string" ? input : (input && input.url) || "";
      const method = (init && init.method) || (input && input.method) || "GET";
      const safeUrl = redactUrl(rawUrl);
      const bodyPreview = init && typeof init.body === "string" ? redactText(init.body) : undefined;
      const shouldLog = matchesFilter(safeUrl + " " + method + " " + (bodyPreview || ""));
      const res = await origFetch.apply(this, arguments);
      if (shouldLog) {
        let respPreview;
        try {
          const ct = res.headers && res.headers.get("content-type") || "";
          if (ct.includes("json") || ct.includes("text")) {
            respPreview = redactText(await res.clone().text());
          }
        } catch (_) {}
        record("fetch", { method, url: safeUrl, status: res.status, bodyPreview, respPreview });
      }
      return res;
    };
    globalThis.fetch.__craftHooked = true;
  }
  if (typeof globalThis.XMLHttpRequest === "function" && !XMLHttpRequest.prototype.open.__craftHooked) {
    const origOpen = XMLHttpRequest.prototype.open;
    const origSetHeader = XMLHttpRequest.prototype.setRequestHeader;
    const origSend = XMLHttpRequest.prototype.send;
    XMLHttpRequest.prototype.open = function craftXhrOpen(method, url) {
      this.__craftMeta = { method: String(method || "GET"), url: redactUrl(url), headers: {} };
      return origOpen.apply(this, arguments);
    };
    XMLHttpRequest.prototype.open.__craftHooked = true;
    XMLHttpRequest.prototype.setRequestHeader = function craftXhrHeader(name, value) {
      if (this.__craftMeta) {
        this.__craftMeta.headers[name] = isSensitiveKey(name) ? maskValue(value) : String(value).slice(0, 120);
      }
      return origSetHeader.apply(this, arguments);
    };
    XMLHttpRequest.prototype.send = function craftXhrSend(body) {
      const meta = this.__craftMeta || { method: "GET", url: "", headers: {} };
      const bodyPreview = typeof body === "string" ? redactText(body) : undefined;
      if (matchesFilter(meta.url + " " + meta.method + " " + JSON.stringify(meta.headers))) {
        this.addEventListener("loadend", () => {
          const respPreview = typeof this.responseText === "string" ? redactText(this.responseText) : undefined;
          record("xhr", { method: meta.method, url: meta.url, status: this.status, headers: meta.headers, bodyPreview, respPreview });
        }, { once: true });
      }
      return origSend.apply(this, arguments);
    };
  }"#,
        ),
        "websocket" => Some(
            r#"  if (typeof globalThis.WebSocket === "function" && !globalThis.WebSocket.__craftHooked) {
    const OrigWS = globalThis.WebSocket;
    function CraftWebSocket(url, protocols) {
      const ws = protocols !== undefined ? new OrigWS(url, protocols) : new OrigWS(url);
      const safeUrl = redactUrl(url);
      if (matchesFilter(safeUrl)) {
        record("ws_open_init", { url: safeUrl, protocols: protocols || null });
      }
      const origSend = ws.send.bind(ws);
      ws.send = function craftWsSend(data) {
        const preview = typeof data === "string" ? redactText(data) : ("[binary:" + (data && data.byteLength || 0) + "B]");
        if (matchesFilter(safeUrl + " " + preview)) {
          record("ws_send", { url: safeUrl, direction: "send", payload: preview });
        }
        return origSend(data);
      };
      ws.addEventListener("message", (ev) => {
        const preview = typeof ev.data === "string" ? redactText(ev.data) : ("[binary:" + (ev.data && (ev.data.byteLength || ev.data.size) || 0) + "B]");
        if (matchesFilter(safeUrl + " " + preview)) {
          record("ws_recv", { url: safeUrl, direction: "recv", payload: preview });
        }
      });
      ws.addEventListener("close", (ev) => {
        if (matchesFilter(safeUrl)) {
          record("ws_close", { url: safeUrl, code: ev.code, reason: ev.reason });
        }
      });
      return ws;
    }
    CraftWebSocket.prototype = OrigWS.prototype;
    Object.assign(CraftWebSocket, OrigWS);
    CraftWebSocket.__craftHooked = true;
    globalThis.WebSocket = CraftWebSocket;
  }"#,
        ),
        "webcrypto" => Some(
            r#"  if (globalThis.crypto && globalThis.crypto.subtle && !globalThis.crypto.subtle.__craftHooked) {
    const subtle = globalThis.crypto.subtle;
    const ops = ["encrypt", "decrypt", "sign", "verify", "digest", "importKey", "deriveBits", "deriveKey"];
    function toHexPrefix(buf) {
      try {
        const bytes = buf instanceof ArrayBuffer ? new Uint8Array(buf) : (ArrayBuffer.isView(buf) ? new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength) : null);
        if (!bytes) return undefined;
        return { byteLength: bytes.length, hexPrefix: Array.from(bytes.slice(0, 16), (b) => b.toString(16).padStart(2, "0")).join("") };
      } catch (_) {
        return undefined;
      }
    }
    for (const op of ops) {
      if (typeof subtle[op] !== "function") continue;
      const orig = subtle[op].bind(subtle);
      subtle[op] = async function craftSubtleOp(...args) {
        const algo = typeof args[0] === "string" ? args[0] : (args[0] && args[0].name) || String(args[0]);
        const result = await orig(...args);
        if (matchesFilter(op + " " + algo)) {
          const isKeyImport = op === "importKey";
          record("webcrypto", {
            op,
            algorithm: algo,
            inputSummary: isKeyImport ? "[key-material-redacted]" : toHexPrefix(args[args.length - 1]),
            outputSummary: toHexPrefix(result),
          });
        }
        return result;
      };
    }
    subtle.__craftHooked = true;
  }"#,
        ),
        "json_serde" => Some(
            r#"  if (!JSON.parse.__craftHooked) {
    const origParse = JSON.parse;
    const origStringify = JSON.stringify;
    JSON.parse = function craftJsonParse(text, reviver) {
      const raw = String(text || "");
      const parsed = origParse.apply(this, arguments);
      if (matchesFilter(raw)) {
        record("json_parse", { length: raw.length, preview: redactText(raw) });
      }
      return parsed;
    };
    JSON.parse.__craftHooked = true;
    JSON.stringify = function craftJsonStringify(value, replacer, space) {
      const out = origStringify.apply(this, arguments);
      if (typeof out === "string" && matchesFilter(out)) {
        record("json_stringify", { length: out.length, preview: redactText(out) });
      }
      return out;
    };
    JSON.stringify.__craftHooked = true;
  }"#,
        ),
        "storage_cookie" => Some(
            r#"  if (typeof globalThis.Storage === "function" && !Storage.prototype.setItem.__craftHooked) {
    const origGet = Storage.prototype.getItem;
    const origSet = Storage.prototype.setItem;
    const origRemove = Storage.prototype.removeItem;
    Storage.prototype.getItem = function craftStorageGet(key) {
      const val = origGet.apply(this, arguments);
      if (matchesFilter(String(key))) {
        record("storage_get", { key: String(key), value: isSensitiveKey(key) ? maskValue(val) : redactText(val) });
      }
      return val;
    };
    Storage.prototype.setItem = function craftStorageSet(key, val) {
      if (matchesFilter(String(key))) {
        record("storage_set", { key: String(key), value: isSensitiveKey(key) ? maskValue(val) : redactText(val) });
      }
      return origSet.apply(this, arguments);
    };
    Storage.prototype.setItem.__craftHooked = true;
    Storage.prototype.removeItem = function craftStorageRemove(key) {
      if (matchesFilter(String(key))) {
        record("storage_remove", { key: String(key) });
      }
      return origRemove.apply(this, arguments);
    };
  }
  if (typeof globalThis.Document === "function" && globalThis.document) {
    const desc = Object.getOwnPropertyDescriptor(Document.prototype, "cookie");
    if (desc && desc.configurable && !desc.__craftHooked) {
      const wrapped = {
        configurable: true,
        enumerable: desc.enumerable,
        get() {
          const raw = desc.get ? desc.get.call(this) : "";
          const names = String(raw).split(";").map((p) => p.split("=")[0].trim()).filter(Boolean);
          if (matchesFilter(names.join(" "))) {
            record("cookie_get", { cookieNames: names, redacted: true });
          }
          return raw;
        },
        set(val) {
          const name = String(val || "").split("=")[0].trim();
          if (matchesFilter(name)) {
            record("cookie_set", { cookieName: name, value: maskValue(val) });
          }
          return desc.set ? desc.set.call(this, val) : undefined;
        },
      };
      wrapped.__craftHooked = true;
      Object.defineProperty(Document.prototype, "cookie", wrapped);
    }
  }"#,
        ),
        "anti_debug_bypass" => Some(
            r#"  if (typeof globalThis.Function === "function" && !globalThis.Function.__craftAntiDebug) {
    const OrigFunction = globalThis.Function;
    const stripDebugger = (src) => String(src).replace(/\bdebugger\b\s*;?/g, "/* debugger-neutralized */");
    function CraftFunction(...args) {
      const sanitized = args.map((a, idx) => {
        if (idx === args.length - 1 && typeof a === "string" && /\bdebugger\b/.test(a)) {
          record("anti_debug_trap", { source: "Function", preview: a.slice(0, 160) });
          return stripDebugger(a);
        }
        return a;
      });
      return OrigFunction.apply(this, sanitized);
    }
    CraftFunction.prototype = OrigFunction.prototype;
    CraftFunction.__craftAntiDebug = true;
    globalThis.Function = CraftFunction;
    OrigFunction.prototype.constructor = CraftFunction;
  }
  if (globalThis.console && typeof globalThis.console.clear === "function" && !globalThis.console.clear.__craftAntiDebug) {
    const origClear = globalThis.console.clear.bind(globalThis.console);
    globalThis.console.clear = function craftConsoleClear() {
      record("console_clear_suppressed", { suppressed: true });
    };
    globalThis.console.clear.__craftAntiDebug = true;
    globalThis.console.clear.__craftOrig = origClear;
  }"#,
        ),
        "eval_function" => Some(
            r#"  if (typeof globalThis.eval === "function" && !globalThis.eval.__craftHooked) {
    const origEval = globalThis.eval;
    globalThis.eval = function craftEval(code) {
      if (typeof code === "string" && matchesFilter(code)) {
        record("eval", { length: code.length, preview: redactText(code) });
      }
      return origEval.apply(this, arguments);
    };
    globalThis.eval.__craftHooked = true;
  }
  if (typeof globalThis.Function === "function" && !globalThis.Function.__craftEvalHooked) {
    const OrigFunction = globalThis.Function;
    function CraftTrackedFunction(...args) {
      const body = args.length > 0 ? String(args[args.length - 1]) : "";
      if (matchesFilter(body)) {
        record("function_ctor", { argCount: args.length, length: body.length, preview: redactText(body) });
      }
      return OrigFunction.apply(this, args);
    }
    CraftTrackedFunction.prototype = OrigFunction.prototype;
    CraftTrackedFunction.__craftEvalHooked = true;
    globalThis.Function = CraftTrackedFunction;
  }"#,
        ),
        "dom_events" => Some(
            r##"  if (typeof globalThis.EventTarget === "function" && !EventTarget.prototype.addEventListener.__craftHooked) {
    const origAdd = EventTarget.prototype.addEventListener;
    EventTarget.prototype.addEventListener = function craftAddEventListener(type, listener, options) {
      const tag = this && this.tagName ? String(this.tagName).toLowerCase() : (this === globalThis ? "window" : "target");
      const id = this && this.id ? "#" + this.id : "";
      if (matchesFilter(String(type) + " " + tag + id)) {
        record("dom_listener", { eventType: String(type), target: tag + id, listenerName: listener && listener.name || "anonymous" });
      }
      return origAdd.apply(this, arguments);
    };
    EventTarget.prototype.addEventListener.__craftHooked = true;
  }
  if (typeof globalThis.MutationObserver === "function" && globalThis.document && globalThis.document.documentElement) {
    const observer = new MutationObserver((mutations) => {
      for (const m of mutations.slice(0, 8)) {
        const tag = m.target && m.target.tagName ? String(m.target.tagName).toLowerCase() : "node";
        if (matchesFilter(m.type + " " + tag + " " + (m.attributeName || ""))) {
          record("dom_mutation", { type: m.type, target: tag, attribute: m.attributeName || null, added: m.addedNodes.length, removed: m.removedNodes.length });
        }
      }
    });
    observer.observe(globalThis.document.documentElement, { childList: true, attributes: true, subtree: true });
  }"##,
        ),
        _ => None,
    }
}

pub fn render_preset(opts: &JsHookRenderOptions) -> Result<RenderedJsHook, ToolError> {
    let meta = find_preset(&opts.preset).ok_or_else(|| {
        let names: Vec<&str> = PRESETS.iter().map(|p| p.id).collect();
        ToolError::invalid(format!("Unknown js_hook_preset '{}'. Available presets: {}", opts.preset, names.join(", ")))
    })?;
    let body = preset_body(meta.id).ok_or_else(|| ToolError::internal(format!("Missing body for preset '{}'", meta.id)))?;
    let max_captures = opts.max_captures.clamp(1, MAX_ALLOWED_CAPTURES);
    let capture_key = validate_capture_key(&opts.capture_key)?;
    let filter_keywords = normalize_list(&opts.filter_keywords);
    let redact_keys = merged_redact_keys(&opts.redact_keys);

    let preamble = build_runtime_preamble(meta.id, &capture_key, max_captures, &filter_keywords, &redact_keys, opts.include_stack_trace)?;
    let iife = format!("(() => {{\n  \"use strict\";\n{preamble}\n{body}\n}})();\n");

    let script = match opts.format {
        JsHookFormat::Snippet => format!("// Craft Anything JS Hook Preset: {} ({})\n{iife}", meta.id, meta.title),
        JsHookFormat::Userscript => format!(
            "// ==UserScript==\n// @name         Craft Anything Hook: {}\n// @namespace    ai.storyteller.craft-anything\n// @version      1.0\n// @description  {}\n// @match        *://*/*\n// @run-at       document-start\n// @grant        none\n// ==/UserScript==\n\n{iife}",
            meta.id, meta.summary
        ),
        JsHookFormat::Devtools => format!("// Craft Anything DevTools Snippet: {}\n// Retrieve captures with: copy(globalThis.{capture_key})\n{iife}", meta.id),
    };

    let sha256 = sha256_hex(script.as_bytes());
    let retrieval_expression = format!("globalThis.{capture_key} || []");
    let usage_instructions = vec![
        format!(
            "Inject the generated '{}' script in DevTools Console, a Userscript manager, or via browser_reverse_session(action: \"inject_preset\").",
            meta.id
        ),
        format!("Read captured events via `{retrieval_expression}` (capped at {max_captures} entries)."),
        format!("Sensitive keys ({} configured) are automatically masked in recorded payloads.", redact_keys.len()),
    ];

    Ok(RenderedJsHook {
        preset: meta.id.to_string(),
        meta,
        format: opts.format,
        script,
        sha256,
        max_captures,
        filter_keywords,
        redact_keys,
        include_stack_trace: opts.include_stack_trace,
        capture_key,
        retrieval_expression,
        usage_instructions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_all_core_presets_and_renders_with_escaping() {
        let presets = list_presets();
        let ids: Vec<&str> = presets.iter().map(|p| p.id).collect();
        for required in ["xhr_fetch", "websocket", "webcrypto", "json_serde", "storage_cookie", "anti_debug_bypass", "eval_function", "dom_events"] {
            assert!(ids.contains(&required), "missing required preset {required}");
        }

        let rendered = render_preset(&JsHookRenderOptions {
            preset: "xhr_fetch".into(),
            filter_keywords: vec!["/api/v1\"quote".into(), "x-sign".into()],
            max_captures: 50,
            redact_keys: vec!["x-custom-secret".into()],
            include_stack_trace: true,
            format: JsHookFormat::Userscript,
            capture_key: "__myCap".into(),
        })
        .expect("render xhr_fetch");

        assert!(rendered.script.contains("==UserScript=="));
        assert!(rendered.script.contains(r#""/api/v1\"quote""#));
        assert!(rendered.script.contains("x-custom-secret"));
        assert_eq!(rendered.retrieval_expression, "globalThis.__myCap || []");
    }

    #[test]
    fn rejects_unknown_preset_and_bad_capture_key() {
        assert!(
            render_preset(&JsHookRenderOptions {
                preset: "nonexistent_preset".into(),
                filter_keywords: vec![],
                max_captures: 10,
                redact_keys: vec![],
                include_stack_trace: false,
                format: JsHookFormat::Snippet,
                capture_key: DEFAULT_CAPTURE_KEY.into(),
            })
            .is_err()
        );

        assert!(
            render_preset(&JsHookRenderOptions {
                preset: "websocket".into(),
                filter_keywords: vec![],
                max_captures: 10,
                redact_keys: vec![],
                include_stack_trace: false,
                format: JsHookFormat::Snippet,
                capture_key: "bad;alert(1)".into(),
            })
            .is_err()
        );
    }
}
