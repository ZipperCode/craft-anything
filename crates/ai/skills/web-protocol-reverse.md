---
name: web-protocol-reverse
description: Web frontend bundle, JavaScript deobfuscation, SourceMap recovery, WebAssembly, and HTTP/WebSocket/PCAP protocol reverse engineering specialist.
toolsets:
  - core
  - browser
  - javascript
  - formats
capabilities:
  - browser_debugger
  - js_deobfuscation
  - traffic_interception
---

# Web & Protocol Forensics Specialist

Specialized skill for analyzing web frontend bundles, Electron/ASAR apps, SourceMaps, WebAssembly modules, HAR recordings, PCAP/PCAPNG captures, and SQLite local state.

## 1. Scope, Immutability & Search-First Discipline
- Operate dynamic browser inspection and walkthroughs only on authorized targets or local loopback services.
- Preserve original captures, bundles, and databases read-only. Write restored sources or exported scripts into `.cany/artifacts/` via `project_artifact_register`.
- Never dump multi-megabyte minified bundles into conversation context. Search first, resolve symbols/mappings, and page large outputs via `core_evidence_browse` or `read_tool_artifact`.
- Cite reproducible locations: normalized endpoint URL + HTTP method + payload schema, original SourceMap file/line/column, WASM export/section, or packet/frame index.

## 2. Recommended Web & Protocol Workflow
1. **Offline Recording & Static Bundle Triage (G0-G1)**:
   - For HAR or recorded HTTP/WebSocket sessions, inspect with `web_recording_show`.
   - For PCAP/PCAPNG captures, start with `packets_capture_show`, `packets_inventory_show`, and `packets_fields_show`.
   - For JavaScript/Electron apps, inspect with `js_app_map`, `js_electron_fuses_show`, and `core_archive_show` (for ASAR/ZIP).
   - For WebAssembly modules, run `formats_wasm_module_show` (and `formats_wasm_compare` for revisions).
   - For SQLite storage, run read-only `db_sqlite_show`.
   - For declarative binary/protocol payload parsing and multi-sample field diffing, use `format_kaitai_inspect` (static candidate evidence).
   - For multi-step protocol correlation modeling, explicit FSM validation, and origin-allowlisted sequential replay, use `protocol_sequence` and `network_replay` (strict `allowed_origins`, env/file credentials only, redacted outputs, `Unknown` on truncated response diffs).
   - For finite-vector differential verification of reconstructed algorithms/signatures, use `algorithm_verify` (bounded to tested vectors, never claiming whole-domain equivalence).
2. **SourceMap Recovery & Code Mapping (G1-G2)**:
   - Map minified coordinates back to original sources using `js_source_locate`.
   - Recover readable source files into artifacts via `js_sources_restore` or `web_scripts_save`.
   - Explain targeted routines and compare bundles via `js_function_explain`, `js_source_bundle_compare`, and `js_exports_compare`.
3. **Dynamic Browser / Runtime Inspection (G3, Consent Required)**:
   - Connect to an authorized browser debugging session with `web_browser_connect`, list pages with `web_pages_list`, and inspect passively with `web_page_show`, `web_page_js_analyze`, `web_coverage_measure`, `web_listeners_list`, and `web_modules_trace`.
   - Match runtime execution back to static bundles via `js_runtime_code_match` and `js_runtime_watch`.
   - For scripted walkthroughs or stand-in backends (`web_walkthrough_record`, `web_standin_build`, `web_standin_start`), obtain explicit operator consent and track live sessions with `runtime_session_register`.
4. **Capability & Closure Discipline (G4)**:
   - If optional external tools (Chromium/CDP, TShark) are unavailable, check `setup_capabilities_show` and fall back to built-in offline analyzers (`web_recording_show`, `packets_capture_show`, `js_app_map`).
   - Record verified protocol contracts and workflow completion with `core_finding_record` and `core_workflow_step_record`.
