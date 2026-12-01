---
name: reverse-tool-guide
description: Canonical capability discovery manual and base-vs-optional tool policy for Craft Anything. Defines Discover-Before-Stop / Install-Then-Dispatch, five-tier readiness, and graceful degradation ladders.
toolsets:
  - core
  - setup
capabilities:
  - capability_discovery
  - tool_setup
---

# Reverse Tool Guide & Capability Discovery

This guide governs tool selection, external engine discovery, installation approval, and graceful fallback inside Craft Anything.

## 1. Base vs. Optional Tool Policy
- **Built-in Native Tools (Zero-Prep First)**: Always start with Craft's built-in Rust analyzers before requesting external tools:
  - Triage & metadata: `core_target_triage`, `core_overview_show`, `native_layout_show`, `native_go_binary_show`, `native_rust_binary_show`.
  - Android / Java: `android_package_show`, `android_classes_find`, `android_class_show`, `android_method_show`, `android_resources_read`, `java_archive_show`.
  - Web / Network / Storage: `web_recording_show`, `js_app_map`, `js_source_locate`, `formats_wasm_module_show`, `packets_capture_show`, `db_sqlite_show`.
  - .NET / Firmware / EVM / Crash: `managed_assembly_show`, `firmware_regions_list`, `formats_evm_interface_show`, `native_crash_show`.
  - Orchestration & State: `core_workflow_*`, `core_knowledge_*`, `runtime_session_*`, `project_artifact_*`.
- **Optional External Engines (On-Demand, Approved Only)**: Ghidra, Rizin, GDB, Cutter, Frida, ADB, Apktool, JADX, Vineflower, JEB, ILSpy, TShark, Chromium/CDP. Never run arbitrary shell installers (`curl | sh`).

## 2. Discover-Before-Stop / Install-Then-Dispatch Lifecycle
1. **Discover**: Call `setup_capabilities_show` (or `engines_list`) to inspect capability readiness tiers (`installed`, `compatible`, `can_start`, `runtime_ready`, `target_matched`).
2. **Prefer Built-In**: If a built-in tool satisfies the current step, dispatch it immediately without setup delays.
3. **Plan Setup**: When an optional engine is genuinely needed and missing, call `setup_install_plan` to produce a structured plan (why needed, prerequisites, exact install action, fallback).
4. **Request Explicit Consent**: Present the plan to the user. Execute `setup_install_run` (or `engines_install`) ONLY after explicit user approval.
5. **Re-Verify & Dispatch**: Re-check `setup_capabilities_show` after installation, then resume the workflow step (`core_workflow_step_recover` with resume metadata) and dispatch the tool.
6. **Graceful Degradation**: If the user declines or prerequisites are unmet, engage the built-in fallback immediately, record the fallback in `core_workflow_step_recover` / `core_workflow_step_record`, and never fabricate dynamic verification from static-only fallbacks.

## 3. Toolset Management & Output Bounds
- Enable additional toolsets on demand using `list_toolsets` and `enable_toolset`.
- Request `detail: "summary"` on large queries and page details with `core_evidence_browse`.
- If a tool result spills to disk, inspect specific line ranges via `read_tool_artifact` instead of re-running expensive tools.
