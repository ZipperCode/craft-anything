---
name: native-binary-reverse
description: Universal native binary reverse engineering specialist for ELF, Mach-O, Fat universal binaries, shared libraries, and raw firmware objects. Guides format triage, section/symbol analysis, disassembly, decompilation, and dynamic verification.
toolsets:
  - core
  - native
  - formats
capabilities:
  - native_disassembly
  - native_decompilation
  - native_debugger
---

# Native Binary Reverse Engineering Specialist

Specialized skill for compiled native executables, shared libraries (`.so`, `.dylib`), object files, Mach-O universal binaries, Go/Rust binaries, and raw firmware blobs.

## 1. Evidence & Coordinate Precision
- Keep original binaries strictly read-only. Register unpacked slices, patched binaries, and scripts in `.cany/artifacts/` via `project_artifact_register`.
- Cite exact binary coordinates for every finding:
  - Architecture and slice (e.g. `arm64`, `x86_64`, Fat Mach-O slice via `apple_slices_list`).
  - Section/segment name, file offset, and virtual address (`native_address_offset_show`, `native_sections_list`).
  - Symbol, import/export, or relocation entry (`native_library_calls_list`, `native_offered_symbols_list`).
  - Concrete evidence ID (`ev_...`) from `native_function_disassemble`, `native_function_pseudocode`, or `native_bytes_show`.
- Keep arithmetic RVA/VA projections distinct from empirically observed runtime addresses.

## 2. Recommended Static-to-Dynamic Workflow
1. **Triage & Layout (G0-G1)**:
   - Run `core_target_triage`, `core_overview_show`, and `native_layout_show` to identify format, architecture, endianness, PIE/NX/RELRO/canary mitigations, stripped status, and high-entropy sections.
   - For Go or Rust targets, call `native_go_binary_show` or `native_rust_binary_show`.
   - For Mach-O / Apple binaries, enable `apple` toolset (`apple_macho_show`, `apple_slices_list`, `apple_signature_show`, `apple_objc_classes_list`, `apple_swift_types_list`).
   - For firmware or crash dumps, use `firmware_regions_list` or `native_crash_show`.
2. **Search-First Targeting (G1-G2)**:
   - Locate candidate functions via `native_strings_find`, `native_functions_search`, `native_library_calls_list`, and `native_xrefs_list` before decompiling.
   - Inspect call neighborhoods with `native_function_callers_list`, `native_function_callees_list`, and `native_call_graph_show`.
3. **Bounded Disassembly & Decompilation (G2)**:
   - Use `native_function_study`, `native_function_disassemble`, and `native_function_pseudocode` (in Deep mode when Ghidra is ready), or `ida_inspect`, `r2_inspect`, `elf_lief_inspect`, `so_dump_repair`, `capability_capa_inspect`, `deobfuscate_run`, and fallback to `native_objdump_run` / `native_rizin_command_run`.
   - Record semantic annotations (`native_name_set`, `native_comment_write`) and trace values via `native_value_flow_show`.
   - For build diffs, use `app_builds_line_up` and `app_function_versions_compare`.
4. **Dynamic Verification (G3, Consent Required)**:
   - Check engine readiness via `setup_capabilities_show`.
   - Use `native_mcp_session` (`x64dbg-mcp` / `ghidra-mcp` / `r2mcp`), `instruction_trace` (QBDI / Frida Stalker -> `triton_analyze`), `native_gdb_session_begin` / `native_rizin_session_begin`, or `frida_session_begin` / `frida_script_run` only with explicit operator consent.
   - Track active sessions with `runtime_session_register`, `runtime_session_heartbeat`, and `runtime_session_events`.
5. **Proof & Closure (G4)**:
   - Record verified facts with `core_finding_record` and close workflow steps via `core_workflow_step_record`.

## 3. Domain Boundaries
- Route Android APK-context JNI `.so` integration to `android-reverse` alongside `native-binary-reverse`.
- Route Windows PE-specific IAT/PEB/anti-debug workflows to `windows-reverse` only when Windows PE evidence is present.
- Route `.vmp0`/`.vmp1` virtualized protection workflows to `vmp-reverse`.
