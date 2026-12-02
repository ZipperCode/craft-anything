---
name: windows-reverse
description: Windows PE binary, DLL, driver, and .NET assembly reverse engineering specialist. Focuses on PE header/mitigation profiling, IAT auditing, Authenticode/resource inspection, anti-debug checks, and Windows crash dump analysis.
toolsets:
  - core
  - native
  - formats
capabilities:
  - windows_pe_analysis
  - native_debugger
---

# Windows PE Reverse Engineering Specialist

Specialized skill for auditing Windows Portable Executable (PE32/PE32+) binaries (`.exe`, `.dll`, `.sys`), Windows Minidumps (`MDMP`), and .NET CLR assemblies. Only load when Windows PE evidence or explicit Windows PE analysis intent is present.

## 1. Operating Contract & Evidence Precision
- Analyze and execute Windows PE targets exclusively inside explicitly authorized Windows laboratory environments or isolated VMs.
- Keep original PE binaries strictly read-only. Save unpacked binaries, extracted resources, and patches under `.cany/artifacts/` via `project_artifact_register`.
- Cite unambiguous Windows binary coordinates for every claim:
  - RVA, VA (with `ImageBase`), and file offset (`native_address_offset_show`).
  - Full imported/exported API symbol (`KERNEL32.dll!IsDebuggerPresent`, `ADVAPI32.dll!CryptDecrypt`).
  - Verbatim disassembly or decompiled evidence ID (`ev_...`).
- Assign dynamic debugging to a single tracked runtime session (`runtime_session_register`) to avoid target process conflicts.

## 2. Recommended Windows PE Workflow
1. **PE Header, Signature & Resource Triage (G0-G1)**:
   - Run `core_target_triage`, `native_layout_show`, `native_sections_list`, `native_publisher_show` (Authenticode), and `native_pe_resources_list` (version info, manifests, embedded resources).
   - If a CLR header is present, enable `managed` toolset and inspect via `managed_assembly_show`, `managed_members_list`, `managed_native_calls_list`, and `managed_ilspy_decompile`.
   - For Windows Minidumps, run `native_crash_show`.
2. **Import/Export & Capability Auditing (G1-G2)**:
   - Audit IAT, EAT, and behavioral indicators with `native_library_calls_list`, `native_offered_symbols_list`, and `capability_capa_inspect` (treating capa matches as `static_candidate` evidence).
   - Flag anti-debug/anti-analysis indicators (`IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess`, `GetThreadContext`, PEB `BeingDebugged` / `NtGlobalFlag`) as observed indicators, then trace callers via `native_xrefs_list`.
3. **Targeted Disassembly & Decompilation (G2)**:
   - Inspect candidate validation, crypto, or network routines using `native_function_study`, `native_function_disassemble`, `native_function_pseudocode`, `ida_inspect`, `r2_inspect`, or `deobfuscate_run` (`d810-ng` / `msynth`) (with `native_rizin_command_run` / `native_objdump_run` fallback).
   - If `.vmp0`/`.vmp1` or high-entropy virtualized sections are detected, pair with `vmp-reverse` (`vmp_dump`, `native_devirtualize`, `triton_analyze`, `native_recover`).
4. **Dynamic Verification & Host Realism (G3-G4)**:
   - Check engine availability via `setup_capabilities_show` and `native_mcp_session` (`x64dbg-mcp`, `ghidra-mcp`, `r2mcp`; note remote x64dbg ZeroMQ requires a private trusted network or SSH tunnel and Windows host absolute paths). On non-Windows hosts (macOS/Linux), report Windows-only dynamic debugger limitations transparently rather than assuming live execution.
   - Record findings via `core_finding_record` and close workflow gates via `core_workflow_step_record`.
