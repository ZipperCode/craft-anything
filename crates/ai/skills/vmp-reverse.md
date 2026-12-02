---
name: vmp-reverse
description: VMProtect and virtualized/packed native code analysis workflow. Enforces coordinate discipline (file offset, RVA, VA), entropy/packer triage, staged OEP dump separation, trace coverage scoping, and differential verification.
toolsets:
  - core
  - native
  - formats
capabilities:
  - packer_triage
  - native_disassembly
  - differential_verification
---

# VMProtect & Virtualized Code Reverse Engineering Workflow

Specialized methodology for analyzing binaries protected by VMProtect (VMP 2.x/3.x) or similar virtualizing/packing obfuscators.

## 1. Safety, Sandbox Containment & Coordinate Discipline
- Execute packed or anti-debug targets strictly inside authorized isolated sandboxes or dedicated lab VMs.
- Keep original packed samples strictly read-only. Store memory dumps, lifted IR, execution traces, and differential harnesses under `.cany/artifacts/` via `project_artifact_register`.
- Always disambiguate binary coordinates explicitly:
  - **File Offset**: physical offset in the on-disk image (`native_address_offset_show`).
  - **RVA**: offset relative to module base.
  - **VA**: absolute virtual address with recorded `ImageBase` / runtime module base.
- Treat high Shannon entropy (> 7.2 bits/byte) and section names (`.vmp0`, `.vmp1`) as packing indicators (`Observed`), not final proof of protector version until entry stub / dispatcher structure is inspected.

## 2. Staged Virtualized Analysis Workflow
1. **Packer & Section Triage (G0-G1)**:
   - Run `core_target_triage`, `native_layout_show`, `native_sections_list`, and `core_packed_files_list` to map section entropy, entry point, import anomalies, and TLS callbacks.
   - Check `setup_capabilities_show` to see which static/dynamic engines (Ghidra, Rizin, GDB, Frida) are available on the current host OS. Report host platform limits honestly (e.g. Windows-only dumpers cannot execute natively on macOS/Linux).
2. **VM Entry & Dispatcher Localization (G2)**:
   - Inspect entrypoint and call stubs via `native_function_disassemble`, `native_bytes_show`, and `native_xrefs_list`.
   - Identify `push <key>; jmp <vm_entry>` patterns, mutated prologues, or VM handler dispatch tables, recording exact offsets with `core_hypothesis_record`.
3. **Stage Separation: Unpacking vs. Semantics (G2-G3)**:
   - Treat OEP dumping and IAT restoration (`vmp_dump`, Windows x64 only, requiring `observed_oep: true`) as stage preparation that restores static analyzability; do not claim recovered business logic until virtualized handler semantics are analyzed and verified via `native_devirtualize` (`mergen` / `novmp`), `triton_analyze`, `native_recover`, or `deobfuscate_run` (`d810-ng` / `msynth`).
   - Track any dynamic debugger/tracer session with `native_mcp_session`, `instruction_trace`, `runtime_session_register`, and bounded `runtime_session_events` (requires explicit operator consent).
4. **Trace Coverage & Differential Verification (G3-G4)**:
   - Trace analysis (`instruction_trace` -> `triton_analyze`) proves behavior only along executed trace paths; state unexercised branches explicitly as open unknowns (`core_unknown_add`) or unverified hypotheses.
   - Validate recovered expressions or deobfuscated routines via `native_recover` (`verify` distinguishing `finite_vectors`, `smt_formal`, and dual machine-code comparison) and `app_rebuild_claim_check` / `core_finding_record`.
   - Record step outcomes and acceptance evidence in `core_workflow_step_record`; never mark acceptance satisfied from proxy or partial trace evidence alone.
