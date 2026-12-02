---
name: native-binary-reverse
description: Universal native binary reverse engineering specialist for ELF, Mach-O, Fat universal binaries, PE foundations, shared libraries, and raw firmware objects. Guides format triage, section/symbol/relocation inspection, disassembly, decompilation, dynamic verification, and structured evidence chains.
toolsets:
  - core
  - native
  - formats
capabilities:
  - native_debugger
  - native_elf_analysis
  - native_elf_repair
  - instruction_trace_capture
  - native_path_recovery
  - native_cfg_deobfuscation
  - mba_simplification
---

# Native Binary Reverse Engineering Specialist

`native-binary-reverse` is the universal domain skill for reverse engineering compiled native executables, shared libraries (`.so`, `.dylib`, `.dll`), relocatable object files (`.o`, `.obj`), Apple Universal / Fat Mach-O binaries, and raw firmware or memory blobs across Linux, POSIX, Apple Darwin, and cross-compiled embedded environments. It handles foundational format inspection, binary structure auditing, and disassembler navigation, coordinating with `windows-reverse` for Windows-specific PE subsystems/APIs and `android-reverse` for Android JNI/APK-packaged libraries.

For overarching multi-platform orchestration and evidence chains, consult `skill_reference_read(skill: "reverse-lab")`.

---

## 1. Operating Contract & Evidence Standards

- **Target Authorization & Environment**: Operators MUST analyze binaries, execute unpacking, and attach debuggers exclusively within explicitly authorized laboratory environments or isolated hypervisor/container sandboxes.
- **Sample Integrity & Artifact Isolation**: Original sample binaries MUST remain strictly read-only. Thin architecture slices, unpacked payloads, patches, disassembly listings, and scripts MUST be saved under dedicated `.cany/artifacts/`.
- **Concrete Evidence Coordinates**: Every recorded fact MUST cite exact coordinates:
  - Architecture and slice identifier (e.g. `arm64` slice in Fat Mach-O, `x86_64` ELF)
  - Section/segment name and file offset / virtual address (e.g. `.text` at file offset `0x1000`, VA `0x401000`)
  - Symbol name or relocation entry (e.g. dynamic symbol `malloc@@GLIBC_2.2.5`, relocation `R_X86_64_JUMP_SLOT`)
  - Verbatim assembly opcode or decompiled snippet
- **Positive Verification**: Hypotheses regarding algorithms, cryptographic keys, or validation logic remain `[HYPOTHESIS]` until confirmed by dynamic breakpoint, Frida trace, or reproducible test harness.

Read `skill_reference_read(skill: "reverse-lab", reference: "evidence")` for artifact formats and schema.

---

## 2. Toolchain & Tool Priority Ladder

Follow the positive triage-to-evidence progression:
```
[1. Triage (Built-in)] ──> core_target_triage(path: ...) (format, arch, endian, stripped, entropy, sections)
         │
         ▼
[2. Deep Static Analysis] ──> setup_capabilities_show(action: "resolve", capability: "native_debugger")
         │                    ├─ Ready: native debug (DAP) or r2 -d CLI / triage partial fallback
         │                    └─ Missing: setup_install_plan / setup_install_run (tool: radare2) ➔ refresh ➔ dispatch
         ▼
[3. Dynamic Verification] ──> frida (memory hook / trace) or native debugger (GDB / LLDB / DAP)
         │
         ▼
[4. Evidence Formulation] ──> core_finding_record / core_hypothesis_record / core_hypothesis_update
```

1. **Lightweight Triage (`core_target_triage`)**: Built-in, zero-dependency. Quickly determines magic bytes, architecture, bitness (32/64-bit), endianness, entrypoint, sections/segments, Shannon entropy, stripped status, and Fat Mach-O slices without spawning external processes.
2. **Deep Static Analysis**:
   - **`ida_inspect` / `native_layout_show` / `native_function_pseudocode`**: High-performance virtual URLs via `ida_inspect` / `native_layout_show` / `native_library_calls_list` / `native_offered_symbols_list` / `native_functions_list` / `native_strings_browse` / `native_xrefs_list` / `native_function_pseudocode` / `apple_slices_list`. Evaluates four distinct IDA backends: IDA GUI desktop application, headless `idalib` SDK (required for virtual reads), local database files (`.idb`/`.i64`), and optional MCP bridge (`ida-mcp`). An unconfigured or disconnected MCP bridge does NOT mark the entire IDA installation absent when GUI executables or `idalib` are present.
   - **`r2_inspect` (Built-in tool)**: Read-only radare2 queries with fixed bounded actions (`info`, `sections`, `imports`, `exports`, `strings`, `functions`, `xrefs`, `disasm`, `decompile`). Accepts canonical selectors (`symbol`, `target`, `address`) only; rejects aliases such as `function`. Explicitly echoes the resolved selector in `details.reference` and flags `referenceDefaulted: true` when defaulting to `entry0`. Fails truthfully with `status: "error"` when a requested selector cannot be resolved rather than substituting `entry0`.
   - **`radare2` (`r2` CLI)**: Headless CLI fallback (`r2 -qc "iI; iS; ii; is"`).
   - **`native_mcp_session`**: Persistent native reverse engineering MCP session manager (`service: "ghidra" | "radare2" | "x64dbg"`). Dynamically discovers and mounts upstream analyzer tools into the agent session without hardcoded tool lists. Supports headless persistent Ghidra (`target`, `project_dir` with `--save` and single Java project lock) or GUI mode (`backend_url`), persistent radare2 (`open_file`, `show_info`), and x64dbg dynamic sessions.
   - **`elf_lief_inspect` (LIEF)**: Query ELF constructors, dynamic entries, relocations and virtual/file address mapping through the optional open-source LIEF backend. Reuse existing Ghidra/r2 sessions for disassembly; select the extra backend for structural questions it answers directly.
   - **JNI enrichment and crypto candidates**: Use `jni_enrich` in `native_function_pseudocode` or the owned native session to preview/apply method signatures and JNI types from matched declarations/observed registrations. Use external `ghidra-findcrypt` for constant signatures, preserving candidates until runtime behavior is verified.
   - **POSIX / LLVM Binutils**: `readelf -h -S -s -r`, `objdump -d`, `llvm-objdump`, `nm -D`, `strings -a -n 8`.
   - **Constrained Host / Protocol Fixture Baseline**: When external tools (`radare2`, IDA Pro) are absent in isolated test sandboxes or protocol fixture scenarios, rely on built-in `core_target_triage` and local ARM64 ELF fixtures with explicit protocol fixture limitations documented. Never invent mandatory external counts or halt when built-in fallbacks suffice.
3. **Dynamic Verification (`frida`, debuggers)**:
   - Built-in `frida` tool for one-shot process attachment, function tracing, and memory inspection; built-in `frida_session_begin` / `frida_script_run` / `frida_session_show` / `frida_session_end` tool for persistent multi-turn dynamic analysis sessions with active child/target persistence.
   - LLDB / GDB for single-controller stepping and register audits.
4. **Evidence Tracking (`evidence`)**:
   - Record discovered offsets, symbols, and behaviors using `core_finding_record( ...)` and confirm hypotheses with `core_hypothesis_update( ...)`.

5. **Protection Analysis & Deobfuscation (`deobfuscate_run`, `instruction_trace`, `native_recover`)**:
   - **`instruction_trace`**: Controlled instruction tracer capturing machine bytes, addresses, concrete register states, and pre-instruction memory reads via QBDI or Stalker into JSONL/Salwan trace files with companion manifest sidecars.
   - **`native_recover`**: Bounded multi-path Dynamic Symbolic Execution (DSE) worklist engine. Explores branching machine code from a `BoundedSnapshot`, inverts feasible branches under prefixes using Z3 solver, extracts handler semantics, merges paths into guarded ITE trees / LLVM IR, and verifies outputs differential-lockstep against machine bytes.
   - **`deobfuscate_run`**: Normalizes obfuscated machine functions using pluggable backends: `d810-ng` for IDA 9+ microcode control-flow unflattening (OLLVM, Tigress, opaque predicates), and `msynth` for MBA expression synthesis and SMT verification. (Note: `D810G` is documented strictly as a research-only reference).
### Canonical Capability Mapping

| Canonical Capability ID | Analytical Scenario | Recommended Native Tool | Optional External Tools | Trusted Setup Command | Fallback Tier |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`native_debugger`** | Dynamic runtime debugging, breakpoint inspection, register state analysis, memory mapping, and execution trace of native ELF, PE, and Mach-O binaries | `native_gdb_session_begin` / `native_rizin_session_begin` / `core_target_triage` (built-in fallback) / `native_mcp_session` | `radare2`, `ida`, `frida`, `ghidra`, `x64dbg-mcp`, `ghidra-mcp`, `r2mcp` | `setup_install_plan` / `setup_install_run` (tool: `radare2`) / `setup_install_plan` / `setup_install_run` (tool: `x64dbg-mcp`) / `setup_install_plan` / `setup_install_run` (tool: `ghidra-mcp`) / `setup_install_plan` / `setup_install_run` (tool: `r2mcp`) | `native_go_binary_show / native_rust_binary_show` |
| **`instruction_trace_capture`** | Controlled instruction execution tracing with synchronized register states and memory read dereferences | `instruction_trace` | `qbdi`, `frida` | `setup_install_plan` / `setup_install_run` (tool: `qbdi`) | `frida` / `frida_session_begin` / `frida_script_run` / `frida_session_show` / `frida_session_end` / `core_target_triage` |
| **`native_path_recovery`** | Bounded multi-path DSE exploration, handler semantic extraction, guarded ITE merge, and differential verification on machine snapshots | `native_recover` | `triton` | `setup_install_plan` / `setup_install_run` (tool: `triton`) | `triton_analyze` / `r2_inspect` |
| **`native_cfg_deobfuscation`** | Control-flow unflattening, opaque predicate removal, and OLLVM normalization | `deobfuscate_run(backend: "d810-ng")` | `d810-ng`, `ida` | `setup_install_plan` / `setup_install_run` (tool: `d810-ng`) | `r2_inspect` / `native_function_pseudocode` / `core_target_triage` |
| **`mba_simplification`** | Mixed Boolean-Arithmetic (MBA) algebraic expression synthesis and SMT equivalence checking | `deobfuscate_run(backend: "msynth")` | `msynth` | `setup_install_plan` / `setup_install_run` (tool: `msynth`) | `triton_analyze` / `r2_inspect` |
### Capability Resolution Protocol

When disassembling complex functions, decompiling control flow, or attaching debuggers, execute the Discover-Before-Stop / Install-Then-Dispatch lifecycle via `setup_capabilities_show` / `setup_install_plan` / `setup_install_run`:

1. **Resolve Capability (`setup_capabilities_show` / `setup_install_plan` / `setup_install_run`)**:
   Query capability status before tool invocation or declaring a blocker:
   ```json
   setup_capabilities_show({ /* check capability: "native_debugger" })
   ```
2. **Evaluate Native Baseline First**:
   Inspect `recommendedNativeTool` (`native_gdb_session_begin` / `native_rizin_session_begin` for dynamic debugging, otherwise zero-prep native `core_target_triage`). For dynamic stepping with radare2, invoke `r2 -d` CLI per `postInstallInvocation`. For initial format detection, architecture, bitness, endianness, entropy, and symbol headers, use `core_target_triage` immediately without installation delays.
3. **Present Setup Notice & Request Approval**:
   When deep decompilation or headless CLI disassembly requires `radare2` or `ghidra` and the binary is not present on PATH:
   - Formulate the structured capability notice:
     [Capability Notice] Required capability: native_debugger ('Native Binary Debugger & Dynamic Tracing')
       -> Recommended tool: 'radare2' (Status: missing)
       -> Why: Dynamic runtime debugging, breakpoint inspection, register state analysis, memory mapping, and execution trace of native binaries
       -> Prerequisites: none
       -> Trusted setup: setup_install_plan / setup_install_run (tool: radare2) (Requires operator approval)
       -> Post-install invocation: r2 -d <binary_path> or query via r2_inspect(action: "decompile", symbol: "<func>")
       -> Fallback if declined: 'triage' + 'readelf' / 'objdump -d' / POSIX 'strings'
     ```
   - Request explicit operator approval before executing setup. Do not execute unapproved setup commands.
4. **Re-Resolve Post-Install**:
   After the operator executes `setup_install_plan` / `setup_install_run` (tool: `radare2`), verify readiness:
   ```json
   setup_capabilities_show({ /* check capability: "native_debugger", refresh: true })
   ```
   Confirm that `status` transitioned to `"ready"` and `radare2` is available on PATH.
5. **Dispatch & Workflow Resumption / Audit**:
   - Dispatch the tool command (e.g. `r2_inspect(action: "decompile", path: "<sample>", symbol: "<func>")` or headless `r2 -qc "..." <sample>`).
   - When recovering or resuming a workflow step following tool setup, record the canonical install-after resume metadata in `core_workflow_create` / `core_workflow_step_record` / `core_workflow_step_recover`:
     - `capability_id`: `"native_debugger"`
     - `installed_tool`: Catalog tool installed (e.g. `"radare2"`, `"ghidra"`)
     - `setup_command`: Setup command executed (e.g. `"setup_install_plan / setup_install_run (tool: radare2)"`)
     - `verified`: `true` (readiness confirmed via `refresh: true`)
     - `strategy`: `"resume_original"` or `"install_recovery"`
     - `resumed_at`: ISO 8601 timestamp
6. **Graceful Fallback Degradation**:
   If the operator declines setup or the tool is unavailable, smoothly step down the ladder to native `core_target_triage`, `readelf -h -S -s`, `objdump -d`, or POSIX `strings -a -n 8` and record the fallback in `core_workflow_create` / `core_workflow_step_record` / `core_workflow_step_recover`.

---

## 3. Recommended Workflow: Triage ➔ Deep Static ➔ Dynamic ➔ Evidence

### Step 1: Rapid Triage & Format Identification (`core_target_triage`)
Run the built-in triage tool before opening heavy disassemblers:
```
core_target_triage(path: "sample.bin", strings: false)
```
- **ELF**: Determine whether it is an executable (`ET_EXEC`), shared object (`ET_DYN`), or relocatable object (`ET_REL`). Note endianness, architecture (x86_64, aarch64, arm, mips, riscv), and whether symbols are stripped.
- **Mach-O Thin & Universal / Fat**: Check whether the file is a Universal binary containing multiple architecture slices (e.g. `x86_64` + `arm64`). If multi-architecture, note each slice offset and target architecture.
- **PE Foundations**: Detect COFF machine type, subsystem, and section layout. (For deep Windows API/IAT workflows, route to `windows-reverse`).
- **Raw / Firmware / Object Blobs**: Note Shannon entropy (> 7.2 bits/byte indicates compression or encryption), absence of known headers, and look for embedded strings or section signatures.
- **Go / Rust Binaries**: Run `native_go_binary_show / native_rust_binary_show(action: "info", path: "sample.bin")` to recover embedded Go module dependencies (`dep`), runtime version (`go1.x`), CGO flags, and Rust `cargo-auditable` (`.dep-v0`) package graphs without disassembling stripped code.
- **Binary Comparison / Revisions**: When analyzing patches or variant builds, use `core_archives_compare / app_builds_line_up(path_a: "v1.bin", path_b: "v2.bin")` to obtain deterministic hashes, similarity score, and block/byte diff regions.

### Step 2: Architecture & Universal Slice Handling
For multi-architecture Apple binaries:
- With `ida_inspect` / `native_function_pseudocode`: Access specific architecture slices directly via slice suffix:
  `sample.dylib:@arm64:overview`, `sample.dylib:@arm64:exports`, `sample.dylib:@arm64:main`
- With CLI `lipo`: Extract a thin slice to `.cany/artifacts/`:
  `lipo sample.dylib -thin arm64 -output .cany/artifacts/sample_arm64.dylib`
- Inspect thin slices independently to avoid architecture ambiguity.

### Step 3: Sections, Segments, Symbols & Mitigations
Examine binary structure to pinpoint program logic:
1. **Mitigation Profiling**:
   - **PIE / ASLR**: Position-independent executables require relative offset tracking rather than absolute virtual addresses.
   - **Stack Canaries / NX**: Check for `__stack_chk_fail` in imports and executable stack segments (`GNU_STACK` with `RWE` permissions).
   - **RELRO**: Partial vs Full RELRO (determines if Global Offset Table `.got.plt` is read-only).
2. **Sections & Segments**:
   - Executable code: `.text` (ELF/PE) or `__TEXT,__text` (Mach-O).
   - Read-only data & strings: `.rodata` (ELF), `.rdata` (PE), `__TEXT,__cstring` (Mach-O).
   - Relocations and Import Tables:
     - ELF: `.dynsym`, `.dynstr`, `.rel.*`, `.rela.*`, `.plt`, `.got`.
     - Mach-O: `LC_LOAD_DYLIB`, `__DATA,__la_symbol_ptr`, `__DATA,__got`.
     - PE: `.idata`, Import Directory Table.
3. **Stripped vs. Non-Stripped Binaries**:
   - If non-stripped (`.symtab` present), extract full symbol table (`r2_inspect(action: "functions")` or `nm -a`).
   - If stripped (`.symtab` absent), rely on exported functions (`.dynsym`), library import call sites, string xrefs, or identify entrypoint (`_start`) and reconstruct `main(argc, argv, envp)`.

### Step 4: Disassembly, Cross-References & Decompilation (`native_debugger`)
Focus on high-value logic gates:
1. **Capability Check**: Query `setup_capabilities_show({ /* capability: "native_debugger" })`.
   - If `native_function_pseudocode` / Ghidra is present, static decompilation is available immediately even while `native_debugger` reports partial dynamic readiness.
   - If `ida_inspect` / `native_function_pseudocode` or `r2_inspect` (with radare2 installed) is ready, proceed immediately.
   - If setup is declined, engage the fallback tier (`objdump -d`, `readelf`, `strings`).
2. **String Cross-References**: Locate references to cryptographic markers, URL endpoints, license flags, or diagnostic messages:
   `r2_inspect(action: "xrefs", path: "sample.bin", address: "0x402010")`
   Or with IDA: `native_xrefs_list` / `native_strings_find`
3. **Targeted Disassembly**: Disassemble specific routines without flooding context:
   `r2_inspect(action: "disasm", path: "sample.bin", symbol: "main", limit: 60)`
   Or with IDA: `native_function_disassemble`
4. **Decompilation**: Decompile identified candidate functions:
   `r2_inspect(action: "decompile", path: "sample.bin", symbol: "validate_key")`
   Or with IDA: `native_function_pseudocode`

### Step 5: Dynamic Verification & Instrumentation (`native_debugger`)
When static analysis yields a candidate hypothesis:
1. **Capability Check & Session Dispatch**: Query `setup_capabilities_show({ /* capability: "native_debugger" })`.
   - If a native debugger is available (`native_gdb_session_begin` / `native_rizin_session_begin` / `native_mcp_session`), dispatch single-step breakpoint and register analysis.
   - If using native MCP sessions (`native_mcp_session`), connect to `radare2` or `x64dbg`:
     `native_mcp_session(action: "connect", service: "radare2", target: "sample.bin")`
     Tools exposed upstream are dynamically mounted into the session. Cleanly detach via `native_mcp_session(action: "disconnect", session_id: "...")` without terminating target processes.
2. **Dynamic to Static Address Mapping (`locate`)**:
   Map dynamic runtime addresses to static decompilation coordinates:
   `native_mcp_session(action: "locate", runtime_address: "0x7ff6a0001050", module_base: "0x7ff6a0000000", static_base: "0x140000000", module_name: "target.bin")`
   - Computes `RVA = runtime_address - module_base` and `static_address = static_base + RVA` using 64-bit BigInt unsigned integer arithmetic.
   - Evidence locator: `<module_name>+0x<RVA> -> static:0x<static_address>`.
   - Coordinate discipline: `source: "supplied"`, `computation: "arithmetic"`, `evidence_verified: false`. Supplied arithmetic coordinates are **projections, NOT empirically verified execution ground truth or physical file offsets**.
3. **Frida Dynamic Instrumentation**:
   - Trace function arguments and return values with custom scripts or persistent `frida_session_begin` / `frida_script_run` / `frida_session_show` / `frida_session_end`.
   - **`template: "jni_register"`**: Traces Android JNI `RegisterNatives` calls via `libart.so` symbols and JNIEnv vtable index 215. Captures class name (reflection decoded), method signature, native function pointer, module base, and relative hex offset. Confirmation contract: **ONLY `retval === 0` confirms registration** (`status: "confirmed"`).
   - **`template: "native_functions"`**: Traces native calls with bounded typed argument decoding (`args_decode`), return values (`retval`), call stacks (`backtrace`), and bounded buffer limits (`maxBufferBytes`, `max_events`), safely detaching only own listener handles.
   - **`template: "jni_trace"`**: Uses the bundled MIT `jnitrace-engine` for selected JNI API arguments, return values and callback signatures. Bound the target module, API filters, duration, event count and buffer size; retain event provenance for static enrichment.
   - **ELF dump and repair**: Use `elf_lief_inspect` only when runtime-unpacked content is required; preserve base/mapping/hash metadata and repair into a separate artifact with external SoFixer. Structural validity and runtime equivalence are separate verification outcomes.
4. **Observable State Tiers & Claim Limits**:
   - Distinguish the 5 observable state tiers: `installed` (binary/venv ready), `configured` (mcp.json declared), `transport connected` (transport active), `target matched` (target binary/PID verified loaded in engine), and `executed verified` (real commands executed with facts recorded in Craft Anything Evidence ledger (`core_evidence_show`)).
   - **Host Verification Claim Limits**: Current development host (macOS darwin arm64) has no Windows host / x64dbg smoke and no live Ghidra backend smoke; Frida native tracing was verified using local C ABI fixtures (`mock_RegisterNatives`), not Android `libart.so` on real devices.
5. **Debugger Confirmation**:
   - Use LLDB or GDB with a single stateful session controller to set breakpoints on target RVAs, inspect registers, and verify branch conditions.
6. **Patch Verification**:
   - For offline hypothesis testing, generate a patched binary in `.cany/artifacts/` (e.g. flipping a conditional jump opcode or NOPing a check) and compare behavior against original sample.
### Step 6: Evidence & Proof Recording
Record every confirmed finding into the empirical evidence chain:
- File ground truth: `core_finding_record( sourceTool: "r2_inspect", locator: "0x4012A0", content: "Key check compares hash at offset 0x4012A0 with SHA-256 digest")`
- Formulate hypothesis: `core_hypothesis_record( claim: "Setting register rax to 1 bypasses signature check", verificationPlan: "Patch opcode at 0x4012C4 to mov rax, 1; ret or use Frida onLeave hook")`
- Close loop with verified conclusion: `core_hypothesis_update( hypothesisId: "<id>", conclusion: "Bypass confirmed via Frida trace; return value 1 allows full initialization")`

---

## 4. Boundary & Domain Dispatch Rules

To avoid duplication across specialized skills:
- **Standalone Linux / BSD ELF binaries & shared libraries**: Handle entirely within `native-binary-reverse`.
- **macOS / iOS Mach-O & Universal binaries (`.dylib`, thin/fat executables)**: Handle entirely within `native-binary-reverse`.
- **Android JNI `.so` libraries**: If embedded in an APK or interacting with Java JNI (`JNIEnv*`, `Java_*`, `JNI_OnLoad`), route to `android-reverse` for full APK-to-native integration context. If analyzed purely as an isolated ELF shared library, use `native-binary-reverse`.
- **Windows PE `.exe`, `.dll`, `.sys`**: Foundational header/section analysis can use `native-binary-reverse`; deep Windows subsystem, Win32 API auditing, ETW/API Monitor traces, and PE-specific anti-debug MUST route to `windows-reverse`.
- **VMProtect & Virtualized Native Code**: When binaries contain high-entropy virtualization sections (`.vmp0`, `.vmp1`), mutated entry points, or VM dispatcher loops, route to `vmp-reverse` for process memory dumping (`vmp_dump`), function lifting (`native_devirtualize`), and symbolic trace execution (`triton_analyze`).
- **Raw firmware & micro-controller objects**: Use `native-binary-reverse` for entropy checks, architecture sniffing, and base address location before code disassembly.
