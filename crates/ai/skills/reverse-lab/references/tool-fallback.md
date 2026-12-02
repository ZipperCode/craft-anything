# Tool Fallback & Graceful Degradation Guide

This reference defines the degradation ladders, tool detection mechanisms, and installation hints for the `reverse-lab` toolchain. When an advanced analysis tool is unavailable, Craft Anything degrades smoothly to available alternatives without blocking progress.

---

## 1. Degradation Principles

1. **Zero-Friction When Ready**: If the primary tool is installed, proceed silently without prompting or emitting environment checks.
2. **Discover Before Stop / Install Then Dispatch**: When an investigative step requires specialized capabilities or an external engine is absent from PATH, never halt or abort. Query the capability state via `setup_capabilities_show({ /* capability: "<id>" })`. Check the recommended native tool first; if an optional external tool is needed, present the structured notice with technical justification, prerequisites, trusted setup command (`setup_install_plan / setup_install_run (tool: <tool>)`), and post-install invocation. After the operator runs setup, re-resolve with `refresh: true`, dispatch immediately, and record the outcome or active fallback in `core_workflow_create` / `core_workflow_step_record` / `core_workflow_step_recover`.
3. **Setup Integrity & Controlled Execution**: Only execute client-vetted installation recipes via `setup_install_plan / setup_install_run (tool: <tool>)` after explicit user confirmation. Arbitrary shell commands, uncontrolled package scripts, or untrusted network downloads remain strictly prohibited.
4. **Maintain Continuous Progress**: Basic POSIX utilities (`strings`, `file`, `unzip`, `hexdump`, `grep`, `xxd`) and Craft Anything native built-ins can always extract actionable ground truth from manifests, headers, and code without external dependencies.

## 2. Tool Degradation Matrix

| Capability / Analysis Domain | Tier 1 (Native Baseline) | Tier 2 (Optional Catalog) | Tier 3 (Secondary Fallback) | Tier 4 (POSIX Baseline) |
| :--- | :--- | :--- | :--- | :--- |
| **`apk_unpacking`** (APK/DEX) | native `android_package_inspect` | `jadx` / `apktool` | `android_package_show` / `android_classes_find` / `dex_search` / `dexdump` | `unzip -p <apk> AndroidManifest.xml` / `strings` |
| **`dex_patching`** (DEX Patching) | native `dex_patch` | `python` (stdlib runner) / `jadx` | `android_package_show` / `android_classes_find` / `dex_search` / `dexdump` | `apktool d` smali patch |
| **`apk_artifact_generation`** (APK Repack/Sign) | native `apk_artifact` | `zipalign` + `apksigner` | `apktool b` + `zip` | `unzip` / Python zipfile |
| **`android_native_emulation`** | native `android_package_inspect / elf_lief_inspect` | `unidbg` (host JNI emulation) | `frida_session_begin` / `frida_script_run` / `frida_session_show` / `frida_session_end` / `frida` on device | Static `native_function_pseudocode` / `r2_inspect` / `readelf` |
| **Android Dynamic** | `frida_session_begin` / `frida_script_run` / `frida_session_show` / `frida_session_end` / `frida -U` | `adb_devices_find / adb_apps_list / adb_log_read` / `adb logcat` | Static smali patch + rebuild | Smali control flow trace |
| **`native_debugger`** (ELF/PE/Mach-O) | native `native_gdb_session_begin` / `native_rizin_session_begin` / `native_mcp_session` / `core_target_triage` | `r2_inspect` (with radare2) / `native_function_pseudocode` / `radare2` | `objdump -d` / `readelf` | `strings -a -n 8` + `xxd` / `hexdump` |
| **`js_deobfuscation`** (Web JS) | native `build_files_search` / `js_app_map` + `js_source_locate` | `ast-grep` CLI / `webcoder` | `grep` / ripgrep | Python/JS custom parser / `strings` |
| **`browser_debugger`** (Web Dynamic) | `web_browser_connect / web_page_watch` / `web_page_js_analyze` | `playwright-mcp` (MCP) | Headless HTTP / curl | Static network HAR trace |
| **`websocket_capture`** (WebSockets) | native `web_recording_show` (offline) | `mitmproxy` / `tshark` | Browser DevTools HAR export | strings / xxd on raw stream |
| **`traffic_interception`** (Network) | native `packets_capture_show` (offline) | `mitmproxy` (`mitmdump`) | `tshark -r` / `tcpdump -r` | `curl -v` / raw scripts |
| **Database & SQLite** | native `db_sqlite_show` (info/schema/rows/wal) | `sqlite3 -readonly <db>` CLI | Python `sqlite3` script | strings / grep on db file |
| **Firmware & ROMs** | native `firmware_regions_list` (info/regions/entries/entropy) | `binwalk -B <firmware>` | `7z l` / `unsquashfs -s` | strings / xxd on raw image |
| **Crash & Core Dumps** | native `native_crash_show` (info/threads/mappings/registers/notes) | `gdb --core <dump>` / `lldb -c <dump>` | `readelf -n <core>` | strings on dump |
| **Go/Rust Metadata** | native `native_go_binary_show / native_rust_binary_show` (info/go/rust/sections) | `go version -m` / `cargo auditable` | `readelf -p .dep-v0` / `objdump` | strings / grep on binary |
| **Smart Contracts / EVM** | native `formats_evm_interface_show` (info/disasm/selectors/metadata) | `cast disasm` / `hevm` | `pyevmasm` / python disasm | raw hex / manual opcode lookup |
| **Binary Diffing** | native `core_archives_compare / app_builds_line_up` (summary/blocks/bytes/headers) | `vbindiff <f1> <f2>` / `radiff2` | `cmp -l <f1> <f2>` | `diff` / `xxd` + diff |
| **Workflow Orchestration** | native `core_workflow_create` / `core_workflow_step_record` / `core_workflow_step_recover` (create/plan/status/record/retry) | subagent delegation | manual tool chaining | one-off execution |
| **Runtime Session Registry** | native `runtime_session_register` / `runtime_session_list` / `runtime_session_heartbeat` / `runtime_session_restore_plan` (register/list/status/restore) | tool-native session status | process inspection (`ps`) | manual re-connection |
| **Dynamic Evidence & Closure**| native `runtime_session_events` / `core_finding_record` / `core_knowledge_promote` (ingest/events/verify/status) | tool-native evidence export | manual `evidence` facts | raw notes |
| **`vmp_dump_repair`** | native `vmp_dump` | `vmpdump` (Windows x64) | `native_mcp_session` (x64dbg) dump | `core_target_triage` / `strings` |
| **`native_function_lifting`** | native `native_devirtualize(backend: "mergen")` | `mergen` (Windows x64 / Docker) | `triton_analyze` / `r2_inspect` | `objdump -d` / `strings` |
| **`vmp_legacy_devirtualization`** | native `native_devirtualize(backend: "novmp")` | `novmp` (Windows x64) | `mergen` / `triton_analyze` | `r2_inspect` / `strings` |
| **`instruction_trace_capture`** | native `instruction_trace` | `qbdi` (Frida bindings) | `frida` / `frida_session_begin` / `frida_script_run` / `frida_session_show` / `frida_session_end` | `r2_inspect` / debugger trace |
| **`symbolic_trace_analysis`** | native `triton_analyze` | `triton` (`triton-library` venv) | `r2_inspect` / IDA Pro | `strings` / assembly audit |
| **`native_path_recovery`** | native `native_recover` | `triton` | `triton_analyze` (single path) | `r2_inspect` static CFG |
| **`native_cfg_deobfuscation`** | native `deobfuscate_run(backend: "d810-ng")` | `d810-ng` (IDA Pro 9+) | `r2_inspect` / `native_function_pseudocode` | `objdump -d` / manual unflattening |
| **`mba_simplification`** | native `deobfuscate_run(backend: "msynth")` | `msynth` | `triton_analyze(synthesize: true)` | Z3 python / AST rewrite |
| **`dex_runtime_unpacking`** | native `dex_unpack` | `frida-dexdump` / `blackdex` | `android_package_inspect` (static) / `dex_repair` | `unzip` / `strings` |
| **`dex_codeitem_repair`** | native `dex_repair` | Python runtime; supplied FART records | `dex_patch` (dry_run) | `dexutil.py` / raw byte inspect |
| **`dex_structural_search`** | native `dex_search` | `dexkit` (JVM/native bridge) | `android_package_show` / `android_classes_find` / `dex_search` / `android_package_inspect` | `grep` / `dexdump` |
| **`bytecode_deobfuscation`** | native `deobfuscate_run(backend: "jadx")` | `jadx` (`jadx-string-decrypt`) / `simplify` | `android_package_inspect` / `dex_patch` | static regex / `build_files_search` / `core_text_read` |
---

## 3. Platform Tool Catalog & Installation Matrix

When an optional tool is absent, consult this catalog for platform-appropriate package manager commands:

### 1. Android Toolchain
- **`android_package_inspect`** (Built-in tool): Zero-dependency native inspection of Android containers (.apk, .aab, .apks) and bare .dex files. Parses container layout, DEX headers/classes, binary XML manifest, signing schemes v1/v2/v3/v3.1, and resource trees. Always available.
- **`android_package_show` / `android_classes_find` / `dex_search`** (Lightweight zero-prep on-demand decompiler):
  - Built-in: always available via `android_package_show`, `android_classes_find`, `android_class_show`, `android_class_users_find`, and `dex_search`.
- **`jadx`** (Dex to Java decompiler, requires `java`):
  - macOS: `brew install jadx`
  - Linux: `apt install jadx` (Debian/Ubuntu) or download GitHub release
  - Windows: `choco install jadx` (or `scoop install jadx`)
- **`apktool`** (Smali & resource decompiler, requires `java`):
  - macOS: `brew install apktool`
  - Linux: `apt install apktool`
  - Windows: `choco install apktool`
- **`adb`** (Android Debug Bridge):
  - macOS: `brew install --cask android-platform-tools`
  - Linux: `apt install android-tools-adb`
  - Windows: `choco install adb`
- **`frida` / `frida_session_begin` / `frida_script_run` / `frida_session_show` / `frida_session_end`** (Dynamic instrumentation toolkit & persistent analysis sessions):
  - macOS / Linux: `pipx install frida-tools`
  - Windows: `py -m pip install --user frida-tools`

- **`unidbg`** (Host JVM ARM32/ARM64 CPU emulation & JNI invoker):
  - Requires `java` (JDK 8 / OpenJDK 8)
  - Install / Setup: `setup_install_plan` / `setup_install_run` (tool: `unidbg`)
  - Invocation: Custom target Java harness (must exist in project; obtain actual invocation from project; no standalone CLI binary exists)
  - Fallback: `android_package_inspect / elf_lief_inspect` library inspection + `native_function_pseudocode` / `r2_inspect` static analysis.
### 2. Native Binary Toolchain
- **`core_target_triage`** (Built-in tool): Zero-dependency format sniffing, header parsing, architecture/bitness, section table, stripped status, Shannon entropy, and Mach-O Universal slices. Always available.
- **`managed_assembly_show`** (Built-in tool): Zero-dependency native inspection of .NET assemblies and CIL bytecode. Parses PE/COFF headers, CLR runtime metadata, streams, types, methods, and CIL instructions directly. Always available.
- **`native_function_pseudocode`** (Ghidra headless bridge wrapper): Headless analysis and function decompilation via `analyzeHeadless`. Emits structured catalog hints when Ghidra is missing.
  - macOS: `brew install --cask ghidra`
  - Linux: `apt install ghidra` or download from https://ghidra-sre.org/ and set `GHIDRA_INSTALL_DIR`
  - Windows: `choco install ghidra`
- **`r2_inspect`** (Built-in tool): Bounded read-only radare2 inspection (`info`, `sections`, `imports`, `exports`, `strings`, `functions`, `xrefs`, `disasm`, `decompile`). Automatically emits catalog install hints when radare2 is missing.
- **`radare2`** (`r2` CLI disassembler/analyzer):
  - macOS: `brew install radare2`
  - Linux: `apt install radare2`
  - Windows: `choco install radare2`
- **`ida`** (IDA Pro with `idalib`):
  - Commercial engine; install IDA Pro, then configure `ida.installDir` in settings or set `IDADIR` environment variable.
  - Automatically verified via Craft Anything's native `ida_inspect(action: "status")`. When absent, fallback directly to `radare2`.
### 3. Web & WASM Toolchain
- **Native built-ins**: `build_files_search` / `js_app_map`, `formats_wasm_module_show`, `js_app_map`, `js_source_locate`, and `web_page_js_analyze` require no installation.
  - Use `js_source_locate` for zero-prep inspection of `.map` files or inline `sourceMappingURL`, VLQ coordinate lookup, and recovering original source trees.
  - Use `web_page_js_analyze` to generate safe runtime hook templates for fetch, xhr, websocket, crypto, eval, json_parse, contextBridge, or custom targets.
  - Use `js_app_map` for zero-prep analysis of Electron `.asar` files or packaged JS/Node projects (extracts package metadata, process roles, IPC channels, and native addons).
  - Use `formats_wasm_module_show` `info`, `strings`, and `search` before reaching for external WAT tooling.
- **`wabt`** (`wasm2wat`, `wat2wasm`) — optional, only needed for full WAT output:
  - macOS: `brew install wabt`
  - Linux: `apt install wabt`
  - Windows: `scoop install wabt` or `setup_install_plan` / `setup_install_run` (tool: `wabt`)
- **`ast-grep`** (external CLI fallback when native `build_files_search` / `js_app_map` is unavailable):
  - macOS / Linux: `brew install ast-grep` (or `cargo install ast-grep`)
  - Windows: `cargo install ast-grep`

### 4. Network & Database Toolchain
- **`packets_capture_show`** (Built-in tool): Zero-dependency native offline inspection of PCAP and PCAPNG captures. Parses global/section headers, packet lists, protocol breakdowns (TCP, UDP, TLS, HTTP, DNS, ICMP, ARP), endpoints, conversations, and DNS records. Always available.
- **`db_sqlite_show`** (Built-in tool): Zero-dependency native read-only SQLite database inspection. Safely catalogs schema, tables, columns, indexes, foreign keys, bounded table rows, and WAL metadata without mutation or arbitrary SQL execution. Always available.
- **`tshark`** (CLI packet analyzer for live captures or advanced dissectors):
  - macOS: `brew install wireshark`
  - Linux: `apt install tshark`
  - Windows: `choco install wireshark`
- **`sqlite3`** (SQLite CLI utility):
  - macOS: `brew install sqlite`
  - Linux: `apt install sqlite3`
  - Windows: `winget install SQLite.SQLite`

- **`mitmproxy`** (`mitmdump` / `mitmweb` HTTPS & WebSocket interception proxy):
  - macOS: `brew install mitmproxy` (or `setup_install_plan` / `setup_install_run` (tool: `mitmproxy`))
  - Linux: `apt install mitmproxy` (or `pipx install mitmproxy`)
  - Windows: `choco install mitmproxy` (or `winget install mitmproxy.mitmproxy`)
  - Invocation: `mitmdump -p 8080 -w .cany/artifacts/flows.mitm`
  - Fallback: `packets_capture_show` for offline captures, browser DevTools HAR, or `curl -v`.
### 5. Firmware & Post-Mortem Toolchain
- **`firmware_regions_list`** (Built-in tool): Zero-dependency native offline firmware inspection. Detects uImage, SquashFS, CPIO, TAR, ZIP, FIT/DTB, CramFS, JFFS2 headers, partition boundaries, Shannon entropy, and archive inventories without file extraction or execution. Always available.
- **`native_crash_show`** (Built-in tool): Zero-dependency native offline crash dump analysis. Parses Linux ELF core dumps (`ET_CORE`) and Windows Minidumps (`MDMP`), decoding registers, termination signals, exception codes, faulting thread/IP, loaded modules, and note segments. Always available.
- **`binwalk`** (CLI firmware analysis and extraction carver):
  - macOS: `brew install binwalk`
  - Linux: `apt install binwalk`
  - Windows: `cargo install binwalk`

### 6. Go/Rust Metadata, EVM & Binary Diff Toolchain
- **`native_go_binary_show / native_rust_binary_show`** (Built-in tool): Zero-dependency native offline Go runtime build info (`\xff Go buildinf:`, module dependencies, flags) and Rust `cargo-auditable` (`.dep-v0`, rustc commit/version, panic strategy, allocator) inspection. Always available.
- **`formats_evm_interface_show`** (Built-in tool): Zero-dependency native offline Ethereum Virtual Machine bytecode disassembler, function selector dispatcher extractor, proxy pattern detector, and CBOR compiler metadata parser. Always available.
- **`core_archives_compare / app_builds_line_up`** (Built-in tool): Zero-dependency native offline deterministic binary diffing tool with SHA-256/MD5 hashing, block-level delta, similarity scoring, and byte-level diff regions. Always available.
- **`vbindiff`** (Visual binary diff):
  - macOS: `brew install vbindiff`
  - Linux: `apt install vbindiff`
  - Windows: `setup_install_plan` / `setup_install_run` (tool: `vbindiff`)
- **`cast`** (Foundry EVM CLI):
  - All Platforms: `curl -L https://foundry.paradigm.xyz | bash && foundryup`

### 7. Workflow Orchestration Toolchain
- **`core_workflow_create` / `core_workflow_step_record` / `core_workflow_step_recover`** (Built-in tool): Zero-dependency native offline workflow orchestrator with target-first routing (PE, ELF, Mach-O, APK, JS, WASM, PCAP, SQLite), state store persistence, verified cross-tool evidence association, deterministic failure attribution, and bounded fallback recovery without arbitrary command execution. Always available.

### 8. Runtime Session Registry
- **`runtime_session_register` / `runtime_session_list` / `runtime_session_heartbeat` / `runtime_session_restore_plan`** (Built-in tool): Zero-dependency native unified reverse runtime session registry across Frida, browser, IDA, and Ghidra. Manages sanitized connection metadata, status/heartbeat stale detection, and deterministic recovery/restore plans without unsafe arbitrary process control. Always available.

### 9. Dynamic Evidence & Closure Toolchain
- **`runtime_session_events` / `core_finding_record` / `core_knowledge_promote`** (Built-in tool): Zero-dependency native normalizer and closure engine for dynamic reverse events across Frida, browser CDP, DAP, and Unidbg. Transforms telemetry into Evidence ledger facts with deterministic session locators (`session:<id>:seq:<seq>`), verifies hypotheses, promotes verified outcomes into `core_knowledge_search` / `core_knowledge_promote` / `core_knowledge_audit`, and updates workflow progression gates. Always available.

### 10. VMProtect & Devirtualization Toolchain
- **`vmp_dump` / `vmpdump`** (VMProtect process memory dump & IAT repair):
  - Requirements: Windows x64 host, process running past OEP.
  - Setup: `setup_install_plan` / `setup_install_run` (tool: `vmpdump`)
  - Fallback: `native_mcp_session(service: "x64dbg")` memory dump or Scylla.
- **`native_devirtualize` / `mergen`** (x64 PE function lifting to LLVM IR):
  - Requirements: Windows x64 host (pinned release) or Docker container.
  - Setup: `setup_install_plan` / `setup_install_run` (tool: `mergen`)
  - Fallback: `triton_analyze` on captured execution traces or `r2_inspect` static analysis.
- **`native_devirtualize` / `novmp`** (Legacy VMProtect 3.0–3.5 VTIL devirtualizer):
  - Requirements: Windows x64 host (pinned release).
  - Setup: `setup_install_plan` / `setup_install_run` (tool: `novmp`)
  - Fallback: `mergen` or `triton_analyze`.
- **`triton_analyze` / `triton`** (Dynamic symbolic execution & MBA expression synthesis):
  - Requirements: Python 3.8+ managed virtual environment with `triton-library`.
  - Setup: `setup_install_plan` / `setup_install_run` (tool: `triton`)
  - Fallback: Static assembly disassembly via `r2_inspect` or IDA Pro.

### 11. Protection Analysis & Deobfuscation Toolchain
- **`dex_unpack` / `frida-dexdump` / `blackdex`** (ART runtime DEX memory extractor):
  - Requirements: Host CLI `frida-dexdump` or device APK `blackdex`. Requires explicit `device` and `package`/`pid`.
  - Setup: `setup_install_plan` / `setup_install_run` (tool: `frida-dexdump`)
  - Fallback: `android_package_inspect` for static analysis of already extracted DEX files.
- **`dex_repair` / `fart`** (Offline FART CodeItem restorer):
  - Requirements: Self-contained permissive Python/dexutil engine; FART dump `.bin` records.
  - Setup: `setup_install_plan` / `setup_install_run` (tool: `fart`)
  - Fallback: `dex_patch` in dry-run mode for manual opcode and header repair.
- **`dex_search` / `dexkit`** (DexKit DEX structural search):
  - Requirements: LuckyPray DexKit Core native library + Java/Kotlin bridge.
  - Setup: `setup_install_plan` / `setup_install_run` (tool: `dexkit`)
  - Fallback: `android_package_show` / `android_classes_find` / `dex_search` (on-demand query) or `android_package_inspect` (static class listing).
- **`instruction_trace` / `qbdi`** (Controlled execution tracer):
  - Requirements: QBDI Frida bindings or Stalker supervisor.
  - Setup: `setup_install_plan` / `setup_install_run` (tool: `qbdi`)
  - Fallback: `frida` / `frida_session_begin` / `frida_script_run` / `frida_session_show` / `frida_session_end` for one-shot hooks or static `r2_inspect` disassembly.
- **`native_recover` / `triton`** (Bounded multi-path DSE recovery):
  - Requirements: Managed Python environment with `triton-library` and Z3 solver (`tritondse` optional separately).
  - Setup: `setup_install_plan` / `setup_install_run` (tool: `triton`)
  - Fallback: `triton_analyze` for single-path trace replay or static disassembly via `r2_inspect`.
- **`deobfuscate_run` / `d810-ng` / `msynth` / `jadx-string-decrypt` / `simplify`** (Deobfuscation backends):
  - Requirements: Pluggable by backend (`d810-ng` requires IDA Pro 9+; `msynth` requires managed Python; `jadx` requires JADX; `simplify` requires Java).
  - Setup: `setup_install_plan / setup_install_run (tool: <backend-id>)`
  - Fallback: Static disassembler / decompiler inspection.
---

## 4. Capability Discovery, Setup & Immediate Dispatch Protocol

When an analytical step requires tools that may not be installed or configured, execute this machine-actionable protocol:

```
[Step Needs Tool] ──> [1. setup_capabilities_show resolve]
                               │
         ┌─────────────────────┴─────────────────────┐
         ▼ (Native Baseline Ready)                    ▼ (Missing / External Needed)
[2. Dispatch Native Tool First]              [3. Show Structured Notice & Ask Approval]
  (Zero-prep built-in tool)                    (why, prereqs, setupCommand, postInstall)
                                                     │
                      ┌──────────────────────────────┴──────────────────────────────┐
                      ▼ (Operator Approves)                                         ▼ (Operator Declines / Prereq Missing)
[4. User Executes Setup]                                                    [7. Engage Active Fallback Tool]
  (`setup_install_plan / setup_install_run (tool: <id>)`)                                                   (Run next ladder tier)
                      │                                                             │
                      ▼                                                             ▼
[5. Re-Resolve Capability]                                                  [8. Record Fallback in Workflow]
  (`setup_capabilities_show(refresh: true)`)                                        (`core_workflow_step_record(, ...)`
                      │                                                         or action: "recover")
                      ▼                                                             │
[6. Immediate Tool Dispatch]                                                        ▼
  (Execute postInstallInvocation or wrapper)                                [9. Continue Investigation Seamlessly]
                      │
                      ▼
[10. Record Step Completion in Workflow]
  (`core_workflow_step_record(, status: "completed", evidence_ids: [...])`)
```

### Protocol Steps

1. **Step 1: Query Capability Status (`setup_capabilities_show` / `setup_install_plan` / `setup_install_run`)**:
   Before attempting tool invocation or falling back, query capability readiness:
   ```json
   setup_capabilities_show({ /* check capability: "<capability_id>" })
   ```
   Inspect the returned payload:
   - `status`: `"ready"` | `"available_with_fallbacks"` | `"missing"`
   - `ready`: boolean
   - `recommendedNativeTool`: name of zero-prep native tool if available
   - `optionalExternalTools`: list of external tools with individual install statuses
   - `prerequisites`: required system runtimes (e.g. `java`, `node`)
   - `setupCommand`: client-vetted installation command
   - `postInstallInvocation`: command template for immediate execution post-install
   - `availableFallbacks`: list of fallbacks currently available on this host

2. **Step 2: Check Native Baseline Tool**:
   If `recommendedNativeTool` is defined and provides the required analytical depth (e.g. `android_package_inspect` for container triage, `r2_inspect` for disassembly, `web_browser_connect / web_page_watch` for CDP debugging, `packets_capture_show` for network packets), proceed directly with the native tool.

3. **Step 3: Present Capability Notice & Request Operator Approval**:
   If the task specifically benefits from an optional external tool or the native tool lacks required depth:
   ```text
   [Capability Notice] Required capability: <capability_id> ('<capability_name>')
     -> Recommended tool: '<tool>' (Status: <missing|installed>)
     -> Why: <why>
     -> Prerequisites: <prerequisites or none>
     -> Trusted setup: <setupCommand> (Requires operator approval)
     -> Post-install invocation: <postInstallInvocation>
     -> Fallback if declined: '<fallback_tool>'
   ```
   Prompt the user for confirmation to run the trusted setup command.

4. **Step 4: User Executes Setup Command**:
   The operator executes the setup command (`setup_install_plan / setup_install_run (tool: <tool_id>)`).

5. **Step 5: Re-Resolve Capability Post-Install**:
   Verify tool readiness by querying with `refresh: true`:
   ```json
   setup_capabilities_show({ /* check capability: "<capability_id>", refresh: true })
   ```
   Confirm `status` is `"ready"` and the tool is available on PATH.

6. **Step 6: Immediate Dispatch**:
   Execute the newly available tool using its `postInstallInvocation` syntax with bounded arguments, or dispatch the native wrapper (e.g. `r2_inspect` / `native_function_pseudocode`) which dynamically locates the installed binary.

7. **Step 7: Workflow Recording & Fallback Audit**:
   Record the step outcome in `core_workflow_create` / `core_workflow_step_record` / `core_workflow_step_recover`:
   - *Successful Install & Run*:
     ```json
     core_workflow_step_record({
       action: "record",
       workflow_id: "<wf_id>",
       step_id: "<step_id>",
       status: "completed",
       outputs: "<bounded tool execution summary>",
       evidence_ids: ["ev_fact_<id>"]
     })
     ```
   - *Refusal or Missing Prerequisite*:
     Immediately engage the fallback tier, and audit the refusal and active fallback in the workflow:
     ```json
     core_workflow_step_record({
       action: "record",
       workflow_id: "<wf_id>",
       step_id: "<step_id>",
       status: "completed",
       outputs: "Operator declined setup for <tool>; engaged fallback <fallback_tool>",
       fallback_tool: "<fallback_tool>",
       evidence_ids: ["ev_fact_<id>"]
     })
     ```

---

## 5. Concrete End-to-End Scenarios

### 1. `android_native_emulation` (Headless JNI ARM Emulation)
- **Analytical Need**: Execute an obfuscated JNI signature function (`Java_com_example_Security_signToken`) inside a 64-bit ARM library (`libnative.so`) headlessly without a physical device or emulator.
- **Step 1 (Resolve)**:
  ```json
  setup_capabilities_show({ /* check capability: "android_native_emulation" })
  ```
- **Step 2 (Native Evaluation)**: `recommendedNativeTool: "android_package_inspect"` inventories ELF symbols and container structure, but dynamic JNI instruction emulation requires `unidbg`.
- **Step 3 (Notice & Approval)**:
  ```text
  [Capability Notice] Required capability: android_native_emulation ('Android Native Library Emulation (JNI / ARM)')
    -> Recommended tool: 'unidbg' (Status: missing)
    -> Why: Simulates Dalvik/ART JVM runtime and Linux ARM CPU environment to execute exported or obfuscated JNI native methods directly from local .so binaries
    -> Prerequisites: java (JDK 8 / OpenJDK 8)
    -> Trusted setup: setup_install_plan / setup_install_run (tool: unidbg) (Requires operator approval)
    -> Post-install invocation: Custom target Java harness (must exist in project; obtain actual invocation from project)
    -> Fallback if declined: 'android_package_inspect / elf_lief_inspect' + 'r2_inspect' static disassembly
  ```
- **Step 4 (Setup)**: User executes `setup_install_plan` / `setup_install_run` (tool: `unidbg`).
- **Step 5 (Re-resolve)**:
  ```json
  setup_capabilities_show({ /* check capability: "android_native_emulation", refresh: true })
  ```
- **Step 6 (Dispatch)**:
  A custom target Java harness must exist in the project; obtain its actual invocation from the project:
  ```bash
  # Execute custom target Java harness (must exist in project; obtain actual invocation from project build/test configuration)
  ```
- **Step 7 (Workflow Record)**:
  - *On Success*:
    ```json
    core_workflow_step_record({
      action: "record",
      workflow_id: "wf_rw_1",
      step_id: "apk_step_3",
      status: "completed",
      outputs: "Unidbg emulated JNI return value: 0x4a9b21f8",
      evidence_ids: ["ev_fact_jni_output"]
    })
    ```
  - *On Refusal*:
    ```json
    core_workflow_step_record({
      action: "record",
      workflow_id: "wf_rw_1",
      step_id: "apk_step_3",
      status: "completed",
      outputs: "Operator declined unidbg setup; engaged fallback r2_inspect static disassembly",
      fallback_tool: "r2_inspect",
      evidence_ids: ["ev_fact_r2_sym"]
    })
    ```

### 2. `apk_unpacking` (APK Decompilation & Class Recovery)
- **Analytical Need**: Recover high-level Java source code from Dalvik bytecode for class `com.example.AuthService` in `target.apk`.
- **Step 1 (Resolve)**:
  ```json
  setup_capabilities_show({ /* check capability: "apk_unpacking" })
  ```
- **Step 2 (Native Evaluation)**: `recommendedNativeTool: "android_package_inspect"` is ready for container layout, DEX headers, binary manifest, and signatures. High-level Java decompilation requires `jadx`.
- **Step 3 (Notice & Approval)**:
  ```text
  [Capability Notice] Required capability: apk_unpacking ('APK / AAB Package Decompilation & Unpacking')
    -> Recommended tool: 'jadx' (Status: missing)
    -> Why: Transforms opaque binary APK packages and optimized DEX files into structured project trees and intelligible Java source code
    -> Prerequisites: java
    -> Trusted setup: setup_install_plan / setup_install_run (tool: jadx) (macOS: brew install jadx)
    -> Post-install invocation: jadx -d .cany/artifacts/jadx_out --single-class com.example.AuthService target.apk
    -> Fallback if declined: 'android_package_show' / 'android_classes_find' (built-in DEX class query) / 'android_package_inspect'
  ```
- **Step 4 (Setup)**: User executes `setup_install_plan` / `setup_install_run` (tool: `jadx`).
- **Step 5 (Re-resolve)**:
  ```json
  setup_capabilities_show({ /* check capability: "apk_unpacking", refresh: true })
  ```
- **Step 6 (Dispatch)**:
  ```bash
  jadx -d .cany/artifacts/jadx_out --single-class com.example.AuthService target.apk
  ```
- **Step 7 (Workflow Record)**:
  - *On Success*:
    ```json
    core_workflow_step_record({
      action: "record",
      workflow_id: "wf_rw_1",
      step_id: "apk_step_2",
      status: "completed",
      outputs: "Decompiled AuthService.java to .cany/artifacts/jadx_out; extracted validateToken method",
      evidence_ids: ["ev_fact_auth_method"]
    })
    ```
  - *On Refusal*:
    ```json
    core_workflow_step_record({
      action: "record",
      workflow_id: "wf_rw_1",
      step_id: "apk_step_2",
      status: "completed",
      outputs: "Operator declined jadx setup; engaged fallback android_classes_find(op: 'getclass')",
      fallback_tool: "android_package_show",
      evidence_ids: ["ev_fact_droidasc_cls"]
    })
    ```

### 2b. `dex_patching` (DEX Structural Validation & Bytecode Patching)
- **Analytical Need**: Modify Dalvik conditional branch logic in `classes.dex` without decompiling to smali or reassembling the APK.
- **Step 1 (Resolve)**:
  ```json
  setup_capabilities_show({ /* check capability: "dex_patching" })
  ```
- **Step 2 (Native Evaluation)**: `recommendedNativeTool: "dex_patch"` validates DEX headers, checksums, and instruction boundaries in-process using Python 3.9+ runtime.
- **Step 3 (Dispatch)**:
  ```json
  dex_patch({ action: "inspect", path: "sample.apk", entry: "classes.dex", class: "Lcom/example/Auth;", method: "checkLicense", desc: "()Z" })
  dex_patch({ action: "patch", path: "classes.dex", out: ".cany/artifacts/classes_patched.dex", dry_run: false, specs: [{ class: "Lcom/example/Auth;", method: "checkLicense", desc: "()Z", match: { kind: "const4", literal: 1 }, replace: { kind: "bytes", bytes: "1230" } }] })
  ```
- **Step 4 (Lineage Record)**:
  ```json
  core_workflow_lineage_register({ workflow_id: "wf_rw_1", step_id: "dex_step_1", build_id: "bld_patch1", derivative_path: ".cany/artifacts/classes_patched.dex", original_sha256: "<orig_sha>", output_sha256: "<output_sha>", signature_status: "unsigned" })
  ```

### 2c. `apk_artifact_generation` (APK Container Repack, Alignment & Signing)
- **Analytical Need**: Assemble patched `classes.dex` into target APK, enforce 4-byte/16KiB page alignment, and apply cryptographic signatures.
- **Step 1 (Resolve)**:
  ```json
  setup_capabilities_show({ /* check capability: "apk_artifact_generation" })
  ```
- **Step 2 (Native Evaluation)**: `recommendedNativeTool: "apk_artifact"` performs entry diff and container repacking offline; signing pipeline requires `python`, `zipalign`, `apksigner`, and `java`.
- **Step 3 (Repack & Diff)**:
  ```json
  apk_artifact({ action: "repack", path: "target.apk", output_path: ".cany/artifacts/repacked_unsigned.apk", dex_files: { "classes.dex": ".cany/artifacts/classes_patched.dex" }, strip_signatures: true, page_align_so: true })
  apk_artifact({ action: "diff", original_path: "target.apk", modified_path: ".cany/artifacts/repacked_unsigned.apk" })
  ```
- **Step 4 (Sign & Verify)**:
  ```json
  apk_artifact({ action: "sign", path: ".cany/artifacts/repacked_unsigned.apk", output_path: ".cany/artifacts/target_signed.apk", keystore_path: "~/.android/debug.keystore", key_alias: "androiddebugkey", ks_pass_env: "KEYSTORE_PASS", page_align_so: true })
  apk_artifact({ action: "verify", path: ".cany/artifacts/target_signed.apk" })
  ```

### 3. `browser_debugger` (Browser CDP Dynamic Inspection)
- **Analytical Need**: Intercept dynamic JavaScript crypto state (`window.__AUTH_STATE__`) and monitor network requests in a single-page web app.
- **Step 1 (Resolve)**:
  ```json
  setup_capabilities_show({ /* check capability: "browser_debugger" })
  ```
- **Step 2 (Native Evaluation)**: `recommendedNativeTool: "web_browser_connect / web_page_watch"` + `web_page_js_analyze` is ready immediately for local CDP evaluation. If multi-tab persistent headless automation via MCP is requested, evaluate `playwright-mcp`.
- **Step 3 (Notice & Approval)**:
  ```text
  [Capability Notice] Required capability: browser_debugger ('Browser Debugger & CDP Dynamic Inspection')
    -> Recommended tool: 'playwright-mcp' (Status: missing)
    -> Why: Enables runtime inspection of complex minified JavaScript code, single-page application state, and dynamic crypto/signature generation
    -> Prerequisites: node
    -> Trusted setup: setup_install_plan / setup_install_run (tool: playwright-mcp) (Requires operator approval)
    -> Post-install invocation: configure Craft Anything engine/plugin settings (`settings_show` / `plugins_list`) playwright entry or launch web_browser_connect / web_page_watch
    -> Fallback if declined: 'web_browser_connect / web_page_watch' (native CDP)
  ```
- **Step 4 (Setup)**: User executes setup or opts for native session.
- **Step 5 (Re-resolve)**:
  ```json
  setup_capabilities_show({ /* check capability: "browser_debugger", refresh: true })
  ```
- **Step 6 (Dispatch)**:
  Dispatch native `web_browser_connect / web_page_watch`:
  ```json
  web_browser_connect / web_page_watch({ action: "eval", expression: "JSON.stringify(window.__AUTH_STATE__)" })
  ```
- **Step 7 (Workflow Record)**:
  ```json
  core_workflow_step_record({
    action: "record",
    workflow_id: "wf_rw_1",
    step_id: "web_step_2",
    status: "completed",
    outputs: "Extracted window.__AUTH_STATE__ tokens and session seed",
    evidence_ids: ["ev_fact_auth_seed"]
  })
  ```

### 4. `native_debugger` (Native Binary Disassembly & Dynamic Debugging)
- **Analytical Need**: Decompile validation function `validate_key` and inspect control flow branches in native ELF binary `target_bin`.
- **Step 1 (Resolve)**:
  ```json
  setup_capabilities_show({ /* check capability: "native_debugger" })
  ```
- **Step 2 (Native Evaluation)**: `recommendedNativeTool: "core_target_triage"` (or `"native_gdb_session_begin"` / `"r2_inspect"`). Ready for baseline binary header and section triage. For deep decompilation or dynamic stepping, evaluate `radare2` / `ghidra`.
- **Step 3 (Notice & Approval)**:
  ```text
  [Capability Notice] Required capability: native_debugger ('Native Binary Debugger & Dynamic Tracing')
    -> Recommended tool: 'radare2' (Status: missing)
    -> Why: Analyzes packing routines, anti-debugging mechanisms, runtime decryption keys, and dynamically generated control flow
    -> Prerequisites: none
    -> Trusted setup: setup_install_plan / setup_install_run (tool: radare2) (macOS: brew install radare2)
    -> Post-install invocation: r2 -d <binary_path> or query via r2_inspect(action: "decompile")
    -> Fallback if declined: 'triage' + 'objdump -d' / POSIX 'strings'
  ```
- **Step 4 (Setup)**: User executes `setup_install_plan` / `setup_install_run` (tool: `radare2`).
- **Step 5 (Re-resolve)**:
  ```json
  setup_capabilities_show({ /* check capability: "native_debugger", refresh: true })
  ```
- **Step 6 (Dispatch)**:
  Invoke native `r2_inspect` (which now uses the newly installed `radare2`):
  ```json
  r2_inspect({ action: "decompile", path: "./target_bin", symbol: "validate_key" })
  ```
- **Step 7 (Workflow Record)**:
  - *On Success*:
    ```json
    core_workflow_step_record({
      action: "record",
      workflow_id: "wf_rw_1",
      step_id: "native_step_2",
      status: "completed",
      outputs: "Decompiled validate_key: detected XOR decryption with hardcoded key '0x5A'",
      evidence_ids: ["ev_fact_key_xor"]
    })
    ```
  - *On Refusal*:
    ```json
    core_workflow_step_record({
      action: "record",
      workflow_id: "wf_rw_1",
      step_id: "native_step_2",
      status: "completed",
      outputs: "Operator declined radare2 setup; engaged fallback objdump -d disassembly",
      fallback_tool: "objdump",
      evidence_ids: ["ev_fact_objdump_asm"]
    })
    ```
