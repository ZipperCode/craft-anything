---
name: android-reverse
description: Android application and JNI native library reverse engineering specialist. Focuses on APK/DEX static inspection, DexKit search, DEX unpack/repair/patch, APK repack/sign, Unidbg emulation, and ADB/Frida dynamic instrumentation.
toolsets:
  - core
  - android
capabilities:
  - apk_unpacking
  - dex_patching
  - apk_artifact_generation
  - android_native_emulation
  - dex_runtime_unpacking
  - dex_codeitem_repair
  - dex_structural_search
  - bytecode_deobfuscation
---

# Android Reverse Engineering Specialist

`android-reverse` is the specialized domain skill for analyzing Android packages (`.apk`, `.aab`, `.dex`) and JNI native libraries (`.so`). It operates within authorized laboratory environments, applying static-dynamic verification loops and evidence-based reporting.

For full cross-platform routing, consult `skill_reference_read(skill: "reverse-lab")`.

---

## 1. Operating Contract & Evidence Standards

- **Target Authorization & Environment**: Operators MUST execute dynamic analysis, smali modifications, and runtime TLS unpinning exclusively against explicitly authorized test targets in isolated laboratory environments.
- **Sample Immutability & Artifact Isolation**: Operators MUST preserve original APK and DEX binaries strictly read-only. All smali patches, re-signed packages, decompiled sources, and Frida scripts MUST be written to separate dedicated artifact paths (`.cany/artifacts/`).
- **Evidence Verification**: Claims MUST cite concrete coordinates:
  - Class name + method signature (e.g. `com.example.app.auth.TokenValidator.check(Ljava/lang/String;)Z`)
  - Line number in decompiled Java source
  - Smali instruction opcode and offset (e.g. `if-eqz v0, :cond_0` at offset `0x0028`)
  - JNI exported symbol name and ELF offset

Read `skill_reference_read(skill: "reverse-lab", reference: "evidence")` for artifact formats.

---

## 2. Toolchain & Canonical Capability Mapping

### Analytical Capability & Method Tool Mapping

| Capability / Method | Analytical Scenario | Recommended Native Tool | Optional External Tools | Trusted Setup Command | Fallback Tier |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`apk_unpacking`** (Capability) | Container triage, DEX decompilation, manifest decoding, smali patching | `android_package_inspect` (built-in) / `android_package_show` / `android_classes_find` / `dex_search` | `jadx`, `apktool`, `baksmali`, `dexdump` | `setup_install_plan` / `setup_install_run` (tool: `jadx`) / `apktool` | `android_package_show` / `android_classes_find` / `dex_search` ➔ `dexdump` ➔ `unzip -p <apk> AndroidManifest.xml` / `strings` |
| **`android_native_emulation`** (Capability) | Headless ARM32/ARM64 CPU emulation and JNI invocation of native `.so` crypto algorithms without a device | `android_package_inspect / elf_lief_inspect` (built-in triage) | `unidbg` (Maven Java harness) | `setup_install_plan` / `setup_install_run` (tool: `unidbg`) | `frida` / `frida_session_begin` / `frida_script_run` / `frida_session_show` / `frida_session_end` (live device) ➔ static `r2_inspect` / `native_function_pseudocode` / `readelf` |
| **`dex_patching`** (Capability) | Direct Dalvik bytecode inspection, DEX header validation, and semantic byte patching | `dex_patch` (built-in) | `python`, `jadx`, `baksmali` | `setup_install_plan` / `setup_install_run` (tool: `python`) | `android_package_show` / `android_classes_find` / `dex_search` ➔ `dexdump` ➔ smali patch |
| **`apk_artifact_generation`** (Capability) | Container entry diff, archive repackaging, Split APK package sets, 4-byte/16KiB page alignment, v1-v3 signing | `apk_artifact` (built-in) | `python`, `zipalign`, `apksigner`, `java`, `adb` | `setup_install_plan` / `setup_install_run` (tool: `apksigner`) | `apktool b` + `unzip` |
| **`dex_runtime_unpacking`** (Capability) | Dynamic memory extraction of packed/encrypted DEX from ART runtime via Frida or BlackDex | `dex_unpack` | `frida-dexdump`, `blackdex` | `setup_install_plan` / `setup_install_run` (tool: `frida-dexdump`) | `android_package_inspect` (static) / `dex_repair` |
| **`dex_codeitem_repair`** (Capability) | Offline restoration and relocation of dumped FART CodeItem method records into valid DEX | `dex_repair` | `fart` | `setup_install_plan` / `setup_install_run` (tool: `fart`) | `dex_patch` (dry_run) |
| **`dex_structural_search`** (Capability) | High-performance structural query of classes, methods, and cross-references via DexKit | `dex_search` | `dexkit` | `setup_install_plan` / `setup_install_run` (tool: `dexkit`) | `android_package_show` / `android_classes_find` / `dex_search` / `android_package_inspect` |
| **`bytecode_deobfuscation`** (Capability) | Automated string decryption, reflection unrolling, and Dalvik VM simplification | `deobfuscate_run` | `jadx` (`jadx-string-decrypt`), `simplify`, `blackdex` | `setup_install_plan` / `setup_install_run` (tool: `jadx-string-decrypt`) | `android_package_inspect` / `dex_patch` |
| **`app_experiment`** (Method Tool) | Bounded mobile device lab experiments (component invocation, provider query, run-as sandbox extract, webview debug, network replay, pinning diagnose) | `app_experiment` (built-in) | `adb`, `frida`, `mitmproxy` | `setup_install_plan` / `setup_install_run` (tool: `adb`) | Static manifest / DEX inspect via `android_package_inspect` |
| **`runtime_analyze`** (Method Tool) | Multi-runtime mobile application inspection (Flutter Dart AOT, React Native Hermes HBC, Unity IL2CPP) | `runtime_analyze` (built-in) | `blutter`, `hbctool`, `hermes-dec`, `il2cppdumper` | `setup_install_plan` / `setup_install_run` (tool: `blutter`) | Native ELF / binary triage via `core_target_triage` / `r2_inspect` |
### Core Toolchain & Prerequisites

- **Native Package & DEX Inspector (`android_package_inspect`)**: BUILT-IN (Zero-dependency). Recommended first-stop for native inspection of Android packages (`.apk`, `.aab`, `.apks`) and bare Dalvik executables (`.dex`). Parses container entries, DEX headers/classes, Android Binary XML manifests, signature schemes (v1, v2, v3, v3.1, SourceStamp), and resource trees in-process with optional bridges for `apksigner` and `aapt2`.
- **On-Demand DEX Query Tool (`android_package_show` / `android_classes_find` / `dex_search`)**: OPTIONAL (Built-in tool). Recommended for instant (<1s) manifest extraction, class listing, code cross-references (string, method, type, field, extends, impl), and single-class decompilation directly against APK packages without JVM memory pressure (for raw `.dex` or `.aab`, use `dexdump` or `jadx`). Model directly calls `android_package_show` / `android_classes_find` / `dex_search` (returns structured degradation notices and fallbacks when CLI is missing).
- **Primary Decompiler (`jadx`)**: OPTIONAL external decompiler. Used for structured Java decompilation, control flow analysis, and cross-reference mapping.
- **Resource & Smali Engine (`apktool`)**: OPTIONAL external tool. Used for decoding XML resources (`res/values/strings.xml`) and smali bytecode re-assembly.
- **Native SO, JNI & Emulation Orchestration (`android_package_inspect / elf_lief_inspect`, `unidbg`)**: OPTIONAL (Built-in tool `android_package_inspect / elf_lief_inspect`). Use `android_package_inspect / elf_lief_inspect` to inventory native `.so` libraries, parse ELF machine architectures, map JNI exported functions (`Java_*`), link DEX native declarations (`ACC_NATIVE`) to dynamic `RegisterNatives` / `JNI_OnLoad`, and extract libraries directly to `.cany/artifacts/extracted_so/`. When analyzing native cryptography or token algorithms without a connected phone or emulator, invoke `unidbg` to emulate ARM instructions headlessly on the host JVM.
- **Direct Dalvik Bytecode Patcher (`dex_patch`)**: BUILT-IN. Provides targeted Dalvik bytecode inspection, structural validation (headers, Adler32 checksums, SHA-1 signatures, instruction boundaries), and semantic bytecode patching (e.g. conditional branch inversion, return value overrides, nop padding) with dry-run safety and automatic checksum recalculation. Eliminates whole-application smali reassembly failures on obfuscated or anti-tamper APKs. Requires Python 3.9+ runtime (`setup_capabilities_show({ /* capability: "dex_patching" })`).
- **APK Artifact Generator & Signer (`apk_artifact`)**: BUILT-IN. Manages container entry diffing, deterministic repacking with uncompressed/aligned resources, archive alignment (4-byte for data, 16KiB page alignment for native `.so`), v1-v3 APK signing via `apksigner`, and non-root install/launch verification. Supports single packages and Split APK sets with atomic rollback across members. Approval tiers: `diff`/`verify` are read, `repack`/`sign` are write, `install_verify` is exec.
- **Mobile App Experimentation (`app_experiment`)**: BUILT-IN. Bounded laboratory experiment runner across Android components. Actions: `preflight` (serial/pkg check), `invoke_component` (benign start/broadcast/startservice), `query_provider` (read-only `content query`), `extract_sandbox_data` (run-as non-root sandbox data extraction), `webview_debug` (socket discovery and port forward management), `network_replay` (loopback origin comparison with credential redaction), `mitm_capture` (mitmdump session management), `pinning_diagnose` (bounded TLS pinning inspection).
- **Multi-Runtime Analyzer (`runtime_analyze`)**: BUILT-IN. Detects and analyzes embedded app frameworks. Actions: `inventory` (detects Flutter, React Native/Hermes, Unity IL2CPP), `hermes` (disassembles Hermes bytecode via compatible `hbctool` or `hermes-dec`), `il2cpp` (extracts symbols and generates `dump.cs` / scripts via Il2CppDumper), `flutter` (extracts AOT symbols from `libapp.so` + `libflutter.so` via Blutter).
- **Dynamic Instrumentation (`frida`, `frida_session_begin` / `frida_script_run` / `frida_session_show` / `frida_session_end`, `adb_devices_find / adb_apps_list / adb_log_read`, `adb`)**: OPTIONAL. Use the built-in `frida` tool for open dynamic execution and inspection: execute custom Frida JavaScript scripts (`script` or `script_path`) against processes via attach (`pid`/`process`) or spawn (`spawn`), supporting hook implementation replacement and memory inspection, as well as device discovery, process enumeration, module listing, and trace observation; record dynamic evidence to `.cany/artifacts/` and cite in evidence chains.

- **Runtime DEX Unpacker (`dex_unpack`)**: BUILT-IN TOOL. Extracts packed or dynamically loaded DEX files directly from ART memory using `frida-dexdump` (host CLI). The alternative BlackDex device unpacker is invoked through `deobfuscate_run(backend: "blackdex")`. `dex_unpack` requires an explicit `device` and `package` or `pid`. It evaluates output headers, checksums, and incomplete method-body boundaries (`needs_repair`), and emits handoff recommendations to `dex_repair` and `dex_patch`.
- **Offline FART CodeItem Restorer (`dex_repair`)**: BUILT-IN TOOL. Repairs empty-code stub methods in unpacked DEX files by parsing and stitching dumped FART `.bin` CodeItem records. Relocates variable-size code items, updates class_data ULEB offsets, recalculates SHA-1 and Adler32 checksums, and verifies output DEX integrity. Defaults to `dry_run: true` for safety.
- **DEX Structural Search Engine (`dex_search`)**: BUILT-IN TOOL. Performs fast structural queries against DEX and APK files using LuckyPray DexKit. Matches classes, methods, and fields on string constants, signatures, annotations, and caller/callee cross-references, outputting stable descriptors for handoff to Frida hooks or decompilation.
- **Android Bytecode Deobfuscator (`deobfuscate_run`)**: BUILT-IN TOOL. Normalizes obfuscated Dalvik bytecode using pluggable backends: `jadx` with `jadx-string-decrypt` plugin (constant folding, string decryption, reflection unrolling), `simplify` (bounded virtual Dalvik execution), and `blackdex` (device unpacking). Outputs complexity reduction metrics and artifact paths.
### Tool Execution Guidance & Readiness Protocol

Invoke tools directly through Craft Anything's registered `ToolSpec` IDs (use `list_toolsets` / `enable_toolset` when a domain toolset is not yet active). Emit notices for the current step only without noise.

Evaluate tools across five distinct readiness tiers:
1. **`installed`**: Tool binary or package exists on PATH.
2. **`compatible`**: Required runtime version is met (e.g. Unidbg requires JDK 8; if running on JDK 9+ like Java 25, compatibility fails with clear JDK 8 installation guidance).
3. **`canStart`**: Step prerequisites are satisfied:
   - For `apk_unpacking`: baseline unpacking (`unpackingStages.baseline`: container triage, binary AndroidManifest.xml decoding, DEX discovery) has `canStart: true` immediately via built-in `android_package_inspect` without requiring `jadx` or `apktool`. High-level Java source recovery requires `unpackingStages.javaDecompile.canStart: true` (`jadx` + Java). Smali disassembly/mutation requires `unpackingStages.smali.canStart: true` (`apktool` + Java).
   - For `android_native_emulation`: test harness code generation (`scaffold`) proceeds immediately as local file generation without runtime dependencies; execution (`launch` / `probe`) requires `emulationStages.launchPrerequisites.canStart: true` (Unidbg built JAR + validated JDK 8) without requiring a pre-existing active harness connection (`emulationStages.runtimeSession.connected`), eliminating circular readiness gates.
   - For device actions (`app_experiment`): requires ADB + authorized connected device (`serial` + `package`).
4. **`runtimeReady`**: Active background runner, daemon, or live MCP session connection (e.g. active Unidbg SSE MCP or JSHook session). Offline execution and local harness scaffolding require only action-specific `canStart: true`, not an active pre-existing connection.
5. **`targetMatched`**: Target coordinates (`sha256`, `package`, `abi`, `serial`) verified. Static tool resolution and capability discovery evaluate catalog availability without requiring a connected device or target. In contrast, device actions (e.g. `app_experiment` device invocations) strictly require an authorized, connected device with verified `serial` and `package`.

Optional dependencies are checked only for the currently selected step and remain completely silent when already installed. Fallback steps provide static facts only and must NOT falsely claim dynamic or JNI experiment verification.

### Security Scenario Methodology & Public Reference Anchors
When auditing Android application security scenarios, ground findings in verifiable public methodology anchors (e.g. OWASP MASTG-TECH-0172 for deep link enumeration, MASTG deep link handling and WebView JavaScript bridge analysis):
- **Deep Link & Component Exposure**: The presence of an exported component (`android:exported="true"`) or `intent-filter` is a candidate entrypoint, NOT an automatic vulnerability. Route to `app_experiment(action: "invoke_component", ...)` with explicit allowlisted target parameters to observe intent processing, validation branches, and concrete impact.
- **WebView JavaScript Bridges**: The presence of `@JavascriptInterface` or `addJavascriptInterface` is a candidate bridge. Route to static code triage (`android_package_show` / `android_classes_find` / `dex_search`/`jadx`), `app_experiment(action: "webview_debug", ...)`, or Frida hook observation to confirm whether untrusted origin URLs can reach the interface and invoke sensitive operations.
- **Reporting Invariant**: Contrast observable baseline behavior against manipulated input; never assert vulnerability based solely on static manifest attributes.

### Capability Resolution & Dispatch Protocol (Discover-Before-Stop / Install-Then-Dispatch)

When an analytical task requires decompilation or emulation, follow the canonical 5-step lifecycle:
1. **Resolve Capability (`setup_capabilities_show` / `setup_install_plan` / `setup_install_run`)**:
   Query capability status before tool invocation:
   ```json
   setup_capabilities_show({ /* check capability: "apk_unpacking" })
   // or
   setup_capabilities_show({ /* check capability: "android_native_emulation" })
   ```
2. **Evaluate Native Baseline & Notice**:
   - If the built-in native tool (`android_package_inspect`, `android_package_show` / `android_classes_find` / `dex_search`, or `android_package_inspect / elf_lief_inspect`) provides sufficient evidence for the task, dispatch it immediately without setup delays.
   - When advanced deep-dive analysis requires an external tool (`jadx`, `apktool`, `unidbg`) that is missing from PATH, formulate the structured capability notice:
     ```text
     [Capability Notice] Required capability: <capability_id> ('<capability_name>')
       -> Recommended tool: '<tool>' (Status: missing)
       -> Why: <why>
       -> Prerequisites: <prerequisites>
       -> Trusted setup: <setupCommand> (Requires operator approval)
       -> Post-install invocation: <postInstallInvocation>
       -> Fallback if declined: '<fallback_tool>'
     ```
   - Request operator approval before running setup.
3. **Execute Trusted Setup**:
   The operator runs `setup_install_plan / setup_install_run (tool: <tool>)` (e.g. `setup_install_plan` / `setup_install_run` (tool: `jadx`), `setup_install_plan` / `setup_install_run` (tool: `apktool`), or `setup_install_plan` / `setup_install_run` (tool: `unidbg`)).
4. **Re-Resolve Capability Post-Install**:
   Verify tool readiness by re-resolving with `refresh: true`:
   ```json
   setup_capabilities_show({ /* check capability: "<capability_id>", refresh: true })
   ```
   Confirm that the selected action's specific prerequisites are met before dispatching:
   - For `android_native_emulation` execution (`launch` / `probe`), verify `emulationStages.launchPrerequisites.canStart: true` (which validates Unidbg + JDK 8). When JDK is non-8 (e.g. Java 25), `canStart` is false with a JDK 8 remedy; local test code generation (`scaffold`) remains available without JDK 8, while execution falls back to static disassembly (`r2_inspect` / `native_function_pseudocode`) for static facts only.
   - For Java source recovery, verify `unpackingStages.javaDecompile.canStart: true`. Dispatch `jadx` when JADX + Java are present; when DroidASC is installed, route on-demand class decompilation to `android_classes_find(op: "getclass", ...)` without requiring JVM setup. For smali disassembly/mutation (`apktool`), verify `unpackingStages.smali.canStart: true`. Baseline container/manifest extraction (`unpackingStages.baseline.canStart: true`) proceeds immediately with built-in `android_package_inspect`.
   - For device actions (`app_experiment`), verify ADB connectivity and device authorization for the designated `serial` and `package`.
5. **Dispatch Tool or Engage Fallback**:
   - **If action prerequisites satisfied**: Dispatch the external tool using its canonical post-install syntax (e.g. `jadx -d .cany/artifacts/jadx_out --single-class "<class>" <target.apk>`). Record the successful install-after resume in `core_workflow_create` / `core_workflow_step_record` / `core_workflow_step_recover`:
     ```json
     core_workflow_step_record({
       action: "record",
       workflow_id: "<wf_id>",
       step_id: "<step_id>",
       status: "completed",
       outputs: "Decompiled target class with verified jadx",
       evidence_ids: ["ev_fact_<id>"],
       capability_id: "apk_unpacking",
       installed_tool: "jadx",
       setup_command: "setup_install_plan / setup_install_run (tool: jadx)",
       verified: true,
       strategy: "resume_original",
       resumed_at: "2026-10-18T01:00:00Z"
     })
     ```
   - **If declined or prerequisite missing**: Gracefully engage the active fallback tool (`android_package_show` / `android_classes_find` / `dex_search`, `dexdump`, `r2_inspect`) without halting the investigation:
     ```json
     core_workflow_step_record({
       action: "record",
       workflow_id: "<wf_id>",
       step_id: "<step_id>",
       status: "completed",
       outputs: "Operator declined jadx setup; engaged fallback `android_package_show` / `android_classes_find`",
       fallback_tool: "android_package_show",
       evidence_ids: ["ev_fact_<id>"],
       capability_id: "apk_unpacking",
       strategy: "fallback"
     })
     ```

When primary tools are absent, operators SHOULD consult `skill_reference_read(skill: "reverse-lab", reference: "tool-fallback")` for graceful degradation to alternative tools.

---

## 3. Recommended Workflow

1. **Reconnaissance & Manifest (`apk_unpacking`)**:
   - Perform initial container and binary triage via built-in `android_package_inspect(action: "info", path: "<target.apk>")` (or for bare `.dex` / `.aab`).
   - Verify signing schemes and APK Signing Block presence via `android_package_inspect(action: "signing", path: "<target.apk>")`.
   - Extract package entrypoints, permissions, and exported components using the built-in tool `android_classes_find(op: "manifest", target: "<target.apk>")` (or fallback CLI `aapt2 dump badging <target.apk>`).
   - Survey defined classes using `android_classes_find(op: "listclass", target: "<target.apk>", prefix: "<package.prefix>")` (or fallback `dexdump -f <target.apk>`).
2. **Search-First Decompilation (`apk_unpacking`)**:
   - Query target keywords (`api/v2/auth`, `checkLicense`, `SecretKeySpec`) via `android_classes_find(op: "findrefs", target: "<target.apk>", kind: "string", query: "<keyword>")`.
   - Query method or symbol cross-references via `android_classes_find(op: "findrefs", target: "<target.apk>", kind: "method", query: "<methodName>", class: "<className>")`.
   - Decompile target classes directly via `android_classes_find(op: "getclass", target: "<target.apk>", class: "<class.name>")` for instant JVM-free analysis.
   - For full high-level Java source recovery, resolve capability `setup_capabilities_show({ /* capability: "apk_unpacking" })` and dispatch `jadx -d .cany/artifacts/jadx_out --single-class "<class.name>" <target.apk>`.
3. **Native Library (.so) & JNI Emulation (`android_native_emulation`)**:
   - Inventory package native libraries, ABI architectures, and JNI bindings via built-in tool `android_package_inspect / elf_lief_inspect(action: "inspect", path: "<target.apk>")`.
   - Extract target `.so` binaries safely into artifacts using `android_package_inspect / elf_lief_inspect(action: "extract", path: "<target.apk>", abi: "arm64-v8a")`.
   - Formulate structured analysis steps and verify toolchain availability using `android_package_inspect / elf_lief_inspect(action: "plan", path: "<target.apk>")`.
   - When analyzing native cryptography or token algorithms without a physical Android device or emulator, resolve capability `setup_capabilities_show({ /* capability: "android_native_emulation" })`. If `unidbg` is missing, present setup notice for `setup_install_plan` / `setup_install_run` (tool: `unidbg`), re-resolve with `refresh: true`, and dispatch headless JNI emulation; fallback to static disassembly via `r2_inspect` or `native_function_pseudocode` if declined.
   - **JNI semantic recovery**: Keep dynamic methods unresolved until an observed successful `RegisterNatives` supplies the class, method descriptor and function address. Carry the target library hash, ABI, module base and event artifact into enrichment; recover `ACC_STATIC` from DEX to distinguish `jclass` from `jobject` receivers.
   - **Static writeback**: Preview `jni_enrich` through `native_function_pseudocode` or the owned `native_mcp_session`, then apply confirmed bindings and JNI types to the matched persistent project. Re-decompile the enriched functions; keep supplied annotations and static candidates distinct from observed registrations.
   - **Environment-driven emulation**: Reuse Unidbg's APK-backed VM, array/object wrappers and explicit JNI overrides. Record the exact missing callback or system dependency, supply a justified environment value, and rerun the same experiment. Compare outputs across multiple inputs and retain the environment profile with the evidence.
   - **Bounded JNI tracing**: Start with the existing `frida_jni_register` template; use `frida_session_begin` / `frida_script_run` / `frida_session_show` / `frida_session_end`'s `frida_jni_trace` template when JNI API arguments, return values or callbacks are needed. Limit the target library, selected APIs, duration, events and buffer bytes.
   - **ELF and algorithm candidates**: Use `elf_lief_inspect` for LIEF-backed constructors, relocations and address mapping; request external FindCrypt through `native_function_pseudocode` when constant signatures are relevant. Treat constant matches as algorithm candidates, then verify behavior.
   - **Runtime-unpacked libraries**: When executable bytes become available only at runtime, preserve a bounded module dump and its mapping/base manifest, then repair a separate artifact using `elf_lief_inspect` and external SoFixer. Reanalyze the candidate ELF and verify target behavior independently before promoting conclusions.
4. **DEX Bytecode Patching & Package Generation (`dex_patching` & `apk_artifact_generation`)**:
   - **Pre-Patch Layer Triage**: Confirm layer ownership before patching. Check whether the target behavior lives in Java/Dalvik DEX, Native C/C++ `.so`, Flutter/Dart (`libapp.so`), or a Server-Side API check. A DEX patch cannot alter native algorithms, Flutter AOT logic, or server-enforced security checks.
   - **JNI Dynamic Registration Check**: If analyzing native bridges, verify whether native methods use static `Java_<pkg>_<class>_<method>` symbols or dynamic registration inside `JNI_OnLoad` via `RegisterNatives`.
   - **Bytecode Inspection & Validation (`dex_patching`)**:
     ```json
     dex_patch({ action: "inspect", path: "<target.apk_or_dex>", entry: "classes.dex", class: "Lcom/example/Auth;", method: "checkLicense", desc: "()Z" })
     dex_patch({ action: "validate", path: "<target.dex>" })
     ```
   - **Semantic Bytecode Patch (`dex_patching`)**:
     Execute a dry-run first, then generate a fresh patched DEX to a new artifact path (never overwrite inputs):
     ```json
     dex_patch({
       action: "patch",
       path: "<target.dex>",
       out: ".cany/artifacts/classes_patched.dex",
       dry_run: false,
       specs: [{ class: "Lcom/example/Auth;", method: "checkLicense", desc: "()Z", match: { kind: "const4", literal: 1 }, replace: { kind: "bytes", bytes: "1230" } }]
     })
     ```
   - **Container Repack & Entry Diff (`apk_artifact_generation`)**:
     Repack the modified DEX into the APK container with preserved resource alignments (STORED 4-byte for resources.arsc, 16KiB page alignment for native libraries):
     ```json
     apk_artifact({
       action: "repack",
       path: "<target.apk>",
       output_path: ".cany/artifacts/repacked_unsigned.apk",
       dex_files: { "classes.dex": ".cany/artifacts/classes_patched.dex" },
       strip_signatures: true,
       page_align_so: true
     })
     apk_artifact({
       action: "diff",
       original_path: "<target.apk>",
       modified_path: ".cany/artifacts/repacked_unsigned.apk"
     })
     ```
   - **Zero-Change Control & Lineage Registration**: Run an unmodified original through the identical repackaging and signing pipeline as an experimental control baseline. Confirm only intended entries differ via entry diff, and register derivative lineage with exact hashes:
     ```json
     core_workflow_step_record({
       action: "register_derivative",
       workflow_id: "<wf_id>",
       step_id: "<step_id>",
       build_id: "bld_patch1",
       derivative_path: ".cany/artifacts/repacked_unsigned.apk",
       original_sha256: "<orig_sha256>",
       output_sha256: "<output_sha256>",
       signature_status: "unsigned"
     })
     ```
   - **Archive Alignment & v1-v3 Signing (`apk_artifact_generation`)**:
     Resolve signing tools (`zipalign`, `apksigner`, `java`, `python`) before signing:
     ```json
     apk_artifact({
       action: "sign",
       path: ".cany/artifacts/repacked_unsigned.apk",
       output_path: ".cany/artifacts/target_patched_signed.apk",
       keystore_path: "~/.android/debug.keystore",
       key_alias: "androiddebugkey",
       ks_pass_env: "KEYSTORE_PASS",
       page_align_so: true
     })
     apk_artifact({ action: "verify", path: ".cany/artifacts/target_patched_signed.apk" })
     ```
   - **Install & Launch Verification (`apk_artifact_generation`)**:
     ```json
     apk_artifact({
       action: "install_verify",
       path: ".cany/artifacts/target_patched_signed.apk",
       package_name: "com.example.app",
       activity: ".MainActivity",
       serial: "<device_serial>",
       output_dir: ".cany/artifacts/install_verify_run"
     })
     ```
   - **Symptom-Driven Failure Knowledge**:
     - *Signature & Align Failures*: If runtime install fails with `INSTALL_FAILED_INVALID_APK` or native library loading crashes, verify 4-byte resource alignment and 16KiB page alignment for `.so` (`page_align_so: true`), and confirm v1-v3 scheme compliance. Container alignment cannot fix an ELF whose internal `PT_LOAD` segments were linked with 4KiB page size; both container 16KiB alignment and proper ELF segment linking are required.
     - *Stale Cache & Server Overrides*: If patched bytecode executes but application behavior remains unchanged, investigate cached remote configurations, SharedPreferences flags, or dynamic CDN config TTLs via non-destructive observation (`adb_devices_find / adb_apps_list / adb_log_read`) rather than issuing destructive data resets. Never invoke `pm clear` by default as it destroys session state and application data; perform an isolated test profile or targeted data reset only after explicit operator approval and preserving necessary credentials.
     - *Zero-Event Trace Control*: When dynamic tracing observes no events, do not assume the check passed; verify that the hook was actually installed and that execution reached the target class/method.
   - **Verification Level Separation**:
     1. *Static Validation*: DEX structure/header Adler32/SHA-1 and ZIP layout integrity.
     2. *Signed Artifact Verification*: Cryptographic signature verification via `apksigner verify` (v1-v3 schemes).
     3. *Install & Launch Verification*: Device deployment and Activity startup via `apk_artifact(action: "install_verify")`.
     4. *Exact-Feature Verification*: Discrete operator testing of the specific target feature. Launch stability MUST NOT be treated as feature verification.
   - **Fallback Tier (Smali Rebuild)**: If direct DEX patching is unsuitable (e.g. multi-instruction method restructuring required), fall back to `apktool d` smali disassembly, manual editing, and `apktool b` reassembly into `.cany/artifacts/`.
5. **Dynamic Verification (Isolated Runtime Only)**:
   - Start with `adb_devices_find / adb_apps_list / adb_log_read(action: "devices")`, then pass the target `serial` explicitly whenever more than one device is attached.
   - Confirm the running package and process with `adb_devices_find / adb_apps_list / adb_log_read(action: "packages", serial: "<serial>", package: "<package>")` and `adb_devices_find / adb_apps_list / adb_log_read(action: "processes", serial: "<serial>", package: "<package>")`.
   - Inspect build properties with `adb_devices_find / adb_apps_list / adb_log_read(action: "props", serial: "<serial>", filter: "ro.build")`, and capture bounded runtime evidence with `adb_devices_find / adb_apps_list / adb_log_read(action: "logcat", serial: "<serial>", filter: "<TAG>:I", lines: 300)`.
   - Save screenshots with `adb_devices_find / adb_apps_list / adb_log_read(action: "screencap", serial: "<serial>")`; the PNG is written to an artifact (`artifactId`/`artifactPath`) instead of being embedded in context.
   - Trace method parameters and verify TLS validation behavior using isolated Frida hooks via `adb`, saving session logs to `.cany/artifacts/`.
   - When `adb` is unavailable or the device is unauthorized/offline, follow the structured status and fallback notice instead of guessing. `adb_devices_find / adb_apps_list / adb_log_read` never installs, pushes, reboot, or runs arbitrary shell commands.

Read `skill_reference_read(skill: "reverse-lab", reference: "android")` for complete technical walkthroughs and Frida hook templates.
