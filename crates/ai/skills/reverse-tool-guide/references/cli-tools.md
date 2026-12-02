# CLI Tool Guide

Canonical operations for the external CLI tools catalogued in Craft Anything's capability catalog (`setup_capabilities_show`). Availability status and trusted installation commands come from `setup_capabilities_show`. The examples below are the vetted canonical forms to adapt.

When a tool is absent, apply the **Discover-Before-Stop / Install-Then-Dispatch** workflow: identify the capability, explain why to the operator, ask confirmation to run `setup_install_plan / setup_install_run (tool: <tool-id>)`, verify availability, and dispatch immediately. If declined, use the listed fallback.

## Selection matrix

| Capability / Question | Primary Tool | Fallback Tool |
| :--- | :--- | :--- |
| File type / architecture | `file <sample>` | `xxd -l 64 <sample>` |
| Strings and constants | `strings -a -n 8 <sample>` | bounded hex dump + grep |
| **`native_debugger`** (Native headers / imports) | `r2 -qc "iI; iS; ii" <sample>` | `readelf` / `objdump` / `llvm-objdump` |
| **`native_debugger`** (Function disassembly) | `r2 -qc "aaa; s <sym>; pd 40" <sample>` | `objdump -d --start-address=<addr>` |
| **`native_debugger`** (Callers / xrefs) | `r2 -qc "aaa; axt @ <sym>" <sample>` | symbol search in decompiler output |
| **`apk_unpacking`** (APK manifest / resources) | `android_package_inspect` / `android_classes_find(op: "manifest")` | `aapt2 dump badging <apk>` / `unzip` |
| **`apk_unpacking`** (DEX decompilation) | `android_classes_find(op: "getclass")` / `jadx --single-class` | `apktool` smali / `dexdump -d` |
| **`apk_unpacking`** (Smali patch and rebuild) | `apktool d` / `apktool b` | `dexdump -d` for inspection only |
| **`dex_patching`** (DEX validation & patch) | `dex_patch(action: "inspect" / "patch")` | `python3` stdlib / `android_package_show` / `android_classes_find` / `dex_search` / smali |
| **`apk_artifact_generation`** (APK repack/sign) | `apk_artifact(action: "repack" / "sign")` | `zipalign` + `apksigner` CLI |
| **`android_native_emulation`** (JNI emulation) | `unidbg_emulate(action: "probe" / "scaffold" / "launch")` / `android_package_inspect / elf_lief_inspect` | static `native_function_pseudocode` / `r2_inspect` |
| Runtime instrumentation | `frida -U -l hook.js -f <target>` | `adb logcat` + static analysis |
| JNI signatures and registration writeback | `jni_enrich` / owned `native_mcp_session` | unresolved declarations and bounded static inspection |
| ELF constructors / relocations / address mapping | `elf_lief_inspect(action: "query")` using LIEF | existing Ghidra/r2 queries / `readelf` |
| Cryptographic constant candidates | `capability_capa_inspect / native_bytes_find` with external FindCrypt | bounded constants and cross-reference inspection |
| Runtime-unpacked ELF | `elf_lief_inspect` dump / SoFixer repair into separate artifacts | preserved raw dump and mapping manifest |
| **`traffic_interception`** (HTTP/S traffic) | `mitmdump -p 8080 -w flows.mitm` | `curl` + browser DevTools HAR |
| **`websocket_capture`** (PCAP / packet detail) | `packets_capture_show` (offline) / `tshark -r <file>` | `tcpdump -r capture.pcap` |
| Packed PE | `upx -d -o .cany/artifacts/unpacked.exe <pe>` | `r2` section/entropy inspection |
| WebAssembly structure | `formats_wasm_module_show(action: "info")` | `wasm2wat <module> -o module.wat` |
| **`js_deobfuscation`** (AST search & transforms) | `build_files_search(pattern: "...")` | `ast-grep` CLI / `grep` |
| **`vmp_dump_repair`** (VMProtect process dump & IAT) | `vmp_dump(action: "dump", ...)` | `native_mcp_session` (x64dbg) dump |
| **`native_function_lifting`** (x64 PE function to LLVM IR) | `native_devirtualize(backend: "mergen")` | `triton_analyze` / `r2_inspect` |
| **`vmp_legacy_devirtualization`** (VMP 3.0–3.5 VTIL devirt) | `native_devirtualize(backend: "novmp")` | `triton_analyze` |
| **`symbolic_trace_analysis`** (Symbolic replay & MBA simplification) | `triton_analyze(action: "replay", ...)` | `r2_inspect` / IDA Pro |
| **`dex_runtime_unpacking`** (In-memory DEX dump) | `dex_unpack(action: "dump", package: <pkg>, device: <dev>)` | `android_package_inspect` (static) |
| **`dex_codeitem_repair`** (FART CodeItem restore) | `dex_repair(action: "repair", path: <dex>, records: <bins>)` | `dex_patch(dry_run: true)` |
| **`dex_structural_search`** (DexKit code query) | `dex_search(target: <apk>, type: "method", ...)` | `android_classes_find(op: "findrefs")` |
| **`instruction_trace_capture`** (QBDI/Stalker trace) | `instruction_trace(action: "capture", process: <proc>, ...)` | `frida` / `frida_session_begin` / `frida_script_run` / `frida_session_show` / `frida_session_end` |
| **`native_path_recovery`** (Bounded DSE recovery) | `native_recover(action: "explore" / "handlers" / "merge" / "verify")` | `triton_analyze` (single path) |
| **`native_cfg_deobfuscation`** (OLLVM unflattening) | `deobfuscate_run(backend: "d810-ng", path: <bin>, function: <addr>)` | `r2_inspect` / `native_function_pseudocode` |
| **`mba_simplification`** (MBA AST synthesis) | `deobfuscate_run(backend: "msynth", expression: <expr>)` | `triton_analyze(synthesize: true)` |
| **`bytecode_deobfuscation`** (Dalvik deobfuscation) | `deobfuscate_run(backend: "jadx", path: <apk>)` | `android_package_inspect` / `dex_patch` |
## 1. Triage: `file`, `strings`, `xxd`

```bash
file sample.bin
strings -a -n 8 sample.bin | head -200
xxd -l 64 sample.bin
```

- Keep `strings` output filtered by keyword when the list is large.
- Record the exact string and offset you rely on.
- Fallback: any POSIX hex/string utility; no external install is required.

## 2. radare2 (`r2`)

Canonical form:

```bash
r2 -qc "iI; iS; ii" ./sample.bin
r2 -qc "aaa; s main; pd 40" ./sample.bin
r2 -qc "aaa; axt @ sym.imp.malloc" ./sample.bin
```

- `iI` = binary info, `iS` = sections, `ii` = imports, `is` = symbols.
- Reuse one analyzed session for many queries when possible; one-shot `-qc` is cheaper for a single question.
- Bound disassembly with `pd <n> @ <addr>`; never dump an entire `.text`.
- Fallback: `objdump` / `llvm-objdump`, then POSIX strings.

## 3. APK / DEX: `android_package_inspect / elf_lief_inspect`, `android_package_show` / `android_classes_find` / `dex_search`, `jadx`, `apktool`, `unidbg`, `bundletool`, `dex2jar`, `baksmali`, `scrcpy`, `aapt2`, `dexdump`

```text
android_package_inspect / elf_lief_inspect(action: "inspect", path: "<target.apk>")
android_package_inspect / elf_lief_inspect(action: "plan", path: "<target.apk>")
android_package_inspect / elf_lief_inspect(action: "extract", path: "<target.apk>", abi: "arm64-v8a")
android_package_inspect / elf_lief_inspect(action: "status")
```

```text
android_classes_find(op: "manifest", target: "<target.apk>")
android_classes_find(op: "listclass", target: "<target.apk>", prefix: "com.example")
android_classes_find(op: "findrefs", target: "<target.apk>", kind: "string", query: "SecretKeySpec")
android_classes_find(op: "findrefs", target: "<target.apk>", kind: "method", query: "onCreate", class: "com.example.Main")
android_classes_find(op: "getclass", target: "<target.apk>", class: "com.example.Main")
```

```bash
jadx -d .cany/artifacts/jadx-out --single-class "com.example.Main" target.apk
apktool d target.apk -o .cany/artifacts/apk_src
apktool b .cany/artifacts/apk_src -o .cany/artifacts/patched.apk
aapt2 dump badging target.apk
dexdump -d classes.dex
# JNI probe/harness generation uses Craft Anything's unidbg tool; preserve explicit APK and environment inputs.
bundletool build-apks --bundle=app.aab --output=app.apks --mode=universal
d2j-dex2jar classes.dex -o classes.jar
baksmali d classes.dex -o ./smali_out
scrcpy -S
```

```text
dex_patch(action: "inspect", path: "sample.apk", entry: "classes.dex", class: "Lcom/example/Auth;", method: "checkLicense", desc: "()Z")
dex_patch(action: "validate", path: "classes.dex")
dex_patch(action: "patch", path: "classes.dex", out: ".cany/artifacts/classes_patched.dex", dry_run: false, specs: [{ class: "Lcom/example/Auth;", method: "checkLicense", desc: "()Z", match: { kind: "const4", literal: 1 }, replace: { kind: "bytes", bytes: "1230" } }])

apk_artifact(action: "diff", original_path: "orig.apk", modified_path: "mod.apk")
apk_artifact(action: "repack", path: "orig.apk", output_path: ".cany/artifacts/repacked.apk", dex_files: { "classes.dex": ".cany/artifacts/classes_patched.dex" }, strip_signatures: true, page_align_so: true)
apk_artifact(action: "sign", path: ".cany/artifacts/repacked.apk", output_path: ".cany/artifacts/signed.apk", keystore_path: "~/.android/debug.keystore", key_alias: "androiddebugkey", ks_pass_env: "KEYSTORE_PASS", page_align_so: true)
apk_artifact(action: "verify", path: ".cany/artifacts/signed.apk")
apk_artifact(action: "install_verify", path: ".cany/artifacts/signed.apk", package_name: "com.example.app", activity: ".MainActivity", serial: "<device_serial>", output_dir: ".cany/artifacts/install_verify_run")
```

```bash
# External Android SDK CLI tools for APK packaging
zipalign -v -p 4 .cany/artifacts/unaligned.apk .cany/artifacts/aligned.apk
apksigner sign --ks ~/.android/debug.keystore --ks-pass pass:android --out .cany/artifacts/signed.apk .cany/artifacts/aligned.apk
apksigner verify --verbose .cany/artifacts/signed.apk
```
- Prefer `android_package_inspect / elf_lief_inspect` for native `.so` library inventory, ELF parsing, JNI symbol resolution, and workflow planning without external dependencies.
- Prefer `android_package_show` / `android_classes_find` / `dex_search` for instant single-class, class list, or xref queries against APK files; it degrades with structured notices. For raw `.dex` or `.aab`, use `dexdump`, `bundletool`, or `jadx`.
- Use `unidbg` for host JVM ARM32/ARM64 CPU emulation. A custom target Java harness must exist in the project; obtain its actual invocation from the project (manual integration required; no standalone CLI binary exists).
- `jadx`, `apktool`, `unidbg`, `bundletool`, `dex2jar`, and `baksmali` require `java`.
- Write all decoded trees, extracted shared libraries, and rebuilt APKs to `.cany/artifacts/`.
- Fallback order: `android_package_inspect / elf_lief_inspect` / `android_package_show` / `android_classes_find` / `dex_search` -> `jadx` -> `apktool` smali -> `unzip`/`dexdump` -> `unidbg`.

## 4. Dynamic instrumentation: `frida`, `adb`

Prefer the read-only built-in `adb_devices_find / adb_apps_list / adb_log_read` before raw `adb`: it builds fixed argv, bounds output, and never installs, pushes, reboots, or runs arbitrary shell commands.

```text
adb_devices_find / adb_apps_list / adb_log_read(action: "devices")
adb_devices_find / adb_apps_list / adb_log_read(action: "packages", serial: "<serial>", package: "com.example.app")
adb_devices_find / adb_apps_list / adb_log_read(action: "processes", serial: "<serial>", package: "com.example.app")
adb_devices_find / adb_apps_list / adb_log_read(action: "logcat", serial: "<serial>", filter: "ActivityManager:I", lines: 300)
adb_devices_find / adb_apps_list / adb_log_read(action: "props", serial: "<serial>", filter: "ro.build")
adb_devices_find / adb_apps_list / adb_log_read(action: "screencap", serial: "<serial>")
```

```bash
frida-ps -U
frida -U -l hook.js -f com.example.app
adb devices
adb logcat -s <TAG>
```

- `serial` is optional with exactly one attached device and required with several; the tool never guesses. Unauthorized, offline, missing, and multiple-device cases return structured statuses.
- `screencap` saves raw PNG bytes to an artifact and returns `artifactId`/`artifactPath`; read that path instead of embedding image bytes in context.
- `package` must be a dotted application id; `filter` accepts one logcat tag (`TAG[:VDIWEF]`) or one property key/prefix. Spaces and shell metacharacters are rejected.
- Keep hook scripts focused: print matched arguments/return values, not whole memory dumps.
- A dynamic session belongs to one stateful controller to avoid port/process collisions.
- Fallback: when `adb` is missing or the device is unauthorized/offline, use static smali or native analysis; `adb_devices_find / adb_apps_list / adb_log_read` reports the install hint and fallback actions without executing them.

## 5. Network: `mitmproxy`, `tshark`

```bash
mitmdump -p 8080 -w .cany/artifacts/flows.mitm
mitmdump -p 8080 --flow-filter '~d api.example.com'
tshark -r .cany/artifacts/capture.pcapng -Y http.request
```

- Capture to disk; query the flow file or filtered output instead of printing every request.
- Install the mitmproxy CA only in an authorized test environment.
- Fallback: `curl -v` replay plus HAR/DevTools capture.

## 6. WebAssembly: native `formats_wasm_module_show`, WABT

```text
formats_wasm_module_show(action: "info", path: "module.wasm")
formats_wasm_module_show(action: "strings", path: "module.wasm")
formats_wasm_module_show(action: "search", path: "module.wasm", query: "encrypt")
```

```bash
wasm2wat module.wasm -o .cany/artifacts/module.wat
```

- Use `info`/`strings`/`search` before requesting WAT.
- `wabt` is only needed for full WAT output; `wasm-tools` can validate or transform modules.
- Fallback: raw data-segment strings via `strings`.

## 7. Unpacking and ELF helpers

```bash
upx -d -o .cany/artifacts/unpacked.exe sample.exe
readelf -h -S -s ./sample.elf
```

- Never overwrite the original sample; always write to `.cany/artifacts/`.
- `readelf` may be `greadelf` on macOS or `llvm-readelf` with LLVM tools.

## 8. AST search: native `build_files_search` / `js_app_map` and contract

```text
build_files_search(pattern: "crypto.createCipheriv($$$)", path: "bundle.js")
```

- Use structural patterns for minified/renamed JavaScript; use `grep` only for literal tokens.
- The external `ast-grep` CLI is a fallback, not a replacement for the native tool.

## 9. Virtualized Code & Devirtualization Tools: `vmp_dump`, `native_devirtualize`, `triton_analyze`

```text
# Status check
vmp_dump(action: "status")
native_devirtualize(action: "status", backend: "mergen")
triton_analyze(action: "status")

# Process dump past OEP (Windows x64)
vmp_dump(action: "dump", pid: 4128, module_path: "target.exe", observed_oep: true, output_path: ".cany/artifacts/dumped.exe")

# Function lifting to LLVM IR (Mergen backend, x64 PE function VA)
native_devirtualize(action: "lift", backend: "mergen", path: ".cany/artifacts/dumped.exe", start_address: "0x1400021A0")

# Legacy VTIL devirtualization (NoVmp backend, VMP 3.0-3.5 VM-entry RVAs)
native_devirtualize(action: "lift", backend: "novmp", path: ".cany/artifacts/dumped.exe", vms: ["0x12050"])

# Symbolic trace execution & MBA simplification (Triton)
triton_analyze(action: "replay", trace: ".cany/artifacts/trace.txt", initial_registers: { rip: "0x140001000", rax: "0x0", rdi: "0x1234", rsi: "0x5678", rsp: "0x7ffffff0" }, symbolic_registers: [{ name: "rdi", alias: "input_key1" }, { name: "rsi", alias: "input_key2" }], output: { kind: "register", target: "eax" })
```

- Always preserve original binaries read-only; output dumps, lifted IR, and VTIL to `.cany/artifacts/`.
- Mergen supports single clean x64 functions without SMC; VMP 3.6 is best effort.
- Triton operates on offline traces in Salwan format (`mr:`, `r:`, `i:`); bounds instruction count and saves large IR to artifacts.

## 10. Protection Analysis, Deobfuscation & Recovery: `dex_unpack`, `dex_repair`, `dex_search`, `instruction_trace`, `native_recover`, `deobfuscate_run`

```text
# Dynamic DEX memory unpacking
dex_unpack(action: "dump", backend: "frida-dexdump", package: "com.example.app", device: "emulator-5554", out_dir: ".cany/artifacts/unpacked_dex")

# Offline FART CodeItem repair
dex_repair(action: "repair", path: ".cany/artifacts/unpacked_dex/classes.dex", records: ".cany/artifacts/unpacked_dex/ins.bin", dry_run: false, out: ".cany/artifacts/repaired.dex")

# DexKit structural search
dex_search(target: "app.apk", type: "method", using_strings: ["decrypt"], return_type: "java.lang.String")

# Controlled instruction tracing
instruction_trace(action: "capture", process: "target_process", scope: "function", module: "libnative.so", function: "decrypt_core", engine: "auto", format: "jsonl", output_path: ".cany/artifacts/trace.jsonl")

# Bounded multi-path DSE exploration & verification (see skill_reference_read(skill: "vmp-reverse", reference: "differential-verification") for full workflows)
native_recover(action: "explore", snapshot: { arch: "aarch64", entry: "0x1000", stop_addresses: ["0x1004"], registers: { pc: "0x1000", sp: "0x8000" }, segments: [{ address: "0x1000", bytes: "00040091", permissions: "r-x" }], symbolic_inputs: [{ name: "x0", alias: "x", seed: "0x0" }], output: { kind: "register", target: "x0" } }, bounds: { branch_budget: 4, max_depth: 4, max_instructions: 100 })
native_recover(action: "verify", snapshot: { arch: "aarch64", entry: "0x1000", stop_addresses: ["0x1004"], registers: { pc: "0x1000", sp: "0x8000" }, segments: [{ address: "0x1000", bytes: "00040091", permissions: "r-x" }], symbolic_inputs: [{ name: "x0", alias: "x", seed: "0x0" }], output: { kind: "register", target: "x0" } }, recovered: { kind: "smt2", expression: "(bvadd x (_ bv1 64))", inputs: [{ name: "x", size_bits: 64, reg: "x0" }], output: { kind: "register", target: "x0" }, strict_memory_check: true }, vectors: [{ x: "0x0" }, { x: "0xa" }, { x: "0xffffffffffffffff" }], test_generation: { boundary: true, random_count: 8, seed: 42 }, proof_mode: "both")

# Deobfuscation backends
deobfuscate_run(action: "analyze", backend: "d810-ng", path: "sample.so", function: "0x1000", rules: ["ollvm", "mba"])
deobfuscate_run(action: "analyze", backend: "msynth", expression: "(x ^ y) + 2 * (x & y)", bit_width: 32, variables: ["x", "y"])
deobfuscate_run(action: "analyze", backend: "jadx", path: "protected.apk", decrypt_strings: true, fold_consts: true)
```

- Dynamic actions (`dump`, `capture`, `explore`, `verify`, `analyze`) require explicit authorization and are classified as high-risk/dynamic; only `action: "status"` is low-risk.
- Bounded snapshot verification does not assert universal mathematical equivalence from finite test vectors.
