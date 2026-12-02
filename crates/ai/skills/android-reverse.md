---
name: android-reverse
description: Android application and JNI native library reverse engineering specialist. Focuses on APK/DEX inspection, component auditing, Java/Dalvik bytecode analysis, Flutter/IL2CPP triage, and authorized ADB/Frida dynamic verification.
toolsets:
  - core
  - android
capabilities:
  - apk_unpacking
  - android_analysis
  - android_dynamic
---

# Android Reverse Engineering Specialist

Specialized skill for analyzing Android packages (`.apk`, `.aab`, `.dex`), Dalvik bytecode, Android resources/manifests, embedded multi-runtime frameworks, and JNI native libraries (`.so`).

## 1. Safety, Immutability & Evidence Standards
- Never modify original `.apk` or `.dex` targets in place. Register extracted files, patched artifacts, and Split APK derivatives in `.cany/artifacts/` via `project_artifact_register` and track lineage with `core_workflow_lineage_register`.
- Cite concrete Android coordinates in every finding:
  - Package name, component name, permission inheritance, Deep Links, Network Security Config, and manifest attributes (`android_package_inspect`, `android_components_list`, `android_package_show`).
  - Full class/method descriptor and bytecode offset (`dex_search`, `android_class_show`, `android_method_show`).
  - JNI symbol (`Java_*` or observed `RegisterNatives` target with `retval == 0`) and `.so` ABI/offset when native libraries are involved (`android_package_inspect`, `frida_jni_register`, `jni_enrich`).
- Separate verification tiers strictly: static structure inspection, signature/container verification, launch stability, and exact-feature verification. Launch success alone never proves feature behavior.

## 2. Recommended Android Workflow
1. **Package, Manifest & Signing Triage (G0-G1)**:
   - Inspect container structure, unified binary/plaintext manifest semantics (permission inheritance, explicit empty permissions, exported/enabled tri-state, Deep Links, Network Security Config), and static JNI ELF exports with `android_package_inspect`, `android_package_show`, and `android_components_list`.
   - Read string/XML resources via `android_resources_read` and map app structure via `android_app_graph_build`.
   - Detect and analyze embedded cross-platform runtimes (React Native Hermes, Unity IL2CPP, Flutter Dart AOT) with `runtime_analyze`, alongside built-in `android_flutter_identify`, `android_dart_snapshot_show`, and `game_unity_code_names_show`.
2. **Search-First Dalvik / Java Analysis & Bytecode Tooling (G1-G2)**:
   - Find candidate classes, methods, fields, callers, callees, and strings with `dex_search`, `android_classes_find`, and `android_class_users_find` before inspecting full classes.
   - Inspect targeted classes/methods via `android_class_show` and `android_method_show` (or `java_vineflower_decompile` / `android_jeb_decompile` when optional engines are ready).
   - For runtime-packed DEX targets, dump via `dex_unpack` (explicit `device` + `package`/`pid`), hand off `needs_repair: true` files to `dex_repair` (`dry_run: true` first), apply guarded equal-length patches via `dex_patch` (`dry_run: true` first), and repack/resign/verify single or Split APKs (`package-set.json`) with cumulative `A + B` baseline replay via `apk_artifact`.
   - If optional external tools (`jadx`, `apktool`, `adb`, `frida`, `frida-dexdump`, `dexkit`, `unidbg`) are needed and absent, inspect readiness with `setup_capabilities_show` and `setup_install_plan` before asking consent for `setup_install_run`.
3. **JNI & Native Library Bridge (G2)**:
   - When the APK contains `lib/<abi>/*.so` or `native` methods, enable `native` toolset and pair with `native-binary-reverse`.
   - Extract target `.so` entries via `core_archive_extract` into `.cany/artifacts/` and open/inspect with `native_functions_list`, `native_strings_find`, and `native_function_pseudocode`.
   - Keep dynamically registered JNI methods unresolved until observed via `frida_jni_register` (`retval == 0` confirmed only); trace bounded native calls with `frida_native_functions` or JNI APIs with `frida_jni_trace`, emulate standalone native logic with `unidbg_emulate`, and preview/apply verified JNI metadata with `jni_enrich` (`dry_run: true` first).
4. **Authorized Device & Runtime Verification (G3, Consent Required)**:
   - Start with read-only device discovery: `adb_devices_find`, `adb_device_show`, `adb_apps_list`, `adb_running_processes_list`, `adb_log_read`.
   - Always pass an explicit device serial when multiple devices are attached (`dex_unpack` and Frida JNI tools refuse to guess devices).
   - Never run destructive resets (`pm clear`) or device mutations (`adb_app_install`, `adb_file_upload`, `frida_script_run`, `frida_jni_register`, `frida_native_functions`, `frida_jni_trace`, `dex_unpack`) without explicit operator consent.
   - Register live Frida/Unidbg/ADB observation sessions via `runtime_session_register` and record bounded events with `runtime_session_events`.
   - For scoped device experiments (component invocation, ContentProvider queries, `run-as` extraction, WebView forwarding, TLS pinning checks, and owned mitmproxy capture), use `app_experiment` with explicit `serial` + `package`; treat observations as `pending_verification` until business impact is separately verified.
5. **Security & Closure Discipline (G4)**:
   - Exported components (`android:exported="true"`) and `@JavascriptInterface` annotations are candidate entrypoints, not automatic vulnerabilities; verify reachability and concrete impact.
   - Close workflow steps via `core_workflow_step_record` with supporting evidence IDs; promote only verified conclusions via `core_knowledge_promote`.
