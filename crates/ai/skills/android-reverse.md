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
  - Package name, component name, and manifest attributes (`android_components_list`, `android_package_show`).
  - Full class/method descriptor and bytecode offset (`android_class_show`, `android_method_show`).
  - JNI symbol (`Java_*` or observed `RegisterNatives` target) and `.so` ABI/offset when native libraries are involved.
- Separate verification tiers strictly: static structure inspection, signature/container verification, launch stability, and exact-feature verification. Launch success alone never proves feature behavior.

## 2. Recommended Android Workflow
1. **Package, Manifest & Signing Triage (G0-G1)**:
   - Inspect container structure, DEX files, permissions, and signing metadata with `android_package_show` and `android_components_list`.
   - Read string/XML resources via `android_resources_read` and map app structure via `android_app_graph_build`.
   - Detect embedded runtimes with `android_flutter_identify`, `android_dart_snapshot_show`, or `game_unity_code_names_show` (IL2CPP).
2. **Search-First Dalvik / Java Analysis (G1-G2)**:
   - Find candidate classes and callers with `android_classes_find` and `android_class_users_find` before inspecting full classes.
   - Inspect targeted classes/methods via `android_class_show` and `android_method_show` (or `java_vineflower_decompile` / `android_jeb_decompile` when optional engines are ready).
   - If optional external tools (`jadx`, `apktool`, `adb`, `frida`) are needed and absent, inspect readiness with `setup_capabilities_show` and `setup_install_plan` before asking consent for `setup_install_run`.
3. **JNI & Native Library Bridge (G2)**:
   - When the APK contains `lib/<abi>/*.so` or `native` methods, enable `native` toolset and pair with `native-binary-reverse`.
   - Extract target `.so` entries via `core_archive_extract` into `.cany/artifacts/` and open/inspect with `native_functions_list`, `native_strings_find`, and `native_function_pseudocode`.
   - Keep dynamically registered JNI methods unresolved until observed in `JNI_OnLoad` / runtime `RegisterNatives` trace.
4. **Authorized Device & Runtime Verification (G3, Consent Required)**:
   - Start with read-only device discovery: `adb_devices_find`, `adb_device_show`, `adb_apps_list`, `adb_running_processes_list`, `adb_log_read`.
   - Always pass an explicit device serial when multiple devices are attached.
   - Never run destructive resets (`pm clear`) or device mutations (`adb_app_install`, `adb_file_upload`, `frida_script_run`) without explicit operator consent.
   - Register live Frida/ADB observation sessions via `runtime_session_register` and record bounded events with `runtime_session_events`.
5. **Security & Closure Discipline (G4)**:
   - Exported components (`android:exported="true"`) and `@JavascriptInterface` annotations are candidate entrypoints, not automatic vulnerabilities; verify reachability and concrete impact.
   - Close workflow steps via `core_workflow_step_record` with supporting evidence IDs; promote only verified conclusions via `core_knowledge_promote`.
