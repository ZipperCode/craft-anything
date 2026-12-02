//! Offline deterministic integration tests for Goal 5:
//! Android / DEX / APK / Unidbg / Frida JNI reverse-engineering toolchain.

use craft_anything_engine::{CallOptions, Caller, Consent, Effects, Engine, Session, clean_room};
use craft_anything_engines::dex_workers::compute_adler32;
use craft_anything_evidence::{ErrorCode, sha256_hex};
use serde_json::{Value, json};
use sha1::{Digest as _, Sha1};
use std::path::Path;

fn deep_engine(dir: &Path) -> Engine {
    let mut s = Session::isolated(dir);
    s.settings.deep_mode = true;
    s.settings.engines.only_configured = false;
    Engine::new(s)
}

fn call_ok(engine: &Engine, tool: &str, params: Value) -> Value {
    let opts = CallOptions::new(Caller::Cli).with_consent(Consent::Granted);
    match engine.call(tool, params, opts) {
        Ok(craft_anything_engine::ToolOutput::Evidence(ev)) => ev.result,
        Ok(craft_anything_engine::ToolOutput::Value(v)) => v,
        Err(e) => panic!("expected Ok from {tool}, got error: {e:?}"),
    }
}

fn call_err(engine: &Engine, tool: &str, params: Value) -> craft_anything_evidence::ToolError {
    let opts = CallOptions::new(Caller::Cli).with_consent(Consent::Granted);
    match engine.call(tool, params, opts) {
        Err(e) => e,
        Ok(other) => panic!("expected Err from {tool}, got Ok: {other:?}"),
    }
}

/// Build a valid minimal Dalvik DEX file with one class `Lcom/example/NativeBridge;`
/// declaring two `native` methods: `signStatic([B)Ljava/lang/String;` and `signDynamic(I)I`,
/// plus optionally a concrete method with stripped `code_off = 0`.
fn build_synthetic_dex(include_stripped_concrete: bool) -> Vec<u8> {
    // Use craft-anything-testkit's valid notes_dex when we don't need custom native methods,
    // or craft a clean minimal DEX header + class_defs + class_data for census/JNI tests.
    let mut buf = vec![0u8; 0x120];
    buf[0..8].copy_from_slice(b"dex\n035\0");
    let total_len = buf.len() as u32;
    buf[0x20..0x24].copy_from_slice(&total_len.to_le_bytes()); // file_size
    buf[0x24..0x28].copy_from_slice(&0x70u32.to_le_bytes()); // header_size
    buf[0x28..0x2c].copy_from_slice(&0x1234_5678u32.to_le_bytes()); // endian_tag
    buf[0x58..0x5c].copy_from_slice(&1u32.to_le_bytes()); // method_ids_size = 1
    buf[0x60..0x64].copy_from_slice(&1u32.to_le_bytes()); // class_defs_size = 1
    buf[0x64..0x68].copy_from_slice(&0x70u32.to_le_bytes()); // class_defs_off = 0x70
    // class_def[0].class_data_off = 0x90
    buf[0x88..0x8c].copy_from_slice(&0x90u32.to_le_bytes());
    // class_data: sf=0, inf=0, dm=1, vm=0
    buf[0x90] = 0;
    buf[0x91] = 0;
    buf[0x92] = 1;
    buf[0x93] = 0;
    // direct_method[0]: idx_diff=0, access=ACC_PUBLIC(1), code_off
    buf[0x94] = 0;
    buf[0x95] = 1;
    if include_stripped_concrete {
        buf[0x96] = 0; // stripped concrete method
    } else {
        buf[0x96] = 0xa0;
        buf[0x97] = 0x01; // 0xa0
        buf[0xac..0xb0].copy_from_slice(&4u32.to_le_bytes()); // insns_size = 4
    }
    let sig = Sha1::digest(&buf[32..]);
    buf[12..32].copy_from_slice(sig.as_slice());
    let adler = compute_adler32(&buf[12..]);
    buf[8..12].copy_from_slice(&adler.to_le_bytes());
    buf
}

/// Build a synthetic ELF64 LE shared library with:
/// - Executable PT_LOAD at vaddr 0x1000..0x3000
/// - `.dynsym` + `.dynstr` exporting:
///   1. `Java_com_example_Demo_staticOk` (STB_GLOBAL, STV_DEFAULT, shndx=1, st_value=0x1100) -> VISIBLE DEFINED
///   2. `Java_com_example_Demo_hiddenFn` (STB_GLOBAL, STV_HIDDEN, shndx=1, st_value=0x1200) -> HIDDEN (excluded)
///   3. `Java_com_example_Demo_undefFn`  (STB_GLOBAL, STV_DEFAULT, shndx=0, st_value=0x0)   -> UNDEF (excluded)
fn build_synthetic_elf64_so() -> Vec<u8> {
    let mut dynstr = Vec::new();
    dynstr.push(0);
    let off_ok = dynstr.len() as u32;
    dynstr.extend_from_slice(b"Java_com_example_Demo_staticOk\0");
    let off_hidden = dynstr.len() as u32;
    dynstr.extend_from_slice(b"Java_com_example_Demo_hiddenFn\0");
    let off_undef = dynstr.len() as u32;
    dynstr.extend_from_slice(b"Java_com_example_Demo_undefFn\0");

    // 4 Elf64_Sym entries (24 bytes each): null + ok + hidden + undef
    let mut dynsym = vec![0u8; 24 * 4];
    let write_sym = |buf: &mut [u8], idx: usize, name: u32, info: u8, other: u8, shndx: u16, val: u64| {
        let base = idx * 24;
        buf[base..base + 4].copy_from_slice(&name.to_le_bytes());
        buf[base + 4] = info;
        buf[base + 5] = other;
        buf[base + 6..base + 8].copy_from_slice(&shndx.to_le_bytes());
        buf[base + 8..base + 16].copy_from_slice(&val.to_le_bytes());
        buf[base + 16..base + 24].copy_from_slice(&0x40u64.to_le_bytes());
    };
    write_sym(&mut dynsym, 1, off_ok, (1 << 4) | 2, 0, 1, 0x1100); // STB_GLOBAL | STT_FUNC, STV_DEFAULT
    write_sym(&mut dynsym, 2, off_hidden, (1 << 4) | 2, 2, 1, 0x1200); // STV_HIDDEN
    write_sym(&mut dynsym, 3, off_undef, (1 << 4) | 2, 0, 0, 0); // SHN_UNDEF

    let mut elf = vec![0u8; 0x800];
    // ELF64 header (64 bytes)
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    // e_phoff = 64, e_phentsize = 56, e_phnum = 1
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes());
    // e_shoff = 0x300, e_shentsize = 64, e_shnum = 4
    elf[40..48].copy_from_slice(&0x300u64.to_le_bytes());
    elf[58..60].copy_from_slice(&64u16.to_le_bytes());
    elf[60..62].copy_from_slice(&4u16.to_le_bytes());

    // Program header 0 at 64: PT_LOAD (1), PF_R|PF_X (5), p_offset=0, p_vaddr=0x1000, p_paddr=0x1000, p_filesz=0x800, p_memsz=0x2000
    let ph = 64;
    elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes());
    elf[ph + 8..ph + 16].copy_from_slice(&0u64.to_le_bytes());
    elf[ph + 16..ph + 24].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[ph + 24..ph + 32].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[ph + 32..ph + 40].copy_from_slice(&0x800u64.to_le_bytes());
    elf[ph + 40..ph + 48].copy_from_slice(&0x2000u64.to_le_bytes());
    elf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    // Place dynsym at 0x100, dynstr at 0x200
    elf[0x100..0x100 + dynsym.len()].copy_from_slice(&dynsym);
    elf[0x200..0x200 + dynstr.len()].copy_from_slice(&dynstr);

    // Section headers at 0x300 (64 bytes each):
    // 0: SHT_NULL
    // 1: SHT_PROGBITS (.text)
    // 2: SHT_DYNSYM (11), sh_offset=0x100, sh_size=dynsym.len(), sh_link=3, sh_entsize=24
    // 3: SHT_STRTAB (3),  sh_offset=0x200, sh_size=dynstr.len()
    let write_sh = |buf: &mut [u8], idx: usize, sh_type: u32, off: u64, size: u64, link: u32, entsize: u64| {
        let base = 0x300 + idx * 64;
        buf[base + 4..base + 8].copy_from_slice(&sh_type.to_le_bytes());
        buf[base + 24..base + 32].copy_from_slice(&off.to_le_bytes());
        buf[base + 32..base + 40].copy_from_slice(&size.to_le_bytes());
        buf[base + 40..base + 44].copy_from_slice(&link.to_le_bytes());
        buf[base + 56..base + 64].copy_from_slice(&entsize.to_le_bytes());
    };
    write_sh(&mut elf, 1, 1, 0, 0x800, 0, 0);
    write_sh(&mut elf, 2, 11, 0x100, dynsym.len() as u64, 3, 24);
    write_sh(&mut elf, 3, 3, 0x200, dynstr.len() as u64, 0, 0);
    elf
}

#[test]
fn clean_room_and_effects_gate_all_goal5_tools() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Session::isolated(dir.path());
    s.settings.deep_mode = false; // Clean room ON
    let cr_engine = Engine::new(s);

    let all_goal5_ids = [
        "android_package_inspect",
        "dex_unpack",
        "dex_repair",
        "dex_patch",
        "dex_search",
        "apk_artifact",
        "unidbg_emulate",
        "frida_jni_register",
        "frida_native_functions",
        "frida_jni_trace",
        "jni_enrich",
    ];

    for id in all_goal5_ids {
        let spec = cr_engine.registry().get(id).unwrap_or_else(|| panic!("missing Goal 5 tool {id}"));
        assert!(!clean_room::allows(id), "{id} must be Deep-only (not in clean_room::TOOLS)");
        let err = cr_engine.call(id, json!({}), CallOptions::new(Caller::Cli)).unwrap_err();
        assert!(clean_room::is_refusal(&err), "{id} must be refused in Clean room");
        if id != "android_package_inspect" {
            assert!(spec.effects.needs_consent() || spec.effects.contains(Effects::WRITES_FILESYSTEM), "{id} must declare honest risk effects");
        }
        // Also prove Goal 3 high-risk consent gate automatically rejects calls without consent in Deep mode.
        if spec.effects.needs_consent() {
            let deep = deep_engine(dir.path());
            let consent_err = deep.call(id, json!({}), CallOptions::new(Caller::Cli)).unwrap_err();
            assert_eq!(consent_err.code, ErrorCode::ConsentRequired, "{id} must require consent without Consent::Granted");
        }
    }
}

#[test]
fn android_package_inspect_permissions_tristate_nsc_and_elf_jni_visibility() {
    let dir = tempfile::tempdir().unwrap();
    let engine = deep_engine(dir.path());

    let manifest_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.demo"
    android:versionCode="7"
    android:versionName="1.7">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="33" />
    <application
        android:name=".App"
        android:permission="com.example.APP_GUARD"
        android:enabled="true"
        android:networkSecurityConfig="@xml/net_sec">
        <activity android:name=".InheritedAct" android:exported="true" />
        <activity android:name=".ExplicitEmptyPermAct" android:exported="true" android:permission="" />
        <activity-alias android:name=".AliasAct" android:targetActivity=".InheritedAct" android:exported="true" />
        <activity android:name=".UnknownExportedApi33" android:enabled="@bool/is_enabled">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="myapp" android:host="open" android:pathPrefix="/item" />
            </intent-filter>
        </activity>
        <service android:name=".ResRefExportedSvc" android:exported="@bool/svc_exported" />
    </application>
</manifest>"#;

    let nsc_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>
    <domain-config>
        <domain includeSubdomains="true">api.example.com</domain>
    </domain-config>
</network-security-config>"#;

    let res = call_ok(
        &engine,
        "android_package_inspect",
        json!({
            "manifest_xml": manifest_xml,
            "network_security_config_xml": nsc_xml,
            "include_jni": false,
        }),
    );

    let comps = res["manifest"]["components"].as_array().unwrap();
    let find = |suffix: &str| comps.iter().find(|c| c["name"].as_str().unwrap().ends_with(suffix)).unwrap();

    // 1. Permission inheritance
    let inherited = find(".InheritedAct");
    assert_eq!(inherited["effective_permission"], "com.example.APP_GUARD");
    assert_eq!(inherited["permission_reason"], "inherited_from_application");

    // 2. Explicit empty permission overrides application permission
    let empty_perm = find(".ExplicitEmptyPermAct");
    assert_eq!(empty_perm["effective_permission"], "");
    assert_eq!(empty_perm["permission_reason"], "explicit_empty_overrides_application");

    // 3. activity-alias does NOT inherit application permission
    let alias = find(".AliasAct");
    assert!(alias.get("effective_permission").is_none() || alias["effective_permission"].is_null());
    assert_eq!(alias["permission_reason"], "activity_alias_does_not_inherit_application_permission");

    // 4. Tri-state exported/enabled + Deep Link sample URI
    let api33 = find(".UnknownExportedApi33");
    assert_eq!(api33["exported"], "unknown");
    assert_eq!(api33["enabled"], "unknown");
    let filters = api33["intent_filters"].as_array().unwrap();
    assert_eq!(filters[0]["is_browsable"], true);
    assert_eq!(filters[0]["sample_uris"][0], "myapp://open/item*");

    let res_svc = find(".ResRefExportedSvc");
    assert_eq!(res_svc["exported"], "unknown");

    // 5. Network Security Config inheritance
    assert_eq!(res["network_security_config"]["status"], "parsed");
    assert_eq!(res["network_security_config"]["base_cleartext_permitted"], "false");
    let dcs = res["network_security_config"]["domain_configs"].as_array().unwrap();
    assert_eq!(dcs[0]["cleartext_traffic_permitted"], "false");
    assert_eq!(dcs[0]["cleartext_inherited"], true);

    // 6. Strict ELF defined+visible JNI export filtering (excludes STV_HIDDEN & SHN_UNDEF)
    let elf = build_synthetic_elf64_so();
    let exports = craft_anything_engine::tools::android_inspect_tools::extract_defined_visible_elf_exports(&elf);
    assert!(exports.contains_key("Java_com_example_Demo_staticOk"));
    assert!(!exports.contains_key("Java_com_example_Demo_hiddenFn"), "STV_HIDDEN must be excluded");
    assert!(!exports.contains_key("Java_com_example_Demo_undefFn"), "SHN_UNDEF must be excluded");
}

#[test]
fn dex_unpack_rejects_missing_device_and_detects_stripped_method_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let engine = deep_engine(dir.path());

    // Missing explicit device MUST be strictly rejected (never guess device).
    let err = call_err(&engine, "dex_unpack", json!({ "package": "com.example.demo" }));
    assert_eq!(err.code, ErrorCode::BadInput);
    assert!(err.message.contains("device"));

    // Missing package and pid MUST be strictly rejected.
    let err2 = call_err(&engine, "dex_unpack", json!({ "device": "emulator-5554" }));
    assert_eq!(err2.code, ErrorCode::BadInput);

    // Offline census on stripped DEX detects needs_repair: true -> dex_repair handoff.
    let dump_dir = dir.path().join("dumped");
    std::fs::create_dir_all(&dump_dir).unwrap();
    let stripped = build_synthetic_dex(true);
    std::fs::write(dump_dir.join("classes.dex"), &stripped).unwrap();

    let res = call_ok(
        &engine,
        "dex_unpack",
        json!({
            "device": "emulator-5554",
            "package": "com.example.demo",
            "inspect_dir": dump_dir.display().to_string(),
        }),
    );
    assert_eq!(res["needs_repair"], true);
    assert_eq!(res["incomplete_method_boundary"]["needs_repair"], true);
    assert_eq!(res["incomplete_method_boundary"]["methods_without_code"], 1);
    assert_eq!(res["recommended_next_tool"], "dex_repair");
}

#[test]
fn dex_repair_and_dex_patch_forbid_inplace_overwrite_and_validate_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    let engine = deep_engine(dir.path());

    let dex_path = dir.path().join("classes.dex");
    let dex_bytes = craft_anything_testkit::android::notes_dex();
    std::fs::write(&dex_path, &dex_bytes).unwrap();
    let dex_str = dex_path.display().to_string();

    // 1. dex_repair forbids in-place overwrite.
    let err = call_err(&engine, "dex_repair", json!({ "dex_path": dex_str, "output_path": dex_str }));
    assert_eq!(err.code, ErrorCode::BadInput);
    assert!(err.message.contains("In-place overwrite is forbidden"));

    // 2. dex_patch forbids in-place overwrite.
    let err = call_err(&engine, "dex_patch", json!({ "action": "patch", "input_path": dex_str, "output_path": dex_str }));
    assert_eq!(err.code, ErrorCode::BadInput);
    assert!(err.message.contains("In-place overwrite is forbidden"));

    // 3. dex_patch rejects unequal-length patches and odd Dalvik code-unit boundaries.
    let err_len = call_err(
        &engine,
        "dex_patch",
        json!({
            "action": "patch",
            "input_path": dex_str,
            "patches": [{ "file_offset": 112, "expected_hex": "0000", "replacement_hex": "00000000" }]
        }),
    );
    assert_eq!(err_len.code, ErrorCode::BadInput);

    let err_odd = call_err(
        &engine,
        "dex_patch",
        json!({
            "action": "patch",
            "input_path": dex_str,
            "patches": [{ "file_offset": 112, "expected_hex": "00", "replacement_hex": "01" }]
        }),
    );
    assert_eq!(err_odd.code, ErrorCode::BadInput);

    // 4. dex_patch rejects overlapping file_offset ranges.
    let err_overlap = call_err(
        &engine,
        "dex_patch",
        json!({
            "action": "patch",
            "input_path": dex_str,
            "patches": [
                { "file_offset": 112, "expected_hex": "00000000", "replacement_hex": "00000000" },
                { "file_offset": 114, "expected_hex": "0000", "replacement_hex": "0000" }
            ]
        }),
    );
    assert_eq!(err_overlap.code, ErrorCode::BadInput);
    assert!(err_overlap.message.contains("overlap"));

    // 5. Default dry_run: true on dex_repair never writes output and leaves source untouched.
    let out_repair = dir.path().join("classes.repaired.dex");
    let rep_res = call_ok(&engine, "dex_repair", json!({ "dex_path": dex_str, "output_path": out_repair.display().to_string() }));
    assert_eq!(rep_res["dry_run"], true);
    assert!(!out_repair.exists(), "dry_run must not write output file");
    assert_eq!(std::fs::read(&dex_path).unwrap(), dex_bytes, "source DEX must remain untouched");

    // 6. dex_search returns clear missing_dependency when DexKit is not configured.
    let search_res = call_ok(&engine, "dex_search", json!({ "action": "info", "apk_path": dex_str }));
    assert_eq!(search_res["status"], "missing_dependency");
    assert_eq!(search_res["dependency"], "dexkit");
}

#[test]
fn apk_artifact_overlap_rejection_cumulative_patches_retire_and_split_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let engine = deep_engine(dir.path());

    let base_apk = dir.path().join("base.apk");
    let split_apk = dir.path().join("split_arm64.apk");
    let apk_bytes = craft_anything_testkit::electron::zip_stored(&[
        ("AndroidManifest.xml", b"<manifest package=\"com.example.demo\"/>"),
        ("classes.dex", &build_synthetic_dex(false)),
        ("assets/META-INF/keep.txt", b"nested-meta-inf-payload"),
    ]);
    let split_bytes = craft_anything_testkit::electron::zip_stored(&[("lib/arm64-v8a/libdemo.so", &build_synthetic_elf64_so())]);
    std::fs::write(&base_apk, &apk_bytes).unwrap();
    std::fs::write(&split_apk, &split_bytes).unwrap();

    // 1. Overlapping dex_files and replace_files MUST be strictly rejected.
    let err = call_err(
        &engine,
        "apk_artifact",
        json!({
            "action": "repack",
            "apk_path": base_apk.display().to_string(),
            "output_path": dir.path().join("out.apk").display().to_string(),
            "dex_files": { "classes.dex": "/tmp/a.dex" },
            "replace_files": { "./classes.dex": "/tmp/b.dex" },
        }),
    );
    assert_eq!(err.code, ErrorCode::BadInput);
    assert!(err.message.contains("Overlapping replacement entry"));

    // 2. Inspect detects nested META-INF preservation.
    let insp = call_ok(&engine, "apk_artifact", json!({ "action": "inspect", "apk_path": base_apk.display().to_string() }));
    assert_eq!(insp["nested_meta_inf_count"], 1);

    // 3. Create workflow and test A + B cumulative patch replay & explicit-reason retire_patch.
    let wf = call_ok(
        &engine,
        "core_workflow_create",
        json!({
            "title": "Android Split APK Patch Lineage",
            "steps": [{ "id": "repack", "title": "Repack APK", "tool": "apk_artifact", "gate": "G3" }]
        }),
    );
    let wf_id = wf["workflow"]["id"].as_str().unwrap().to_string();

    let out_a = dir.path().join("build_a.apk");
    let rep_a = call_ok(
        &engine,
        "apk_artifact",
        json!({
            "action": "repack",
            "apk_path": base_apk.display().to_string(),
            "output_path": out_a.display().to_string(),
            "skip_signing": true,
            "workflow_id": wf_id,
            "new_patches": [{
                "patch_id": "patch_A",
                "member_path": "classes.dex",
                "offset": 16,
                "original_bytes": "0000",
                "expected_bytes": "0102",
                "description": "Patch A",
                "created_at": "2026-12-02T00:00:00Z"
            }]
        }),
    );
    let build_a_id = rep_a["lineage"]["build_id"].as_str().unwrap().to_string();

    let out_ab = dir.path().join("build_ab.apk");
    let rep_ab = call_ok(
        &engine,
        "apk_artifact",
        json!({
            "action": "repack",
            "apk_path": base_apk.display().to_string(),
            "output_path": out_ab.display().to_string(),
            "skip_signing": true,
            "workflow_id": wf_id,
            "parent_build_id": build_a_id,
            "new_patches": [{
                "patch_id": "patch_B",
                "member_path": "classes.dex",
                "offset": 32,
                "original_bytes": "0000",
                "expected_bytes": "0304",
                "description": "Patch B",
                "created_at": "2026-12-02T00:01:00Z"
            }]
        }),
    );
    let build_ab_id = rep_ab["lineage"]["build_id"].as_str().unwrap().to_string();
    let ab_patches = rep_ab["lineage"]["cumulative_patches"].as_array().unwrap();
    assert_eq!(ab_patches.len(), 2, "A + B cumulative patches must both be retained");

    // Retiring without a reason MUST fail.
    let err_no_reason = call_err(
        &engine,
        "apk_artifact",
        json!({
            "action": "retire_patch",
            "workflow_id": wf_id,
            "parent_build_id": build_ab_id,
            "retire_patches": [{ "patch_id": "patch_A", "reason": "   " }]
        }),
    );
    assert_eq!(err_no_reason.code, ErrorCode::BadInput);

    // Retiring patch_A with explicit reason succeeds and keeps patch_B active.
    let retired = call_ok(
        &engine,
        "apk_artifact",
        json!({
            "action": "retire_patch",
            "workflow_id": wf_id,
            "parent_build_id": build_ab_id,
            "retire_patches": [{ "patch_id": "patch_A", "reason": "Superseded by root fix" }]
        }),
    );
    assert_eq!(retired["active_patch_ids"], json!(["patch_B"]));
    assert_eq!(retired["retired_patch_ids"], json!(["patch_A"]));

    // 4. Split APK exclusive publication + failure rollback when a destination already exists.
    let split_out = dir.path().join("split_published");
    let pub_ok = call_ok(
        &engine,
        "apk_artifact",
        json!({
            "action": "repack",
            "package_set": {
                "base": base_apk.display().to_string(),
                "splits": { "split_arm64": split_apk.display().to_string() },
                "package": "com.example.demo",
                "version_code": "7"
            },
            "output_path": split_out.display().to_string(),
            "skip_signing": true,
            "workflow_id": wf_id
        }),
    );
    assert_eq!(pub_ok["is_package_set"], true);
    assert!(split_out.join("base.apk").is_file());
    assert!(split_out.join("split_arm64.apk").is_file());
    assert!(split_out.join("package-set.json").is_file());

    // Pre-seed ONE conflicting member (`split_arm64.apk`) in a fresh directory -> atomic publish MUST fail & roll back `base.apk`!
    let conflict_dir = dir.path().join("split_conflict");
    std::fs::create_dir_all(&conflict_dir).unwrap();
    std::fs::write(conflict_dir.join("split_arm64.apk"), b"preexisting-lock").unwrap();

    let err_conflict = call_err(
        &engine,
        "apk_artifact",
        json!({
            "action": "repack",
            "package_set": {
                "base": base_apk.display().to_string(),
                "splits": { "split_arm64": split_apk.display().to_string() },
                "package": "com.example.demo",
                "version_code": "7"
            },
            "output_path": conflict_dir.display().to_string(),
            "skip_signing": true
        }),
    );
    assert_ne!(err_conflict.message, "");
    assert!(!conflict_dir.join("base.apk").exists(), "rollback must remove base.apk on split collision");
    assert!(!conflict_dir.join("package-set.json").exists(), "rollback must not publish package-set.json on split collision");
    assert_eq!(std::fs::read(conflict_dir.join("split_arm64.apk")).unwrap(), b"preexisting-lock");
}

#[test]
fn unidbg_emulate_enforces_loopback_and_scaffolds_typed_harness() {
    let dir = tempfile::tempdir().unwrap();
    let engine = deep_engine(dir.path());

    // Non-loopback host MUST be rejected for both scaffold and call.
    let err_host = call_err(
        &engine,
        "unidbg_emulate",
        json!({
            "action": "scaffold",
            "target_path": "/tmp/libdemo.so",
            "host": "0.0.0.0",
            "port": 9239
        }),
    );
    assert_eq!(err_host.code, ErrorCode::BadInput);
    assert!(err_host.message.contains("loopback"));

    let err_call = call_err(
        &engine,
        "unidbg_emulate",
        json!({
            "action": "call",
            "host": "192.168.1.20",
            "port": 9239,
            "tool_name": "invoke_sign"
        }),
    );
    assert_eq!(err_call.code, ErrorCode::BadInput);

    // Loopback scaffold succeeds and embeds SecurityManager + typed encoders.
    let harness_file = dir.path().join("DemoHarness.java");
    let res = call_ok(
        &engine,
        "unidbg_emulate",
        json!({
            "action": "scaffold",
            "target_path": "/tmp/libdemo.so",
            "entry": "sign",
            "class_name": "com/example/Demo",
            "method_signature": "([BI)Ljava/lang/String;",
            "host": "127.0.0.1",
            "port": 9239,
            "harness_path": harness_file.display().to_string(),
            "params": [
                { "name": "data", "type": "bytes" },
                { "name": "flags", "type": "int" }
            ]
        }),
    );
    assert!(harness_file.is_file());
    let src = res["source"].as_str().unwrap();
    assert!(src.contains("BIND_HOST = \"127.0.0.1\""));
    assert!(src.contains("System.setSecurityManager"));
    assert!(src.contains("isLoopbackAddress"));

    // Status works offline without modifying global Java.
    let status = call_ok(&engine, "unidbg_emulate", json!({ "action": "status" }));
    assert_eq!(status["action"], "status");
}

#[test]
fn frida_jni_templates_and_jni_enrich_preview_commit_contracts() {
    let dir = tempfile::tempdir().unwrap();
    let engine = deep_engine(dir.path());

    // 1. frida_jni_register dry_run preview
    let reg = call_ok(&engine, "frida_jni_register", json!({ "dry_run": true, "max_events": 40 }));
    let reg_src = reg["script"].as_str().unwrap();
    assert!(reg_src.contains("215 * Process.pointerSize"));
    assert!(reg_src.contains("var isSuccess = (ret === 0);"));
    assert!(!reg_src.contains("Interceptor.detachAll"));

    // 2. frida_native_functions dry_run preview (clamps bounds, owned cleanup)
    let nf = call_ok(
        &engine,
        "frida_native_functions",
        json!({
            "dry_run": true,
            "module": "libdemo.so",
            "symbols": ["Java_com_example_Demo_staticOk"],
            "args_decode": { "0": "string" },
            "max_buffer_bytes": 99999,
            "max_events": 5000
        }),
    );
    assert_eq!(nf["contracts"]["max_buffer_bytes_clamped"], 4096);
    assert_eq!(nf["contracts"]["max_events_clamped"], 1000);
    assert!(!nf["script"].as_str().unwrap().contains("Interceptor.detachAll"));

    // 3. frida_jni_trace requires explicit module/libraries & validates JNI APIs
    let err_trace = call_err(&engine, "frida_jni_trace", json!({ "dry_run": true }));
    assert_eq!(err_trace.code, ErrorCode::BadInput);
    let trace_ok = call_ok(&engine, "frida_jni_trace", json!({ "dry_run": true, "module": "libdemo.so", "jni_apis": ["FindClass", "RegisterNatives"] }));
    assert!(trace_ok["script"].as_str().unwrap().contains("JNIInterceptor"));

    // 4. jni_enrich dry_run preview -> live commit
    let so_path = dir.path().join("libdemo.so");
    let so_bytes = build_synthetic_elf64_so();
    let so_sha = sha256_hex(&so_bytes);
    std::fs::write(&so_path, &so_bytes).unwrap();

    // SHA-256 mismatch MUST abort immediately.
    let err_sha = call_err(
        &engine,
        "jni_enrich",
        json!({
            "so_path": so_path.display().to_string(),
            "expected_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
            "bindings": []
        }),
    );
    assert_eq!(err_sha.code, ErrorCode::BadInput);

    let bindings = json!([
        {
            "class_name": "com.example.Demo",
            "method_name": "staticOk",
            "descriptor": "([B)Ljava/lang/String;",
            "source": "static_export",
            "status": "static_export",
            "address": "0x1100",
            "is_static": true,
            "evidence_id": "ev_static_1"
        },
        {
            "class_name": "com.example.Demo",
            "method_name": "dynConfirmed",
            "descriptor": "(I)Z",
            "source": "dynamic_register_natives",
            "status": "confirmed",
            "retval": 0,
            "address": "0x1180",
            "is_static": false,
            "evidence_id": "ev_dyn_1"
        },
        {
            "class_name": "com.example.Demo",
            "method_name": "dynRejected",
            "descriptor": "()V",
            "source": "dynamic_register_natives",
            "status": "rejected",
            "retval": -1,
            "address": "0x1200"
        },
        {
            "class_name": "com.example.Demo",
            "method_name": "outOfBounds",
            "descriptor": "()V",
            "source": "static_export",
            "status": "static_export",
            "address": "0x999999"
        }
    ]);

    // Dry-run preview (default dry_run: true)
    let manifest_out = dir.path().join("jni-enrich-out.json");
    let preview = call_ok(
        &engine,
        "jni_enrich",
        json!({
            "so_path": so_path.display().to_string(),
            "expected_sha256": so_sha,
            "bindings": bindings,
            "output_manifest_path": manifest_out.display().to_string(),
        }),
    );
    assert_eq!(preview["dry_run"], true);
    assert_eq!(preview["eligible_count"], 2);
    assert_eq!(preview["rejected_count"], 2);
    assert!(!manifest_out.exists(), "dry_run must not write manifest");

    // Live commit (dry_run: false) writes provenance manifest
    let committed = call_ok(
        &engine,
        "jni_enrich",
        json!({
            "so_path": so_path.display().to_string(),
            "expected_sha256": so_sha,
            "bindings": bindings,
            "dry_run": false,
            "output_manifest_path": manifest_out.display().to_string(),
        }),
    );
    assert_eq!(committed["dry_run"], false);
    assert_eq!(committed["eligible_count"], 2);
    assert!(manifest_out.is_file());
    let saved: Value = serde_json::from_slice(&std::fs::read(&manifest_out).unwrap()).unwrap();
    assert_eq!(saved["so_sha256"], so_sha);
    assert_eq!(saved["entries"].as_array().unwrap().len(), 2);
    assert!(saved["entries"][0]["prototype"].as_str().unwrap().contains("jstring"));
    assert!(saved["entries"][1]["provenance_comment"].as_str().unwrap().contains("source=dynamic_register_natives"));
}
