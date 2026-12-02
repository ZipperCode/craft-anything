//! Unidbg emulation engine adapter: harness scaffolding, strict JDK 8 isolation,
//! JVM SecurityManager & loopback (`127.0.0.1`) binding guard, typed parameter encoding,
//! and loopback SSE MCP client helpers.

use base64::Engine as _;
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::runtime_env::{JdkInfo, ManagedEnv, resolve_unidbg_jdk8};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Upstream Unidbg built-in MCP tool names that custom harness tools must not collide with.
const UPSTREAM_BUILTIN_TOOL_NAMES: &[&str] = &[
    "check_connection",
    "list_modules",
    "get_module_info",
    "list_exports",
    "find_symbol",
    "get_threads",
    "get_registers",
    "get_register",
    "set_register",
    "disassemble",
    "assemble",
    "get_callstack",
    "read_memory",
    "write_memory",
    "read_string",
    "read_std_string",
    "read_pointer",
    "read_typed",
    "search_memory",
    "list_memory_map",
    "allocate_memory",
    "free_memory",
    "list_allocations",
    "patch",
    "add_breakpoint",
    "add_breakpoint_by_symbol",
    "add_breakpoint_by_offset",
    "remove_breakpoint",
    "list_breakpoints",
    "continue_execution",
    "step_over",
    "step_into",
    "step_out",
    "next_block",
    "step_until_mnemonic",
    "poll_events",
    "trace_code",
    "trace_read",
    "trace_write",
    "call_function",
    "call_symbol",
    "inspect_objc_msg",
    "get_objc_class_name",
    "dump_objc_class",
    "dump_gpb_protobuf",
    "dumpClass",
];

pub const DEFAULT_UNIDBG_PORT: u16 = 9239;
pub const DEFAULT_UNIDBG_HOST: &str = "127.0.0.1";
pub const MAX_SSE_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnidbgTargetKind {
    Jni,
    Ipa,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnidbgArch {
    Arm32,
    Arm64,
}

impl UnidbgArch {
    pub const fn bits(self) -> u8 {
        match self {
            UnidbgArch::Arm32 => 32,
            UnidbgArch::Arm64 => 64,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnidbgBackend {
    Unicorn2,
    Dynarmic,
}

impl UnidbgBackend {
    pub const fn as_str(self) -> &'static str {
        match self {
            UnidbgBackend::Unicorn2 => "unicorn2",
            UnidbgBackend::Dynarmic => "dynarmic",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnidbgParamType {
    #[serde(rename = "string")]
    String,
    #[serde(rename = "bytes")]
    Bytes,
    #[serde(rename = "int")]
    Int,
    #[serde(rename = "long")]
    Long,
    #[serde(rename = "boolean")]
    Boolean,
    #[serde(rename = "int[]")]
    IntArray,
    #[serde(rename = "short[]")]
    ShortArray,
    #[serde(rename = "float[]")]
    FloatArray,
    #[serde(rename = "double[]")]
    DoubleArray,
    #[serde(rename = "string[]")]
    StringArray,
    #[serde(rename = "object[]")]
    ObjectArray,
    #[serde(rename = "context")]
    Context,
    #[serde(rename = "object")]
    Object,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnidbgHarnessParam {
    pub name: String,
    #[serde(rename = "type")]
    pub param_type: UnidbgParamType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_value: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnidbgEnvProfile {
    #[serde(default)]
    pub package_name: Option<String>,
    #[serde(default)]
    pub app_name: Option<String>,
    #[serde(default)]
    pub files_dir: Option<String>,
    #[serde(default)]
    pub cache_dir: Option<String>,
    #[serde(default)]
    pub api_level: Option<u32>,
    #[serde(default)]
    pub properties: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct UnidbgHarnessOptions {
    pub kind: UnidbgTargetKind,
    pub target_path: String,
    pub entry: Option<String>,
    pub class_name: Option<String>,
    pub method_signature: Option<String>,
    pub is_static: bool,
    pub call_on_load: bool,
    pub arch: UnidbgArch,
    pub backend: UnidbgBackend,
    pub host: String,
    pub port: u16,
    pub harness_class_name: Option<String>,
    pub params: Vec<UnidbgHarnessParam>,
    pub apk_path: Option<String>,
    pub api_level: u32,
    pub env_profile: Option<UnidbgEnvProfile>,
}

// ---------------------------------------------------------------------------
// Loopback & Port Security Guards
// ---------------------------------------------------------------------------

/// Strictly enforce loopback-only binding/connection (`127.0.0.1`, `::1`, or `localhost`).
/// Rejects `0.0.0.0`, `::`, LAN/WAN IPs, and non-loopback hostnames.
pub fn validate_loopback_host(host: &str) -> Result<IpAddr, ToolError> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err(ToolError::invalid("Unidbg host must not be empty; use 127.0.0.1"));
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return Ok(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    let stripped = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(trimmed);
    let ip: IpAddr = stripped
        .parse()
        .map_err(|_| ToolError::invalid(format!("Non-loopback Unidbg host '{trimmed}' rejected: only 127.0.0.1, ::1, or localhost are allowed")))?;
    if !ip.is_loopback() {
        return Err(ToolError::invalid(format!("Non-loopback Unidbg host '{trimmed}' rejected: only loopback addresses (127.0.0.1 / ::1) are permitted")));
    }
    Ok(ip)
}

/// Validate an explicit non-zero port number.
pub fn validate_port(port: u16) -> Result<u16, ToolError> {
    if port == 0 {
        return Err(ToolError::invalid("Unidbg port must be between 1 and 65535"));
    }
    Ok(port)
}

/// Build the canonical loopback SSE URL (`http://127.0.0.1:<port>/sse`).
pub fn sse_endpoint_url(host: &str, port: u16) -> Result<String, ToolError> {
    let ip = validate_loopback_host(host)?;
    let port = validate_port(port)?;
    let host_part = match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    Ok(format!("http://{host_part}:{port}/sse"))
}

// ---------------------------------------------------------------------------
// Typed Parameter Encoding & Decoding Contract
// ---------------------------------------------------------------------------

/// Decode a Unidbg `bytes` parameter:
/// - `b64:<data>` or `base64:<data>`: strict standard Base64 decoding
/// - `0x<hex>` or `0X<hex>`: strict even-length hex decoding
/// - Otherwise: UTF-8 bytes
pub fn parse_bytes_param(input: &str) -> Result<Vec<u8>, ToolError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if let Some(b64) = trimmed.strip_prefix("b64:").or_else(|| trimmed.strip_prefix("base64:")) {
        return base64::engine::general_purpose::STANDARD.decode(b64.trim()).map_err(|e| ToolError::invalid(format!("Invalid base64 bytes parameter: {e}")));
    }
    if let Some(hex_str) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        if !hex_str.len().is_multiple_of(2) {
            return Err(ToolError::invalid(format!("Hex bytes parameter '0x{hex_str}' must have even length")));
        }
        return hex::decode(hex_str).map_err(|e| ToolError::invalid(format!("Invalid hex bytes parameter: {e}")));
    }
    Ok(trimmed.as_bytes().to_vec())
}

/// Decode a Unidbg `string` parameter:
/// - `b64:<data>` or `base64:<data>`: strict Base64 -> UTF-8 string (avoids whitespace tokenization splitting)
/// - Otherwise: verbatim input string
pub fn parse_string_param(input: &str) -> Result<String, ToolError> {
    let trimmed = input.trim();
    if let Some(b64) = trimmed.strip_prefix("b64:").or_else(|| trimmed.strip_prefix("base64:")) {
        let bytes =
            base64::engine::general_purpose::STANDARD.decode(b64.trim()).map_err(|e| ToolError::invalid(format!("Invalid base64 string parameter: {e}")))?;
        return String::from_utf8(bytes).map_err(|e| ToolError::invalid(format!("Decoded base64 string is not valid UTF-8: {e}")));
    }
    Ok(input.to_string())
}

/// Decode a Unidbg `int` parameter supporting signed decimal and `0x`/`0X` hexadecimal.
pub fn parse_int_param(input: &str) -> Result<i32, ToolError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    if let Some(hex_str) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        let val = u32::from_str_radix(hex_str, 16).map_err(|e| ToolError::invalid(format!("Invalid hex int '{trimmed}': {e}")))?;
        return Ok(val as i32);
    }
    trimmed.parse::<i32>().map_err(|e| ToolError::invalid(format!("Invalid decimal int '{trimmed}': {e}")))
}

/// Decode a Unidbg `long` parameter supporting signed decimal and `0x`/`0X` hexadecimal.
pub fn parse_long_param(input: &str) -> Result<i64, ToolError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    if let Some(hex_str) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        let val = u64::from_str_radix(hex_str, 16).map_err(|e| ToolError::invalid(format!("Invalid hex long '{trimmed}': {e}")))?;
        return Ok(val as i64);
    }
    trimmed.parse::<i64>().map_err(|e| ToolError::invalid(format!("Invalid decimal long '{trimmed}': {e}")))
}

/// Encode a typed JSON value into the canonical Unidbg wire argument token.
/// Strings containing whitespace (or explicitly starting with `b64:`/`0x` when raw) are
/// safely encoded with `b64:` so console tokenization cannot split or truncate them.
pub fn encode_typed_arg(ty: UnidbgParamType, value: &Value) -> Result<String, ToolError> {
    match ty {
        UnidbgParamType::Bytes => {
            if let Some(s) = value.as_str() {
                // Validate according to bytes contract and preserve canonical prefix or encode UTF-8 cleanly.
                let decoded = parse_bytes_param(s)?;
                if s.trim().starts_with("b64:") || s.trim().starts_with("base64:") || s.trim().starts_with("0x") || s.trim().starts_with("0X") {
                    Ok(s.trim().to_string())
                } else if s.chars().any(char::is_whitespace) {
                    Ok(format!("b64:{}", base64::engine::general_purpose::STANDARD.encode(&decoded)))
                } else {
                    Ok(s.to_string())
                }
            } else if let Some(arr) = value.as_array() {
                let mut bytes = Vec::with_capacity(arr.len());
                for item in arr {
                    let n = item.as_u64().and_then(|v| u8::try_from(v).ok()).ok_or_else(|| ToolError::invalid("bytes array entries must be 0..=255"))?;
                    bytes.push(n);
                }
                Ok(format!("0x{}", hex::encode(bytes)))
            } else {
                Err(ToolError::invalid("bytes argument must be a string (UTF-8 / 0x hex / b64:) or byte array"))
            }
        }
        UnidbgParamType::String | UnidbgParamType::Context | UnidbgParamType::Object => {
            let raw = value.as_str().ok_or_else(|| ToolError::invalid("string/object argument must be a string"))?;
            if raw.trim().starts_with("b64:") || raw.trim().starts_with("base64:") {
                let _ = parse_string_param(raw)?;
                Ok(raw.trim().to_string())
            } else if raw.chars().any(char::is_whitespace) {
                Ok(format!("b64:{}", base64::engine::general_purpose::STANDARD.encode(raw.as_bytes())))
            } else {
                Ok(raw.to_string())
            }
        }
        UnidbgParamType::Int => {
            if let Some(n) = value.as_i64() {
                let v = i32::try_from(n).map_err(|_| ToolError::invalid(format!("int argument out of i32 range: {n}")))?;
                Ok(v.to_string())
            } else if let Some(s) = value.as_str() {
                let v = parse_int_param(s)?;
                Ok(v.to_string())
            } else {
                Err(ToolError::invalid("int argument must be an integer or decimal/0x string"))
            }
        }
        UnidbgParamType::Long => {
            if let Some(n) = value.as_i64() {
                Ok(n.to_string())
            } else if let Some(u) = value.as_u64() {
                Ok((u as i64).to_string())
            } else if let Some(s) = value.as_str() {
                let v = parse_long_param(s)?;
                Ok(v.to_string())
            } else {
                Err(ToolError::invalid("long argument must be an integer or decimal/0x string"))
            }
        }
        UnidbgParamType::Boolean => {
            if let Some(b) = value.as_bool() {
                Ok(if b { "true" } else { "false" }.to_string())
            } else if let Some(s) = value.as_str() {
                match s.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" => Ok("true".into()),
                    "false" | "0" => Ok("false".into()),
                    _ => Err(ToolError::invalid(format!("Invalid boolean argument '{s}'"))),
                }
            } else {
                Err(ToolError::invalid("boolean argument must be a bool or 'true'/'false' string"))
            }
        }
        UnidbgParamType::IntArray
        | UnidbgParamType::ShortArray
        | UnidbgParamType::FloatArray
        | UnidbgParamType::DoubleArray
        | UnidbgParamType::StringArray
        | UnidbgParamType::ObjectArray => {
            if let Some(s) = value.as_str() {
                Ok(s.trim().to_string())
            } else if let Some(arr) = value.as_array() {
                let parts: Vec<String> = arr
                    .iter()
                    .map(|v| match v {
                        Value::String(s) if s.chars().any(char::is_whitespace) => {
                            format!("b64:{}", base64::engine::general_purpose::STANDARD.encode(s.as_bytes()))
                        }
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .collect();
                Ok(parts.join(","))
            } else {
                Err(ToolError::invalid("array argument must be a comma-separated string or JSON array"))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Harness Scaffolding (Java)
// ---------------------------------------------------------------------------

pub fn escape_java_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

pub fn sanitize_java_identifier(name: &str, fallback: &str) -> String {
    let cleaned: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect();
    if cleaned.is_empty() || cleaned.as_bytes().first().is_some_and(u8::is_ascii_digit) { format!("{fallback}_{cleaned}") } else { cleaned }
}

pub fn resolve_custom_tool_name(raw_name: &str, prefix: &str) -> String {
    let sanitized = sanitize_java_identifier(raw_name, prefix);
    if UPSTREAM_BUILTIN_TOOL_NAMES.contains(&sanitized.as_str()) { format!("{prefix}_{sanitized}") } else { sanitized }
}

/// Generate a compilable Unidbg Java harness enforcing:
/// - Loopback-only binding (`127.0.0.1` / `::1`) + JVM `SecurityManager` `checkAccept` guard
/// - Typed argument decoders (`b64:` / `0x` / UTF-8 for bytes, `b64:` for strings, dec/`0x` for int/long)
/// - Isolated Unicorn2/Dynarmic ARM32/ARM64 emulation and `McpToolkit` tool wiring.
pub fn generate_unidbg_harness(opts: &UnidbgHarnessOptions) -> Result<String, ToolError> {
    let bind_ip = validate_loopback_host(&opts.host)?;
    let port = validate_port(opts.port)?;
    let entry = opts.entry.as_deref().unwrap_or("target_entry");
    let tool_name = resolve_custom_tool_name(entry, "invoke");
    let class_ident = opts.harness_class_name.as_deref().map(|s| sanitize_java_identifier(s, "UnidbgHarness")).unwrap_or_else(|| {
        let base = Path::new(&opts.target_path).file_stem().and_then(|s| s.to_str()).unwrap_or("Target");
        format!("{}Harness", sanitize_java_identifier(base, "Target"))
    });
    let target_escaped = escape_java_string(&opts.target_path.replace('\\', "/"));
    let entry_escaped = escape_java_string(entry);
    let backend_factory = match opts.backend {
        UnidbgBackend::Unicorn2 => "new Unicorn2Factory(true)",
        UnidbgBackend::Dynarmic => "new DynarmicFactory(true)",
    };
    let builder_ctor = match (opts.kind, opts.arch) {
        (UnidbgTargetKind::Jni, UnidbgArch::Arm64) => "AndroidEmulatorBuilder.for64Bit()",
        (UnidbgTargetKind::Jni, UnidbgArch::Arm32) => "AndroidEmulatorBuilder.for32Bit()",
        (UnidbgTargetKind::Ipa, UnidbgArch::Arm64) => "DarwinEmulatorBuilder.for64Bit()",
        (UnidbgTargetKind::Ipa, UnidbgArch::Arm32) => "DarwinEmulatorBuilder.for32Bit()",
    };

    let param_names: Vec<String> = opts.params.iter().map(|p| format!("\"{}\"", escape_java_string(&p.name))).collect();
    let mut param_decode_lines = Vec::new();
    let mut call_args = Vec::new();
    for (idx, p) in opts.params.iter().enumerate() {
        let var = sanitize_java_identifier(&p.name, &format!("p{idx}"));
        match p.param_type {
            UnidbgParamType::Bytes => {
                param_decode_lines.push(format!("                    byte[] {var} = params.length > {idx} ? parseBytes(params[{idx}]) : new byte[0];"));
                call_args.push(format!("new ByteArray(vm, {var})"));
            }
            UnidbgParamType::String => {
                param_decode_lines.push(format!("                    String {var} = params.length > {idx} ? parseString(params[{idx}]) : \"\";"));
                call_args.push(format!("new StringObject(vm, {var})"));
            }
            UnidbgParamType::Int => {
                param_decode_lines.push(format!("                    int {var} = params.length > {idx} ? parseInt(params[{idx}]) : 0;"));
                call_args.push(var);
            }
            UnidbgParamType::Long => {
                param_decode_lines.push(format!("                    long {var} = params.length > {idx} ? parseLong(params[{idx}]) : 0L;"));
                call_args.push(var);
            }
            UnidbgParamType::Boolean => {
                param_decode_lines.push(format!(
                    "                    boolean {var} = params.length > {idx} && (\"true\".equalsIgnoreCase(params[{idx}]) || \"1\".equals(params[{idx}]));"
                ));
                call_args.push(var);
            }
            _ => {
                param_decode_lines.push(format!("                    String {var} = params.length > {idx} ? parseString(params[{idx}]) : \"\";"));
                call_args.push(format!("new StringObject(vm, {var})"));
            }
        }
    }

    let jni_invoke_block = if let Some(cls) = opts.class_name.as_deref() {
        let cls_esc = escape_java_string(cls);
        let sig = opts.method_signature.as_deref().unwrap_or("()V");
        let sig_esc = escape_java_string(sig);
        let args_suffix = if call_args.is_empty() { String::new() } else { format!(", {}", call_args.join(", ")) };
        if opts.is_static {
            format!(
                "                    DvmClass cls = vm.resolveClass(\"{cls_esc}\");\n                    Object ret = cls.callStaticJniMethodObject(emulator, \"{entry_escaped}{sig_esc}\"{args_suffix});\n                    System.out.println(\"Return: \" + ret);"
            )
        } else {
            format!(
                "                    DvmClass cls = vm.resolveClass(\"{cls_esc}\");\n                    DvmObject<?> obj = cls.newObject(null);\n                    Object ret = obj.callJniMethodObject(emulator, \"{entry_escaped}{sig_esc}\"{args_suffix});\n                    System.out.println(\"Return: \" + ret);"
            )
        }
    } else {
        format!(
            "                    Symbol sym = module.findSymbolByName(\"{entry_escaped}\");\n                    if (sym == null) throw new IllegalStateException(\"Symbol not found: {entry_escaped}\");\n                    Number ret = sym.call(emulator);\n                    System.out.println(\"Return: \" + ret);"
        )
    };

    let apk_setup = if let Some(apk) = opts.apk_path.as_deref() {
        format!("        this.vm = emulator.createDalvikVM(new File(\"{}\"));", escape_java_string(&apk.replace('\\', "/")))
    } else {
        "        this.vm = emulator.createDalvikVM();".to_string()
    };

    let prop_lines = opts
        .env_profile
        .as_ref()
        .map(|p| {
            p.properties
                .iter()
                .map(|(k, v)| format!("        System.setProperty(\"{}\", \"{}\");", escape_java_string(k), escape_java_string(v)))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();

    let code = format!(
        r#"import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.backend.{backend_import};
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.DalvikModule;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.mcp.McpTool;
import com.github.unidbg.mcp.McpToolkit;
import com.github.unidbg.memory.Memory;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.Permission;
import java.util.Arrays;
import java.util.Base64;

public class {class_ident} {{
    private static final String BIND_HOST = "{bind_ip}";
    private static final int BIND_PORT = {port};

    private final AndroidEmulator emulator;
    private final VM vm;
    private final Module module;

    public {class_ident}() {{
{prop_lines}
        this.emulator = {builder_ctor}
                .setProcessName("craft.anything.unidbg")
                .addBackendFactory({backend_factory})
                .build();
        Memory memory = emulator.getMemory();
        memory.setLibraryResolver(new AndroidResolver({api_level}));
{apk_setup}
        this.vm.setVerbose(false);
        DalvikModule dm = vm.loadLibrary(new File("{target_escaped}"), {call_on_load});
        this.module = dm.getModule();
        if ({call_on_load}) {{
            dm.callJNI_OnLoad(emulator);
        }}
    }}

    private static byte[] parseBytes(String input) {{
        if (input == null || input.isEmpty()) return new byte[0];
        String trimmed = input.trim();
        if (trimmed.startsWith("b64:") || trimmed.startsWith("base64:")) {{
            return Base64.getDecoder().decode(trimmed.substring(trimmed.indexOf(':') + 1));
        }}
        if (trimmed.startsWith("0x") || trimmed.startsWith("0X")) {{
            String hex = trimmed.substring(2);
            if ((hex.length() & 1) != 0) throw new IllegalArgumentException("Odd hex length");
            byte[] data = new byte[hex.length() / 2];
            for (int i = 0; i < hex.length(); i += 2) {{
                data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4) + Character.digit(hex.charAt(i + 1), 16));
            }}
            return data;
        }}
        return trimmed.getBytes(StandardCharsets.UTF_8);
    }}

    private static String parseString(String input) {{
        if (input == null || input.isEmpty()) return "";
        String trimmed = input.trim();
        if (trimmed.startsWith("b64:") || trimmed.startsWith("base64:")) {{
            byte[] decoded = Base64.getDecoder().decode(trimmed.substring(trimmed.indexOf(':') + 1));
            return new String(decoded, StandardCharsets.UTF_8);
        }}
        return input;
    }}

    private static int parseInt(String input) {{
        if (input == null || input.isEmpty()) return 0;
        String trimmed = input.trim();
        if (trimmed.startsWith("0x") || trimmed.startsWith("0X")) {{
            return (int) Long.parseLong(trimmed.substring(2), 16);
        }}
        return Integer.parseInt(trimmed);
    }}

    private static long parseLong(String input) {{
        if (input == null || input.isEmpty()) return 0L;
        String trimmed = input.trim();
        if (trimmed.startsWith("0x") || trimmed.startsWith("0X")) {{
            return Long.parseUnsignedLong(trimmed.substring(2), 16);
        }}
        return Long.parseLong(trimmed);
    }}

    public void runMcpToolkit() throws Exception {{
        // Enforce loopback-only binding and socket acceptance (127.0.0.1 / ::1)
        System.setProperty("unidbg.mcp.host", BIND_HOST);
        System.setSecurityManager(new SecurityManager() {{
            @Override
            public void checkAccept(String host, int port) {{
                try {{
                    if (!InetAddress.getByName(host).isLoopbackAddress()) {{
                        throw new SecurityException("Non-loopback connection rejected: " + host);
                    }}
                }} catch (Exception e) {{
                    throw new SecurityException("Failed to verify loopback address for host: " + host, e);
                }}
            }}

            @Override
            public void checkPermission(Permission perm) {{}}

            @Override
            public void checkPermission(Permission perm, Object context) {{}}
        }});

        McpToolkit toolkit = new McpToolkit();
        toolkit.addTool(new McpTool() {{
            @Override
            public String name() {{
                return "{tool_name}";
            }}

            @Override
            public String description() {{
                return "Emulate {entry_escaped} (strings with whitespace can be encoded as 'b64:<data>')";
            }}

            @Override
            public String[] paramNames() {{
                return new String[]{{{param_names_joined}}};
            }}

            @Override
            public void execute(String[] params) {{
                System.out.println("Invoking {entry_escaped} with params: " + Arrays.toString(params));
                try {{
{param_decode_block}
{jni_invoke_block}
                }} catch (Exception e) {{
                    System.err.println("Invocation error: " + e.getMessage());
                }}
            }}
        }});
        System.setIn(new ByteArrayInputStream(("mcp " + BIND_PORT + "\n").getBytes(StandardCharsets.UTF_8)));
        toolkit.run(emulator.attach());
    }}

    public static void main(String[] args) throws Exception {{
        new {class_ident}().runMcpToolkit();
    }}
}}
"#,
        backend_import = match opts.backend {
            UnidbgBackend::Unicorn2 => "Unicorn2Factory",
            UnidbgBackend::Dynarmic => "DynarmicFactory",
        },
        api_level = opts.api_level,
        call_on_load = opts.call_on_load,
        param_names_joined = param_names.join(", "),
        param_decode_block = param_decode_lines.join("\n"),
    );

    Ok(code)
}

// ---------------------------------------------------------------------------
// JDK 8 Isolation & Unidbg Checkout Readiness Inspection
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnidbgEnvironmentStatus {
    pub jdk8_ready: bool,
    pub jdk8_home: Option<String>,
    pub jdk8_version: Option<String>,
    pub jdk8_error: Option<String>,
    pub unidbg_dir: Option<String>,
    pub unidbg_built: bool,
    pub unidbg_error: Option<String>,
    pub jars: Vec<String>,
}

/// Strictly inspect isolated JDK 8 (via `platform::runtime_env::resolve_unidbg_jdk8`)
/// and Unidbg checkout readiness without mutating global Java or spawning processes.
pub fn inspect_unidbg_environment(
    store_dir: &Path,
    managed_env: &ManagedEnv,
    explicit_unidbg_home: Option<&Path>,
    explicit_java_home: Option<&Path>,
    process_env: &BTreeMap<String, String>,
    only_configured: bool,
) -> UnidbgEnvironmentStatus {
    let jdk_res = resolve_unidbg_jdk8(store_dir, managed_env, explicit_java_home, process_env, only_configured);
    let (jdk8_ready, jdk8_home, jdk8_version, jdk8_error) = match jdk_res {
        Ok(info) => (true, Some(info.home.display().to_string()), info.version_raw, None),
        Err(e) => (false, None, None, Some(e.message)),
    };

    let unidbg_dir = locate_unidbg_dir(store_dir, managed_env, explicit_unidbg_home, process_env, only_configured);
    let (unidbg_built, unidbg_error, jars) = match unidbg_dir.as_deref() {
        Some(dir) => {
            let check = check_unidbg_launch_prerequisites(dir, false);
            let jars = collect_unidbg_jars(dir);
            match check {
                Ok(()) => (true, None, jars),
                Err(reason) => (false, Some(reason), jars),
            }
        }
        None => (false, Some("Unidbg checkout not found. Set UNIDBG_HOME or run `setup_install_plan` for `unidbg`.".into()), Vec::new()),
    };

    UnidbgEnvironmentStatus {
        jdk8_ready,
        jdk8_home,
        jdk8_version,
        jdk8_error,
        unidbg_dir: unidbg_dir.map(|p| p.display().to_string()),
        unidbg_built,
        unidbg_error,
        jars,
    }
}

pub fn locate_unidbg_dir(
    store_dir: &Path,
    managed_env: &ManagedEnv,
    explicit: Option<&Path>,
    process_env: &BTreeMap<String, String>,
    only_configured: bool,
) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return p.exists().then(|| p.to_path_buf());
    }
    if let Some(p) = &managed_env.unidbg_home {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Some(pb);
        }
    }
    if !only_configured && let Some(p) = process_env.get("UNIDBG_HOME") {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Some(pb);
        }
    }
    let managed = store_dir.join("unidbg");
    if managed.exists() {
        return Some(managed);
    }
    None
}

fn check_module_compiled(module_dir: &Path) -> bool {
    let target = module_dir.join("target");
    if !target.exists() {
        return false;
    }
    if target.join("classes").exists() || target.join("test-classes").exists() {
        return true;
    }
    std::fs::read_dir(&target).ok().is_some_and(|entries| {
        entries.flatten().any(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            s.ends_with(".jar") && !s.ends_with("-sources.jar") && !s.ends_with("-javadoc.jar")
        })
    })
}

/// Static read-only verification that an Unidbg checkout has compiled modules and backend.
pub fn check_unidbg_launch_prerequisites(unidbg_dir: &Path, is_ios: bool) -> Result<(), String> {
    if !unidbg_dir.exists() {
        return Err(format!("Unidbg directory does not exist at {}", unidbg_dir.display()));
    }
    let api_dir = unidbg_dir.join("unidbg-api");
    let target_name = if is_ios { "unidbg-ios" } else { "unidbg-android" };
    let target_dir = unidbg_dir.join(target_name);
    if !target_dir.exists() || !target_dir.join("pom.xml").exists() {
        return Err(format!("Unidbg checkout at {} is missing {target_name}/pom.xml", unidbg_dir.display()));
    }
    if !api_dir.exists() || !check_module_compiled(&api_dir) || !check_module_compiled(&target_dir) {
        return Err(format!("Unidbg checkout at {} has uncompiled unidbg-api or {target_name} modules", unidbg_dir.display()));
    }
    let has_backend = check_module_compiled(&unidbg_dir.join("backend").join("unicorn2"))
        || check_module_compiled(&unidbg_dir.join("backend").join("dynarmic"))
        || target_dir.join("target").join("unidbg-classpath.txt").exists();
    if !has_backend {
        return Err(format!("Unidbg checkout at {} is missing compiled backend (unicorn2/dynarmic)", unidbg_dir.display()));
    }
    Ok(())
}

pub fn collect_unidbg_jars(unidbg_dir: &Path) -> Vec<String> {
    let mut jars = Vec::new();
    for rel in ["unidbg-api", "unidbg-android", "unidbg-ios", "backend/unicorn2", "backend/dynarmic"] {
        let target = unidbg_dir.join(rel).join("target");
        if let Ok(entries) = std::fs::read_dir(&target) {
            for e in entries.flatten() {
                let name = e.file_name();
                let s = name.to_string_lossy();
                if s.ends_with(".jar") && !s.ends_with("-sources.jar") && !s.ends_with("-javadoc.jar") {
                    jars.push(e.path().display().to_string());
                }
            }
        }
    }
    jars.sort();
    jars
}

/// Build isolated subprocess environment overrides for JDK 8 without ever touching global Java.
pub fn build_isolated_jdk8_env(jdk8: &JdkInfo, base_path: Option<&str>) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("JAVA_HOME".into(), jdk8.home.display().to_string());
    let jdk_bin = jdk8.home.join("bin");
    let sep = if cfg!(windows) { ";" } else { ":" };
    let new_path = match base_path {
        Some(p) if !p.is_empty() => format!("{}{sep}{p}", jdk_bin.display()),
        _ => jdk_bin.display().to_string(),
    };
    env.insert("PATH".into(), new_path);
    env
}

/// Assemble the Java classpath for launching an Unidbg harness.
pub fn assemble_unidbg_classpath(unidbg_dir: &Path, is_ios: bool, extra_classes_dir: Option<&Path>) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(extra) = extra_classes_dir
        && extra.exists()
    {
        parts.push(extra.display().to_string());
    }
    let target_name = if is_ios { "unidbg-ios" } else { "unidbg-android" };
    for rel in ["unidbg-api", target_name, "backend/unicorn2", "backend/dynarmic"] {
        let t = unidbg_dir.join(rel).join("target");
        if t.join("classes").exists() {
            parts.push(t.join("classes").display().to_string());
        }
        if t.join("test-classes").exists() {
            parts.push(t.join("test-classes").display().to_string());
        }
        if let Ok(entries) = std::fs::read_dir(&t) {
            for e in entries.flatten() {
                let name = e.file_name();
                let s = name.to_string_lossy();
                if s.ends_with(".jar") && !s.ends_with("-sources.jar") && !s.ends_with("-javadoc.jar") {
                    parts.push(e.path().display().to_string());
                }
            }
        }
    }
    let cp_file = unidbg_dir.join(target_name).join("target").join("unidbg-classpath.txt");
    if let Ok(content) = std::fs::read_to_string(&cp_file) {
        let trimmed = content.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed.to_string());
        }
    }
    let sep = if cfg!(windows) { ";" } else { ":" };
    parts.join(sep)
}

/// Perform a loopback-only HTTP JSON-RPC call against a running Unidbg MCP server.
pub fn call_loopback_mcp_tool(host: &str, port: u16, tool_name: &str, arguments: &Value, timeout: Duration) -> Result<Value, ToolError> {
    let ip = validate_loopback_host(host)?;
    let port = validate_port(port)?;
    let host_part = match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    let endpoint = format!("http://{host_part}:{port}/message");
    let rpc_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments,
        }
    });
    let rpc_payload = serde_json::to_string(&rpc_body).map_err(|e| ToolError::internal(e.to_string()))?;
    let agent = ureq::Agent::config_builder().timeout_global(Some(timeout)).build().new_agent();
    let resp = agent
        .post(&endpoint)
        .header("Accept", "application/json")
        .header("Content-Type", "application/json")
        .send(rpc_payload.as_str())
        .map_err(|e| ToolError::new(ErrorCode::EngineMissing, format!("Unidbg loopback MCP call to {endpoint} failed: {e}")))?;

    let body = resp
        .into_body()
        .with_config()
        .limit(MAX_SSE_RESPONSE_BYTES as u64)
        .read_to_string()
        .map_err(|e| ToolError::new(ErrorCode::GarbledOutput, format!("Failed reading Unidbg MCP response: {e}")))?;

    serde_json::from_str(&body).map_err(|e| ToolError::new(ErrorCode::GarbledOutput, format!("Unidbg MCP returned non-JSON response: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameter_encoding_supports_hex_base64_and_utf8() {
        assert_eq!(parse_bytes_param("0xdeadbeef").ok(), Some(vec![0xde, 0xad, 0xbe, 0xef]));
        assert_eq!(parse_bytes_param("b64:aGVsbG8=").ok(), Some(b"hello".to_vec()));
        assert_eq!(parse_bytes_param("utf8-data").ok(), Some(b"utf8-data".to_vec()));
        assert!(parse_bytes_param("0xabc").is_err(), "odd hex length must be rejected");

        assert_eq!(parse_int_param("42").ok(), Some(42));
        assert_eq!(parse_int_param("-7").ok(), Some(-7));
        assert_eq!(parse_int_param("0x2a").ok(), Some(42));

        assert_eq!(parse_long_param("1099511627776").ok(), Some(1_099_511_627_776));
        assert_eq!(parse_long_param("0x10000000000").ok(), Some(0x10000000000));

        assert_eq!(parse_string_param("b64:aGVsbG8gd29ybGQ=").ok().as_deref(), Some("hello world"));
        let encoded = encode_typed_arg(UnidbgParamType::String, &json!("hello world with spaces")).ok();
        assert_eq!(encoded.as_deref(), Some("b64:aGVsbG8gd29ybGQgd2l0aCBzcGFjZXM="));
        assert_eq!(parse_string_param(encoded.as_deref().unwrap_or("")).ok().as_deref(), Some("hello world with spaces"));
    }

    #[test]
    fn loopback_guard_rejects_non_loopback_hosts() {
        assert!(validate_loopback_host("127.0.0.1").is_ok());
        assert!(validate_loopback_host("localhost").is_ok());
        assert!(validate_loopback_host("::1").is_ok());
        assert!(validate_loopback_host("0.0.0.0").is_err());
        assert!(validate_loopback_host("192.168.1.10").is_err());
        assert!(validate_loopback_host("example.com").is_err());
        assert!(sse_endpoint_url("0.0.0.0", 9239).is_err());
        assert_eq!(sse_endpoint_url("127.0.0.1", 9239).ok().as_deref(), Some("http://127.0.0.1:9239/sse"));
    }

    #[test]
    fn scaffold_embeds_security_manager_and_loopback_guard() {
        let code = generate_unidbg_harness(&UnidbgHarnessOptions {
            kind: UnidbgTargetKind::Jni,
            target_path: "/tmp/libdemo.so".into(),
            entry: Some("sign".into()),
            class_name: Some("com/example/Sign".into()),
            method_signature: Some("([BI)Ljava/lang/String;".into()),
            is_static: true,
            call_on_load: true,
            arch: UnidbgArch::Arm64,
            backend: UnidbgBackend::Unicorn2,
            host: "127.0.0.1".into(),
            port: 9239,
            harness_class_name: Some("SignHarness".into()),
            params: vec![
                UnidbgHarnessParam { name: "payload".into(), param_type: UnidbgParamType::Bytes, class_name: None, default_value: None },
                UnidbgHarnessParam { name: "salt".into(), param_type: UnidbgParamType::Int, class_name: None, default_value: None },
            ],
            apk_path: None,
            api_level: 23,
            env_profile: None,
        });
        assert!(code.is_ok());
        let src = code.unwrap_or_default();
        assert!(src.contains("System.setSecurityManager"));
        assert!(src.contains("isLoopbackAddress"));
        assert!(src.contains("BIND_HOST = \"127.0.0.1\""));
        assert!(src.contains("parseBytes"));
        assert!(src.contains("parseString"));
    }
}
