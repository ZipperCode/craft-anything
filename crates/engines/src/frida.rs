//! A safe adapter around the Frida command-line tools (`frida`, `frida-ps`, `frida-ls-devices`).
//!
//! This is **not** a native binding: every operation shells out to the Frida CLI through
//! [`craft_anything_platform::process`] with a deadline, closed stdin and capped output, so a hung
//! or chatty session can never lock Craft Anything up. The companion CLIs (`frida-ps`,
//! `frida-ls-devices`) are found next to the located `frida` binary.
//!
//! Remote-device authentication (token, certificate, origin) is accepted only to be forwarded to
//! the CLI as process arguments. It is never logged, returned, or placed in evidence.

use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::process::{Cancel, Output, Process};
use serde::Serialize;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Default deadline for a quick Frida query (listing devices or processes).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_IDLE: Duration = Duration::from_secs(30);
pub const MAX_LINES: usize = 200_000;
pub const MAX_LINE: usize = 64 * 1024;

/// How to reach a Frida device. The remote half carries secrets and is never serialized.
#[derive(Debug, Clone, Default)]
pub struct Selector {
    pub device_id: Option<String>,
    pub remote: Option<Remote>,
}

/// A remote frida-server. All fields except `address` are authentication material that must never
/// be returned to a caller or written to evidence.
#[derive(Debug, Clone)]
pub struct Remote {
    pub address: String,
    pub token: Option<String>,
    pub certificate: Option<String>,
    pub origin: Option<String>,
    pub keepalive_interval: Option<u32>,
}

impl Selector {
    /// True when the caller gave exactly one of `device_id` / `remote`.
    pub fn is_specified(&self) -> bool {
        self.device_id.is_some() ^ self.remote.is_some()
    }

    /// Build the device-selection CLI arguments. Returns an error if neither or both are set, or if
    /// a value fails validation.
    pub fn args(&self) -> Result<Vec<OsString>, ToolError> {
        match (&self.device_id, &self.remote) {
            (Some(id), None) => {
                validate_device_id(id)?;
                Ok(vec![OsStr::new("-D").into(), OsStr::new(id).into()])
            }
            (None, Some(r)) => {
                validate_address(&r.address)?;
                let mut v = vec![OsStr::new("-H").to_owned(), OsStr::new(&r.address).to_owned()];
                if let Some(t) = &r.token {
                    v.push(OsStr::new("--token").into());
                    v.push(OsStr::new(t).into());
                }
                if let Some(c) = &r.certificate {
                    v.push(OsStr::new("--certificate").into());
                    v.push(OsStr::new(c).into());
                }
                if let Some(o) = &r.origin {
                    v.push(OsStr::new("--origin").into());
                    v.push(OsStr::new(o).into());
                }
                if let Some(k) = r.keepalive_interval {
                    v.push(OsStr::new("--keepalive-interval").into());
                    v.push(OsString::from(k.to_string()));
                }
                Ok(v)
            }
            (None, None) => Err(ToolError::invalid("a device is required: pass device_id or remote")
                .with_remediation("List devices with frida_devices_find, then pass its device_id (e.g. \"usb\", \"local\") or a remote address.")),
            (Some(_), Some(_)) => Err(ToolError::invalid("pass only one of device_id or remote, not both")),
        }
    }
}

fn validate_device_id(id: &str) -> Result<(), ToolError> {
    let ok = !id.is_empty() && id.len() <= 256 && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    if ok { Ok(()) } else { Err(ToolError::invalid(format!("not a valid frida device id: {id:?}"))) }
}

fn validate_address(addr: &str) -> Result<(), ToolError> {
    // host[:port]; letters, digits, dots, dashes, colon for port and IPv6-in-brackets.
    let ok = !addr.is_empty() && addr.len() <= 256 && addr.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'));
    if ok { Ok(()) } else { Err(ToolError::invalid(format!("not a valid remote address: {addr:?}"))) }
}

/// A configured handle to the Frida CLI.
#[derive(Clone)]
pub struct Frida {
    path: PathBuf,
    wall: Duration,
    idle: Option<Duration>,
    cancel: Option<Cancel>,
}

impl Frida {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Frida { path: path.into(), wall: DEFAULT_TIMEOUT, idle: Some(DEFAULT_IDLE), cancel: None }
    }

    pub fn timeout(mut self, d: Duration) -> Self {
        self.wall = d;
        self
    }

    pub fn idle_timeout(mut self, d: Duration) -> Self {
        self.idle = Some(d);
        self
    }

    pub fn cancel(mut self, c: Cancel) -> Self {
        self.cancel = Some(c);
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A sibling CLI (`frida-ps`, `frida-ls-devices`) next to the located `frida`, keeping the same
    /// extension (e.g. `.exe`) as the main binary.
    pub fn sibling(&self, stem: &str) -> PathBuf {
        let ext = self.path.extension();
        let name = match ext {
            Some(e) => format!("{stem}.{}", e.to_string_lossy()),
            None => stem.to_string(),
        };
        match self.path.parent() {
            Some(dir) => dir.join(name),
            None => PathBuf::from(name),
        }
    }

    fn proc(&self, program: &Path, remediation: &str) -> Process {
        let mut p =
            Process::new(program).timeout(self.wall).stdout_cap(8 * 1024 * 1024).stderr_cap(512 * 1024).label("frida").remediation(remediation.to_string());
        if let Some(idle) = self.idle {
            p = p.idle_timeout(idle);
        }
        if let Some(c) = &self.cancel {
            p = p.cancel(c.clone());
        }
        p
    }

    /// `frida --version`.
    pub fn version(&self) -> Result<String, ToolError> {
        let out = self.proc(&self.path, INSTALL).arg("--version").run()?;
        Ok(out.stdout_text().lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or_default().to_string())
    }

    /// `frida-ls-devices`, parsed.
    pub fn list_devices(&self, selector: Option<&Selector>) -> Result<Vec<FridaDevice>, ToolError> {
        // frida-ls-devices has no -H flag, so a remote address can't be listed with it; report the
        // remote as a single device instead, the way frida-ps/frida take -H. The entry is made up
        // from the address: nothing is contacted here, so a typo still "finds" a device.
        if let Some(sel) = selector
            && let Some(r) = &sel.remote
        {
            validate_address(&r.address)?;
            return Ok(vec![FridaDevice {
                device_id: r.address.clone(),
                kind: "remote".into(),
                name: format!("Remote ({}) (not contacted; frida-ps -H checks it)", r.address),
            }]);
        }
        let prog = self.sibling("frida-ls-devices");
        let args: Vec<OsString> = Vec::new();
        // On Windows this tool crashes without a real console, then hangs instead of exiting.
        #[cfg(windows)]
        {
            if !prog.is_file() {
                return Err(ToolError::new(ErrorCode::EngineMissing, "frida-ls-devices isn't next to frida.").with_remediation(INSTALL));
            }
            let (text, code) = craft_anything_platform::capture::console_text(&prog, &args, self.wall, self.cancel.clone())?;
            if code != Some(0) {
                let last = text.lines().rev().map(str::trim).find(|l| !l.is_empty()).unwrap_or("no output");
                return Err(ToolError::new(ErrorCode::ProgramFailed, format!("frida-ls-devices failed: {last}")));
            }
            Ok(parse_devices(&text))
        }
        #[cfg(not(windows))]
        {
            let out = self.proc(&prog, INSTALL).args(args).run()?;
            if !out.success && out.stdout.is_empty() {
                return Err(cli_failed("frida-ls-devices", &out));
            }
            Ok(parse_devices(&out.stdout_text()))
        }
    }

    /// `frida-ps` for the selected device, parsed.
    pub fn list_processes(&self, selector: &Selector) -> Result<Vec<FridaProcess>, ToolError> {
        let prog = self.sibling("frida-ps");
        let args = selector.args()?;
        // `-ai` lists installed applications with identifiers; it degrades to processes on devices
        // that don't support it. We ask for applications first; failing that, plain processes.
        let app_out = self
            .proc(&prog, INSTALL)
            .args({
                let mut a = args.clone();
                a.push(OsStr::new("-ai").into());
                a
            })
            .run()?;
        if app_out.success && !app_out.stdout.is_empty() {
            let apps = parse_processes(&app_out.stdout_text());
            if !apps.is_empty() {
                return Ok(apps);
            }
        }
        let out = self.proc(&prog, INSTALL).args(args).run()?;
        if !out.success && out.stdout.is_empty() {
            return Err(cli_failed("frida-ps", &out));
        }
        Ok(parse_processes(&out.stdout_text()))
    }

    /// Attach to `pid` (or spawn `program`), load `script_file`, and run for up to the configured
    /// wall deadline, capturing the script's console/`send` output line by line. Returns the raw
    /// [`Output`]; the caller turns captured lines into evidence. `-q` runs in quiet batch mode and
    /// closed stdin makes the REPL exit instead of waiting for input.
    pub fn run_script(&self, selector: &Selector, attach: &Attach, script_file: &Path) -> Result<Output, ToolError> {
        let mut args = selector.args()?;
        match attach {
            Attach::Pid(pid) => {
                args.push(OsStr::new("-p").into());
                args.push(OsString::from(pid.to_string()));
            }
            Attach::Spawn { program, argv } => {
                args.push(OsStr::new("-f").into());
                args.push(program.as_os_str().to_owned());
                for a in argv {
                    args.push(OsString::from(a));
                }
            }
        }
        args.push(OsStr::new("-l").into());
        args.push(script_file.as_os_str().to_owned());
        args.push(OsStr::new("-q").into());
        self.proc(&self.path, INSTALL).args(args).run()
    }
}

/// How a script run attaches to its target.
#[derive(Debug, Clone)]
pub enum Attach {
    Pid(u32),
    Spawn { program: PathBuf, argv: Vec<String> },
}

const INSTALL: &str = "Install Frida (for example `pipx install frida-tools`), or set its path in Settings → Engines.";

fn cli_failed(what: &str, out: &Output) -> ToolError {
    let tail = {
        let s = out.stderr_end_text();
        let n = s.chars().count();
        s.chars().skip(n.saturating_sub(1500)).collect::<String>()
    };
    let msg = tail.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("no output").trim().to_string();
    ToolError::new(ErrorCode::ProgramFailed, format!("{what} failed: {msg}"))
        .with_remediation(format!(
            "Check the device is reachable and frida-server is running on it. What Frida printed last:\n{}",
            craft_anything_platform::process::output_excerpt(&tail)
        ))
        .with_details(serde_json::json!({"exit_code": out.code, "stderr_tail": tail}))
}

/// A device from `frida-ls-devices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FridaDevice {
    pub device_id: String,
    pub kind: String,
    pub name: String,
}

/// Parse the `frida-ls-devices` table (`Id  Type  Name`, with a `----` separator row).
pub fn parse_devices(text: &str) -> Vec<FridaDevice> {
    let mut out = Vec::new();
    for line in text.lines().take(MAX_LINES) {
        let line = crate::capped_line(line, MAX_LINE);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("----") {
            continue;
        }
        // Columns are at least two spaces apart; a name has single spaces in it. A later column
        // (newer versions add the device's OS) isn't part of the name.
        let mut it = trimmed.split("  ").map(str::trim).filter(|c| !c.is_empty());
        let Some(first) = it.next() else { continue };
        let Some(second) = it.next() else { continue };
        if first.eq_ignore_ascii_case("id") && second.eq_ignore_ascii_case("type") {
            continue; // header
        }
        let name = it.next().unwrap_or_default().to_string();
        out.push(FridaDevice { device_id: first.to_string(), kind: second.to_string(), name });
    }
    out
}

/// A process from `frida-ps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FridaProcess {
    pub pid: u32,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
}

/// Parse `frida-ps` output. Columns are `PID  Name` or `PID  Name  Identifier`; the header and a
/// separator row are skipped.
pub fn parse_processes(text: &str) -> Vec<FridaProcess> {
    let mut out = Vec::new();
    for line in text.lines().take(MAX_LINES) {
        let line = crate::capped_line(line, MAX_LINE);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("----") {
            continue;
        }
        let mut it = trimmed.split_whitespace();
        let Some(first) = it.next() else { continue };
        let Ok(pid) = first.parse::<u32>() else { continue }; // skips the "PID Name" header too
        let rest: Vec<&str> = it.collect();
        // When an identifier column exists it's the last whitespace-free token containing a dot.
        let (name, identifier) = match rest.split_last() {
            Some((last, head)) if !head.is_empty() && last.contains('.') && !last.contains(' ') => (head.join(" "), Some(last.to_string())),
            _ => (rest.join(" "), None),
        };
        out.push(FridaProcess { pid, name, identifier });
    }
    out
}

// ---------------------------------------------------------------------------
// Android JNI & Native Function Frida Templates (Bounded, Owned-Hook Cleanup)
// ---------------------------------------------------------------------------

pub const DEFAULT_TRACE_MAX_EVENTS: u32 = 100;
pub const HARD_TRACE_MAX_EVENTS: u32 = 1000;
pub const DEFAULT_MAX_BUFFER_BYTES: u32 = 256;
pub const MIN_MAX_BUFFER_BYTES: u32 = 16;
pub const HARD_MAX_BUFFER_BYTES: u32 = 4096;
pub const DEFAULT_SAFE_JNI_APIS: &[&str] = &["FindClass", "GetMethodID", "GetStaticMethodID", "RegisterNatives"];
pub const FRIDA_TRACE_START: &str = "__FRIDA_TRACE_START__";
pub const FRIDA_TRACE_END: &str = "__FRIDA_TRACE_END__";

/// Options for generating the `jni_register` Frida script template.
#[derive(Debug, Clone, Default)]
pub struct JniRegisterOptions {
    pub module: Option<String>,
    pub symbol: Option<String>,
    pub max_events: Option<u32>,
    pub max_methods: Option<u32>,
}

/// Options for generating the `native_functions` Frida script template.
#[derive(Debug, Clone, Default)]
pub struct NativeFunctionsOptions {
    pub module: Option<String>,
    pub symbols: Vec<String>,
    pub offsets: Vec<String>,
    pub args_count: Option<u32>,
    pub args_decode: std::collections::BTreeMap<String, String>,
    pub retval: bool,
    pub backtrace: Option<String>,
    pub max_events: Option<u32>,
    pub max_buffer_bytes: Option<u32>,
}

/// Options for generating the MIT `jnitrace-engine` Frida script template.
#[derive(Debug, Clone, Default)]
pub struct JniTraceOptions {
    pub module: Option<String>,
    pub libraries: Vec<String>,
    pub jni_apis: Vec<String>,
    pub include_exports: Vec<String>,
    pub exclude_exports: Vec<String>,
    pub max_events: Option<u32>,
    pub max_buffer_bytes: Option<u32>,
    pub backtrace: Option<String>,
    pub timeout_secs: Option<u32>,
}

/// Parse all valid JNI API names from the embedded Android NDK metadata JSON.
pub fn all_jni_api_names() -> Vec<String> {
    let parsed: Result<Vec<serde_json::Value>, _> = serde_json::from_str(crate::dex_workers::JNI_API_METADATA_JSON);
    let mut names: Vec<String> = parsed
        .unwrap_or_default()
        .into_iter()
        .filter_map(|entry| entry.get("name").and_then(serde_json::Value::as_str).map(str::to_string))
        .filter(|name| !name.starts_with("reserved"))
        .collect();
    for vm_api in ["DestroyJavaVM", "AttachCurrentThread", "DetachCurrentThread", "GetEnv", "AttachCurrentThreadAsDaemon"] {
        if !names.iter().any(|n| n == vm_api) {
            names.push(vm_api.to_string());
        }
    }
    names
}

pub fn clamp_max_events(raw: Option<u32>) -> u32 {
    raw.unwrap_or(DEFAULT_TRACE_MAX_EVENTS).clamp(1, HARD_TRACE_MAX_EVENTS)
}

pub fn clamp_max_buffer_bytes(raw: Option<u32>) -> u32 {
    raw.unwrap_or(DEFAULT_MAX_BUFFER_BYTES).clamp(MIN_MAX_BUFFER_BYTES, HARD_MAX_BUFFER_BYTES)
}

/// Build the `jni_register` Frida script template:
/// - Locates `RegisterNatives` via `libart.so` exports/symbols (skipping CheckJNI duplicates)
///   and `JNI_GetCreatedJavaVMs` -> `JNIEnv` vtable index 215 (`215 * Process.pointerSize`).
/// - Marks registration as `status: "confirmed"` strictly when `retval.toInt32() === 0`;
///   any non-zero return value is marked `status: "rejected"`.
/// - Cleans up only its own `listeners[]` handles (never calls global `Interceptor.detachAll()`).
pub fn build_jni_register_script(opts: &JniRegisterOptions) -> String {
    let max_events = clamp_max_events(opts.max_events);
    let max_methods = opts.max_methods.unwrap_or(500).clamp(1, 500);
    let safe_module =
        opts.module.as_deref().map(str::trim).filter(|s| !s.is_empty()).and_then(|s| serde_json::to_string(s).ok()).unwrap_or_else(|| "null".into());
    let safe_symbol =
        opts.symbol.as_deref().map(str::trim).filter(|s| !s.is_empty()).and_then(|s| serde_json::to_string(s).ok()).unwrap_or_else(|| "null".into());

    format!(
        r#"(function() {{
  var listeners = [];
  var hookedAddresses = {{}};
  var eventCount = 0;
  var maxEvents = {max_events};
  var maxMethods = {max_methods};
  var explicitModule = {safe_module};
  var explicitSymbol = {safe_symbol};

  function cleanup() {{
    for (var i = 0; i < listeners.length; i++) {{
      try {{ listeners[i].detach(); }} catch (e) {{}}
    }}
    listeners = [];
  }}

  function hookRegisterNatives(targetAddr, source) {{
    if (!targetAddr || targetAddr.isNull()) return;
    var key = targetAddr.toString();
    if (hookedAddresses[key]) return;
    hookedAddresses[key] = true;
    try {{
      var listener = Interceptor.attach(targetAddr, {{
        onEnter: function(args) {{
          if (maxEvents > 0 && eventCount >= maxEvents) return;
          var env = args[0];
          var clazz = args[1];
          var methodsPtr = args[2];
          var nMethods = args[3].toInt32();
          var ptrSize = Process.pointerSize;
          var className = "unknown";
          try {{
            if (typeof Java !== "undefined" && Java.available && Java.vm && typeof Java.vm.getEnv === "function") {{
              var jenv = Java.vm.getEnv();
              if (jenv && typeof jenv.getClassName === "function") className = jenv.getClassName(clazz);
            }}
          }} catch (e) {{}}
          if (className === "unknown" && env && !env.isNull()) {{
            try {{
              var vtable = env.readPointer();
              var ExceptionCheck = new NativeFunction(vtable.add(228 * ptrSize).readPointer(), 'uint8', ['pointer']);
              var ExceptionClear = new NativeFunction(vtable.add(17 * ptrSize).readPointer(), 'void', ['pointer']);
              if (ExceptionCheck(env) === 0) {{
                var GetObjectClass = new NativeFunction(vtable.add(31 * ptrSize).readPointer(), 'pointer', ['pointer', 'pointer']);
                var GetMethodID = new NativeFunction(vtable.add(33 * ptrSize).readPointer(), 'pointer', ['pointer', 'pointer', 'pointer', 'pointer']);
                var CallObjectMethodA = new NativeFunction(vtable.add(36 * ptrSize).readPointer(), 'pointer', ['pointer', 'pointer', 'pointer', 'pointer']);
                var GetStringUTFChars = new NativeFunction(vtable.add(169 * ptrSize).readPointer(), 'pointer', ['pointer', 'pointer', 'pointer']);
                var ReleaseStringUTFChars = new NativeFunction(vtable.add(170 * ptrSize).readPointer(), 'void', ['pointer', 'pointer', 'pointer']);
                var DeleteLocalRef = new NativeFunction(vtable.add(23 * ptrSize).readPointer(), 'void', ['pointer', 'pointer']);
                var clsObj = GetObjectClass(env, clazz);
                if (clsObj && !clsObj.isNull()) {{
                  var mid = GetMethodID(env, clsObj, Memory.allocUtf8String("getName"), Memory.allocUtf8String("()Ljava/lang/String;"));
                  if (mid && !mid.isNull()) {{
                    var nameStr = CallObjectMethodA(env, clazz, mid, ptr(0));
                    if (nameStr && !nameStr.isNull()) {{
                      var utf = GetStringUTFChars(env, nameStr, Memory.alloc(ptrSize));
                      if (utf && !utf.isNull()) {{
                        className = utf.readCString();
                        ReleaseStringUTFChars(env, nameStr, utf);
                      }}
                      DeleteLocalRef(env, nameStr);
                    }}
                  }}
                  DeleteLocalRef(env, clsObj);
                }}
                if (ExceptionCheck(env) !== 0) ExceptionClear(env);
              }} else {{
                className = "pending_exception";
              }}
            }} catch (err) {{}}
          }}
          var methods = [];
          var readCount = Math.min(Math.max(0, nMethods), maxMethods);
          if (methodsPtr && !methodsPtr.isNull()) {{
            for (var i = 0; i < readCount; i++) {{
              var entryOff = i * 3 * ptrSize;
              try {{
                var nPtr = methodsPtr.add(entryOff).readPointer();
                var sPtr = methodsPtr.add(entryOff + ptrSize).readPointer();
                var fnPtr = methodsPtr.add(entryOff + 2 * ptrSize).readPointer();
                var mod = null;
                try {{ mod = Process.findModuleByAddress(fnPtr); }} catch (e) {{}}
                methods.push({{
                  name: nPtr && !nPtr.isNull() ? nPtr.readCString() : null,
                  signature: sPtr && !sPtr.isNull() ? sPtr.readCString() : null,
                  fnPtr: fnPtr.toString(),
                  module: mod ? mod.name : null,
                  modulePath: mod ? mod.path : null,
                  base: mod ? mod.base.toString() : null,
                  offset: (mod && mod.base) ? ("0x" + fnPtr.sub(mod.base).toString(16)) : null
                }});
              }} catch (e) {{
                methods.push({{ error: String(e), index: i }});
              }}
            }}
          }}
          this.parsedData = {{ className: className, methods: methods, nMethods: nMethods, truncated: nMethods > maxMethods, source: source }};
        }},
        onLeave: function(retval) {{
          if (!this.parsedData) return;
          if (maxEvents > 0 && eventCount >= maxEvents) return;
          eventCount++;
          var ret = retval.toInt32();
          var isSuccess = (ret === 0);
          var record = {{
            event: "jni_register_natives",
            status: isSuccess ? "confirmed" : "rejected",
            retval: ret,
            class: this.parsedData.className,
            nMethods: this.parsedData.nMethods,
            methods: this.parsedData.methods,
            truncated: this.parsedData.truncated,
            source: this.parsedData.source,
            timestamp: Date.now()
          }};
          try {{ send(record); }} catch (e) {{}}
          console.log("{FRIDA_TRACE_START}" + JSON.stringify(record) + "{FRIDA_TRACE_END}");
          if (maxEvents > 0 && eventCount >= maxEvents) cleanup();
        }}
      }});
      listeners.push(listener);
    }} catch (e) {{}}
  }}

  function findExport(modName, symName) {{
    var addr = null;
    if (modName) {{
      var m = Process.findModuleByName(modName);
      if (m && typeof m.findExportByName === "function") {{ try {{ addr = m.findExportByName(symName); }} catch (e) {{}} }}
    }}
    if (!addr && typeof Module !== "undefined" && typeof Module.findGlobalExportByName === "function") {{
      try {{ addr = Module.findGlobalExportByName(symName); }} catch (e) {{}}
    }}
    return addr;
  }}

  function scanAndHook() {{
    var candidates = [];
    if (explicitSymbol) {{
      var explicitAddr = findExport(explicitModule, explicitSymbol);
      if (explicitAddr) candidates.push({{ addr: explicitAddr, source: (explicitModule || "global") + ":" + explicitSymbol }});
    }}
    var libart = Process.findModuleByName("libart.so");
    if (libart) {{
      try {{
        var syms = libart.enumerateSymbols();
        for (var j = 0; j < syms.length; j++) {{
          var sn = syms[j].name;
          if (sn.indexOf("RegisterNatives") !== -1 && sn.indexOf("CheckJNI") === -1 && sn.indexOf("checkJNI") === -1 && sn.indexOf("check_jni") === -1) {{
            candidates.push({{ addr: syms[j].address, source: "libart:symbol:" + sn }});
          }}
        }}
      }} catch (e) {{}}
      try {{
        var getVMs = findExport("libart.so", "JNI_GetCreatedJavaVMs");
        if (getVMs) {{
          var vmBuf = Memory.alloc(Process.pointerSize * 2);
          var nVMs = Memory.alloc(Process.pointerSize);
          if (new NativeFunction(getVMs, 'int', ['pointer', 'int', 'pointer'])(vmBuf, 1, nVMs) === 0) {{
            var vm = vmBuf.readPointer();
            if (vm && !vm.isNull()) {{
              var getEnvPtr = vm.readPointer().add(6 * Process.pointerSize).readPointer();
              var envBuf = Memory.alloc(Process.pointerSize);
              if (new NativeFunction(getEnvPtr, 'int', ['pointer', 'pointer', 'int'])(vm, envBuf, 0x00010006) === 0 && !envBuf.readPointer().isNull()) {{
                var regPtr = envBuf.readPointer().readPointer().add(215 * Process.pointerSize).readPointer();
                if (regPtr && !regPtr.isNull()) candidates.push({{ addr: regPtr, source: "jni_env_vtable:215" }});
              }}
            }}
          }}
        }}
      }} catch (e) {{}}
    }}
    for (var k = 0; k < candidates.length; k++) hookRegisterNatives(candidates[k].addr, candidates[k].source);
  }}

  scanAndHook();
  rpc.exports = {{
    getStatus: function() {{ return {{ eventCount: eventCount, maxEvents: maxEvents, attachedCount: listeners.length }}; }},
    dispose: function() {{ cleanup(); return true; }}
  }};
}})();"#,
    )
}

/// Build the bounded `native_functions` Frida script template:
/// - Bounded `args_count`, `args_decode`, `maxBufferBytes`, and `max_events`.
/// - Only cleans up its own `listeners[]` handles (strictly forbids global `Interceptor.detachAll()`).
pub fn build_native_functions_script(opts: &NativeFunctionsOptions) -> Result<String, ToolError> {
    if opts.symbols.is_empty() && opts.offsets.is_empty() {
        return Err(ToolError::invalid("native_functions template requires at least one target symbol or offset"));
    }
    if !opts.offsets.is_empty() && opts.module.as_deref().map(str::trim).unwrap_or("").is_empty() {
        return Err(ToolError::invalid("native_functions template requires `module` when specifying relative `offsets`"));
    }
    let max_events = clamp_max_events(opts.max_events);
    let max_buffer_bytes = clamp_max_buffer_bytes(opts.max_buffer_bytes);
    let args_count = opts.args_count.unwrap_or(4).min(16);
    let capture_retval = opts.retval;
    let backtrace_mode = match opts.backtrace.as_deref() {
        Some("fuzzy") => "\"fuzzy\"",
        Some("accurate") | Some("true") => "\"accurate\"",
        _ => "false",
    };
    let safe_module =
        opts.module.as_deref().map(str::trim).filter(|s| !s.is_empty()).and_then(|s| serde_json::to_string(s).ok()).unwrap_or_else(|| "null".into());
    let safe_symbols = serde_json::to_string(&opts.symbols).map_err(|e| ToolError::internal(e.to_string()))?;
    let safe_offsets = serde_json::to_string(&opts.offsets).map_err(|e| ToolError::internal(e.to_string()))?;
    let safe_decode = serde_json::to_string(&opts.args_decode).map_err(|e| ToolError::internal(e.to_string()))?;

    Ok(format!(
        r#"(function() {{
  var listeners = [];
  var hookedAddresses = {{}};
  var eventCount = 0;
  var maxEvents = {max_events};
  var maxBufferBytes = {max_buffer_bytes};
  var argsCount = {args_count};
  var captureRetval = {capture_retval};
  var backtraceMode = {backtrace_mode};
  var targetModule = {safe_module};
  var targetSymbols = {safe_symbols};
  var targetOffsets = {safe_offsets};
  var argsDecode = {safe_decode};

  function cleanup() {{
    for (var i = 0; i < listeners.length; i++) {{
      try {{ listeners[i].detach(); }} catch (e) {{}}
    }}
    listeners = [];
  }}

  function hookTarget(targetAddr, targetName) {{
    if (!targetAddr || targetAddr.isNull()) return;
    var key = targetAddr.toString();
    if (hookedAddresses[key]) return;
    hookedAddresses[key] = true;
    try {{
      var listener = Interceptor.attach(targetAddr, {{
        onEnter: function(args) {{
          if (maxEvents > 0 && eventCount >= maxEvents) return;
          var capturedArgs = [];
          for (var i = 0; i < argsCount; i++) {{
            var val = args[i];
            var kind = argsDecode[String(i)] || "pointer";
            var decoded = null;
            try {{
              if (!val) decoded = "0x0";
              else if (kind === "int") decoded = val.toInt32();
              else if (kind === "uint") decoded = val.toUInt32();
              else if (kind === "int64" || kind === "uint64") decoded = val.toString();
              else if (kind === "string" || kind === "utf8") decoded = val.isNull() ? null : val.readUtf8String(maxBufferBytes);
              else if (kind === "utf16") decoded = val.isNull() ? null : val.readUtf16String(maxBufferBytes);
              else if (kind === "buffer" || kind === "hexdump") {{
                decoded = val.isNull() ? null : {{ pointer: val.toString(), hexdump: hexdump(val, {{ length: Math.min(maxBufferBytes, 64), header: false }}) }};
              }} else decoded = val.toString();
            }} catch (err) {{
              decoded = {{ error: String(err), raw: val ? val.toString() : "0x0" }};
            }}
            capturedArgs.push(decoded);
          }}
          var bt = [];
          if (backtraceMode && backtraceMode !== false) {{
            try {{
              var mode = (backtraceMode === "fuzzy") ? Backtracer.FUZZY : Backtracer.ACCURATE;
              bt = Thread.backtrace(this.context, mode).map(DebugSymbol.fromAddress).map(function(s) {{ return s.toString(); }});
            }} catch (e) {{}}
          }}
          var mod = null;
          try {{ mod = Process.findModuleByAddress(targetAddr); }} catch (e) {{}}
          this.callData = {{
            event: "native_call",
            target: targetName,
            address: targetAddr.toString(),
            module: mod ? mod.name : null,
            base: mod ? mod.base.toString() : null,
            offset: (mod && mod.base) ? ("0x" + targetAddr.sub(mod.base).toString(16)) : null,
            threadId: Process.getCurrentThreadId(),
            args: capturedArgs,
            backtrace: bt,
            timestamp: Date.now()
          }};
        }},
        onLeave: function(retval) {{
          if (!this.callData) return;
          if (maxEvents > 0 && eventCount >= maxEvents) return;
          eventCount++;
          if (captureRetval) this.callData.retval = retval ? retval.toString() : "0x0";
          try {{ send(this.callData); }} catch (e) {{}}
          console.log("{FRIDA_TRACE_START}" + JSON.stringify(this.callData) + "{FRIDA_TRACE_END}");
          if (maxEvents > 0 && eventCount >= maxEvents) cleanup();
        }}
      }});
      listeners.push(listener);
    }} catch (e) {{}}
  }}

  function scanAndHook() {{
    var mod = targetModule ? Process.findModuleByName(targetModule) : null;
    for (var i = 0; i < targetSymbols.length; i++) {{
      var sym = targetSymbols[i];
      var addr = null;
      if (mod && typeof mod.findExportByName === "function") {{ try {{ addr = mod.findExportByName(sym); }} catch (e) {{}} }}
      if (!addr && typeof Module !== "undefined" && typeof Module.findGlobalExportByName === "function") {{
        try {{ addr = Module.findGlobalExportByName(sym); }} catch (e) {{}}
      }}
      if (addr) hookTarget(addr, sym);
    }}
    if (mod && mod.base) {{
      for (var j = 0; j < targetOffsets.length; j++) {{
        var offStr = targetOffsets[j];
        var offVal = parseInt(offStr, offStr.indexOf("0x") === 0 ? 16 : 10);
        if (!isNaN(offVal)) hookTarget(mod.base.add(offVal), targetModule + "+" + offStr);
      }}
    }}
  }}

  scanAndHook();
  rpc.exports = {{
    getStatus: function() {{ return {{ eventCount: eventCount, maxEvents: maxEvents, attachedCount: listeners.length }}; }},
    dispose: function() {{ cleanup(); return true; }}
  }};
}})();"#,
    ))
}

/// Build the bounded MIT `jnitrace-engine` v1.1.1 Frida script template.
pub fn build_jni_trace_script(opts: &JniTraceOptions) -> Result<String, ToolError> {
    let libraries: Vec<String> = if !opts.libraries.is_empty() {
        opts.libraries.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
    } else if let Some(m) = opts.module.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        vec![m.to_string()]
    } else {
        return Err(ToolError::invalid("jni_trace requires explicit `module` or `libraries` to avoid unbounded global JNI tracing overhead"));
    };

    let all_apis = all_jni_api_names();
    let apis: Vec<String> = if opts.jni_apis.is_empty() {
        DEFAULT_SAFE_JNI_APIS.iter().map(|s| (*s).to_string()).collect()
    } else if opts.jni_apis.iter().any(|a| a.trim() == "*") {
        all_apis
    } else {
        let mut validated = Vec::with_capacity(opts.jni_apis.len());
        for api in &opts.jni_apis {
            let trimmed = api.trim();
            if !all_apis.iter().any(|known| known == trimmed) {
                return Err(ToolError::invalid(format!(
                    "Unknown JNI API '{trimmed}'. Use valid JNI API names (e.g. FindClass, GetMethodID, RegisterNatives) or '*'."
                )));
            }
            validated.push(trimmed.to_string());
        }
        validated
    };

    let max_events = clamp_max_events(opts.max_events);
    let max_buffer_bytes = clamp_max_buffer_bytes(opts.max_buffer_bytes);
    let timeout_secs = opts.timeout_secs.unwrap_or(30).clamp(1, 300);
    let backtrace = match opts.backtrace.as_deref() {
        Some("fuzzy") => "fuzzy",
        Some("accurate") | Some("true") => "accurate",
        _ => "none",
    };

    let safe_libraries = serde_json::to_string(&libraries).map_err(|e| ToolError::internal(e.to_string()))?;
    let safe_include = serde_json::to_string(&opts.include_exports).map_err(|e| ToolError::internal(e.to_string()))?;
    let safe_exclude = serde_json::to_string(&opts.exclude_exports).map_err(|e| ToolError::internal(e.to_string()))?;
    let safe_backtrace = serde_json::to_string(backtrace).map_err(|e| ToolError::internal(e.to_string()))?;
    let safe_apis = serde_json::to_string(&apis).map_err(|e| ToolError::internal(e.to_string()))?;
    let engine_bundle = crate::dex_workers::JNITRACE_ENGINE_BUNDLE_JS;

    Ok(format!(
        r#"(function() {{
  try {{
    var engineExports = {{}};
    var engineModule = {{ exports: engineExports }};
    (function(module, exports) {{
{engine_bundle}
    }})(engineModule, engineExports);
    var engine = (engineModule.exports && Object.keys(engineModule.exports).length > 0) ? engineModule.exports : (engineExports.default || engineExports);
    var JNIInterceptor = engine.JNIInterceptor;
    var ConfigBuilder = engine.ConfigBuilder;
    var teardownEngine = engine.teardown;

    if (ConfigBuilder) {{
      var builder = new ConfigBuilder();
      builder.libraries = {safe_libraries};
      builder.backtrace = {safe_backtrace};
      builder.includeExports = {safe_include};
      builder.excludeExports = {safe_exclude};
      builder.env = true;
      builder.vm = true;
      builder.build();
    }}

    var maxEvents = {max_events};
    var maxBufferBytes = {max_buffer_bytes};
    var eventCount = 0;
    var isStopped = false;
    var attachedListeners = [];

    function safeReadCString(p, maxBytes) {{
      if (!p || p.isNull()) return null;
      try {{
        var s = p.readCString();
        if (s !== null && maxBytes > 0 && s.length > maxBytes) return s.slice(0, maxBytes) + "...[truncated]";
        return s;
      }} catch(e) {{ return null; }}
    }}

    function teardown() {{
      if (isStopped) return;
      isStopped = true;
      for (var i = 0; i < attachedListeners.length; i++) {{
        try {{ attachedListeners[i].detach(); }} catch(e) {{}}
      }}
      attachedListeners = [];
      if (typeof teardownEngine === "function") {{ try {{ teardownEngine(); }} catch(e) {{}} }}
    }}

    function emitTraceEvent(record) {{
      if (maxEvents > 0 && eventCount >= maxEvents) return;
      eventCount++;
      try {{ send(record); }} catch(e) {{}}
      try {{ console.log("{FRIDA_TRACE_START}" + JSON.stringify(record) + "{FRIDA_TRACE_END}"); }} catch(e) {{}}
      if (maxEvents > 0 && eventCount >= maxEvents) teardown();
    }}

    var jniCallback = {{
      onEnter: function(args) {{ this.capturedArgs = [].slice.call(args); }},
      onLeave: function(retval) {{
        if (isStopped || !this.methodDef) return;
        var ret = retval.get();
        var name = this.methodDef.name;
        var args = this.capturedArgs || [];
        if (name === "RegisterNatives" && args.length > 3) {{
          var retValInt = (typeof ret === "number") ? ret : (ret && typeof ret.toInt32 === "function") ? ret.toInt32() : -1;
          emitTraceEvent({{
            event: "jni_register_natives",
            status: (retValInt === 0) ? "confirmed" : "rejected",
            retval: retValInt,
            source: "frida",
            timestamp: Date.now()
          }});
          return;
        }}
        var extra = {{}};
        if (name === "FindClass" && args.length > 1) extra.class = safeReadCString(args[1], maxBufferBytes);
        emitTraceEvent({{
          event: "jni_trace",
          api: name,
          retval: (ret && typeof ret.toString === "function") ? ret.toString() : ret,
          threadId: this.threadId,
          details: extra,
          timestamp: Date.now()
        }});
      }}
    }};

    var apisToAttach = {safe_apis};
    if (JNIInterceptor && typeof JNIInterceptor.attach === "function") {{
      for (var i = 0; i < apisToAttach.length; i++) {{
        try {{
          var l = JNIInterceptor.attach(apisToAttach[i], jniCallback);
          if (l) attachedListeners.push(l);
        }} catch(e) {{}}
      }}
    }}

    setTimeout(function() {{ teardown(); }}, {timeout_secs} * 1000);
    rpc.exports = {{
      dispose: function() {{ teardown(); return true; }},
      status: function() {{ return {{ eventCount: eventCount, maxEvents: maxEvents, stopped: isStopped }}; }}
    }};
  }} catch(initErr) {{
    console.log("{FRIDA_TRACE_START}" + JSON.stringify({{ event: "error", detail: String(initErr) }}) + "{FRIDA_TRACE_END}");
  }}
}})();"#,
    ))
}

/// Parse structured JSON events wrapped in `__FRIDA_TRACE_START__...__FRIDA_TRACE_END__` from Frida output lines.
pub fn parse_frida_trace_events(lines: &[String]) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    for line in lines {
        let mut rest = line.as_str();
        while let Some(start) = rest.find(FRIDA_TRACE_START) {
            let after = &rest[start + FRIDA_TRACE_START.len()..];
            let Some(end) = after.find(FRIDA_TRACE_END) else { break };
            let chunk = &after[..end];
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(chunk) {
                out.push(val);
            }
            rest = &after[end + FRIDA_TRACE_END.len()..];
        }
    }
    out
}

/// Evaluate whether a raw `jni_register_natives` event is confirmed strictly by JNI contract
/// (`status == "confirmed"` AND integer `retval == 0`).
pub fn classify_register_natives_confirmation(event: &serde_json::Value) -> Result<bool, ToolError> {
    let kind = event.get("event").and_then(serde_json::Value::as_str).unwrap_or("");
    if kind != "jni_register_natives" {
        return Err(ToolError::invalid(format!("Expected event 'jni_register_natives', got '{kind}'")));
    }
    let status = event.get("status").and_then(serde_json::Value::as_str).unwrap_or("");
    let retval = event.get("retval").and_then(serde_json::Value::as_i64);
    Ok(status.eq_ignore_ascii_case("confirmed") && retval == Some(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1095 follow-up: a device name with a multibyte character at the boundary is cut, not kept
    /// whole.
    #[test]
    fn a_multibyte_character_at_the_cap_does_not_keep_the_whole_device_name() {
        let prefix = "usb  usb  ";
        let mut line = format!("{prefix}{}", "n".repeat(MAX_LINE - prefix.len() - 1));
        line.push('é');
        line.push_str(&"x".repeat(64));
        let d = parse_devices(&format!("{line}\n"));
        assert_eq!(d.len(), 1);
        assert!(d[0].name.len() < MAX_LINE, "the line cap is kept: {}", d[0].name.len());
    }

    #[test]
    fn selector_requires_exactly_one() {
        assert!(Selector::default().args().is_err());
        let both = Selector {
            device_id: Some("usb".into()),
            remote: Some(Remote { address: "127.0.0.1:27042".into(), token: None, certificate: None, origin: None, keepalive_interval: None }),
        };
        assert!(both.args().is_err());
        let one = Selector { device_id: Some("usb".into()), remote: None };
        assert_eq!(one.args().unwrap(), vec![OsString::from("-D"), OsString::from("usb")]);
    }

    #[test]
    fn remote_auth_is_forwarded_as_args() {
        let sel = Selector {
            device_id: None,
            remote: Some(Remote {
                address: "10.0.0.5:27042".into(),
                token: Some("secret".into()),
                certificate: Some("/tmp/c.pem".into()),
                origin: None,
                keepalive_interval: Some(15),
            }),
        };
        let args = sel.args().unwrap();
        assert!(args.contains(&OsString::from("-H")));
        assert!(args.contains(&OsString::from("--token")));
        assert!(args.contains(&OsString::from("--keepalive-interval")));
        // The Remote type is not Serialize, so auth cannot leak into evidence via serde_json.
    }

    #[test]
    fn sibling_keeps_extension() {
        assert_eq!(Frida::new("/opt/frida/bin/frida").sibling("frida-ps"), PathBuf::from("/opt/frida/bin/frida-ps"));
        assert_eq!(Frida::new("C:/frida/frida.exe").sibling("frida-ps"), PathBuf::from("C:/frida/frida-ps.exe"));
    }

    #[test]
    fn parses_devices_and_processes() {
        let devs =
            "Id              Type    Name\n--------------  ------  ------------\nlocal           local   Local System\nusb             usb     Pixel 5\n";
        let d = parse_devices(devs);
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].device_id, "local");
        assert_eq!(d[1].name, "Pixel 5");

        let with_os = "Id     Type   Name          OS\n-----  -----  ------------  ----------\nlocal  local  Local System  Windows 11\n";
        assert_eq!(parse_devices(with_os)[0].name, "Local System");

        let ps = " PID  Name            Identifier\n----  --------------  ----------------\n1234  Example         com.example.app\n 56  init\n";
        let p = parse_processes(ps);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].pid, 1234);
        assert_eq!(p[0].identifier.as_deref(), Some("com.example.app"));
        assert_eq!(p[1].pid, 56);
        assert_eq!(p[1].name, "init");
        assert!(p[1].identifier.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_device_without_applications_lists_its_processes() {
        // A stand-in for frida-ps that, like Windows, has processes but no applications.
        let dir = tempfile::tempdir().unwrap();
        let frida = {
            use std::os::unix::fs::PermissionsExt;
            let ps = dir.path().join("frida-ps");
            std::fs::write(&ps, "#!/bin/sh\ncase \"$*\" in *-a*) exit 0;; esac\nprintf '  PID  Name\\n----  ---------\\n   12  notes.exe\\n'\n").unwrap();
            std::fs::set_permissions(&ps, std::fs::Permissions::from_mode(0o755)).unwrap();
            dir.path().join("frida")
        };
        let selector = Selector { device_id: Some("local".into()), remote: None };
        let processes = Frida::new(frida).list_processes(&selector).unwrap();
        assert_eq!(processes.len(), 1, "{processes:?}");
        assert_eq!(processes[0].pid, 12);
    }

    #[test]
    fn a_remote_selector_lists_one_uncontacted_device() {
        // The remote branch answers from the address alone: a path that cannot run proves no
        // program is started.
        let frida = Frida::new("/nonexistent/definitely/not/frida");
        let selector = Selector {
            device_id: None,
            remote: Some(Remote { address: "10.0.0.5:27042".into(), token: None, certificate: None, origin: None, keepalive_interval: None }),
        };
        let devices = frida.list_devices(Some(&selector)).unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].kind, "remote");
        assert_eq!(devices[0].device_id, "10.0.0.5:27042");
        assert!(devices[0].name.contains("not contacted"));
    }

    #[test]
    fn an_invalid_remote_address_is_refused() {
        let frida = Frida::new("/nonexistent/definitely/not/frida");
        let selector = Selector {
            device_id: None,
            remote: Some(Remote { address: "not an address!".into(), token: None, certificate: None, origin: None, keepalive_interval: None }),
        };
        let err = frida.list_devices(Some(&selector)).unwrap_err();
        assert_eq!(err.code, ErrorCode::BadInput);
    }

    #[test]
    fn missing_frida_is_provider_unavailable() {
        let frida = Frida::new("/nonexistent/definitely/not/frida");
        let err = frida.list_devices(None).unwrap_err();
        assert_eq!(err.code, ErrorCode::EngineMissing);
    }

    #[test]
    fn jni_register_template_uses_index_215_retval_zero_and_owned_cleanup() {
        let script = build_jni_register_script(&JniRegisterOptions { max_events: Some(50), max_methods: Some(128), ..Default::default() });
        assert!(script.contains("215 * Process.pointerSize"), "must locate JNIEnv RegisterNatives at index 215");
        assert!(script.contains("libart.so"), "must scan libart.so");
        assert!(script.contains("var isSuccess = (ret === 0);"), "must strictly require retval === 0");
        assert!(script.contains("isSuccess ? \"confirmed\" : \"rejected\""));
        assert!(script.contains("listeners[i].detach()"), "must detach only owned listener handles");
        assert!(!script.contains("Interceptor.detachAll"), "must never call global Interceptor.detachAll");

        assert_eq!(
            classify_register_natives_confirmation(&serde_json::json!({"event":"jni_register_natives","status":"confirmed","retval":0})).ok(),
            Some(true)
        );
        assert_eq!(
            classify_register_natives_confirmation(&serde_json::json!({"event":"jni_register_natives","status":"rejected","retval":-1})).ok(),
            Some(false)
        );
        assert_eq!(
            classify_register_natives_confirmation(&serde_json::json!({"event":"jni_register_natives","status":"confirmed","retval":-1})).ok(),
            Some(false)
        );
    }

    #[test]
    fn native_functions_template_enforces_bounds_and_owned_cleanup() {
        assert!(build_native_functions_script(&NativeFunctionsOptions::default()).is_err());
        let mut decode = std::collections::BTreeMap::new();
        decode.insert("0".into(), "string".into());
        decode.insert("1".into(), "buffer".into());
        let script = build_native_functions_script(&NativeFunctionsOptions {
            module: Some("libdemo.so".into()),
            symbols: vec!["Java_com_example_sign".into()],
            offsets: vec!["0x1234".into()],
            args_count: Some(2),
            args_decode: decode,
            retval: true,
            backtrace: Some("accurate".into()),
            max_events: Some(5000),
            max_buffer_bytes: Some(99999),
        })
        .ok();
        let src = script.unwrap_or_default();
        assert!(src.contains("var maxEvents = 1000;"), "must clamp max_events to 1000");
        assert!(src.contains("var maxBufferBytes = 4096;"), "must clamp max_buffer_bytes to 4096");
        assert!(src.contains("listeners[i].detach()"), "must detach only owned listeners");
        assert!(!src.contains("Interceptor.detachAll"), "must never call global detachAll");
    }

    #[test]
    fn jni_trace_template_requires_explicit_libraries_and_valid_apis() {
        assert!(build_jni_trace_script(&JniTraceOptions::default()).is_err());
        assert!(
            build_jni_trace_script(&JniTraceOptions { module: Some("libdemo.so".into()), jni_apis: vec!["NotARealJniApi".into()], ..Default::default() })
                .is_err()
        );
        let src = build_jni_trace_script(&JniTraceOptions {
            module: Some("libdemo.so".into()),
            jni_apis: vec!["FindClass".into(), "RegisterNatives".into()],
            max_events: Some(25),
            max_buffer_bytes: Some(128),
            ..Default::default()
        })
        .ok()
        .unwrap_or_default();
        assert!(src.contains("ConfigBuilder"));
        assert!(src.contains("JNIInterceptor"));
        assert!(src.contains("attachedListeners[i].detach()"));
        assert!(!src.contains("Interceptor.detachAll"));
    }
}
