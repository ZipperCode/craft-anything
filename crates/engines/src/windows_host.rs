//! Read-only Windows host observation adapter (L3).
//!
//! Runs controlled read-only system commands exclusively through [`craft_anything_platform::process::Process`]
//! on Windows hosts. On non-Windows hosts (macOS / Linux), explicitly returns `supported: false`,
//! host platform details, and offline alternative tools without panicking or fabricating output.

use craft_anything_evidence::ToolError;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsHostAction {
    Status,
    Processes,
    Modules,
    Windows,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WindowsHostObservation {
    pub supported: bool,
    pub status: String,
    pub action: WindowsHostAction,
    pub host_os: String,
    pub host_arch: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub offline_alternatives: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

pub const OFFLINE_ALTERNATIVES: &[&str] = &["crashdump_inspect", "triage", "vmp_dump", "core_target_triage"];

pub fn observe_windows_host(
    action: WindowsHostAction,
    pid: Option<u32>,
    filter: Option<&str>,
    limit: usize,
    timeout_secs: u64,
) -> Result<WindowsHostObservation, ToolError> {
    let host_os = std::env::consts::OS.to_string();
    let host_arch = std::env::consts::ARCH.to_string();
    let limit = limit.clamp(1, 500);
    let _timeout_secs = timeout_secs.clamp(1, 60);

    #[cfg(not(windows))]
    {
        let _ = (pid, filter, limit);
        Ok(WindowsHostObservation {
            supported: false,
            status: "unsupported_host".to_string(),
            action,
            host_os: host_os.clone(),
            host_arch: host_arch.clone(),
            message: format!(
                "Live Windows host observation (`windows_observe`) requires a Windows host; current host is {host_os}/{host_arch}. Use offline analysis tools instead."
            ),
            offline_alternatives: OFFLINE_ALTERNATIVES.iter().map(|s| (*s).to_string()).collect(),
            data: None,
        })
    }

    #[cfg(windows)]
    {
        observe_on_windows(action, pid, filter, limit, _timeout_secs, host_os, host_arch)
    }
}

#[cfg(windows)]
fn observe_on_windows(
    action: WindowsHostAction,
    pid: Option<u32>,
    filter: Option<&str>,
    limit: usize,
    timeout_secs: u64,
    host_os: String,
    host_arch: String,
) -> Result<WindowsHostObservation, ToolError> {
    use craft_anything_platform::process::{Cancel, Process};
    use std::time::Duration;

    if action == WindowsHostAction::Status {
        return Ok(WindowsHostObservation {
            supported: true,
            status: "ready".to_string(),
            action,
            host_os,
            host_arch,
            message: "Windows host observation is supported via read-only PowerShell queries.".to_string(),
            offline_alternatives: OFFLINE_ALTERNATIVES.iter().map(|s| (*s).to_string()).collect(),
            data: Some(serde_json::json!({ "backend": "powershell_readonly" })),
        });
    }

    let script = match action {
        WindowsHostAction::Processes => {
            format!("Get-Process | Select-Object -First {limit} Id,ProcessName,Path,MainWindowTitle,WorkingSet64 | ConvertTo-Json -Compress")
        }
        WindowsHostAction::Modules => {
            let target_pid = pid.ok_or_else(|| ToolError::invalid("windows_observe(action: \"modules\") requires `pid` on Windows"))?;
            format!(
                "(Get-Process -Id {target_pid} -ErrorAction Stop).Modules | Select-Object -First {limit} ModuleName,FileName,BaseAddress,ModuleMemorySize | ConvertTo-Json -Compress"
            )
        }
        WindowsHostAction::Windows => format!(
            "Get-Process | Where-Object {{ $_.MainWindowHandle -ne 0 }} | Select-Object -First {limit} Id,ProcessName,MainWindowTitle,MainWindowHandle | ConvertTo-Json -Compress"
        ),
        WindowsHostAction::Status => unreachable_free_status(),
    };

    let mut cmd = Process::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
    let out = cmd.run_capped(Duration::from_secs(timeout_secs), 2 * 1024 * 1024, 256 * 1024, &Cancel::none())?;
    if !out.success() {
        let err_msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Ok(WindowsHostObservation {
            supported: true,
            status: "command_failed".to_string(),
            action,
            host_os,
            host_arch,
            message: if err_msg.is_empty() {
                format!("Read-only Windows query exited with code {:?}", out.code)
            } else {
                format!("Read-only Windows query failed: {err_msg}")
            },
            offline_alternatives: OFFLINE_ALTERNATIVES.iter().map(|s| (*s).to_string()).collect(),
            data: None,
        });
    }

    let stdout_text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let mut parsed: Value = if stdout_text.is_empty() {
        Value::Array(Vec::new())
    } else {
        match serde_json::from_str::<Value>(&stdout_text) {
            Ok(Value::Array(arr)) => Value::Array(arr),
            Ok(single) => Value::Array(vec![single]),
            Err(_) => Value::Array(Vec::new()),
        }
    };

    if let Some(needle) = filter.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = needle.to_ascii_lowercase();
        if let Value::Array(items) = &mut parsed {
            items.retain(|item| item.to_string().to_ascii_lowercase().contains(&lower));
        }
    }

    let count = parsed.as_array().map_or(0, Vec::len);
    Ok(WindowsHostObservation {
        supported: true,
        status: "ok".to_string(),
        action,
        host_os,
        host_arch,
        message: format!("Observed {count} item(s) from Windows host."),
        offline_alternatives: OFFLINE_ALTERNATIVES.iter().map(|s| (*s).to_string()).collect(),
        data: Some(parsed),
    })
}

#[cfg(windows)]
fn unreachable_free_status() -> String {
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_host_support_honestly() {
        let obs = observe_windows_host(WindowsHostAction::Status, None, None, 20, 5).expect("status");
        if cfg!(windows) {
            assert!(obs.supported);
            assert_eq!(obs.status, "ready");
        } else {
            assert!(!obs.supported);
            assert_eq!(obs.status, "unsupported_host");
            assert!(obs.offline_alternatives.iter().any(|t| t == "crashdump_inspect"));
            assert!(obs.offline_alternatives.iter().any(|t| t == "triage"));
            assert!(obs.data.is_none());
        }
    }
}
