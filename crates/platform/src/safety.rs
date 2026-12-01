//! Process termination and protected-path deletion safety guards, plus PID-tree cancelable cleanup.
//!
//! Blocks broad process-name killers (`pkill`, `killall`, `taskkill /IM`, `Stop-Process -Name`)
//! and destructive deletions targeting `.cany` workspaces or registered protected artifact paths,
//! including when wrapped inside shell invocations (`sh -c`, `bash -c`, `cmd /c`, `powershell -Command`).

use crate::process::Cancel;
use craft_anything_evidence::{ErrorCode, ToolError};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_WRAPPER_DEPTH: usize = 3;

/// Guidance returned whenever a global process-name killer is blocked.
pub const MANAGED_CANCELLATION_GUIDANCE: &str =
    "Never kill processes by global name (pkill/killall/taskkill /IM/Stop-Process -Name). Use PID-scoped or managed process-tree cleanup instead.";

/// Guidance returned whenever a protected `.cany` or artifact deletion is blocked.
pub const PROTECTED_DELETE_GUIDANCE: &str =
    "Never recursively delete .cany workspaces or protected artifacts. Use project_artifact_clean with explicit named paths and approval.";

/// Policy evaluated before executing an external command or deleting a path.
#[derive(Debug, Clone)]
pub struct SafetyPolicy {
    /// Additional protected files or directories (e.g., `.cany/artifacts/` protected entries).
    pub protected_paths: Vec<PathBuf>,
    /// Working directory used to resolve relative paths in shell arguments.
    pub cwd: Option<PathBuf>,
    /// Protect any path inside or overlapping a `.cany` directory (default: `true`).
    pub protect_cany_dirs: bool,
}

impl Default for SafetyPolicy {
    fn default() -> Self {
        Self { protected_paths: Vec::new(), cwd: None, protect_cany_dirs: true }
    }
}

impl SafetyPolicy {
    pub fn with_cwd(mut self, cwd: impl Into<PathBuf>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    pub fn protect(mut self, path: impl Into<PathBuf>) -> Self {
        self.protected_paths.push(path.into());
        self
    }
}

/// Which guard rule triggered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyViolationKind {
    GlobalProcessKill,
    ProtectedPathDelete,
}

/// Detailed reason a command or delete operation was refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyViolation {
    pub kind: SafetyViolationKind,
    pub matched_pattern: String,
    pub reason: String,
    pub guidance: String,
}

impl SafetyViolation {
    pub fn into_error(self) -> ToolError {
        ToolError::new(ErrorCode::NoPermission, self.reason).with_remediation(self.guidance).with_details(serde_json::json!({
            "blocked": true,
            "unexecuted": true,
            "kind": self.kind,
            "matched_pattern": self.matched_pattern,
        }))
    }
}

/// Outcome of a safety check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafetyVerdict {
    Allowed,
    Blocked(SafetyViolation),
}

impl SafetyVerdict {
    pub fn is_blocked(&self) -> bool {
        matches!(self, SafetyVerdict::Blocked(_))
    }

    pub fn into_result(self) -> Result<(), ToolError> {
        match self {
            SafetyVerdict::Allowed => Ok(()),
            SafetyVerdict::Blocked(v) => Err(v.into_error()),
        }
    }
}

/// Check a program + argument vector (`Process::new(program).args(args)`) against `policy`.
pub fn check_process_invocation<S: AsRef<OsStr>>(program: &OsStr, args: &[S], policy: &SafetyPolicy) -> SafetyVerdict {
    let mut tokens = Vec::with_capacity(args.len() + 1);
    tokens.push(program.to_string_lossy().into_owned());
    for a in args {
        tokens.push(a.as_ref().to_string_lossy().into_owned());
    }
    check_tokens(&tokens, policy, 0)
}

/// Check a raw shell command string against `policy`.
pub fn check_shell_command_safety(command: &str, policy: &SafetyPolicy) -> SafetyVerdict {
    check_shell_command_depth(command, policy, 0)
}

/// Direct filesystem guard for Rust code about to delete `target`.
pub fn guard_delete_path(target: &Path, recursive: bool, policy: &SafetyPolicy) -> Result<(), ToolError> {
    if let Some(reason) = check_target_path_protected(target, recursive, policy) {
        return Err(SafetyViolation {
            kind: SafetyViolationKind::ProtectedPathDelete,
            matched_pattern: target.display().to_string(),
            reason,
            guidance: PROTECTED_DELETE_GUIDANCE.to_string(),
        }
        .into_error());
    }
    Ok(())
}

fn check_shell_command_depth(command: &str, policy: &SafetyPolicy, depth: usize) -> SafetyVerdict {
    if depth > MAX_WRAPPER_DEPTH {
        return SafetyVerdict::Allowed;
    }
    let segments = split_shell_segments(command);
    // Check pipeline patterns like `Get-Process ... | Stop-Process`.
    for pair in segments.windows(2) {
        if pair[0].1 == SegmentSep::Pipe {
            let lhs = tokenize_segment(&pair[0].0);
            let rhs = tokenize_segment(&pair[1].0);
            let rhs_cmd = strip_wrappers(&rhs);
            if let Some(cmd) = rhs_cmd.first() {
                let lower = command_basename(cmd);
                if matches!(lower.as_str(), "stop-process" | "spps") && !lhs.is_empty() {
                    return SafetyVerdict::Blocked(SafetyViolation {
                        kind: SafetyViolationKind::GlobalProcessKill,
                        matched_pattern: "pipe -> Stop-Process".to_string(),
                        reason: "Blocked piped Stop-Process invocation that can terminate unrelated processes by name.".to_string(),
                        guidance: MANAGED_CANCELLATION_GUIDANCE.to_string(),
                    });
                }
            }
        }
    }

    for (segment, _) in segments {
        let tokens = tokenize_segment(&segment);
        if tokens.is_empty() {
            continue;
        }
        if let SafetyVerdict::Blocked(v) = check_tokens(&tokens, policy, depth) {
            return SafetyVerdict::Blocked(v);
        }
    }
    SafetyVerdict::Allowed
}

fn check_tokens(raw_tokens: &[String], policy: &SafetyPolicy, depth: usize) -> SafetyVerdict {
    if depth > MAX_WRAPPER_DEPTH || raw_tokens.is_empty() {
        return SafetyVerdict::Allowed;
    }
    let tokens = strip_wrappers(raw_tokens);
    let Some((first, rest)) = tokens.split_first() else {
        return SafetyVerdict::Allowed;
    };
    let cmd = command_basename(first);

    // 1. Recursively inspect nested shell invocations (sh -c, bash -c, cmd /c, powershell -Command).
    if let Some(inner) = extract_wrapped_shell_script(&cmd, rest)
        && let SafetyVerdict::Blocked(v) = check_shell_command_depth(&inner, policy, depth + 1)
    {
        return SafetyVerdict::Blocked(v);
    }

    // 2. Global process-name kill guards.
    if let Some(violation) = check_process_kill_command(&cmd, rest) {
        return SafetyVerdict::Blocked(violation);
    }

    // 3. Protected `.cany` / artifact deletion guards.
    if let Some(violation) = check_delete_command(&cmd, rest, policy) {
        return SafetyVerdict::Blocked(violation);
    }

    SafetyVerdict::Allowed
}

fn command_basename(token: &str) -> String {
    let trimmed = token.trim_matches(['"', '\'']);
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let lower = base.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

fn strip_wrappers(tokens: &[String]) -> &[String] {
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        // Leading KEY=VALUE env assignments before the command.
        if tok.contains('=') && !tok.starts_with('-') && !tok.starts_with('/') && !tok.contains('\\') {
            i += 1;
            continue;
        }
        let base = command_basename(tok);
        match base.as_str() {
            "sudo" | "nohup" | "exec" | "command" | "builtin" | "time" | "nice" | "env" => {
                i += 1;
                // Skip simple flags on wrappers (e.g. `sudo -n`, `env -i`, `nice -n 5`).
                while i < tokens.len() && tokens[i].starts_with('-') {
                    let flag = tokens[i].as_str();
                    i += 1;
                    if matches!(flag, "-u" | "-g" | "-n" | "-C" | "-S") && i < tokens.len() {
                        i += 1;
                    }
                }
            }
            _ => break,
        }
    }
    &tokens[i..]
}

fn extract_wrapped_shell_script(cmd: &str, args: &[String]) -> Option<String> {
    match cmd {
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" => {
            for (idx, arg) in args.iter().enumerate() {
                if (arg == "-c" || arg == "-lc" || arg == "-xc" || arg == "-ec") && idx + 1 < args.len() {
                    return Some(args[idx + 1].clone());
                }
            }
            None
        }
        "cmd" => {
            for (idx, arg) in args.iter().enumerate() {
                let lower = arg.to_ascii_lowercase();
                if matches!(lower.as_str(), "/c" | "-c" | "/k" | "-k") && idx + 1 < args.len() {
                    return Some(args[idx + 1..].join(" "));
                }
            }
            None
        }
        "powershell" | "pwsh" => {
            for (idx, arg) in args.iter().enumerate() {
                let lower = arg.to_ascii_lowercase();
                if matches!(lower.as_str(), "-c" | "-command" | "/c" | "/command") && idx + 1 < args.len() {
                    return Some(args[idx + 1..].join(" "));
                }
            }
            None
        }
        _ => None,
    }
}

fn check_process_kill_command(cmd: &str, args: &[String]) -> Option<SafetyViolation> {
    match cmd {
        "pkill" => Some(SafetyViolation {
            kind: SafetyViolationKind::GlobalProcessKill,
            matched_pattern: "pkill".to_string(),
            reason: "Blocked `pkill`: killing processes by pattern/name can terminate unrelated user or workbench processes.".to_string(),
            guidance: MANAGED_CANCELLATION_GUIDANCE.to_string(),
        }),
        "killall" => Some(SafetyViolation {
            kind: SafetyViolationKind::GlobalProcessKill,
            matched_pattern: "killall".to_string(),
            reason: "Blocked `killall`: killing processes by name can terminate unrelated user or workbench processes.".to_string(),
            guidance: MANAGED_CANCELLATION_GUIDANCE.to_string(),
        }),
        "taskkill" => {
            for arg in args {
                let lower = arg.to_ascii_lowercase();
                if lower == "/im" || lower == "-im" || lower.starts_with("/im:") || lower.starts_with("-im:") {
                    return Some(SafetyViolation {
                        kind: SafetyViolationKind::GlobalProcessKill,
                        matched_pattern: "taskkill /IM".to_string(),
                        reason: "Blocked `taskkill /IM`: killing Windows processes by image name is forbidden; target a specific `/PID` instead.".to_string(),
                        guidance: MANAGED_CANCELLATION_GUIDANCE.to_string(),
                    });
                }
            }
            None
        }
        "stop-process" | "spps" => {
            let mut expects_pid_value = false;
            for arg in args {
                let lower = arg.to_ascii_lowercase();
                if expects_pid_value {
                    expects_pid_value = false;
                    continue;
                }
                if lower == "-name" || lower == "-processname" || lower.starts_with("-name:") || lower.starts_with("-processname:") {
                    return Some(SafetyViolation {
                        kind: SafetyViolationKind::GlobalProcessKill,
                        matched_pattern: "Stop-Process -Name".to_string(),
                        reason: "Blocked `Stop-Process -Name`: killing processes by name is forbidden; target `-Id <pid>` instead.".to_string(),
                        guidance: MANAGED_CANCELLATION_GUIDANCE.to_string(),
                    });
                }
                if lower == "-id" || lower == "-pid" {
                    expects_pid_value = true;
                    continue;
                }
                if lower.starts_with("-id:") || lower.starts_with("-pid:") || lower.starts_with('-') {
                    continue;
                }
                // Positional argument to Stop-Process defaults to -Name unless purely numeric.
                if !arg.chars().all(|c| c.is_ascii_digit()) {
                    return Some(SafetyViolation {
                        kind: SafetyViolationKind::GlobalProcessKill,
                        matched_pattern: format!("Stop-Process {arg}"),
                        reason: format!("Blocked `Stop-Process {arg}`: non-numeric positional targets resolve by process name."),
                        guidance: MANAGED_CANCELLATION_GUIDANCE.to_string(),
                    });
                }
            }
            None
        }
        _ => None,
    }
}

fn check_delete_command(cmd: &str, args: &[String], policy: &SafetyPolicy) -> Option<SafetyViolation> {
    let (recursive, targets) = match cmd {
        "rm" => {
            let mut recursive = false;
            let mut targets = Vec::new();
            let mut end_of_flags = false;
            for arg in args {
                if !end_of_flags && arg == "--" {
                    end_of_flags = true;
                    continue;
                }
                if !end_of_flags && arg.starts_with("--") {
                    if arg == "--recursive" {
                        recursive = true;
                    }
                    continue;
                }
                if !end_of_flags && arg.starts_with('-') && arg.len() > 1 {
                    if arg[1..].chars().any(|c| c == 'r' || c == 'R') {
                        recursive = true;
                    }
                    continue;
                }
                targets.push(arg.as_str());
            }
            (recursive, targets)
        }
        "rmdir" | "rd" => {
            let mut recursive = false;
            let mut targets = Vec::new();
            for arg in args {
                let lower = arg.to_ascii_lowercase();
                if matches!(lower.as_str(), "/s" | "-s" | "/q" | "-q") {
                    if matches!(lower.as_str(), "/s" | "-s") {
                        recursive = true;
                    }
                    continue;
                }
                if arg.starts_with('/') && !arg.contains('\\') && arg.len() <= 3 {
                    continue;
                }
                targets.push(arg.as_str());
            }
            (recursive, targets)
        }
        "del" | "erase" => {
            let mut recursive = false;
            let mut targets = Vec::new();
            for arg in args {
                let lower = arg.to_ascii_lowercase();
                if matches!(lower.as_str(), "/s" | "-s" | "-recurse" | "-r") {
                    recursive = true;
                    continue;
                }
                if lower.starts_with('/') && lower.len() <= 3 {
                    continue;
                }
                if lower.starts_with('-') {
                    continue;
                }
                targets.push(arg.as_str());
            }
            (recursive, targets)
        }
        "remove-item" | "ri" => {
            let mut recursive = false;
            let mut targets = Vec::new();
            let mut expect_path_value = false;
            for arg in args {
                let lower = arg.to_ascii_lowercase();
                if expect_path_value {
                    expect_path_value = false;
                    targets.push(arg.as_str());
                    continue;
                }
                if matches!(lower.as_str(), "-recurse" | "-r") {
                    recursive = true;
                    continue;
                }
                if matches!(lower.as_str(), "-path" | "-literalpath") {
                    expect_path_value = true;
                    continue;
                }
                if let Some(p) = arg.strip_prefix("-Path:").or_else(|| arg.strip_prefix("-LiteralPath:")) {
                    targets.push(p);
                    continue;
                }
                if arg.starts_with('-') {
                    continue;
                }
                targets.push(arg.as_str());
            }
            (recursive, targets)
        }
        "find" => {
            let deletes =
                args.iter().any(|a| a == "-delete") || args.windows(2).any(|w| (w[0] == "-exec" || w[0] == "-execdir") && command_basename(&w[1]) == "rm");
            if !deletes {
                return None;
            }
            let targets: Vec<&str> = args.iter().take_while(|a| !a.starts_with('-') && *a != "!" && *a != "(").map(String::as_str).collect();
            (true, targets)
        }
        _ => return None,
    };

    for raw_target in targets {
        let trimmed = raw_target.trim_matches(['"', '\'']);
        if trimmed.is_empty() {
            continue;
        }
        let target_path = Path::new(trimmed);
        if let Some(reason) = check_target_path_protected(target_path, recursive, policy) {
            return Some(SafetyViolation {
                kind: SafetyViolationKind::ProtectedPathDelete,
                matched_pattern: format!("{cmd} {trimmed}"),
                reason,
                guidance: PROTECTED_DELETE_GUIDANCE.to_string(),
            });
        }
    }
    None
}

fn check_target_path_protected(raw_target: &Path, recursive: bool, policy: &SafetyPolicy) -> Option<String> {
    let resolved = resolve_lexical(raw_target, policy.cwd.as_deref());

    if policy.protect_cany_dirs && path_has_cany_component(&resolved) {
        return Some(format!("Blocked deletion of protected .cany path: {}", raw_target.display()));
    }

    // Recursive deletion of a parent directory that contains `.cany` or any protected path.
    if recursive && policy.protect_cany_dirs && dir_contains_cany(&resolved) {
        return Some(format!("Blocked recursive deletion of {} because it contains a protected .cany workspace.", raw_target.display()));
    }

    for protected in &policy.protected_paths {
        let prot = resolve_lexical(protected, policy.cwd.as_deref());
        if paths_equal(&resolved, &prot) {
            return Some(format!("Blocked deletion of protected artifact path: {}", raw_target.display()));
        }
        if recursive && (is_ancestor(&resolved, &prot) || is_ancestor(&prot, &resolved)) {
            return Some(format!("Blocked recursive deletion of {} because it overlaps protected path {}.", raw_target.display(), protected.display()));
        }
        if !recursive && is_ancestor(&prot, &resolved) {
            return Some(format!("Blocked deletion of {} inside protected directory {}.", raw_target.display(), protected.display()));
        }
    }

    None
}

fn path_has_cany_component(path: &Path) -> bool {
    path.components().any(|c| match c {
        Component::Normal(name) => {
            let s = name.to_string_lossy().to_ascii_lowercase();
            s == ".cany" || s.ends_with(".cany")
        }
        _ => false,
    })
}

fn dir_contains_cany(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name == ".cany" || name.ends_with(".cany") {
            return true;
        }
    }
    false
}

fn resolve_lexical(path: &Path, cwd: Option<&Path>) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(base) = cwd {
        base.join(path)
    } else {
        path.to_path_buf()
    };
    let mut out = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp);
                }
            }
            other => out.push(other),
        }
    }
    out
}

fn paths_equal(a: &Path, b: &Path) -> bool {
    if cfg!(windows) { a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy()) } else { a == b }
}

fn is_ancestor(ancestor: &Path, descendant: &Path) -> bool {
    if cfg!(windows) {
        let a = ancestor.to_string_lossy().to_ascii_lowercase();
        let d = descendant.to_string_lossy().to_ascii_lowercase();
        d == a || d.starts_with(&format!("{a}\\")) || d.starts_with(&format!("{a}/"))
    } else {
        descendant.starts_with(ancestor)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SegmentSep {
    None,
    Pipe,
    Other,
}

fn split_shell_segments(command: &str) -> Vec<(String, SegmentSep)> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let chars: Vec<char> = command.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        if escaped {
            current.push(c);
            escaped = false;
            i += 1;
            continue;
        }
        if c == '\\' && !in_single {
            current.push(c);
            escaped = true;
            i += 1;
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
            current.push(c);
            i += 1;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            current.push(c);
            i += 1;
            continue;
        }
        if !in_single && !in_double {
            if c == ';' || c == '\n' {
                out.push((std::mem::take(&mut current), SegmentSep::Other));
                i += 1;
                continue;
            }
            if c == '&' && chars.get(i + 1) == Some(&'&') {
                out.push((std::mem::take(&mut current), SegmentSep::Other));
                i += 2;
                continue;
            }
            if c == '|' {
                if chars.get(i + 1) == Some(&'|') {
                    out.push((std::mem::take(&mut current), SegmentSep::Other));
                    i += 2;
                } else {
                    out.push((std::mem::take(&mut current), SegmentSep::Pipe));
                    i += 1;
                }
                continue;
            }
        }
        current.push(c);
        i += 1;
    }
    if !current.trim().is_empty() {
        out.push((current, SegmentSep::None));
    }
    out
}

fn tokenize_segment(segment: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut started = false;

    for c in segment.chars() {
        if escaped {
            current.push(c);
            escaped = false;
            started = true;
            continue;
        }
        if c == '\\' && !in_single {
            // Preserve Windows path backslashes unless escaping quotes or whitespace.
            escaped = true;
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
            started = true;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            started = true;
            continue;
        }
        if c.is_whitespace() && !in_single && !in_double {
            if started {
                tokens.push(std::mem::take(&mut current));
                started = false;
            }
            continue;
        }
        current.push(c);
        started = true;
    }
    if escaped {
        current.push('\\');
        started = true;
    }
    if started {
        tokens.push(current);
    }
    tokens
}

// ---------------------------------------------------------------------------
// PID-tree cancelable cleanup (strictly PID-scoped, never by process name)
// ---------------------------------------------------------------------------

/// Result of terminating a PID tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PidTreeCleanupReport {
    pub root_pid: u32,
    pub signalled_pids: Vec<u32>,
    pub escalated_force: bool,
    pub cancelled: bool,
    pub remaining_pids: Vec<u32>,
}

/// Terminate `root_pid` and all descendant PIDs strictly by PID (never by process name),
/// polling until exit or `grace` elapses, honoring `cancel` between polls, and escalating
/// remaining live processes to force termination (`SIGKILL` / `taskkill /PID /T /F`).
pub fn terminate_pid_tree(root_pid: u32, grace: Duration, cancel: Option<&Cancel>) -> Result<PidTreeCleanupReport, ToolError> {
    if root_pid == 0 {
        return Err(ToolError::invalid("Cannot terminate PID 0."));
    }
    if root_pid == std::process::id() {
        return Err(ToolError::new(ErrorCode::NoPermission, "Refusing to terminate the current Craft Anything process."));
    }

    #[cfg(unix)]
    {
        terminate_pid_tree_unix(root_pid, grace, cancel)
    }

    #[cfg(windows)]
    {
        terminate_pid_tree_windows(root_pid, grace, cancel)
    }
}

#[cfg(unix)]
fn terminate_pid_tree_unix(root_pid: u32, grace: Duration, cancel: Option<&Cancel>) -> Result<PidTreeCleanupReport, ToolError> {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;

    let mut tree = collect_descendant_pids_unix(root_pid);
    tree.push(root_pid);
    // Kill children deepest-first so parents do not immediately respawn them.
    let mut signalled = Vec::new();
    for &pid in &tree {
        if pid == std::process::id() {
            continue;
        }
        if let Ok(raw) = i32::try_from(pid) {
            let p = Pid::from_raw(raw);
            if kill(p, Signal::SIGTERM).is_ok() {
                signalled.push(pid);
            }
        }
    }

    let start = Instant::now();
    let mut cancelled = false;
    while start.elapsed() < grace {
        if cancel.is_some_and(|c| c()) {
            cancelled = true;
            break;
        }
        let alive = filter_alive_unix(&tree);
        if alive.is_empty() {
            return Ok(PidTreeCleanupReport { root_pid, signalled_pids: signalled, escalated_force: false, cancelled: false, remaining_pids: Vec::new() });
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    let mut alive = filter_alive_unix(&tree);
    let mut escalated_force = false;
    if !cancelled && !alive.is_empty() {
        escalated_force = true;
        // Refresh descendants in case a child spawned during grace.
        let mut refreshed = collect_descendant_pids_unix(root_pid);
        refreshed.push(root_pid);
        for &pid in &refreshed {
            if pid == std::process::id() {
                continue;
            }
            if let Ok(raw) = i32::try_from(pid) {
                let _ = kill(Pid::from_raw(raw), Signal::SIGKILL);
                if !signalled.contains(&pid) {
                    signalled.push(pid);
                }
            }
        }
        std::thread::sleep(Duration::from_millis(25));
        alive = filter_alive_unix(&refreshed);
    }

    Ok(PidTreeCleanupReport { root_pid, signalled_pids: signalled, escalated_force, cancelled, remaining_pids: alive })
}

#[cfg(unix)]
fn is_alive_unix(pid: u32) -> bool {
    use nix::sys::signal::kill;
    use nix::unistd::Pid;
    let Ok(raw) = i32::try_from(pid) else {
        return false;
    };
    match kill(Pid::from_raw(raw), None) {
        Ok(()) => true,
        Err(nix::errno::Errno::EPERM) => true,
        Err(_) => false,
    }
}

#[cfg(unix)]
fn filter_alive_unix(pids: &[u32]) -> Vec<u32> {
    pids.iter().copied().filter(|&p| is_alive_unix(p)).collect()
}

#[cfg(unix)]
fn collect_descendant_pids_unix(root_pid: u32) -> Vec<u32> {
    let Ok(out) = crate::process::Process::new("ps").args(["-eo", "pid=,ppid="]).timeout(Duration::from_secs(3)).run() else {
        return Vec::new();
    };
    if !out.success {
        return Vec::new();
    }
    let mut children: std::collections::BTreeMap<u32, Vec<u32>> = std::collections::BTreeMap::new();
    for line in out.stdout_text().lines() {
        let mut parts = line.split_whitespace();
        let (Some(pid_s), Some(ppid_s)) = (parts.next(), parts.next()) else {
            continue;
        };
        if let (Ok(pid), Ok(ppid)) = (pid_s.parse::<u32>(), ppid_s.parse::<u32>()) {
            children.entry(ppid).or_default().push(pid);
        }
    }
    // BFS then reverse so leaves come first.
    let mut order = Vec::new();
    let mut queue = std::collections::VecDeque::new();
    queue.push_back(root_pid);
    let mut seen = std::collections::BTreeSet::new();
    seen.insert(root_pid);
    while let Some(parent) = queue.pop_front() {
        if let Some(kids) = children.get(&parent) {
            for &kid in kids {
                if seen.insert(kid) {
                    order.push(kid);
                    queue.push_back(kid);
                }
            }
        }
    }
    order.reverse();
    order
}

#[cfg(windows)]
fn terminate_pid_tree_windows(root_pid: u32, grace: Duration, cancel: Option<&Cancel>) -> Result<PidTreeCleanupReport, ToolError> {
    let pid_str = root_pid.to_string();
    let _ = crate::process::Process::new("taskkill")
        .args(["/PID", &pid_str, "/T"])
        .timeout(grace.min(Duration::from_secs(5)).max(Duration::from_millis(500)))
        .run();

    let start = Instant::now();
    let mut cancelled = false;
    while start.elapsed() < grace {
        if cancel.is_some_and(|c| c()) {
            cancelled = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let mut escalated_force = false;
    if !cancelled {
        escalated_force = true;
        let _ = crate::process::Process::new("taskkill").args(["/PID", &pid_str, "/T", "/F"]).timeout(Duration::from_secs(5)).run();
    }

    Ok(PidTreeCleanupReport { root_pid, signalled_pids: vec![root_pid], escalated_force, cancelled, remaining_pids: Vec::new() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_global_process_name_killers_including_wrapped_shells() {
        let policy = SafetyPolicy::default();
        let blocked_commands = [
            "pkill -9 java",
            "killall frida-server",
            "sudo pkill python3",
            "taskkill /IM chrome.exe /F",
            "taskkill /im:node.exe /f",
            "Stop-Process -Name node -Force",
            "spps -ProcessName ghidra",
            "Stop-Process notepad",
            "Get-Process node | Stop-Process",
            "sh -c 'pkill -f unidbg'",
            "bash -c \"killall adb\"",
            "cmd /c taskkill /IM python.exe /F",
            "powershell -Command Stop-Process -Name java",
        ];
        for cmd in blocked_commands {
            let verdict = check_shell_command_safety(cmd, &policy);
            assert!(
                matches!(verdict, SafetyVerdict::Blocked(SafetyViolation { kind: SafetyViolationKind::GlobalProcessKill, .. })),
                "expected GlobalProcessKill for `{cmd}`, got {verdict:?}"
            );
        }

        // Allowed: PID-targeted termination, read-only inspection, or inert quoted strings.
        let allowed_commands = [
            "kill -TERM 12345",
            "taskkill /PID 12345 /T /F",
            "Stop-Process -Id 12345 -Force",
            "ps aux",
            "pgrep -P 12345",
            "tasklist /FI \"PID eq 12345\"",
            "echo 'never run pkill or killall'",
        ];
        for cmd in allowed_commands {
            let verdict = check_shell_command_safety(cmd, &policy);
            assert_eq!(verdict, SafetyVerdict::Allowed, "should allow `{cmd}`");
        }
    }

    #[test]
    fn blocks_recursive_delete_of_cany_and_protected_artifacts() {
        let dir = tempfile::tempdir().unwrap();
        let cany = dir.path().join("investigation.cany");
        let protected_apk = dir.path().join("out").join("baseline.apk");
        std::fs::create_dir_all(&cany).unwrap();
        std::fs::create_dir_all(protected_apk.parent().unwrap()).unwrap();
        std::fs::write(&protected_apk, b"apk").unwrap();

        let policy = SafetyPolicy::default().with_cwd(dir.path()).protect(&protected_apk);

        let blocked = [
            "rm -rf investigation.cany",
            "rm -rf .cany/artifacts",
            "rm -rf .",
            "Remove-Item -Recurse investigation.cany",
            "rmdir /s /q investigation.cany",
            "rm -rf out",
            "rm out/baseline.apk",
            "sh -c 'rm -rf investigation.cany'",
        ];
        for cmd in blocked {
            let verdict = check_shell_command_safety(cmd, &policy);
            assert!(
                matches!(verdict, SafetyVerdict::Blocked(SafetyViolation { kind: SafetyViolationKind::ProtectedPathDelete, .. })),
                "expected ProtectedPathDelete for `{cmd}`, got {verdict:?}"
            );
        }

        // Unrelated temp file delete is allowed.
        assert_eq!(check_shell_command_safety("rm tmp_scratch.txt", &policy), SafetyVerdict::Allowed);
        // Direct guard API matches.
        assert!(guard_delete_path(&cany, true, &policy).is_err());
        assert!(guard_delete_path(&protected_apk, false, &policy).is_err());
        assert!(guard_delete_path(&dir.path().join("scratch.tmp"), false, &policy).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn terminates_child_pid_tree_without_using_process_names() {
        let child = crate::process::Process::new("sh").args(["-c", "sleep 30 & sleep 30"]).timeout(Duration::from_secs(30)).spawn().unwrap();
        let pid = child.pid();
        std::thread::sleep(Duration::from_millis(120));
        let report = terminate_pid_tree(pid, Duration::from_millis(400), None).unwrap();
        assert_eq!(report.root_pid, pid);
        assert!(!report.signalled_pids.is_empty());
        assert!(!report.cancelled);
        drop(child);
    }
}
