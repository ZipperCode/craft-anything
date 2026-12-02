//! Pure-Rust offline crash dump parsers (L3):
//! - Windows Minidump (`MDMP` magic, stream directory, `SystemInfoStream`, `ModuleListStream`,
//!   `ThreadListStream`, `ExceptionStream`, plus x64/x86 thread context registers).
//! - Linux ELF Core Dump (`\x7fELF`, `ET_CORE`, `PT_NOTE` -> `NT_PRSTATUS`, `NT_PRPSINFO`, `NT_FILE`).
//!
//! Zero `unsafe`, zero panics on hostile/truncated input, strictly bounded entry caps.

use craft_anything_evidence::ToolError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const MINIDUMP_MAGIC: &[u8; 4] = b"MDMP";
const ELF_MAGIC: &[u8; 4] = b"\x7fELF";

const MAX_STREAMS: usize = 512;
const MAX_NOTES: usize = 512;
const MAX_NT_FILES: usize = 4_096;
const MAX_UTF16_CHARS: usize = 512;

// Minidump stream types
const STREAM_THREAD_LIST: u32 = 3;
const STREAM_MODULE_LIST: u32 = 4;
const STREAM_MEMORY_LIST: u32 = 5;
const STREAM_EXCEPTION: u32 = 6;
const STREAM_SYSTEM_INFO: u32 = 7;
const STREAM_MEMORY64_LIST: u32 = 9;
const STREAM_COMMENT_A: u32 = 10;
const STREAM_COMMENT_W: u32 = 11;
const STREAM_MISC_INFO: u32 = 15;

// ELF constants
const ET_CORE: u16 = 4;
const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;
const NT_PRSTATUS: u32 = 1;
const NT_PRPSINFO: u32 = 3;
const NT_AUXV: u32 = 6;
const NT_FILE: u32 = 0x4649_4c45; // "FILE"

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashdumpException {
    pub code: u32,
    pub code_hex: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flags: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashdumpModule {
    pub name: String,
    pub base_address: String,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksum: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashdumpThread {
    pub thread_id: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suspend_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack_start: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack_size: Option<u32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub registers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashdumpStreamOrNote {
    pub kind: String,
    pub type_id: u32,
    pub offset: u64,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashdumpOsInfo {
    pub platform: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processor_count: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endianness: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bitness: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedCrashdump {
    pub format: &'static str,
    pub architecture: String,
    pub os_info: CrashdumpOsInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_args: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exception: Option<CrashdumpException>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub crash_registers: BTreeMap<String, String>,
    pub modules: Vec<CrashdumpModule>,
    pub total_modules: usize,
    pub threads: Vec<CrashdumpThread>,
    pub total_threads: usize,
    pub streams_or_notes: Vec<CrashdumpStreamOrNote>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load_segment_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
}

// ============================================================================
// Bounded byte readers
// ============================================================================

fn slice_at(buf: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    let end = offset.checked_add(len)?;
    buf.get(offset..end)
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let b: [u8; 2] = slice_at(buf, off, 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(b))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = slice_at(buf, off, 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let b: [u8; 8] = slice_at(buf, off, 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(b))
}

fn read_u16_e(buf: &[u8], off: usize, le: bool) -> Option<u16> {
    let b: [u8; 2] = slice_at(buf, off, 2)?.try_into().ok()?;
    Some(if le { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) })
}

fn read_u32_e(buf: &[u8], off: usize, le: bool) -> Option<u32> {
    let b: [u8; 4] = slice_at(buf, off, 4)?.try_into().ok()?;
    Some(if le { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) })
}

fn read_u64_e(buf: &[u8], off: usize, le: bool) -> Option<u64> {
    let b: [u8; 8] = slice_at(buf, off, 8)?.try_into().ok()?;
    Some(if le { u64::from_le_bytes(b) } else { u64::from_be_bytes(b) })
}

fn read_cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

fn read_minidump_utf16_string(buf: &[u8], rva: usize) -> Option<String> {
    let byte_len = read_u32_le(buf, rva)? as usize;
    let clamped_bytes = byte_len.min(MAX_UTF16_CHARS * 2);
    let raw = slice_at(buf, rva.checked_add(4)?, clamped_bytes)?;
    let mut units = Vec::with_capacity(raw.len() / 2);
    for chunk in raw.as_chunks::<2>().0 {
        let u = u16::from_le_bytes(*chunk);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    Some(String::from_utf16_lossy(&units))
}

// ============================================================================
// Lookup tables
// ============================================================================

fn minidump_arch_name(arch: u16) -> &'static str {
    match arch {
        0 => "x86",
        5 => "arm",
        6 => "ia64",
        9 => "x86_64",
        12 => "arm64",
        _ => "unknown",
    }
}

fn minidump_stream_name(stream_type: u32) -> &'static str {
    match stream_type {
        STREAM_THREAD_LIST => "ThreadListStream",
        STREAM_MODULE_LIST => "ModuleListStream",
        STREAM_MEMORY_LIST => "MemoryListStream",
        STREAM_EXCEPTION => "ExceptionStream",
        STREAM_SYSTEM_INFO => "SystemInfoStream",
        STREAM_MEMORY64_LIST => "Memory64ListStream",
        STREAM_COMMENT_A => "CommentStreamA",
        STREAM_COMMENT_W => "CommentStreamW",
        STREAM_MISC_INFO => "MiscInfoStream",
        _ => "UnknownStream",
    }
}

fn windows_exception_name(code: u32) -> &'static str {
    match code {
        0xC000_0005 => "EXCEPTION_ACCESS_VIOLATION",
        0x8000_0003 => "EXCEPTION_BREAKPOINT",
        0x8000_0004 => "EXCEPTION_SINGLE_STEP",
        0xC000_001D => "EXCEPTION_ILLEGAL_INSTRUCTION",
        0xC000_0094 => "EXCEPTION_INT_DIVIDE_BY_ZERO",
        0xC000_0095 => "EXCEPTION_INT_OVERFLOW",
        0xC000_0096 => "EXCEPTION_PRIV_INSTRUCTION",
        0xC000_00FD => "EXCEPTION_STACK_OVERFLOW",
        0xC000_0409 => "STATUS_STACK_BUFFER_OVERRUN",
        0xC000_0374 => "STATUS_HEAP_CORRUPTION",
        0xE06D_7363 => "CPP_EH_EXCEPTION",
        _ => "UNKNOWN_EXCEPTION",
    }
}

fn elf_machine_name(machine: u16) -> &'static str {
    match machine {
        3 => "x86",
        40 => "arm",
        62 => "x86_64",
        183 => "aarch64",
        243 => "riscv",
        _ => "unknown",
    }
}

fn linux_signal_name(sig: u32) -> &'static str {
    match sig {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        4 => "SIGILL",
        5 => "SIGTRAP",
        6 => "SIGABRT",
        7 => "SIGBUS",
        8 => "SIGFPE",
        9 => "SIGKILL",
        11 => "SIGSEGV",
        13 => "SIGPIPE",
        15 => "SIGTERM",
        _ => "UNKNOWN_SIGNAL",
    }
}

fn elf_note_name(note_type: u32) -> &'static str {
    match note_type {
        NT_PRSTATUS => "NT_PRSTATUS",
        NT_PRPSINFO => "NT_PRPSINFO",
        NT_AUXV => "NT_AUXV",
        NT_FILE => "NT_FILE",
        _ => "NT_OTHER",
    }
}

// ============================================================================
// Windows Minidump Parser (MDMP)
// ============================================================================

fn parse_windows_context(ctx: &[u8], arch: &str) -> BTreeMap<String, String> {
    let mut regs = BTreeMap::new();
    match arch {
        // AMD64 CONTEXT: Rax@0x78 .. Rip@0xF8 (total 0x4D0, registers end at 0x100)
        "x86_64" if ctx.len() >= 0x100 => {
            let pairs: &[(&str, usize)] = &[
                ("rax", 0x78),
                ("rcx", 0x80),
                ("rdx", 0x88),
                ("rbx", 0x90),
                ("rsp", 0x98),
                ("rbp", 0xA0),
                ("rsi", 0xA8),
                ("rdi", 0xB0),
                ("r8", 0xB8),
                ("r9", 0xC0),
                ("r10", 0xC8),
                ("r11", 0xD0),
                ("r12", 0xD8),
                ("r13", 0xE0),
                ("r14", 0xE8),
                ("r15", 0xF0),
                ("rip", 0xF8),
            ];
            for (name, off) in pairs {
                if let Some(val) = read_u64_le(ctx, *off) {
                    regs.insert((*name).to_string(), format!("{val:#018x}"));
                }
            }
            if let Some(eflags) = read_u32_le(ctx, 0x44) {
                regs.insert("eflags".into(), format!("{eflags:#010x}"));
            }
        }
        // x86 CONTEXT: Edi@0x9C .. Eip@0xB8, Esp@0xC4
        "x86" if ctx.len() >= 0xC8 => {
            let pairs: &[(&str, usize)] = &[
                ("edi", 0x9C),
                ("esi", 0xA0),
                ("ebx", 0xA4),
                ("edx", 0xA8),
                ("ecx", 0xAC),
                ("eax", 0xB0),
                ("ebp", 0xB4),
                ("eip", 0xB8),
                ("eflags", 0xC0),
                ("esp", 0xC4),
            ];
            for (name, off) in pairs {
                if let Some(val) = read_u32_le(ctx, *off) {
                    regs.insert((*name).to_string(), format!("{val:#010x}"));
                }
            }
        }
        _ => {}
    }
    regs
}

fn parse_minidump(buf: &[u8], max_modules: usize, max_threads: usize) -> Result<ParsedCrashdump, ToolError> {
    if buf.len() < 32 {
        return Err(ToolError::invalid("Truncated Windows Minidump header (< 32 bytes)"));
    }
    let num_streams = read_u32_le(buf, 8).unwrap_or(0) as usize;
    let dir_rva = read_u32_le(buf, 12).unwrap_or(0) as usize;

    let mut limitations = Vec::new();
    let capped_streams = num_streams.min(MAX_STREAMS);
    if num_streams > MAX_STREAMS {
        limitations.push(format!("Stream directory capped at {MAX_STREAMS} of {num_streams} streams"));
    }

    let mut streams = Vec::with_capacity(capped_streams);
    let mut sysinfo_loc: Option<(usize, usize)> = None;
    let mut modules_loc: Option<(usize, usize)> = None;
    let mut threads_loc: Option<(usize, usize)> = None;
    let mut exception_loc: Option<(usize, usize)> = None;

    for i in 0..capped_streams {
        let Some(entry_off) = dir_rva.checked_add(i.saturating_mul(12)) else {
            break;
        };
        let Some(stream_type) = read_u32_le(buf, entry_off) else {
            limitations.push(format!("Stream directory truncated at entry {i}"));
            break;
        };
        let data_size = read_u32_le(buf, entry_off + 4).unwrap_or(0) as usize;
        let data_rva = read_u32_le(buf, entry_off + 8).unwrap_or(0) as usize;
        streams.push(CrashdumpStreamOrNote {
            kind: minidump_stream_name(stream_type).to_string(),
            type_id: stream_type,
            offset: data_rva as u64,
            size: data_size as u64,
            name: None,
        });
        match stream_type {
            STREAM_SYSTEM_INFO => sysinfo_loc = Some((data_rva, data_size)),
            STREAM_MODULE_LIST => modules_loc = Some((data_rva, data_size)),
            STREAM_THREAD_LIST => threads_loc = Some((data_rva, data_size)),
            STREAM_EXCEPTION => exception_loc = Some((data_rva, data_size)),
            _ => {}
        }
    }

    // 1. SystemInfoStream (56 bytes)
    let mut architecture = "unknown".to_string();
    let mut os_info =
        CrashdumpOsInfo { platform: "windows".to_string(), version: None, processor_count: None, endianness: Some("little".to_string()), bitness: None };
    if let Some((rva, size)) = sysinfo_loc
        && let Some(data) = slice_at(buf, rva, size.min(56))
        && data.len() >= 24
    {
        let proc_arch = read_u16_le(data, 0).unwrap_or(0xFFFF);
        architecture = minidump_arch_name(proc_arch).to_string();
        os_info.bitness = match architecture.as_str() {
            "x86_64" | "arm64" | "ia64" => Some(64),
            "x86" | "arm" => Some(32),
            _ => None,
        };
        os_info.processor_count = data.get(6).copied();
        let major = read_u32_le(data, 8).unwrap_or(0);
        let minor = read_u32_le(data, 12).unwrap_or(0);
        let build = read_u32_le(data, 16).unwrap_or(0);
        os_info.version = Some(format!("{major}.{minor}.{build}"));
    }

    // 2. ModuleListStream: u32 count + N * 108-byte MINIDUMP_MODULE
    let mut modules = Vec::new();
    let mut total_modules = 0usize;
    if let Some((rva, size)) = modules_loc
        && let Some(data) = slice_at(buf, rva, size)
        && data.len() >= 4
    {
        total_modules = read_u32_le(data, 0).unwrap_or(0) as usize;
        let to_read = total_modules.min(max_modules);
        if total_modules > max_modules {
            limitations.push(format!("Modules capped at {max_modules} of {total_modules}"));
        }
        for i in 0..to_read {
            let off = 4 + i.saturating_mul(108);
            let Some(rec) = slice_at(data, off, 108) else {
                limitations.push(format!("ModuleListStream truncated at index {i}"));
                break;
            };
            let base = read_u64_le(rec, 0).unwrap_or(0);
            let mod_size = read_u32_le(rec, 8).unwrap_or(0) as u64;
            let checksum = read_u32_le(rec, 12);
            let timestamp = read_u32_le(rec, 16);
            let name_rva = read_u32_le(rec, 20).unwrap_or(0) as usize;
            let name = read_minidump_utf16_string(buf, name_rva).unwrap_or_else(|| format!("<module_rva:{name_rva:#x}>"));
            modules.push(CrashdumpModule {
                name,
                base_address: format!("{base:#018x}"),
                size: mod_size,
                end_address: base.checked_add(mod_size).map(|e| format!("{e:#018x}")),
                file_offset: None,
                checksum,
                timestamp,
            });
        }
    }

    // 3. ThreadListStream: u32 count + N * 48-byte MINIDUMP_THREAD
    let mut threads = Vec::new();
    let mut total_threads = 0usize;
    if let Some((rva, size)) = threads_loc
        && let Some(data) = slice_at(buf, rva, size)
        && data.len() >= 4
    {
        total_threads = read_u32_le(data, 0).unwrap_or(0) as usize;
        let to_read = total_threads.min(max_threads);
        if total_threads > max_threads {
            limitations.push(format!("Threads capped at {max_threads} of {total_threads}"));
        }
        for i in 0..to_read {
            let off = 4 + i.saturating_mul(48);
            let Some(rec) = slice_at(data, off, 48) else {
                limitations.push(format!("ThreadListStream truncated at index {i}"));
                break;
            };
            let thread_id = read_u32_le(rec, 0).unwrap_or(0);
            let suspend_count = read_u32_le(rec, 4);
            let stack_start = read_u64_le(rec, 24).unwrap_or(0);
            let stack_size = read_u32_le(rec, 32);
            let ctx_size = read_u32_le(rec, 40).unwrap_or(0) as usize;
            let ctx_rva = read_u32_le(rec, 44).unwrap_or(0) as usize;
            let registers = slice_at(buf, ctx_rva, ctx_size).map(|c| parse_windows_context(c, &architecture)).unwrap_or_default();
            threads.push(CrashdumpThread { thread_id, signal: None, suspend_count, stack_start: Some(format!("{stack_start:#018x}")), stack_size, registers });
        }
    }

    // 4. ExceptionStream (168 bytes): thread_id(0), pad(4), exception_record(8..160), thread_context_loc(160..168)
    let mut exception = None;
    let mut crash_registers = BTreeMap::new();
    if let Some((rva, size)) = exception_loc
        && let Some(data) = slice_at(buf, rva, size)
        && data.len() >= 40
    {
        let thread_id = read_u32_le(data, 0).unwrap_or(0);
        let code = read_u32_le(data, 8).unwrap_or(0);
        let flags = read_u32_le(data, 12);
        let address = read_u64_le(data, 24).unwrap_or(0);
        let num_params = (read_u32_le(data, 32).unwrap_or(0) as usize).min(15);
        let mut parameters = Vec::with_capacity(num_params);
        for i in 0..num_params {
            if let Some(param) = read_u64_le(data, 40 + i * 8) {
                parameters.push(format!("{param:#018x}"));
            }
        }
        if data.len() >= 168 {
            let ctx_size = read_u32_le(data, 160).unwrap_or(0) as usize;
            let ctx_rva = read_u32_le(data, 164).unwrap_or(0) as usize;
            if let Some(ctx) = slice_at(buf, ctx_rva, ctx_size) {
                crash_registers = parse_windows_context(ctx, &architecture);
            }
        }
        exception = Some(CrashdumpException {
            code,
            code_hex: format!("{code:#010x}"),
            name: windows_exception_name(code).to_string(),
            address: Some(format!("{address:#018x}")),
            thread_id: Some(thread_id),
            flags,
            parameters,
        });
    }

    let process_name = modules.first().and_then(|m| m.name.rsplit(['\\', '/']).next().filter(|s| !s.is_empty()).map(ToString::to_string));

    Ok(ParsedCrashdump {
        format: "windows_minidump",
        architecture,
        os_info,
        process_name,
        process_args: None,
        pid: None,
        exception,
        crash_registers,
        modules,
        total_modules,
        threads,
        total_threads,
        streams_or_notes: streams,
        load_segment_count: None,
        limitations,
    })
}

// ============================================================================
// Linux ELF Core Dump Parser (ET_CORE / PT_NOTE)
// ============================================================================

fn align4(n: usize) -> usize {
    (n.saturating_add(3)) & !3
}

fn parse_elf_prstatus(desc: &[u8], arch: &str, is_64: bool, le: bool) -> Option<(u32, u32, BTreeMap<String, String>)> {
    if desc.len() < 36 {
        return None;
    }
    let si_signo = read_u32_e(desc, 0, le).unwrap_or(0);
    let cursig = read_u16_e(desc, 12, le).unwrap_or(0) as u32;
    let signal = if si_signo != 0 { si_signo } else { cursig };
    let pid = if is_64 { read_u32_e(desc, 32, le).unwrap_or(0) } else { read_u32_e(desc, 24, le).unwrap_or(0) };

    let mut regs = BTreeMap::new();
    match arch {
        // Linux x86_64 elf_prstatus: pr_reg starts at offset 112 (27 * u64 = 216 bytes)
        "x86_64" if desc.len() >= 112 + 27 * 8 => {
            let names: &[(&str, usize)] = &[
                ("r15", 0),
                ("r14", 1),
                ("r13", 2),
                ("r12", 3),
                ("rbp", 4),
                ("rbx", 5),
                ("r11", 6),
                ("r10", 7),
                ("r9", 8),
                ("r8", 9),
                ("rax", 10),
                ("rcx", 11),
                ("rdx", 12),
                ("rsi", 13),
                ("rdi", 14),
                ("rip", 16),
                ("eflags", 18),
                ("rsp", 19),
            ];
            for (name, idx) in names {
                if let Some(val) = read_u64_e(desc, 112 + idx * 8, le) {
                    regs.insert((*name).to_string(), format!("{val:#018x}"));
                }
            }
        }
        // Linux aarch64 elf_prstatus: pr_reg starts at offset 112 (x0..x30, sp, pc, pstate = 34 * u64)
        "aarch64" if desc.len() >= 112 + 34 * 8 => {
            for idx in 0..=7usize {
                if let Some(val) = read_u64_e(desc, 112 + idx * 8, le) {
                    regs.insert(format!("x{idx}"), format!("{val:#018x}"));
                }
            }
            for (name, idx) in [("fp", 29), ("lr", 30), ("sp", 31), ("pc", 32), ("pstate", 33)] {
                if let Some(val) = read_u64_e(desc, 112 + idx * 8, le) {
                    regs.insert(name.to_string(), format!("{val:#018x}"));
                }
            }
        }
        // Linux x86 (i386) elf_prstatus: pr_reg starts at offset 72 (17 * u32)
        "x86" if desc.len() >= 72 + 17 * 4 => {
            let names: &[(&str, usize)] =
                &[("ebx", 0), ("ecx", 1), ("edx", 2), ("esi", 3), ("edi", 4), ("ebp", 5), ("eax", 6), ("eip", 12), ("eflags", 14), ("esp", 15)];
            for (name, idx) in names {
                if let Some(val) = read_u32_e(desc, 72 + idx * 4, le) {
                    regs.insert((*name).to_string(), format!("{val:#010x}"));
                }
            }
        }
        _ => {}
    }

    Some((pid, signal, regs))
}

fn parse_elf_prpsinfo(desc: &[u8], is_64: bool, le: bool) -> (Option<u32>, Option<String>, Option<String>) {
    // Linux elf_prpsinfo:
    // 64-bit: pr_pid @ 24, pr_fname @ 40 (16 bytes), pr_psargs @ 56 (80 bytes)
    // 32-bit: pr_pid @ 12, pr_fname @ 28 (16 bytes), pr_psargs @ 44 (80 bytes)
    let (pid_off, fname_off, psargs_off) = if is_64 { (24, 40, 56) } else { (12, 28, 44) };
    let pid = read_u32_e(desc, pid_off, le);
    let fname = slice_at(desc, fname_off, 16).map(read_cstr).filter(|s| !s.is_empty());
    let psargs = slice_at(desc, psargs_off, 80).map(read_cstr).filter(|s| !s.is_empty());
    (pid, fname, psargs)
}

fn parse_elf_nt_file(desc: &[u8], is_64: bool, le: bool, max_modules: usize) -> (Vec<CrashdumpModule>, usize) {
    let word = if is_64 { 8usize } else { 4usize };
    let read_word = |off: usize| -> Option<u64> { if is_64 { read_u64_e(desc, off, le) } else { read_u32_e(desc, off, le).map(u64::from) } };
    let Some(count_u64) = read_word(0) else {
        return (Vec::new(), 0);
    };
    let Some(page_size) = read_word(word) else {
        return (Vec::new(), 0);
    };
    let total = (count_u64 as usize).min(MAX_NT_FILES);
    let table_start = 2 * word;
    let entry_size = 3 * word;
    let Some(table_bytes) = total.checked_mul(entry_size) else {
        return (Vec::new(), 0);
    };
    let Some(strings_start) = table_start.checked_add(table_bytes) else {
        return (Vec::new(), 0);
    };
    if strings_start > desc.len() {
        return (Vec::new(), 0);
    }

    let mut names_slice = &desc[strings_start..];
    let mut modules = Vec::new();
    for i in 0..total {
        let entry_off = table_start + i * entry_size;
        let start = read_word(entry_off).unwrap_or(0);
        let end = read_word(entry_off + word).unwrap_or(start);
        let file_ofs_pages = read_word(entry_off + 2 * word).unwrap_or(0);
        let nul_pos = names_slice.iter().position(|&b| b == 0).unwrap_or(names_slice.len());
        let name = String::from_utf8_lossy(&names_slice[..nul_pos]).to_string();
        names_slice = if nul_pos < names_slice.len() { &names_slice[nul_pos + 1..] } else { &[] };

        if modules.len() < max_modules {
            modules.push(CrashdumpModule {
                name,
                base_address: format!("{start:#018x}"),
                size: end.saturating_sub(start),
                end_address: Some(format!("{end:#018x}")),
                file_offset: Some(file_ofs_pages.saturating_mul(page_size.max(1))),
                checksum: None,
                timestamp: None,
            });
        }
    }
    (modules, total)
}

fn parse_elf_core(buf: &[u8], max_modules: usize, max_threads: usize) -> Result<ParsedCrashdump, ToolError> {
    if buf.len() < 52 {
        return Err(ToolError::invalid("Truncated ELF header (< 52 bytes)"));
    }
    let class = buf[4];
    let is_64 = match class {
        1 => false,
        2 => true,
        _ => return Err(ToolError::invalid(format!("Invalid ELF class byte: {class}"))),
    };
    let le = match buf[5] {
        1 => true,
        2 => false,
        other => return Err(ToolError::invalid(format!("Invalid ELF data encoding: {other}"))),
    };
    if is_64 && buf.len() < 64 {
        return Err(ToolError::invalid("Truncated ELF64 header (< 64 bytes)"));
    }

    let e_type = read_u16_e(buf, 16, le).unwrap_or(0);
    if e_type != ET_CORE {
        return Err(ToolError::invalid(format!("ELF file has e_type={e_type} (expected ET_CORE=4 for core dump)")));
    }
    let e_machine = read_u16_e(buf, 18, le).unwrap_or(0);
    let architecture = elf_machine_name(e_machine).to_string();

    let (e_phoff, e_phentsize, e_phnum) = if is_64 {
        (read_u64_e(buf, 32, le).unwrap_or(0) as usize, read_u16_e(buf, 54, le).unwrap_or(0) as usize, read_u16_e(buf, 56, le).unwrap_or(0) as usize)
    } else {
        (read_u32_e(buf, 28, le).unwrap_or(0) as usize, read_u16_e(buf, 42, le).unwrap_or(0) as usize, read_u16_e(buf, 44, le).unwrap_or(0) as usize)
    };

    let mut notes = Vec::new();
    let mut threads = Vec::new();
    let mut total_threads = 0usize;
    let mut modules = Vec::new();
    let mut total_modules = 0usize;
    let mut process_name = None;
    let mut process_args = None;
    let mut pid = None;
    let mut crash_signal: Option<(u32, u32)> = None;
    let mut crash_registers = BTreeMap::new();
    let mut load_segments = 0usize;
    let mut limitations = Vec::new();

    for i in 0..e_phnum.min(4096) {
        let Some(ph_off) = e_phoff.checked_add(i.saturating_mul(e_phentsize)) else {
            break;
        };
        let min_ph = if is_64 { 56 } else { 32 };
        if e_phentsize < min_ph || slice_at(buf, ph_off, min_ph).is_none() {
            break;
        }
        let p_type = read_u32_e(buf, ph_off, le).unwrap_or(0);
        if p_type == PT_LOAD {
            load_segments += 1;
            continue;
        }
        if p_type != PT_NOTE {
            continue;
        }
        let (note_off, note_size) = if is_64 {
            (read_u64_e(buf, ph_off + 8, le).unwrap_or(0) as usize, read_u64_e(buf, ph_off + 32, le).unwrap_or(0) as usize)
        } else {
            (read_u32_e(buf, ph_off + 4, le).unwrap_or(0) as usize, read_u32_e(buf, ph_off + 16, le).unwrap_or(0) as usize)
        };
        let Some(note_seg) = slice_at(buf, note_off, note_size) else {
            limitations.push(format!("PT_NOTE segment at {note_off:#x} exceeds file bounds"));
            continue;
        };

        let mut cursor = 0usize;
        while cursor + 12 <= note_seg.len() && notes.len() < MAX_NOTES {
            let namesz = read_u32_e(note_seg, cursor, le).unwrap_or(0) as usize;
            let descsz = read_u32_e(note_seg, cursor + 4, le).unwrap_or(0) as usize;
            let ntype = read_u32_e(note_seg, cursor + 8, le).unwrap_or(0);
            let name_start = cursor + 12;
            let Some(name_end) = name_start.checked_add(namesz) else { break };
            let desc_start = name_start.saturating_add(align4(namesz));
            let Some(desc_end) = desc_start.checked_add(descsz) else { break };
            if name_end > note_seg.len() || desc_end > note_seg.len() {
                limitations.push("Truncated ELF note inside PT_NOTE".into());
                break;
            }
            let nname = read_cstr(&note_seg[name_start..name_end]);
            let desc = &note_seg[desc_start..desc_end];

            notes.push(CrashdumpStreamOrNote {
                kind: elf_note_name(ntype).to_string(),
                type_id: ntype,
                offset: (note_off + cursor) as u64,
                size: descsz as u64,
                name: (!nname.is_empty()).then_some(nname),
            });

            match ntype {
                NT_PRPSINFO => {
                    let (p, fname, psargs) = parse_elf_prpsinfo(desc, is_64, le);
                    if pid.is_none() {
                        pid = p;
                    }
                    if process_name.is_none() {
                        process_name = fname;
                    }
                    if process_args.is_none() {
                        process_args = psargs;
                    }
                }
                NT_PRSTATUS => {
                    if let Some((tid, sig, regs)) = parse_elf_prstatus(desc, &architecture, is_64, le) {
                        total_threads += 1;
                        if crash_signal.is_none() {
                            crash_signal = Some((tid, sig));
                            crash_registers.clone_from(&regs);
                        }
                        if pid.is_none() && tid != 0 {
                            pid = Some(tid);
                        }
                        if threads.len() < max_threads {
                            threads.push(CrashdumpThread {
                                thread_id: tid,
                                signal: (sig != 0).then(|| format!("{} ({sig})", linux_signal_name(sig))),
                                suspend_count: None,
                                stack_start: regs.get("rsp").or_else(|| regs.get("sp")).or_else(|| regs.get("esp")).cloned(),
                                stack_size: None,
                                registers: regs,
                            });
                        }
                    }
                }
                NT_FILE => {
                    let (parsed_mods, total) = parse_elf_nt_file(desc, is_64, le, max_modules);
                    total_modules += total;
                    if modules.len() < max_modules {
                        let remaining = max_modules - modules.len();
                        modules.extend(parsed_mods.into_iter().take(remaining));
                    }
                }
                _ => {}
            }

            let next = desc_start.saturating_add(align4(descsz));
            if next <= cursor {
                break;
            }
            cursor = next;
        }
    }

    let crash_ip = crash_registers.get("rip").or_else(|| crash_registers.get("pc")).or_else(|| crash_registers.get("eip")).cloned();
    let exception = crash_signal.map(|(tid, sig)| CrashdumpException {
        code: sig,
        code_hex: format!("{sig:#x}"),
        name: linux_signal_name(sig).to_string(),
        address: crash_ip,
        thread_id: Some(tid),
        flags: None,
        parameters: Vec::new(),
    });

    Ok(ParsedCrashdump {
        format: "linux_elf_core",
        architecture,
        os_info: CrashdumpOsInfo {
            platform: "linux".to_string(),
            version: None,
            processor_count: None,
            endianness: Some(if le { "little" } else { "big" }.to_string()),
            bitness: Some(if is_64 { 64 } else { 32 }),
        },
        process_name,
        process_args,
        pid,
        exception,
        crash_registers,
        modules,
        total_modules,
        threads,
        total_threads,
        streams_or_notes: notes,
        load_segment_count: Some(load_segments),
        limitations,
    })
}

/// Detect and parse a Windows Minidump (`MDMP`) or Linux ELF Core Dump (`ET_CORE`).
pub fn parse_crashdump(buf: &[u8], max_modules: usize, max_threads: usize) -> Result<ParsedCrashdump, ToolError> {
    let max_modules = max_modules.clamp(1, 2_000);
    let max_threads = max_threads.clamp(1, 512);
    if buf.len() < 4 {
        return Err(ToolError::invalid("Input is smaller than 4 bytes; cannot be a Windows Minidump or Linux ELF Core dump"));
    }
    if &buf[..4] == MINIDUMP_MAGIC {
        return parse_minidump(buf, max_modules, max_threads);
    }
    if &buf[..4] == ELF_MAGIC {
        return parse_elf_core(buf, max_modules, max_threads);
    }
    Err(ToolError::invalid("Unrecognized crash dump magic (expected Windows Minidump 'MDMP' or Linux ELF Core '\\x7fELF' ET_CORE)"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_minidump() -> Vec<u8> {
        let mut buf = vec![0u8; 4096];
        buf[0..4].copy_from_slice(b"MDMP");
        buf[4..8].copy_from_slice(&0x0000_A793u32.to_le_bytes());
        buf[8..12].copy_from_slice(&4u32.to_le_bytes()); // 4 streams
        buf[12..16].copy_from_slice(&32u32.to_le_bytes()); // directory at 32

        let sys_rva: u32 = 128;
        let mod_rva: u32 = 256;
        let thr_rva: u32 = 512;
        let exc_rva: u32 = 768;
        let mod_name_rva: u32 = 1024;
        let ctx_rva: u32 = 1280;

        // Directory entries (4 * 12 = 48 bytes at 32)
        let dir_entries: [(u32, u32, u32); 4] = [
            (STREAM_SYSTEM_INFO, 56, sys_rva),
            (STREAM_MODULE_LIST, 4 + 108, mod_rva),
            (STREAM_THREAD_LIST, 4 + 48, thr_rva),
            (STREAM_EXCEPTION, 168, exc_rva),
        ];
        for (i, (ty, sz, rva)) in dir_entries.iter().enumerate() {
            let o = 32 + i * 12;
            buf[o..o + 4].copy_from_slice(&ty.to_le_bytes());
            buf[o + 4..o + 8].copy_from_slice(&sz.to_le_bytes());
            buf[o + 8..o + 12].copy_from_slice(&rva.to_le_bytes());
        }

        // SystemInfoStream: x86_64 (9), 8 CPUs, Windows 10.0.19045
        let s = sys_rva as usize;
        buf[s..s + 2].copy_from_slice(&9u16.to_le_bytes());
        buf[s + 6] = 8;
        buf[s + 8..s + 12].copy_from_slice(&10u32.to_le_bytes());
        buf[s + 12..s + 16].copy_from_slice(&0u32.to_le_bytes());
        buf[s + 16..s + 20].copy_from_slice(&19045u32.to_le_bytes());

        // UTF-16LE module name at mod_name_rva
        let name_utf16: Vec<u16> = "C:\\Windows\\app.exe".encode_utf16().collect();
        let mn = mod_name_rva as usize;
        buf[mn..mn + 4].copy_from_slice(&((name_utf16.len() * 2) as u32).to_le_bytes());
        for (i, ch) in name_utf16.iter().enumerate() {
            buf[mn + 4 + i * 2..mn + 6 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }

        // ModuleListStream: 1 module
        let m = mod_rva as usize;
        buf[m..m + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[m + 4..m + 12].copy_from_slice(&0x0000_7FF6_1000_0000u64.to_le_bytes());
        buf[m + 12..m + 16].copy_from_slice(&0x0002_0000u32.to_le_bytes());
        buf[m + 24..m + 28].copy_from_slice(&mod_name_rva.to_le_bytes());

        // ThreadListStream: 1 thread
        let t = thr_rva as usize;
        buf[t..t + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[t + 4..t + 8].copy_from_slice(&4242u32.to_le_bytes()); // thread_id
        buf[t + 28..t + 36].copy_from_slice(&0x0000_00AA_0010_0000u64.to_le_bytes()); // stack start
        buf[t + 36..t + 40].copy_from_slice(&0x4000u32.to_le_bytes()); // stack size
        buf[t + 44..t + 48].copy_from_slice(&0x120u32.to_le_bytes()); // ctx size
        buf[t + 48..t + 52].copy_from_slice(&ctx_rva.to_le_bytes()); // ctx rva

        // ExceptionStream: ACCESS_VIOLATION at 0x00007FF610001234
        let e = exc_rva as usize;
        buf[e..e + 4].copy_from_slice(&4242u32.to_le_bytes());
        buf[e + 8..e + 12].copy_from_slice(&0xC000_0005u32.to_le_bytes());
        buf[e + 24..e + 32].copy_from_slice(&0x0000_7FF6_1000_1234u64.to_le_bytes());
        buf[e + 160..e + 164].copy_from_slice(&0x120u32.to_le_bytes());
        buf[e + 164..e + 168].copy_from_slice(&ctx_rva.to_le_bytes());

        // AMD64 CONTEXT at ctx_rva
        let c = ctx_rva as usize;
        buf[c + 0x78..c + 0x80].copy_from_slice(&0xDEAD_BEEFu64.to_le_bytes()); // rax
        buf[c + 0xF8..c + 0x100].copy_from_slice(&0x0000_7FF6_1000_1234u64.to_le_bytes()); // rip

        buf
    }

    fn append_elf_note(out: &mut Vec<u8>, name: &str, note_type: u32, desc: &[u8]) {
        let mut name_bytes = name.as_bytes().to_vec();
        name_bytes.push(0);
        out.extend_from_slice(&(name_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&(desc.len() as u32).to_le_bytes());
        out.extend_from_slice(&note_type.to_le_bytes());
        out.extend_from_slice(&name_bytes);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out.extend_from_slice(desc);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }

    fn build_synthetic_elf_core() -> Vec<u8> {
        let mut notes = Vec::new();
        // NT_PRPSINFO (64-bit)
        let mut prps = vec![0u8; 136];
        prps[24..28].copy_from_slice(&9001u32.to_le_bytes());
        prps[40..48].copy_from_slice(b"demo_app");
        prps[56..71].copy_from_slice(b"./demo_app --go");
        append_elf_note(&mut notes, "CORE", NT_PRPSINFO, &prps);

        // NT_PRSTATUS (x86_64)
        let mut prstat = vec![0u8; 336];
        prstat[0..4].copy_from_slice(&11u32.to_le_bytes()); // SIGSEGV
        prstat[32..36].copy_from_slice(&9001u32.to_le_bytes()); // pid
        prstat[112 + 16 * 8..112 + 17 * 8].copy_from_slice(&0x0000_0000_0040_1234u64.to_le_bytes()); // rip
        prstat[112 + 19 * 8..112 + 20 * 8].copy_from_slice(&0x0000_7FFF_FFFF_E000u64.to_le_bytes()); // rsp
        append_elf_note(&mut notes, "CORE", NT_PRSTATUS, &prstat);

        // NT_FILE (64-bit)
        let mut nt_file = Vec::new();
        nt_file.extend_from_slice(&1u64.to_le_bytes()); // count
        nt_file.extend_from_slice(&4096u64.to_le_bytes()); // page size
        nt_file.extend_from_slice(&0x0040_0000u64.to_le_bytes()); // start
        nt_file.extend_from_slice(&0x0040_4000u64.to_le_bytes()); // end
        nt_file.extend_from_slice(&0u64.to_le_bytes()); // file_ofs
        nt_file.extend_from_slice(b"/usr/bin/demo_app\0");
        append_elf_note(&mut notes, "CORE", NT_FILE, &nt_file);

        let phoff: u64 = 64;
        let note_off: u64 = 128;
        let mut buf = vec![0u8; note_off as usize];
        // ELF64 header
        buf[0..4].copy_from_slice(ELF_MAGIC);
        buf[4] = 2; // 64-bit
        buf[5] = 1; // little-endian
        buf[6] = 1; // version
        buf[16..18].copy_from_slice(&ET_CORE.to_le_bytes());
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        buf[32..40].copy_from_slice(&phoff.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // phnum

        // Program header: PT_NOTE
        let p = phoff as usize;
        buf[p..p + 4].copy_from_slice(&PT_NOTE.to_le_bytes());
        buf[p + 8..p + 16].copy_from_slice(&note_off.to_le_bytes());
        buf[p + 32..p + 40].copy_from_slice(&(notes.len() as u64).to_le_bytes());

        buf.extend_from_slice(&notes);
        buf
    }

    #[test]
    fn parses_synthetic_windows_minidump() {
        let raw = build_synthetic_minidump();
        let parsed = parse_crashdump(&raw, 100, 64).expect("parse minidump");
        assert_eq!(parsed.format, "windows_minidump");
        assert_eq!(parsed.architecture, "x86_64");
        assert_eq!(parsed.os_info.version.as_deref(), Some("10.0.19045"));
        assert_eq!(parsed.process_name.as_deref(), Some("app.exe"));
        assert_eq!(parsed.modules.len(), 1);
        assert_eq!(parsed.threads.len(), 1);
        let exc = parsed.exception.expect("exception");
        assert_eq!(exc.name, "EXCEPTION_ACCESS_VIOLATION");
        assert_eq!(exc.address.as_deref(), Some("0x00007ff610001234"));
        assert_eq!(parsed.crash_registers.get("rip").map(String::as_str), Some("0x00007ff610001234"));
    }

    #[test]
    fn parses_synthetic_linux_elf_core() {
        let raw = build_synthetic_elf_core();
        let parsed = parse_crashdump(&raw, 100, 64).expect("parse elf core");
        assert_eq!(parsed.format, "linux_elf_core");
        assert_eq!(parsed.architecture, "x86_64");
        assert_eq!(parsed.pid, Some(9001));
        assert_eq!(parsed.process_name.as_deref(), Some("demo_app"));
        assert_eq!(parsed.process_args.as_deref(), Some("./demo_app --go"));
        assert_eq!(parsed.modules.len(), 1);
        assert_eq!(parsed.modules[0].name, "/usr/bin/demo_app");
        let exc = parsed.exception.expect("signal");
        assert_eq!(exc.name, "SIGSEGV");
        assert_eq!(exc.address.as_deref(), Some("0x0000000000401234"));
    }

    #[test]
    fn rejects_invalid_crashdump_magic() {
        assert!(parse_crashdump(b"NOT_A_DUMP", 10, 10).is_err());
        assert!(parse_crashdump(b"MD", 10, 10).is_err());
    }
}
