//! Request parsing, validation, and crash signature normalization.
//!
//! Validation runs cheaply in memory before touching SQLite so malformed
//! requests are rejected with `400 Bad Request` and oversized payloads with
//! `413 Payload Too Large`. Unknown `kind` values or schemas other than `1`
//! yield [`ValidatedEvent::Ignored`] so callers answer `2xx` and drop them.

use serde::Deserialize;

/// Maximum accepted HTTP request body size (300 KiB).
pub const MAX_BODY_BYTES: usize = 300 * 1024;
/// Maximum crash report payload size (256 KiB).
pub const MAX_REPORT_BYTES: usize = 256 * 1024;
/// Maximum length (in Unicode scalar values) for standard string fields.
pub const MAX_STRING_CHARS: usize = 200;
/// Maximum length for crash summary lines (a `panicked at` line can include a path).
pub const MAX_SUMMARY_CHARS: usize = 512;

/// Expected telemetry schema version.
pub const SUPPORTED_SCHEMA: u32 = 1;

const MAX_FPS: f64 = 100_000.0;
const MAX_MINUTES: f64 = 1_440.0;
const MAX_FRAMES: u64 = 100_000_000;
const MAX_RAM_MB: u64 = 16 * 1024 * 1024; // 16 TiB
const MAX_VRAM_MB: u64 = 4 * 1024 * 1024; // 4 TiB
const MAX_DIMENSION: u32 = 65_536;
const MAX_RENDER_DISTANCE: u32 = 512;
const MAX_CPU_THREADS: u32 = 4_096;
const MAX_REFRESH_HZ: u32 = 2_000;

#[derive(Debug, Deserialize)]
struct RawEnvelope {
    schema: u32,
    install_id: String,
    #[serde(default)]
    client_version: String,
    #[serde(default)]
    build: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    arch: String,
    kind: String,
    #[serde(default)]
    sent_at: u64,
    #[serde(default)]
    data: serde_json::Value,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
struct RawCrash {
    file: String,
    summary: String,
    report: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
struct RawPerformance {
    minutes: f64,
    frames: u64,
    avg_fps: f64,
    low1_fps: f64,
    peak_ram_mb: u64,
    resolution: [u32; 2],
    render_distance: u32,
    shader_pack: bool,
    distant_terrain: bool,
    mode: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
struct RawHardware {
    os_version: String,
    cpu: String,
    cpu_threads: u32,
    ram_mb: u64,
    gpu: String,
    gpu_vendor: String,
    gpu_driver: String,
    vram_mb: u64,
    display: [u32; 2],
    refresh_hz: u32,
}

#[derive(Debug, Clone)]
pub struct EnvelopeMeta {
    pub install_id: String,
    pub client_version: String,
    pub build: String,
    pub os: String,
    pub arch: String,
    pub sent_at: u64,
}

#[derive(Debug, Clone)]
pub struct CrashData {
    pub file: String,
    pub summary: String,
    pub signature: String,
    pub report: String,
}

#[derive(Debug, Clone)]
pub struct PerformanceData {
    pub minutes: f64,
    pub frames: u64,
    pub avg_fps: f64,
    pub low1_fps: f64,
    pub peak_ram_mb: u64,
    pub resolution_w: u32,
    pub resolution_h: u32,
    pub render_distance: u32,
    pub shader_pack: bool,
    pub distant_terrain: bool,
    pub mode: String,
}

#[derive(Debug, Clone)]
pub struct HardwareData {
    pub os_version: String,
    pub cpu: String,
    pub cpu_threads: u32,
    pub ram_mb: u64,
    pub gpu: String,
    pub gpu_vendor: String,
    pub gpu_driver: String,
    pub vram_mb: u64,
    pub display_w: u32,
    pub display_h: u32,
    pub refresh_hz: u32,
}

#[derive(Debug, Clone)]
pub enum ValidatedEvent {
    Crash(EnvelopeMeta, CrashData),
    Performance(EnvelopeMeta, PerformanceData),
    Hardware(EnvelopeMeta, HardwareData),
    /// Unknown `kind` or unsupported `schema`: acknowledge with 2xx and drop.
    Ignored,
}

impl ValidatedEvent {
    pub fn install_id(&self) -> Option<&str> {
        match self {
            Self::Crash(m, _) | Self::Performance(m, _) | Self::Hardware(m, _) => {
                Some(&m.install_id)
            }
            Self::Ignored => None,
        }
    }

    pub fn is_crash(&self) -> bool {
        matches!(self, Self::Crash(_, _))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError(pub &'static str);

/// Parses and validates a raw JSON telemetry body.
pub fn parse_and_validate(body: &[u8]) -> Result<ValidatedEvent, ValidationError> {
    let raw: RawEnvelope =
        serde_json::from_slice(body).map_err(|_| ValidationError("malformed json"))?;

    let install_id = parse_uuid(&raw.install_id).ok_or(ValidationError("invalid install_id"))?;

    check_short_str(&raw.kind, MAX_STRING_CHARS)?;
    if raw.schema != SUPPORTED_SCHEMA {
        return Ok(ValidatedEvent::Ignored);
    }

    match raw.kind.as_str() {
        "crash" | "performance" | "hardware" => {}
        _ => return Ok(ValidatedEvent::Ignored),
    }

    let client_version = clean_short_str(raw.client_version, MAX_STRING_CHARS)?;
    let build = clean_short_str(raw.build, MAX_STRING_CHARS)?;
    let os = clean_short_str(raw.os, MAX_STRING_CHARS)?;
    let arch = clean_short_str(raw.arch, MAX_STRING_CHARS)?;

    if !is_valid_os(&os) {
        return Err(ValidationError("invalid os"));
    }
    if !is_valid_arch(&arch) {
        return Err(ValidationError("invalid arch"));
    }
    if !is_valid_build(&build) {
        return Err(ValidationError("invalid build"));
    }

    let meta = EnvelopeMeta {
        install_id,
        client_version,
        build,
        os,
        arch,
        sent_at: raw.sent_at,
    };

    if !raw.data.is_object() {
        return Err(ValidationError("data must be a json object"));
    }

    match raw.kind.as_str() {
        "crash" => {
            let c: RawCrash =
                serde_json::from_value(raw.data).map_err(|_| ValidationError("invalid crash"))?;
            let file = clean_short_str(c.file, MAX_STRING_CHARS)?;
            let summary = clean_short_str(c.summary, MAX_SUMMARY_CHARS)?;
            if c.report.len() > MAX_REPORT_BYTES {
                return Err(ValidationError("crash report exceeds 256 KiB"));
            }
            if c.report.contains('\0') {
                return Err(ValidationError("crash report contains NUL byte"));
            }
            let signature = crash_signature(&summary, &c.report);
            Ok(ValidatedEvent::Crash(
                meta,
                CrashData {
                    file,
                    summary,
                    signature,
                    report: c.report,
                },
            ))
        }
        "performance" => {
            let p: RawPerformance = serde_json::from_value(raw.data)
                .map_err(|_| ValidationError("invalid performance"))?;
            if !p.minutes.is_finite() || !(0.0..=MAX_MINUTES).contains(&p.minutes) {
                return Err(ValidationError("minutes out of range"));
            }
            if !p.avg_fps.is_finite() || !(0.0..=MAX_FPS).contains(&p.avg_fps) {
                return Err(ValidationError("avg_fps out of range"));
            }
            if !p.low1_fps.is_finite() || !(0.0..=MAX_FPS).contains(&p.low1_fps) {
                return Err(ValidationError("low1_fps out of range"));
            }
            if p.frames > MAX_FRAMES {
                return Err(ValidationError("frames out of range"));
            }
            if p.peak_ram_mb > MAX_RAM_MB {
                return Err(ValidationError("peak_ram_mb out of range"));
            }
            if p.resolution[0] > MAX_DIMENSION || p.resolution[1] > MAX_DIMENSION {
                return Err(ValidationError("resolution out of range"));
            }
            if p.render_distance > MAX_RENDER_DISTANCE {
                return Err(ValidationError("render_distance out of range"));
            }
            let mode = clean_short_str(p.mode, MAX_STRING_CHARS)?;
            if !matches!(mode.as_str(), "" | "singleplayer" | "multiplayer" | "menu") {
                return Err(ValidationError("invalid performance mode"));
            }
            Ok(ValidatedEvent::Performance(
                meta,
                PerformanceData {
                    minutes: p.minutes,
                    frames: p.frames,
                    avg_fps: p.avg_fps,
                    low1_fps: p.low1_fps,
                    peak_ram_mb: p.peak_ram_mb,
                    resolution_w: p.resolution[0],
                    resolution_h: p.resolution[1],
                    render_distance: p.render_distance,
                    shader_pack: p.shader_pack,
                    distant_terrain: p.distant_terrain,
                    mode,
                },
            ))
        }
        "hardware" => {
            let h: RawHardware = serde_json::from_value(raw.data)
                .map_err(|_| ValidationError("invalid hardware"))?;
            let os_version = clean_short_str(h.os_version, MAX_STRING_CHARS)?;
            let cpu = clean_short_str(h.cpu, MAX_STRING_CHARS)?;
            let gpu = clean_short_str(h.gpu, MAX_STRING_CHARS)?;
            let gpu_vendor = clean_short_str(h.gpu_vendor, MAX_STRING_CHARS)?;
            let gpu_driver = clean_short_str(h.gpu_driver, MAX_STRING_CHARS)?;
            if h.cpu_threads > MAX_CPU_THREADS {
                return Err(ValidationError("cpu_threads out of range"));
            }
            if h.ram_mb > MAX_RAM_MB {
                return Err(ValidationError("ram_mb out of range"));
            }
            if h.vram_mb > MAX_VRAM_MB {
                return Err(ValidationError("vram_mb out of range"));
            }
            if h.display[0] > MAX_DIMENSION || h.display[1] > MAX_DIMENSION {
                return Err(ValidationError("display out of range"));
            }
            if h.refresh_hz > MAX_REFRESH_HZ {
                return Err(ValidationError("refresh_hz out of range"));
            }
            Ok(ValidatedEvent::Hardware(
                meta,
                HardwareData {
                    os_version,
                    cpu,
                    cpu_threads: h.cpu_threads,
                    ram_mb: h.ram_mb,
                    gpu,
                    gpu_vendor,
                    gpu_driver,
                    vram_mb: h.vram_mb,
                    display_w: h.display[0],
                    display_h: h.display[1],
                    refresh_hz: h.refresh_hz,
                },
            ))
        }
        _ => Ok(ValidatedEvent::Ignored),
    }
}

fn check_short_str(s: &str, max_chars: usize) -> Result<(), ValidationError> {
    if s.chars().count() > max_chars {
        return Err(ValidationError("string exceeds maximum length"));
    }
    if s.chars().any(|c| c.is_control() && c != '\t') {
        return Err(ValidationError("string contains control characters"));
    }
    Ok(())
}

fn clean_short_str(s: String, max_chars: usize) -> Result<String, ValidationError> {
    check_short_str(&s, max_chars)?;
    Ok(s.trim().to_owned())
}

fn is_valid_os(os: &str) -> bool {
    matches!(
        os,
        "linux" | "windows" | "macos" | "android" | "ios" | "freebsd"
    )
}

fn is_valid_arch(arch: &str) -> bool {
    matches!(arch, "x86_64" | "aarch64" | "x86" | "arm")
}

fn is_valid_build(build: &str) -> bool {
    matches!(build, "" | "release" | "debug")
}

/// Validates and canonicalizes a UUID (hyphenated 36-char or undashed 32-char hex)
/// into lowercase `8-4-4-4-12` form.
pub fn parse_uuid(input: &str) -> Option<String> {
    let trimmed = input.trim();
    let bytes = trimmed.as_bytes();
    let mut hex = [0u8; 32];
    match bytes.len() {
        36 => {
            if bytes[8] != b'-' || bytes[13] != b'-' || bytes[18] != b'-' || bytes[23] != b'-' {
                return None;
            }
            let mut out = 0;
            for (i, &b) in bytes.iter().enumerate() {
                if matches!(i, 8 | 13 | 18 | 23) {
                    continue;
                }
                if !b.is_ascii_hexdigit() {
                    return None;
                }
                hex[out] = b.to_ascii_lowercase();
                out += 1;
            }
        }
        32 => {
            for (i, &b) in bytes.iter().enumerate() {
                if !b.is_ascii_hexdigit() {
                    return None;
                }
                hex[i] = b.to_ascii_lowercase();
            }
        }
        _ => return None,
    }
    let mut out = String::with_capacity(36);
    for (i, &b) in hex.iter().enumerate() {
        if matches!(i, 8 | 12 | 16 | 20) {
            out.push('-');
        }
        out.push(b as char);
    }
    Some(out)
}

/// Normalizes a crash summary line into a stable grouping signature by stripping
/// memory addresses (`0x...`), UUIDs, and numbers (including line/column numbers).
///
/// Falls back to the first `panicked at` or non-empty line in `report` when
/// `summary` is empty.
pub fn crash_signature(summary: &str, report: &str) -> String {
    let source = if !summary.trim().is_empty() {
        summary.trim()
    } else {
        report
            .lines()
            .find(|l| l.contains("panicked at"))
            .or_else(|| report.lines().find(|l| !l.trim().is_empty()))
            .map(str::trim)
            .unwrap_or("")
    };

    if source.is_empty() {
        return "<unknown>".to_owned();
    }

    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len().min(MAX_STRING_CHARS));
    let mut i = 0;
    let mut last_was_space = false;

    while i < bytes.len() {
        // Strip UUIDs (`8-4-4-4-12`).
        if i + 36 <= bytes.len()
            && parse_uuid(std::str::from_utf8(&bytes[i..i + 36]).unwrap_or("")).is_some()
        {
            out.push_str("<uuid>");
            i += 36;
            last_was_space = false;
            continue;
        }

        // Strip hex addresses (`0x...` / `0X...`).
        if i + 2 < bytes.len()
            && bytes[i] == b'0'
            && matches!(bytes[i + 1], b'x' | b'X')
            && bytes[i + 2].is_ascii_hexdigit()
        {
            i += 2;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            out.push_str("0x<hex>");
            last_was_space = false;
            continue;
        }

        // Strip decimal numbers (including line:col, thread IDs, byte offsets, indices).
        if bytes[i].is_ascii_digit() {
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            out.push_str("<n>");
            last_was_space = false;
            continue;
        }

        // Advance one UTF-8 scalar value.
        let rest = &source[i..];
        let ch = rest.chars().next().unwrap_or(' ');
        i += ch.len_utf8();

        if ch.is_whitespace() {
            if !last_was_space && !out.is_empty() {
                out.push(' ');
                last_was_space = true;
            }
        } else {
            out.push(ch);
            last_was_space = false;
        }
    }

    let trimmed = out.trim();
    if trimmed.chars().count() <= MAX_STRING_CHARS {
        trimmed.to_owned()
    } else {
        trimmed.chars().take(MAX_STRING_CHARS).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_parses_and_canonicalizes() {
        assert_eq!(
            parse_uuid("00000000-0000-4000-8000-000000000000").as_deref(),
            Some("00000000-0000-4000-8000-000000000000")
        );
        assert_eq!(
            parse_uuid("ABCDEF0123456789ABCDEF0123456789").as_deref(),
            Some("abcdef01-2345-6789-abcd-ef0123456789")
        );
        assert_eq!(parse_uuid("not-a-uuid"), None);
        assert_eq!(parse_uuid("00000000-0000-4000-8000-00000000000g"), None);
    }

    #[test]
    fn crash_signature_strips_numbers_hex_and_uuids() {
        let a = crash_signature(
            "thread 'worker-4' panicked at src/chunk.rs:412:19: index out of bounds: the len is 16 but the index is 32 at 0x7fffa1b2c3d4",
            "",
        );
        let b = crash_signature(
            "thread 'worker-99' panicked at src/chunk.rs:501:8: index out of bounds: the len is 64 but the index is 128 at 0x0000deadbeef",
            "",
        );
        assert_eq!(a, b);
        assert_eq!(
            a,
            "thread 'worker-<n>' panicked at src/chunk.rs:<n>:<n>: index out of bounds: the len is <n> but the index is <n> at 0x<hex>"
        );
    }

    #[test]
    fn unknown_kind_and_future_schema_are_ignored_cleanly() {
        let body = br#"{"schema":2,"install_id":"00000000-0000-4000-8000-000000000000","kind":"hardware","data":{}}"#;
        assert!(matches!(
            parse_and_validate(body),
            Ok(ValidatedEvent::Ignored)
        ));

        let body = br#"{"schema":1,"install_id":"00000000-0000-4000-8000-000000000000","os":"linux","arch":"x86_64","kind":"future_metric","data":{}}"#;
        assert!(matches!(
            parse_and_validate(body),
            Ok(ValidatedEvent::Ignored)
        ));
    }

    #[test]
    fn partial_hardware_payload_is_valid() {
        let body = br#"{"schema":1,"install_id":"00000000-0000-4000-8000-000000000000","client_version":"0.1.0","build":"release","os":"linux","arch":"x86_64","kind":"hardware","sent_at":1765900000,"data":{"gpu":"Test"}}"#;
        match parse_and_validate(body).unwrap() {
            ValidatedEvent::Hardware(meta, hw) => {
                assert_eq!(meta.os, "linux");
                assert_eq!(hw.gpu, "Test");
                assert_eq!(hw.ram_mb, 0);
            }
            other => panic!("expected hardware, got {other:?}"),
        }
    }

    #[test]
    fn rejects_invalid_fps_minutes_and_overlong_strings() {
        let bad_fps = br#"{"schema":1,"install_id":"00000000-0000-4000-8000-000000000000","os":"linux","arch":"x86_64","kind":"performance","data":{"avg_fps":250000.0}}"#;
        assert!(parse_and_validate(bad_fps).is_err());

        let bad_min = br#"{"schema":1,"install_id":"00000000-0000-4000-8000-000000000000","os":"linux","arch":"x86_64","kind":"performance","data":{"minutes":1500.0}}"#;
        assert!(parse_and_validate(bad_min).is_err());

        let long_gpu = "x".repeat(201);
        let bad_str = format!(
            r#"{{"schema":1,"install_id":"00000000-0000-4000-8000-000000000000","os":"linux","arch":"x86_64","kind":"hardware","data":{{"gpu":"{long_gpu}"}}}}"#
        );
        assert!(parse_and_validate(bad_str.as_bytes()).is_err());
    }
}
