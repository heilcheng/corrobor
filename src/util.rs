//! Small shared helpers: hashing, timestamps, text.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex(h.finalize().as_slice())
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y, m, d)
}

fn parts(t: SystemTime) -> (i64, i64, i64, i64, i64, i64) {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let rem = secs.rem_euclid(86_400);
    (y, m, d, rem / 3600, (rem % 3600) / 60, rem % 60)
}

/// UTC timestamp, e.g. `2026-11-29T04:15:00Z`.
pub fn rfc3339(t: SystemTime) -> String {
    let (y, m, d, hh, mm, ss) = parts(t);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

pub fn now_rfc3339() -> String {
    rfc3339(SystemTime::now())
}

/// UTC timestamp with microseconds, e.g. `2026-11-29T04:15:00.123456Z`.
pub fn now_rfc3339_micros() -> String {
    let now = SystemTime::now();
    let micros = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_micros())
        .unwrap_or(0);
    let base = rfc3339(now);
    format!("{}.{micros:06}Z", base.trim_end_matches('Z'))
}

/// A sortable key for a timestamp or an id that starts with one, so values written with and
/// without a fractional second compare by the instant they name. `2026-11-29T04:15:00Z`,
/// `2026-11-29T04:15:00.5Z` and `20261129T041500500000Z-audit-ab12` all work.
pub fn time_key(s: &str) -> String {
    let digits: String = s
        .chars()
        .take_while(|c| *c != 'Z')
        .filter(|c| c.is_ascii_digit())
        .collect();
    // Date and time are 14 digits; whatever follows is the fraction of a second.
    let (base, frac) = digits.split_at(digits.len().min(14));
    format!("{base:0<14}{frac:0<9}")
}

/// A sortable id such as `20261129T041500123456Z-audit-3f9a`: the time to the microsecond,
/// then a salt, so reports made in the same second still order by when they were made.
pub fn new_id(kind: &str) -> String {
    let now = SystemTime::now();
    let (y, m, d, hh, mm, ss) = parts(now);
    let since = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let salt = sha256_hex(format!("{}-{}", since.as_nanos(), std::process::id()).as_bytes());
    format!(
        "{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}{:06}Z-{kind}-{}",
        since.subsec_micros(),
        &salt[..4]
    )
}

fn random_hex(bytes: usize) -> String {
    use std::io::Read;
    let mut buf = vec![0u8; bytes];
    let from_os = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .is_ok();
    if !from_os {
        // No OS source: fall back on time, process id and a stack address.
        let marker = 0u8;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seed = format!("{nanos}-{}-{:p}", std::process::id(), &marker);
        buf = sha256_hex(seed.as_bytes()).bytes().take(bytes).collect();
    }
    hex(&buf)
}

/// Create a new, empty directory with an unpredictable name under the system temporary
/// directory. It is created exclusively, so an existing path (or a symlink planted at it) is
/// never reused, and on Unix only its owner can enter it. The caller removes it.
pub fn private_temp_dir(prefix: &str) -> std::io::Result<std::path::PathBuf> {
    let base = std::env::temp_dir();
    let mut last = None;
    for _ in 0..16 {
        let path = base.join(format!("{prefix}-{}", random_hex(12)));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("could not create a temporary directory")))
}

/// Truncate on a character boundary, marking the cut.
/// Quote one argument so a shell reads it back as the same single word.
pub fn shell_quote(arg: &str) -> String {
    let plain = !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c));
    if plain {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

/// A command line as a shell would need it typed, with each argument quoted.
pub fn shell_join(args: &[String]) -> String {
    args.iter()
        .map(|a| shell_quote(a))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let cut: String = s.chars().take(max).collect();
    format!("{cut}…")
}

/// Make control characters visible, so text taken from a repository or a transcript cannot
/// drive the terminal: `\x1b` for ESC, `\n` for a newline, `\u{202e}` for a bidi override.
pub fn visible(s: &str) -> String {
    escape(s, false)
}

/// Like [`visible`], but keeps line breaks and tabs: for messages that are laid out in lines
/// by the tool itself.
pub fn visible_lines(s: &str) -> String {
    escape(s, true)
}

fn escape(s: &str, keep_lines: bool) -> String {
    if !s.chars().any(is_unsafe_char) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\n' | '\t' if keep_lines => out.push(c),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if is_unsafe_char(c) && (c as u32) < 0x100 => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c if is_unsafe_char(c) => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{2028}' | '\u{2029}')
}

/// Collapse runs of whitespace so multi-line text reads on one line.
pub fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Path relative to `root`, with forward slashes. `None` when `path` is outside `root`.
pub fn rel_slash(path: &Path, root: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let s = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");
    Some(s)
}

pub fn short(id: &str) -> &str {
    let end = id.char_indices().nth(8).map(|(i, _)| i).unwrap_or(id.len());
    &id[..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn formats_known_instants() {
        assert_eq!(rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        let t = UNIX_EPOCH + Duration::from_secs(1_795_881_600);
        assert_eq!(rfc3339(t), "2026-11-28T16:00:00Z");
        let leap = UNIX_EPOCH + Duration::from_secs(1_709_164_800);
        assert_eq!(rfc3339(leap), "2024-02-29T00:00:00Z");
    }

    #[test]
    fn quotes_shell_arguments() {
        assert_eq!(shell_quote("pytest"), "pytest");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(
            shell_join(&["pytest".into(), "-k".into(), "not slow".into()]),
            "pytest -k 'not slow'"
        );
    }

    #[test]
    fn private_temp_dirs_are_exclusive_and_unpredictable() {
        let a = private_temp_dir("corrobor-test").unwrap();
        let b = private_temp_dir("corrobor-test").unwrap();
        assert_ne!(a, b);
        let name = a.file_name().unwrap().to_string_lossy().into_owned();
        assert!(!name.contains(&std::process::id().to_string()));
        assert!(name.len() > "corrobor-test-".len() + 16);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&a).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "{mode:o}");
        }
        std::fs::remove_dir(&a).unwrap();
        std::fs::remove_dir(&b).unwrap();
    }

    #[test]
    fn time_keys_order_by_instant() {
        let a = time_key("2026-11-29T04:15:00Z");
        let b = time_key("2026-11-29T04:15:00.000500Z");
        let c = time_key("2026-11-29T04:15:01Z");
        assert!(a < b && b < c);
        assert_eq!(time_key("20261129T041500000500Z-audit-ab12"), b);
        assert_eq!(time_key("20261129T041500Z-check-ab12"), a);
        let first = new_id("audit");
        std::thread::sleep(std::time::Duration::from_millis(2));
        let second = new_id("check");
        assert!(time_key(&first) < time_key(&second));
    }

    #[test]
    fn control_characters_become_visible() {
        assert_eq!(visible("plain é text"), "plain é text");
        assert_eq!(visible("a\x1b[2Jb"), "a\\x1b[2Jb");
        assert_eq!(visible("a\nb\tc\r"), "a\\nb\\tc\\r");
        assert_eq!(visible("\u{9b}x\u{202e}"), "\\x9bx\\u{202e}");
    }

    #[test]
    fn hashes_and_truncates() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(truncate("héllo wörld", 5), "héllo…");
        assert_eq!(one_line("a\n  b\tc"), "a b c");
    }
}
