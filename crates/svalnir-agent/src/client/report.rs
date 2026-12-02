//! The redacted diagnostics text of a problem report: `svalnir doctor
//! --report` and the "Copy report" button of the Diagnostics screen of the
//! GPUI client.
//!
//! The text has the versions, the capability summary, and the agent state.
//! [`HostIdentity::redact`] replaces the home directory with `~`, and the
//! account name and the host name with placeholders, before a client shows
//! or copies the text. Svalnir sends nothing: the user reviews the text and
//! decides where it goes. `docs/INTERFACES.md` section 15 owns the contract.

use std::path::{Path, PathBuf};

use crate::platform::account::AccountSource as _;

/// The text that replaces an account name.
pub const ACCOUNT_PLACEHOLDER: &str = "<account>";

/// The text that replaces a host name.
pub const HOST_PLACEHOLDER: &str = "<host>";

/// The first line of each report.
pub const REPORT_TITLE: &str = "Svalnir problem report";

/// The line after the title: what the redaction did, so that a reader of
/// the text knows that it is not the raw output.
pub const REDACTION_NOTE: &str = "The home directory is shown as ~, the account name as <account>, and the host name as <host>. Svalnir sent nothing; review the text before you share it.";

/// The values that identify the user and the host, which a report must not
/// have.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostIdentity {
    /// The home directories: the account record and `HOME`, each also in
    /// its canonical form.
    pub homes: Vec<PathBuf>,
    /// The account names: the account record and `USER` or `LOGNAME`.
    pub account_names: Vec<String>,
    /// The host names: the name of `gethostname` and its first label.
    pub host_names: Vec<String>,
}

impl HostIdentity {
    /// The identity of this process: the home directory of the account
    /// record and of `HOME`, the account name of the account record and of
    /// `USER` and `LOGNAME`, and the host name. A value that cannot be read
    /// is left out.
    #[must_use]
    pub fn of_process() -> Self {
        let mut homes: Vec<PathBuf> = Vec::new();
        if let Ok(Some(home)) = crate::platform::account::PasswordDatabase.home_directory() {
            homes.push(home);
        }
        if let Some(home) = std::env::var_os("HOME").filter(|home| !home.is_empty()) {
            homes.push(PathBuf::from(home));
        }
        let mut account_names: Vec<String> = Vec::new();
        if let Ok(Some(name)) = crate::platform::account::account_name() {
            account_names.push(name);
        }
        for variable in ["USER", "LOGNAME"] {
            if let Some(name) = std::env::var_os(variable) {
                account_names.push(name.to_string_lossy().into_owned());
            }
        }
        let host_names: Vec<String> = host_name().into_iter().collect();
        Self::new(homes, account_names, host_names)
    }

    /// An identity of the given values. Each home directory is also kept in
    /// its canonical form, and each host name also as its first label. Empty
    /// values are left out.
    #[must_use]
    pub fn new(homes: Vec<PathBuf>, account_names: Vec<String>, host_names: Vec<String>) -> Self {
        let mut all_homes: Vec<PathBuf> = Vec::new();
        for home in homes {
            let Some(home) = trimmed_home(&home) else {
                continue;
            };
            if let Some(canonical) = std::fs::canonicalize(&home)
                .ok()
                .and_then(|canonical| trimmed_home(&canonical))
            {
                all_homes.push(canonical);
            }
            all_homes.push(home);
        }
        let mut all_hosts: Vec<String> = Vec::new();
        for host in host_names {
            if let Some((label, _)) = host.split_once('.') {
                all_hosts.push(label.to_owned());
            }
            all_hosts.push(host);
        }
        let mut identity = Self {
            homes: all_homes,
            account_names,
            host_names: all_hosts,
        };
        identity.account_names.retain(|name| !name.is_empty());
        identity.host_names.retain(|name| !name.is_empty());
        // The longest value first, so that a value that contains another
        // one is replaced as a whole.
        identity
            .homes
            .sort_by_key(|home| std::cmp::Reverse(home.as_os_str().len()));
        // The text of the path, not `Path` equality, which ignores a
        // trailing separator.
        identity
            .homes
            .dedup_by(|a, b| a.as_os_str() == b.as_os_str());
        for names in [&mut identity.account_names, &mut identity.host_names] {
            names.sort_by_key(|name| std::cmp::Reverse(name.len()));
            names.dedup();
        }
        identity
    }

    /// `text` with each home directory replaced by `~`, and then each
    /// account name and each host name, in any letter case, replaced by
    /// [`ACCOUNT_PLACEHOLDER`] and [`HOST_PLACEHOLDER`]. A home directory is
    /// replaced only where the path ends or goes on with `/`. A name is
    /// replaced also inside a longer word, so that no part of the text keeps
    /// it. A placeholder that an earlier replacement wrote is not changed by
    /// a later one.
    #[must_use]
    pub fn redact(&self, text: &str) -> String {
        let mut out: String = text.to_owned();
        for home in &self.homes {
            out = replace_home(&out, &home.to_string_lossy());
        }
        // Each replacement writes a marker character that no name has, so
        // that a later name cannot match inside an earlier placeholder.
        for name in &self.account_names {
            out = replace_ignoring_case(&out, name, ACCOUNT_MARKER);
        }
        for name in &self.host_names {
            out = replace_ignoring_case(&out, name, HOST_MARKER);
        }
        out.replace(ACCOUNT_MARKER, ACCOUNT_PLACEHOLDER)
            .replace(HOST_MARKER, HOST_PLACEHOLDER)
    }
}

/// The marker of an account placeholder during [`HostIdentity::redact`]: a
/// character of a private use area, which no account name has.
const ACCOUNT_MARKER: &str = "\u{F8F0}";

/// The marker of a host placeholder during [`HostIdentity::redact`].
const HOST_MARKER: &str = "\u{F8F1}";

/// `home` with no trailing separator. `None` for an empty path or the root
/// directory, which a report does not redact.
fn trimmed_home(home: &Path) -> Option<PathBuf> {
    let text = home.to_string_lossy();
    let trimmed: &str = text.trim_end_matches('/');
    (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
}

/// `text` with `home` replaced by `~` where the path ends or goes on with
/// `/`. `/Users/ann` is not replaced in `/Users/anna`.
fn replace_home(text: &str, home: &str) -> String {
    if home.is_empty() {
        return text.to_owned();
    }
    let mut out: String = String::with_capacity(text.len());
    let mut rest: &str = text;
    while let Some(at) = rest.find(home) {
        let after: &str = &rest[at + home.len()..];
        let ends: bool = after
            .chars()
            .next()
            .is_none_or(|next| next == '/' || !(next.is_alphanumeric() || "._-".contains(next)));
        out.push_str(&rest[..at]);
        out.push_str(if ends { "~" } else { home });
        rest = after;
    }
    out.push_str(rest);
    out
}

/// `text` with each occurrence of `needle` replaced by `replacement`, with
/// no regard to the case of the letters. The comparison goes one character
/// at a time with the lower case of each character, so a character whose
/// lower case has a different length moves no match.
fn replace_ignoring_case(text: &str, needle: &str, replacement: &str) -> String {
    let needle: Vec<char> = needle.chars().collect();
    if needle.is_empty() {
        return text.to_owned();
    }
    let characters: Vec<(usize, char)> = text.char_indices().collect();
    let mut out: String = String::with_capacity(text.len());
    let mut index: usize = 0;
    while index < characters.len() {
        let matches: bool = characters.len() - index >= needle.len()
            && needle.iter().enumerate().all(|(offset, wanted)| {
                characters[index + offset]
                    .1
                    .to_lowercase()
                    .eq(wanted.to_lowercase())
            });
        if matches {
            out.push_str(replacement);
            index += needle.len();
        } else {
            out.push(characters[index].1);
            index += 1;
        }
    }
    out
}

/// The host name of `gethostname`. `None` when it cannot be read.
#[cfg(unix)]
fn host_name() -> Option<String> {
    let mut buffer: [libc::c_char; 256] = [0; 256];
    // SAFETY: `buffer` is writable for `buffer.len()` bytes and lives until
    // the end of the function; the call writes at most that many bytes.
    let status: libc::c_int = unsafe { libc::gethostname(buffer.as_mut_ptr(), buffer.len()) };
    if status != 0 {
        return None;
    }
    // A name that fills the buffer may have no terminating zero.
    buffer[buffer.len() - 1] = 0;
    // SAFETY: the last byte of `buffer` is zero, so the string ends in it.
    let name: &std::ffi::CStr = unsafe { std::ffi::CStr::from_ptr(buffer.as_ptr()) };
    let name: String = name.to_string_lossy().into_owned();
    (!name.is_empty()).then_some(name)
}

#[cfg(not(unix))]
fn host_name() -> Option<String> {
    None
}

/// The largest part of the end of one log file in a report: 16 KiB.
pub const LOG_END_BYTES: u64 = 16 * 1024;

/// The body of the report section of the agent log: for the earlier file
/// ([`earlier_log_path`](crate::runtime::log_file::earlier_log_path)) and
/// then for the file at `log`, one line with the path and then at most the
/// last [`LOG_END_BYTES`] of the file, from the start of a line. Each
/// control character other than a line feed and a tab is escaped. A file
/// that is absent or that cannot be read as a regular file has one line
/// that says so. The caller redacts the text ([`render`]).
#[must_use]
pub fn agent_log_section(log: &Path) -> String {
    let earlier: PathBuf = crate::runtime::log_file::earlier_log_path(log);
    let mut out: String = String::new();
    for path in [earlier.as_path(), log] {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&path.display().to_string());
        match log_end(path, LOG_END_BYTES) {
            Ok(None) => out.push_str(": absent\n"),
            Ok(Some((text, whole))) => {
                out.push_str(if whole {
                    ": the whole file\n"
                } else {
                    ": the end of the file\n"
                });
                out.push_str(&escape_controls(&text));
                if !text.is_empty() && !text.ends_with('\n') {
                    out.push('\n');
                }
            }
            Err(error) => {
                let reason: String = format!(": not read ({:?})\n", error.kind());
                out.push_str(&reason);
            }
        }
    }
    out
}

/// At most the last `limit` bytes of the regular file at `path`, from the
/// start of a line, and whether that is the whole file. `None` when no
/// file has the path. A symbolic link at `path` is not followed.
fn log_end(path: &Path, limit: u64) -> std::io::Result<Option<(String, bool)>> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    use std::os::unix::fs::OpenOptionsExt as _;

    let mut file: std::fs::File = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    let start: u64 = metadata.len().saturating_sub(limit);
    let whole: bool = start == 0;
    // One byte before the part shows whether the part starts at a line.
    let read_from: u64 = start.saturating_sub(1);
    file.seek(SeekFrom::Start(read_from))?;
    let mut bytes: Vec<u8> = Vec::new();
    file.take(limit.saturating_add(start - read_from))
        .read_to_end(&mut bytes)?;
    // A part that starts inside a line starts at the next line.
    let from: usize = if whole {
        0
    } else {
        bytes
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(bytes.len(), |at| at + 1)
    };
    Ok(Some((
        String::from_utf8_lossy(&bytes[from..]).into_owned(),
        whole,
    )))
}

/// `text` with each control character other than a line feed and a tab
/// written as its Unicode escape.
fn escape_controls(text: &str) -> String {
    let mut out: String = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control() && character != '\n' && character != '\t' {
            out.extend(character.escape_unicode());
        } else {
            out.push(character);
        }
    }
    out
}

/// The text of a report: [`REPORT_TITLE`], [`REDACTION_NOTE`], and each
/// section with its title. The titles and the sections are redacted with
/// `identity`; the fixed first two lines are not, so a short name does not
/// change them.
#[must_use]
pub fn render(sections: &[(&str, String)], identity: &HostIdentity) -> String {
    let mut text: String = format!("{REPORT_TITLE}\n{REDACTION_NOTE}\n");
    for (title, body) in sections {
        text.push('\n');
        text.push_str("== ");
        text.push_str(&identity.redact(title));
        text.push_str(" ==\n");
        text.push_str(identity.redact(body).trim_end());
        text.push('\n');
    }
    text
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{
        ACCOUNT_PLACEHOLDER, HOST_PLACEHOLDER, HostIdentity, LOG_END_BYTES, agent_log_section,
        render,
    };

    fn fixture() -> HostIdentity {
        HostIdentity::new(
            vec![PathBuf::from("/Users/fixture.person")],
            vec!["fixture.person".to_owned()],
            vec!["Fixture-MacBook.local".to_owned()],
        )
    }

    #[test]
    fn the_home_the_account_and_the_host_are_not_in_the_text() {
        let text: String = render(
            &[(
                "Agent",
                "State directory: /Users/fixture.person/Library/Application Support/Svalnir\n\
                 Log: /Users/fixture.person/Library/Logs/Svalnir/agent.log\n\
                 Owner: FIXTURE.PERSON on fixture-macbook.local (Fixture-MacBook)\n"
                    .to_owned(),
            )],
            &fixture(),
        );
        let lower: String = text.to_lowercase();
        assert!(!lower.contains("fixture.person"), "{text}");
        assert!(!lower.contains("fixture-macbook"), "{text}");
        assert!(!text.contains("/Users/"), "{text}");
        assert!(
            text.contains("State directory: ~/Library/Application Support/Svalnir"),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "Owner: {ACCOUNT_PLACEHOLDER} on {HOST_PLACEHOLDER} ({HOST_PLACEHOLDER})"
            )),
            "{text}"
        );
        assert!(text.starts_with("Svalnir problem report\n"), "{text}");
    }

    #[test]
    fn a_name_inside_a_word_is_replaced_and_other_text_stays() {
        let identity = HostIdentity::new(Vec::new(), vec!["ann".to_owned()], Vec::new());
        assert_eq!(
            identity.redact("Joanna and ANN, über"),
            "Jo<account>a and <account>, über"
        );
    }

    #[test]
    fn letters_whose_lower_case_has_another_length_do_not_move_a_match() {
        let identity = HostIdentity::new(Vec::new(), vec!["ann".to_owned()], Vec::new());
        assert_eq!(
            identity.redact("\u{212A}ann\u{130}\u{130}"),
            "\u{212A}<account>\u{130}\u{130}"
        );
        assert_eq!(
            identity.redact("\u{212A}\u{212A}ann\u{130}\u{130}\u{130}\u{130}"),
            "\u{212A}\u{212A}<account>\u{130}\u{130}\u{130}\u{130}"
        );
        assert_eq!(identity.redact("\u{130} ANN"), "\u{130} <account>");
    }

    #[test]
    fn a_home_with_a_trailing_separator_and_a_longer_folder() {
        let identity = HostIdentity::new(
            vec![PathBuf::from("/Users/ann.smith/")],
            Vec::new(),
            Vec::new(),
        );
        assert_eq!(
            identity.redact("State: /Users/ann.smith/Library\nHome: /Users/ann.smith"),
            "State: ~/Library\nHome: ~"
        );
        let identity = HostIdentity::new(vec![PathBuf::from("/Users/ann")], Vec::new(), Vec::new());
        assert_eq!(
            identity.redact("/Users/anna/x and /Users/ann/x"),
            "/Users/anna/x and ~/x"
        );
    }

    #[test]
    fn a_later_name_does_not_change_a_placeholder_or_the_fixed_lines() {
        let identity = HostIdentity::new(
            Vec::new(),
            vec!["sv".to_owned()],
            vec!["count.local".to_owned()],
        );
        let text: String = render(&[("Agent", "sv on count".to_owned())], &identity);
        assert!(text.contains("<account> on <host>"), "{text}");
        assert!(text.starts_with("Svalnir problem report\n"), "{text}");
        assert!(!text.contains("<<"), "{text}");
    }

    #[test]
    fn empty_values_change_nothing() {
        let identity = HostIdentity::new(
            vec![PathBuf::new(), PathBuf::from("/")],
            vec![String::new()],
            vec![String::new()],
        );
        assert_eq!(identity.redact("/a/b"), "/a/b");
    }

    #[test]
    fn the_identity_of_the_process_is_not_in_its_report() {
        let identity: HostIdentity = HostIdentity::of_process();
        let mut raw: String = String::new();
        for home in &identity.homes {
            raw.push_str(&home.to_string_lossy());
            raw.push('\n');
        }
        for name in identity.account_names.iter().chain(&identity.host_names) {
            raw.push_str(name);
            raw.push('\n');
        }
        let text: String = render(&[("Values", raw)], &identity);
        let lower: String = text.to_lowercase();
        for name in identity.account_names.iter().chain(&identity.host_names) {
            assert!(!lower.contains(&name.to_lowercase()), "{name}");
        }
        for home in &identity.homes {
            assert!(
                !text.contains(&*home.to_string_lossy()),
                "{}",
                home.display()
            );
        }
    }

    #[test]
    fn the_log_section_has_the_end_of_both_files_with_the_controls_escaped() {
        let directory = tempfile::tempdir().unwrap();
        let log = directory.path().join("agent.log");
        // No file yet: each one is absent.
        let text: String = agent_log_section(&log);
        assert!(text.contains("agent.log.1: absent\n"), "{text}");
        assert!(text.contains("agent.log: absent\n"), "{text}");

        std::fs::write(
            directory.path().join("agent.log.1"),
            "earlier \u{1b}[31mred\n",
        )
        .unwrap();
        // A file longer than the limit: only its end, from a line start.
        let mut content: String = String::from("first line that is cut\n");
        let filler: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde\n";
        while u64::try_from(content.len()).unwrap() < LOG_END_BYTES + 100 {
            content.push_str(filler);
        }
        content.push_str("last line\n");
        std::fs::write(&log, &content).unwrap();
        let text: String = agent_log_section(&log);
        let earlier_at: usize = text.find("agent.log.1: the whole file\n").unwrap();
        let current_at: usize = text.find("agent.log: the end of the file\n").unwrap();
        assert!(earlier_at < current_at, "{text}");
        assert!(text.contains("earlier \\u{1b}[31mred\n"), "{text}");
        assert!(!text.contains('\u{1b}'), "{text}");
        assert!(!text.contains("first line"), "{text}");
        assert!(text.ends_with("last line\n"), "{text}");
        let current: &str = &text[current_at..];
        let body: &str = current.split_once('\n').unwrap().1;
        assert!(
            u64::try_from(body.len()).unwrap() <= LOG_END_BYTES,
            "{}",
            body.len()
        );
        assert!(body.starts_with(filler), "{body}");
    }

    #[test]
    fn a_log_path_that_is_a_symbolic_link_is_not_read() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("secret.txt");
        std::fs::write(&target, "secret\n").unwrap();
        let log = directory.path().join("agent.log");
        std::os::unix::fs::symlink(&target, &log).unwrap();
        let text: String = agent_log_section(&log);
        assert!(!text.contains("secret\n"), "{text}");
        assert!(text.contains("agent.log: not read"), "{text}");
    }
}
