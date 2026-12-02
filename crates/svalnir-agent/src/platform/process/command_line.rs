//! The command line of one process generation, read on request (`GUI-09`,
//! `docs/RESOURCE_MODEL.md` section 11, "Command line on request").
//!
//! A person asks for the command line of one process in `processes show
//! --command-line` or in the process detail of the window. The collector
//! reads the arguments of that one process generation at the time of the
//! request, checks the identity evidence of the PID before and after the
//! query, and reads no environment string. The value is not stored, not
//! logged, and not a policy input: [`CommandLine`] has no `Serialize`
//! implementation of its own, and its `Debug` form has no argument text.

use svalnir_core::file::LosslessPath;
use svalnir_core::observation::UnavailableReason;
use svalnir_core::process::ProcessIdentity;

use super::context::generation_mismatch;
use super::{ProcessCollector, ProcessSource, RawArguments};

/// The most bytes of the argument area that the collector reads: the
/// `kern.argmax` value of macOS 27, 1 MiB.
pub const MAX_COMMAND_LINE_BYTES: usize = 1024 * 1024;

/// The command line of one process generation.
#[derive(Clone, PartialEq, Eq)]
pub struct CommandLine {
    /// Each argument, `argv[0]` first, as bytes with no NUL.
    pub arguments: Vec<Vec<u8>>,
    /// The argument area is longer than the bound, so the list is not
    /// complete.
    pub truncated: bool,
}

impl std::fmt::Debug for CommandLine {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CommandLine")
            .field("count", &self.arguments.len())
            .field("truncated", &self.truncated)
            .finish_non_exhaustive()
    }
}

impl CommandLine {
    /// Each argument as a display label: a control character is `\u{..}`
    /// and a byte that is not valid UTF-8 is `\xNN`. Do not use a label to
    /// run a command.
    #[must_use]
    pub fn labels(&self) -> Vec<String> {
        self.arguments
            .iter()
            .map(|argument| {
                if argument.is_empty() {
                    return String::new();
                }
                LosslessPath::from_bytes(argument.clone())
                    .map_or_else(|_| String::new(), |label| label.display_label())
            })
            .collect()
    }

    /// The command line as one line for a person: each argument as a
    /// display label, with single quotes around an argument that is empty
    /// or has a space, a quote, or a shell character.
    #[must_use]
    pub fn display(&self) -> String {
        self.labels()
            .into_iter()
            .map(|label| {
                let plain: bool = !label.is_empty()
                    && label.chars().all(|character| {
                        character.is_alphanumeric()
                            || matches!(
                                character,
                                '/' | '.' | '-' | '_' | '=' | ':' | ',' | '+' | '@' | '%'
                            )
                    });
                if plain {
                    label
                } else {
                    format!("'{}'", label.replace('\'', "'\\''"))
                }
            })
            .collect::<Vec<String>>()
            .join(" ")
    }
}

impl<S: ProcessSource> ProcessCollector<S> {
    /// Reads the command line of the process generation `identity` now.
    ///
    /// A process of another user gives `permission_denied` with no query. A
    /// PID whose identity evidence is not that of `identity`, before or
    /// after the query, gives `identity_changed`, or `resource_gone` for a
    /// process that exited, so a reused PID never gives the arguments of
    /// another process.
    ///
    /// # Errors
    ///
    /// Returns the reason when the command line is not available.
    pub fn collect_command_line(
        &self,
        identity: &ProcessIdentity,
    ) -> Result<CommandLine, UnavailableReason> {
        let source: &S = self.source();
        if identity.uid != source.effective_uid() {
            return Err(UnavailableReason::PermissionDenied);
        }
        if let Some(reason) = generation_mismatch(identity, source.process_info(identity.pid)) {
            return Err(reason);
        }
        let arguments: Result<RawArguments, _> =
            source.arguments(identity.pid, MAX_COMMAND_LINE_BYTES);
        // The PID can name another process after the query. Then the
        // arguments can be of that process, so none is reported.
        if let Some(reason) = generation_mismatch(identity, source.process_info(identity.pid)) {
            return Err(reason);
        }
        let raw: RawArguments = arguments.map_err(super::QueryFailure::reason)?;
        Ok(CommandLine {
            arguments: raw.values,
            truncated: raw.truncated,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::CommandLine;

    #[test]
    fn the_display_quotes_what_a_shell_reads_differently_and_debug_has_no_text() {
        let line = CommandLine {
            arguments: vec![
                b"/usr/bin/env".to_vec(),
                b"node".to_vec(),
                b"server.js".to_vec(),
                b"--name=a b".to_vec(),
                b"it's".to_vec(),
                Vec::new(),
                vec![0xff, b'x'],
            ],
            truncated: false,
        };
        assert_eq!(
            line.display(),
            r"/usr/bin/env node server.js '--name=a b' 'it'\''s' '' '\xffx'"
        );
        let debug: String = format!("{line:?}");
        assert!(!debug.contains("server.js"), "{debug}");
        assert!(debug.contains("count: 7"), "{debug}");
    }
}
