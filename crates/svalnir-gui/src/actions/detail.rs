//! The process detail of the window (`GUI-01`, `GUI-09`): the executables
//! of one process or of one application group with their hard protection
//! and the configured protections that cover them, and the command line of
//! one process generation on request.
//!
//! The detail is read on request, on a background thread, from a new
//! process reading and the configuration in effect. The command line is
//! read only when the user asks for it, for the process generation that the
//! detail read; the window shows it and keeps it only while the dialog is
//! open. It is not stored, not logged, and not a policy input.

use crate::data::records::Protection;

/// What a detail dialog shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetailSubject {
    /// One process of a row of Memory, by its process ID at the time of the
    /// row.
    Process {
        /// The process ID.
        pid: i32,
        /// The start time of the generation of the row, when the row has
        /// it. The detail then shows that generation only, so a reused
        /// process ID never shows another process.
        start_time: Option<u64>,
        /// The name of the row.
        name: String,
    },
    /// The verified members of one application or job instance.
    Group {
        /// The instance identity.
        instance: String,
        /// The name of the group.
        name: String,
    },
}

impl DetailSubject {
    /// The title of the dialog.
    #[must_use]
    pub fn title(&self) -> String {
        match self {
            Self::Process { pid, name, .. } => format!("Process {name} (PID {pid})"),
            Self::Group { name, .. } => format!("Group {name}"),
        }
    }
}

/// One executable of a detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutableRow {
    /// The path for display.
    pub label: String,
    /// The path as configuration text, when the path is valid UTF-8 and
    /// absolute: only such a path can be an entry of
    /// `[protections].protected_executable_paths`.
    pub path: Option<String>,
    /// The hard protection of the process or of the group.
    pub hard: Protection,
    /// The entries of `[protections].protected_executable_paths` that
    /// cover the executable.
    pub configured: Vec<String>,
}

/// The controls of one executable row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtectionControl {
    /// A hard protection applies, or its result is not known: no control,
    /// and the reason.
    None(&'static str),
    /// No configured entry covers the executable: "Protect this
    /// executable" adds its path.
    Protect(String),
    /// Configured entries cover the executable: "Remove protection" for
    /// each one.
    Remove(Vec<String>),
    /// The path cannot be written in the configuration.
    NotWritable,
}

impl ExecutableRow {
    /// The control of the row (`GUI-01`). A hard protection has no control
    /// and shows its reason.
    #[must_use]
    pub fn control(&self) -> ProtectionControl {
        match self.hard {
            Protection::Protected { reason } => return ProtectionControl::None(reason.text()),
            Protection::Unknown { cause } => return ProtectionControl::None(cause.text()),
            Protection::NotProtected => {}
        }
        if !self.configured.is_empty() {
            return ProtectionControl::Remove(self.configured.clone());
        }
        self.path
            .clone()
            .map_or(ProtectionControl::NotWritable, ProtectionControl::Protect)
    }
}

/// The detail of one process or of one group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessDetail {
    /// The process generation of a process detail: its process ID and its
    /// start time, for the command line.
    pub generation: Option<(i32, u64)>,
    /// The executables, each once.
    pub executables: Vec<ExecutableRow>,
    /// A sentence when the configuration in effect is not known, so no
    /// configured protection is shown.
    pub note: Option<String>,
}

/// The command line of one process generation, as the dialog shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandLineState {
    /// The read runs.
    Reading,
    /// The line, with quotes where a shell reads an argument differently,
    /// and whether the argument area was longer than the bound.
    Read {
        /// The line.
        line: String,
        /// The line is not complete.
        truncated: bool,
    },
    /// No line: the reason.
    Unavailable(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::records::{ProtectionReason, UnknownCause};

    fn row(hard: Protection, configured: &[&str], path: Option<&str>) -> ExecutableRow {
        ExecutableRow {
            label: "x".to_owned(),
            path: path.map(str::to_owned),
            hard,
            configured: configured.iter().map(|entry| (*entry).to_owned()).collect(),
        }
    }

    #[test]
    fn a_hard_protected_row_has_no_control_and_says_why() {
        let protected = row(
            Protection::Protected {
                reason: ProtectionReason::SystemLocation,
            },
            &["/usr/bin"],
            Some("/usr/bin/python3"),
        );
        assert_eq!(
            protected.control(),
            ProtectionControl::None("The executable is in a system location")
        );
        let unknown = row(
            Protection::Unknown {
                cause: UnknownCause::NoExecutableEvidence,
            },
            &[],
            None,
        );
        assert!(matches!(unknown.control(), ProtectionControl::None(_)));
    }

    #[test]
    fn a_row_offers_protect_or_remove_for_the_entries_that_cover_it() {
        assert_eq!(
            row(Protection::NotProtected, &[], Some("/opt/a/run")).control(),
            ProtectionControl::Protect("/opt/a/run".to_owned())
        );
        assert_eq!(
            row(Protection::NotProtected, &["/opt/a"], Some("/opt/a/run")).control(),
            ProtectionControl::Remove(vec!["/opt/a".to_owned()])
        );
        assert_eq!(
            row(Protection::NotProtected, &[], None).control(),
            ProtectionControl::NotWritable
        );
    }
}
