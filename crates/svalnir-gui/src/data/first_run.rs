pub mod monitoring;
use super::records::{CapabilityLevel, CapabilityRow, Need};
use crate::actions::ActionState;
use monitoring::Monitoring;
use std::{
    fmt::Debug,
    path::{Path, PathBuf},
    sync::Mutex,
    time::SystemTime,
};
use svalnir_core::config::MonitoringSchedule;

/// The state of the link of the CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkStep {
    /// No object is at `~/.local/bin/svalnir`.
    Absent,
    /// The link to the executable of this installation is there.
    Linked,
    /// A different object is there; the sentence names it.
    Occupied(String),
    /// The link cannot be made: no usable executable, or no home directory.
    Unavailable(String),
}

/// What the first-run view shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstRunSnapshot {
    /// When the port read the steps.
    pub captured_at: SystemTime,
    /// The state directory exists.
    pub state_directory: bool,
    pub monitoring: Monitoring,
    /// The capabilities of the window that are not available, with their
    /// fix. Informational rows are left out.
    pub capabilities: Vec<CapabilityRow>,
    /// The folders of the list of usual names that exist in the home
    /// directory.
    pub project_folders: Vec<String>,
    /// The search roots of the revision in effect.
    pub search_roots: Vec<String>,
    /// The link of the CLI.
    pub link: LinkStep,
    /// The path of the link, for the view.
    pub link_path: Option<PathBuf>,
}

impl FirstRunSnapshot {
    /// Whether the view replaces Overview: no state directory, or no
    /// installed agent.
    #[must_use]
    pub fn needed(&self) -> bool {
        !self.state_directory || !self.monitoring.healthy()
    }

    /// The folders that the view proposes: the candidates that the revision
    /// in effect does not have.
    #[must_use]
    pub fn proposed_folders(&self) -> Vec<String> {
        self.project_folders
            .iter()
            .filter(|folder| {
                !svalnir_agent::client::setup::contains_root(&self.search_roots, folder)
            })
            .cloned()
            .collect()
    }
}

/// The reads and the writes of the first-run view. The methods can block;
/// the view calls them on a background thread.
pub trait FirstRunPort: Send + Sync + Debug {
    /// Reads the steps.
    fn read(&self) -> FirstRunSnapshot;
    fn monitoring(&self) -> Monitoring {
        self.read().monitoring
    }
    fn start(&self, _expected: &Monitoring) -> ActionState {
        ActionState::refused("not_available")
    }
    fn set_schedule(&self, _revision: u64, _schedule: &MonitoringSchedule) -> ActionState {
        ActionState::refused("not_available")
    }
    /// Activates a revision with `roots` added to
    /// `[cleanup.projects].search_roots`, as `svalnir setup` does after an
    /// approval. Returns the state of the control.
    fn add_search_roots(&self, roots: &[String]) -> ActionState;
    /// Makes the link of the CLI, as `svalnir cli link` does.
    fn link_cli(&self) -> ActionState;
    /// The home directory, for a folder of the picker. `None` when it is not
    /// known.
    fn home(&self) -> Option<PathBuf>;
}

/// The name of a folder of the picker as a search root: a path relative to
/// `home` with no `..`. `None` for a folder outside the home directory, and
/// for the home directory itself.
#[must_use]
pub fn search_root_of(folder: &Path, home: &Path) -> Option<String> {
    let relative: &Path = folder.strip_prefix(home).ok()?;
    let plain: bool = relative
        .components()
        .all(|part| matches!(part, std::path::Component::Normal(_)));
    if !plain || relative.as_os_str().is_empty() {
        return None;
    }
    relative.to_str().map(str::to_owned)
}

/// The port of a source with no first run: each step is done, so the view
/// does not replace Overview.
#[derive(Debug, Default)]
pub struct DonePort;

impl FirstRunPort for DonePort {
    fn read(&self) -> FirstRunSnapshot {
        FirstRunSnapshot {
            captured_at: SystemTime::now(),
            state_directory: true,
            monitoring: Monitoring::fixture(true),
            capabilities: Vec::new(),
            project_folders: Vec::new(),
            search_roots: Vec::new(),
            link: LinkStep::Linked,
            link_path: None,
        }
    }

    fn add_search_roots(&self, _roots: &[String]) -> ActionState {
        ActionState::refused("not_available")
    }

    fn link_cli(&self) -> ActionState {
        ActionState::refused("not_available")
    }

    fn home(&self) -> Option<PathBuf> {
        None
    }
}

/// The state of the first run of a fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixtureFirstRun {
    /// Each step is done: Overview shows.
    Complete,
    /// No state directory and no agent.
    NoStateDirectory,
    /// A state directory and no installed agent.
    NoAgent,
}

/// The port of a fixture. It keeps its state in memory and writes nothing.
#[derive(Debug)]
pub struct FixtureFirstRunPort {
    state: Mutex<FirstRunSnapshot>,
}

impl FixtureFirstRunPort {
    /// The port of `state`, with the capability rows of `capabilities`.
    #[must_use]
    pub fn new(state: FixtureFirstRun, capabilities: Vec<CapabilityRow>) -> Self {
        let rows: Vec<CapabilityRow> = capabilities
            .into_iter()
            .filter(|row| {
                row.need != Need::Informational && row.level != CapabilityLevel::Available
            })
            .collect();
        Self {
            state: Mutex::new(FirstRunSnapshot {
                captured_at: SystemTime::UNIX_EPOCH,
                state_directory: state != FixtureFirstRun::NoStateDirectory,
                monitoring: Monitoring::fixture(state == FixtureFirstRun::Complete),
                capabilities: rows,
                project_folders: vec!["Developer".to_owned(), "Projects".to_owned()],
                search_roots: Vec::new(),
                link: LinkStep::Absent,
                link_path: Some(PathBuf::from("/Users/fixture/.local/bin/svalnir")),
            }),
        }
    }

    fn with_state<R>(&self, change: impl FnOnce(&mut FirstRunSnapshot) -> R) -> R {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        change(&mut state)
    }
}

impl FirstRunPort for FixtureFirstRunPort {
    fn start(&self, expected: &Monitoring) -> ActionState {
        self.with_state(|state| {
            if !expected.can_start() || expected != &state.monitoring {
                return ActionState::refused("authority_record_changed");
            }
            state.monitoring.service = Monitoring::fixture(true).service;
            state.state_directory = true;
            ActionState::Accepted {
                detail: "The fixture service started.".into(),
            }
        })
    }
    fn set_schedule(&self, revision: u64, schedule: &MonitoringSchedule) -> ActionState {
        self.with_state(|state| {
            if Some(revision) != state.monitoring.revision {
                return ActionState::refused("authority_record_changed");
            }
            state.monitoring.revision = Some(revision + 1);
            state.monitoring.schedule = schedule.clone();
            state.state_directory = true;
            ActionState::Accepted {
                detail: "The fixture schedule was saved.".into(),
            }
        })
    }

    fn read(&self) -> FirstRunSnapshot {
        self.with_state(|state| state.clone())
    }

    fn add_search_roots(&self, roots: &[String]) -> ActionState {
        self.with_state(|state| {
            let mut added: Vec<String> = Vec::new();
            for root in roots {
                if !state.search_roots.contains(root) {
                    state.search_roots.push(root.clone());
                    added.push(root.clone());
                }
            }
            state.state_directory = true;
            ActionState::Accepted {
                detail: format!(
                    "The fixture revision has the search roots {}. No guard or rule is enabled.",
                    added.join(", ")
                ),
            }
        })
    }

    fn link_cli(&self) -> ActionState {
        self.with_state(|state| {
            state.link = LinkStep::Linked;
            ActionState::Accepted {
                detail: "The fixture link is made.".to_owned(),
            }
        })
    }

    fn home(&self) -> Option<PathBuf> {
        Some(PathBuf::from("/Users/fixture"))
    }
}

/// The port of the running host.
#[derive(Debug)]
pub struct LiveFirstRunPort {
    state_directory: Option<PathBuf>,
}

impl LiveFirstRunPort {
    /// The port of `state_directory`.
    #[must_use]
    pub const fn new(state_directory: Option<PathBuf>) -> Self {
        Self { state_directory }
    }
}

/// The home directory of the process, when it is absolute.
fn process_home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
}

/// The executable of the link: the `svalnir` file beside the executable of
/// this window.
fn link_target() -> Result<PathBuf, String> {
    let own: PathBuf = std::env::current_exe()
        .map_err(|_| "The executable of this window is not known.".to_owned())?;
    svalnir_agent::client::link::cli_executable(&own, svalnir_agent::observe::current_uid().get())
        .map_err(|error| format!("{} ({})", capital(&error.to_string()), error.code()))
}

fn capital(text: &str) -> String {
    let mut characters = text.chars();
    characters.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(characters).collect()
    })
}

/// The search roots of the revision in effect, read with no write: the
/// journal is opened read-only, as each other read of the window opens it.
/// A read-write open set the settings of the journal and could write its
/// schema into an empty journal file, with no `HOME` check and no check of
/// the state directory.
fn roots_in_effect(state_directory: &Path) -> Vec<String> {
    use svalnir_agent::observe;
    let path: PathBuf = svalnir_agent::runtime::journal_path(state_directory);
    let Ok(Some(journal)) = observe::open_existing_journal_read_only(&path) else {
        return Vec::new();
    };
    let Ok(stored) = observe::read_authority(&journal, observe::current_uid()) else {
        return Vec::new();
    };
    svalnir_agent::client::active_config(&journal, &stored.state).map_or_else(
        |_| Vec::new(),
        |active| active.config.cleanup().projects.search_roots.clone(),
    )
}

/// Checks that `HOME` is the home directory of the account record, as each
/// write of the window does.
fn home_gate() -> Result<(), ActionState> {
    svalnir_agent::platform::account::verify_process_home()
        .map(|_| ())
        .map_err(|error| {
            ActionState::Unavailable(crate::actions::Unavailable::Home(capital(
                &error.to_string(),
            )))
        })
}

impl FirstRunPort for LiveFirstRunPort {
    fn monitoring(&self) -> Monitoring {
        self.service_snapshot()
    }
    fn start(&self, expected: &Monitoring) -> ActionState {
        self.start_service(expected)
    }
    fn set_schedule(&self, revision: u64, schedule: &MonitoringSchedule) -> ActionState {
        match edit_config(
            self.state_directory.as_deref(),
            Edit::Schedule(revision, schedule),
        ) {
            Ok(state) | Err(state) => state,
        }
    }

    fn read(&self) -> FirstRunSnapshot {
        let home: Option<PathBuf> = process_home();
        let state_directory: bool = self
            .state_directory
            .as_deref()
            .is_some_and(|directory| directory.symlink_metadata().is_ok());
        let capabilities: Vec<CapabilityRow> =
            super::live_records::diagnostics(self.state_directory.as_deref())
                .capabilities
                .into_iter()
                .filter(|row| {
                    row.need != Need::Informational && row.level != CapabilityLevel::Available
                })
                .collect();
        let link_path: Option<PathBuf> =
            home.as_deref().map(svalnir_agent::client::link::link_path);
        let link: LinkStep = match (&link_path, link_target()) {
            (None, _) => LinkStep::Unavailable("The home directory is not known.".to_owned()),
            (Some(_), Err(reason)) => LinkStep::Unavailable(reason),
            (Some(path), Ok(target)) => {
                use svalnir_agent::client::link::LinkState;
                match svalnir_agent::client::link::link_state(path, &target) {
                    Ok(LinkState::Absent) => LinkStep::Absent,
                    Ok(LinkState::Linked) => LinkStep::Linked,
                    Ok(LinkState::Occupied(occupant)) => LinkStep::Occupied(format!(
                        "The path has {occupant}, which Svalnir did not make. Svalnir does not replace it."
                    )),
                    Err(error) => LinkStep::Unavailable(capital(&error.to_string())),
                }
            }
        };
        FirstRunSnapshot {
            captured_at: SystemTime::now(),
            state_directory,
            monitoring: self.monitoring(),
            capabilities,
            project_folders: home.as_deref().map_or_else(
                Vec::new,
                svalnir_agent::client::setup::candidate_project_folders,
            ),
            search_roots: self
                .state_directory
                .as_deref()
                .map_or_else(Vec::new, roots_in_effect),
            link,
            link_path,
        }
    }

    fn add_search_roots(&self, roots: &[String]) -> ActionState {
        match edit_config(self.state_directory.as_deref(), Edit::Roots(roots)) {
            Ok(state) | Err(state) => state,
        }
    }

    fn link_cli(&self) -> ActionState {
        if let Err(state) = home_gate() {
            return state;
        }
        let Some(home) = process_home() else {
            return ActionState::Unavailable(crate::actions::Unavailable::Home(
                "The home directory is not known".to_owned(),
            ));
        };
        let target: PathBuf = match link_target() {
            Ok(target) => target,
            Err(reason) => {
                return ActionState::Refused {
                    code: "cli_executable_not_found".to_owned(),
                    reason,
                };
            }
        };
        match svalnir_agent::client::link::make_link(
            &home,
            &target,
            svalnir_agent::observe::current_uid().get(),
        ) {
            Ok(_) => ActionState::Accepted {
                detail: format!(
                    "The link {} names {}. If your shell does not find `svalnir`, add `~/.local/bin` to `PATH` in its configuration.",
                    svalnir_agent::client::link::link_path(&home).display(),
                    target.display()
                ),
            },
            Err(error) => ActionState::Refused {
                code: error.code().to_owned(),
                reason: capital(&error.to_string()),
            },
        }
    }

    fn home(&self) -> Option<PathBuf> {
        process_home()
    }
}

#[derive(Clone, Copy)]
enum Edit<'a> {
    Roots(&'a [String]),
    Schedule(u64, &'a MonitoringSchedule),
}

fn edit_config(state_directory: Option<&Path>, edit: Edit<'_>) -> Result<ActionState, ActionState> {
    use svalnir_agent::client::{self, StateDirectoryError, setup};
    use svalnir_agent::journal::{JournalOptions, OperationJournal};
    use svalnir_agent::observe;

    home_gate()?;
    let directory: &Path = state_directory.ok_or(ActionState::Unavailable(
        crate::actions::Unavailable::NoStateDirectory,
    ))?;
    client::create_state_directory(directory).map_err(|error| match error {
        StateDirectoryError::NotWritable(_) => ActionState::refused("state_directory_not_writable"),
        StateDirectoryError::NotPrivate => ActionState::refused("state_directory_not_private"),
    })?;
    let path: PathBuf = svalnir_agent::runtime::journal_path(directory);
    let mut journal: OperationJournal = OperationJournal::open(&path, &JournalOptions::default())
        .map_err(|_| ActionState::refused("journal_unavailable"))?;
    let stored = observe::read_authority(&journal, observe::current_uid())
        .map_err(|_| ActionState::refused("authority_record_not_readable"))?;
    let (base, expected) = if stored.state.active.is_some() {
        let active = client::active_config(&journal, &stored.state)
            .map_err(|_| ActionState::refused("revision_text_unavailable"))?;
        (active.text, Some(active.active.revision.revision_id))
    } else {
        ("schema_version = 1\n".to_owned(), None)
    };
    let (text, detail) = match edit {
        Edit::Roots(roots) => {
            let document = setup::with_search_roots(&base, roots)
                .map_err(|_| ActionState::refused("invalid_configuration"))?;
            if document.added.is_empty() {
                return Ok(ActionState::Accepted {
                    detail: "The revision already has these search roots. Nothing was written."
                        .into(),
                });
            }
            (
                document.text,
                format!("the search roots {}", document.added.join(", ")),
            )
        }
        Edit::Schedule(revision, schedule) => {
            if revision != stored.revision {
                return Err(ActionState::refused("authority_record_changed"));
            }
            let text = schedule
                .apply_to(&base)
                .map_err(|_| ActionState::refused("invalid_configuration"))?;
            if text == base {
                return Ok(ActionState::Accepted {
                    detail: "The schedule is unchanged.".to_owned(),
                });
            }
            (text, "the new monitoring schedule".to_owned())
        }
    };
    let validation = svalnir_core::config::parse_and_validate(&text);
    let config = validation
        .config()
        .cloned()
        .ok_or_else(|| ActionState::refused("invalid_configuration"))?;
    let registry = svalnir_agent::rules::ReviewedRules::new()
        .map_err(|_| ActionState::refused("rule_registry_unavailable"))?;
    let host = observe::Host::open()
        .map_err(|_| ActionState::Unavailable(crate::actions::Unavailable::Clock))?;
    let (_, now) = client::control_time(host.context())
        .map_err(|_| ActionState::Unavailable(crate::actions::Unavailable::Clock))?;
    let revision_id = svalnir_core::id::PolicyRevisionId::new(client::new_id("rev"))
        .map_err(|_| ActionState::refused("identity_unavailable"))?;
    let proposal = setup::RevisionProposal {
        text: &text,
        config: &config,
        expected,
        revision_id,
        principal: observe::current_uid(),
        now,
    };
    let (acknowledged, _) = setup::activate_revision(&mut journal, &stored, &proposal, &registry)
        .map_err(|error| match error {
        setup::ActivationError::Refused(refusal) => match refusal {
            svalnir_core::grant::ActivationRefusal::RevisionConflict { .. } => {
                ActionState::refused("revision_conflict")
            }
            svalnir_core::grant::ActivationRefusal::WrongPrincipal => {
                ActionState::refused("wrong_principal")
            }
            _ => ActionState::refused("invalid_configuration"),
        },
        setup::ActivationError::Write {
            error: svalnir_agent::journal::OperationJournalError::Conflict,
            ..
        } => ActionState::refused("authority_record_changed"),
        setup::ActivationError::Record(_) | setup::ActivationError::Write { .. } => {
            ActionState::refused("journal_unavailable")
        }
    })?;
    Ok(ActionState::Accepted {
        detail: format!(
            "Revision {} is in effect with {detail}. No new guard or rule was enabled.",
            acknowledged.report.revision.revision_id
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monitoring_edits_use_the_active_revision_and_preserve_search_roots() {
        use std::time::Duration;
        use svalnir_agent::{client, observe, runtime};
        let temporary = tempfile::tempdir().unwrap();
        let state = temporary.path().join("private");
        let port = LiveFirstRunPort::new(Some(state.clone()));
        let schedule = MonitoringSchedule {
            scan: Some(("~/Code".to_owned(), Duration::from_hours(24))),
            inspection: Some(Duration::from_hours(1)),
        };
        let added = port.add_search_roots(&["Code".to_owned()]);
        assert!(matches!(added, ActionState::Accepted { .. }), "{added:?}");
        let read = || {
            let journal = observe::open_existing_journal_read_only(&runtime::journal_path(&state))
                .unwrap()
                .unwrap();
            let authority = observe::read_authority(&journal, observe::current_uid()).unwrap();
            assert!(
                authority
                    .state
                    .guards
                    .iter()
                    .all(|guard| !guard.enabled && guard.grant.is_none())
            );
            let active = client::active_config(&journal, &authority.state).unwrap();
            assert_eq!(active.config.cleanup().projects.search_roots, ["Code"]);
            (
                authority.revision,
                MonitoringSchedule::from_config(&active.config),
            )
        };
        let (revision, original) = read();
        assert_eq!(original, MonitoringSchedule::default());
        let result = port.set_schedule(revision, &schedule);
        assert!(matches!(result, ActionState::Accepted { .. }), "{result:?}");
        let (next, saved) = read();
        assert_eq!(saved, schedule);
        assert!(
            matches!(port.set_schedule(revision,&original),ActionState::Refused{ref code,..} if code=="authority_record_changed")
        );
        assert_eq!(read(), (next, schedule));
        assert!(matches!(
            port.set_schedule(next, &original),
            ActionState::Accepted { .. }
        ));
        assert_eq!(read().1, original);
    }

    #[test]
    fn the_roots_in_effect_are_read_with_no_write_to_the_journal() {
        let state = tempfile::tempdir().unwrap();
        let journal: PathBuf = svalnir_agent::runtime::journal_path(state.path());
        // An empty journal file, as an interrupted creation leaves it.
        std::fs::write(&journal, b"").unwrap();
        assert_eq!(roots_in_effect(state.path()), Vec::<String>::new());
        assert_eq!(std::fs::metadata(&journal).unwrap().len(), 0);
        let names: Vec<std::ffi::OsString> = std::fs::read_dir(state.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![journal.file_name().unwrap().to_owned()]);
        // No journal: nothing is made.
        let empty = tempfile::tempdir().unwrap();
        assert_eq!(roots_in_effect(empty.path()), Vec::<String>::new());
        assert_eq!(std::fs::read_dir(empty.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_picked_folder_is_a_plain_path_below_the_home_directory() {
        let home = Path::new("/Users/someone");
        assert_eq!(
            search_root_of(Path::new("/Users/someone/Developer"), home).as_deref(),
            Some("Developer")
        );
        assert_eq!(
            search_root_of(Path::new("/Users/someone/work/clients"), home).as_deref(),
            Some("work/clients")
        );
        assert_eq!(search_root_of(Path::new("/Users/someone"), home), None);
        assert_eq!(search_root_of(Path::new("/Volumes/data/src"), home), None);
        assert_eq!(
            search_root_of(Path::new("/Users/someone/../other"), home),
            None
        );
    }

    #[test]
    fn the_view_is_needed_with_no_state_directory_or_no_agent() {
        let rows = Vec::new();
        for (state, needed) in [
            (FixtureFirstRun::Complete, false),
            (FixtureFirstRun::NoStateDirectory, true),
            (FixtureFirstRun::NoAgent, true),
        ] {
            assert_eq!(
                FixtureFirstRunPort::new(state, rows.clone())
                    .read()
                    .needed(),
                needed,
                "{state:?}"
            );
        }
        assert!(!DonePort.read().needed());
    }

    #[test]
    fn the_fixture_port_records_the_roots_and_the_link() {
        let port = FixtureFirstRunPort::new(FixtureFirstRun::NoStateDirectory, Vec::new());
        assert_eq!(port.read().proposed_folders(), ["Developer", "Projects"]);
        let added = port.add_search_roots(&["Developer".to_owned()]);
        assert!(matches!(added, ActionState::Accepted { .. }), "{added:?}");
        assert_eq!(port.read().proposed_folders(), ["Projects"]);
        assert!(port.read().state_directory);
        assert!(matches!(port.link_cli(), ActionState::Accepted { .. }));
        assert_eq!(port.read().link, LinkStep::Linked);
    }
}
