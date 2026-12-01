//! The session attribution of the processes of one snapshot: a pure
//! function.
//!
//! Owning specification: `docs/RESOURCE_MODEL.md` section 11, "Coding-agent
//! sessions". The input is one snapshot of the processes of the user, each
//! with its parent process ID, its start time, its executable path, and its
//! marker reading. The output is the sessions, each with its state and its
//! processes, and for each process with a marker its attribution and
//! whether it is a leftover.
//!
//! # Agent process generations
//!
//! A process is an agent process generation of a kind when one of these is
//! true:
//!
//! - Its executable path has a component with a command name of the kind
//!   ([`AgentEntry::command_names`]).
//! - It has no marker of the kind, and a live process with a marker of the
//!   kind is its child: it gave the marker.
//!
//! A process whose executable file name is an interpreter of a documented
//! install of the kind ([`AgentEntry::interpreter_names`]) and that has no
//! marker of the kind, or whose marker reading or executable is not known,
//! can be an agent process generation that nothing shows. It makes the
//! liveness of the kind `unknown`. Each of these rules can only make a
//! process an agent, so a path can only remove a leftover, never make one.
//!
//! # Leftovers
//!
//! This build has no session record source, so the state of the session of
//! one identifier is known only when no agent process generation of the
//! kind is alive: then each session of the kind is `closed`. A detached
//! process is thus a leftover exactly when, for each kind of its markers,
//! the liveness of the kind is known to be "not alive". In each other case
//! it is not a leftover; an unknown fact never makes a leftover.
//!
//! # The environment of the launchd user domain
//!
//! `launchd` gives the variables of the environment of the user domain to
//! each process that it starts. When a marker name of a kind is in that
//! environment, a process that `launchd` started has the marker with no
//! coding agent. Thus, when the reading of that environment has the marker
//! of a kind, or the reading is not known, a parent chain of the kind that
//! ends at `launchd` (process ID 1) is `unknown`, not detached, and such a
//! process is never a leftover. A chain that ends for another cause, for
//! example at a parent of another user, is not changed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::{AGENT_TABLE, AgentKind, SessionMarkers};
use crate::file::LosslessPath;
use crate::observation::Reading;
use crate::process::{Pid, ProcessStartTime, Uid};

/// The longest parent chain that the attribution follows. A longer chain is
/// `unknown`.
pub const MAX_PARENT_CHAIN: usize = 64;

/// One process of the snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionProcess {
    /// The process ID.
    pub pid: Pid,
    /// The start time. `None` when it is not known: the process then
    /// attributes nothing.
    pub start_time: Option<ProcessStartTime>,
    /// The parent process ID at the time of the snapshot.
    pub parent_pid: Option<Pid>,
    /// The owner.
    pub uid: Uid,
    /// The executable path, when it is known.
    pub executable: Option<LosslessPath>,
    /// The marker reading. An unavailable reading is `unknown`, not "no
    /// marker".
    pub markers: Reading<SessionMarkers>,
}

/// One snapshot of the processes of the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSnapshot {
    /// The user. A process of another user is not a process of a session
    /// of this user and is ignored.
    pub principal: Uid,
    /// The processes.
    pub processes: Vec<SessionProcess>,
    /// The marker names that the environment of the launchd user domain
    /// has, as a marker reading. An unavailable reading is `unknown`, not
    /// "no marker": each chain that ends at `launchd` is then `unknown`.
    pub launchd_markers: Reading<SessionMarkers>,
    /// Each process of the user is in the snapshot. False when the identity
    /// of a process of the user could not be read: then no kind is known to
    /// have no live agent, and a parent that is not in the snapshot is not
    /// known to be outside it.
    pub complete: bool,
}

/// A process generation: the process ID with the start time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProcessKey {
    /// The process ID.
    pub pid: Pid,
    /// The start time.
    pub start_time: ProcessStartTime,
}

/// The state of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    /// The agent process generation of the session is alive.
    Open,
    /// A reading established that the agent process generation exited.
    Closed,
    /// A fact that the state needs is not known.
    Unknown,
}

impl SessionState {
    /// The stable text of the state.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::Unknown => "unknown",
        }
    }
}

/// The attribution of a process with a marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionAttribution {
    /// Its parent chain reaches a live agent process generation.
    Attached,
    /// Its parent chain reaches no live agent process generation, and the
    /// facts are known.
    Detached,
    /// A fact is not known.
    Unknown,
}

impl SessionAttribution {
    /// The stable text of the attribution.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Attached => "attached",
            Self::Detached => "detached",
            Self::Unknown => "unknown",
        }
    }
}

/// Whether an agent process generation of a kind is alive for the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentLiveness {
    /// An agent process generation of the kind is alive.
    Alive,
    /// No agent process generation of the kind is alive, and each process
    /// of the user was classified.
    NotAlive,
    /// A process can be an agent process generation of the kind, or the
    /// snapshot is not complete.
    Unknown,
}

/// The identity of a session in a report.
///
/// An open session is its agent process generation. The processes of one
/// kind that are not attached have no session identifier that this build
/// reads, so they are one set of the kind: the closed set, with the
/// leftovers, or the unknown set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SessionId {
    /// The open session of an agent process generation.
    Open {
        /// The kind of the agent.
        kind: AgentKind,
        /// The agent process generation.
        agent: ProcessKey,
    },
    /// The closed sessions of a kind: its leftovers.
    Closed(AgentKind),
    /// The processes of a kind whose session is not known.
    Unknown(AgentKind),
}

impl SessionId {
    /// The kind of the agent.
    pub const fn kind(&self) -> AgentKind {
        match self {
            Self::Open { kind, .. } | Self::Closed(kind) | Self::Unknown(kind) => *kind,
        }
    }

    /// The state of the session.
    pub const fn state(&self) -> SessionState {
        match self {
            Self::Open { .. } => SessionState::Open,
            Self::Closed(_) => SessionState::Closed,
            Self::Unknown(_) => SessionState::Unknown,
        }
    }
}

impl fmt::Display for SessionId {
    /// `ses-KIND-PID-START` for an open session, `ses-KIND-closed`, and
    /// `ses-KIND-unknown`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open { kind, agent } => write!(
                formatter,
                "ses-{}-{}-{}",
                kind.as_str(),
                agent.pid.get(),
                agent.start_time.get()
            ),
            Self::Closed(kind) => write!(formatter, "ses-{}-closed", kind.as_str()),
            Self::Unknown(kind) => write!(formatter, "ses-{}-unknown", kind.as_str()),
        }
    }
}

/// The text is not a session identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the text is not a session identity")]
pub struct SessionIdError;

impl FromStr for SessionId {
    type Err = SessionIdError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let rest: &str = text.strip_prefix("ses-").ok_or(SessionIdError)?;
        for entry in &AGENT_TABLE {
            let Some(tail) = rest
                .strip_prefix(entry.kind.as_str())
                .and_then(|tail| tail.strip_prefix('-'))
            else {
                continue;
            };
            return match tail {
                "closed" => Ok(Self::Closed(entry.kind)),
                "unknown" => Ok(Self::Unknown(entry.kind)),
                _ => {
                    let (pid, start) = tail.split_once('-').ok_or(SessionIdError)?;
                    let digits = |part: &str| {
                        !part.is_empty()
                            && part.bytes().all(|byte| byte.is_ascii_digit())
                            && !(part.len() > 1 && part.starts_with('0'))
                    };
                    if !digits(pid) || !digits(start) {
                        return Err(SessionIdError);
                    }
                    let pid: Pid = pid
                        .parse::<i32>()
                        .ok()
                        .and_then(|value| Pid::new(value).ok())
                        .ok_or(SessionIdError)?;
                    let start: u64 = start.parse().map_err(|_| SessionIdError)?;
                    Ok(Self::Open {
                        kind: entry.kind,
                        agent: ProcessKey {
                            pid,
                            start_time: ProcessStartTime::new(start),
                        },
                    })
                }
            };
        }
        Err(SessionIdError)
    }
}

impl Serialize for SessionId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// One session of a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Session {
    /// The identity.
    pub id: SessionId,
    /// The kind of the agent.
    pub kind: AgentKind,
    /// The state.
    pub state: SessionState,
    /// The agent process generation of an open session.
    pub agent: Option<ProcessKey>,
    /// The processes with a marker that the session has, sorted.
    pub processes: Vec<ProcessKey>,
}

/// One process with a marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttributedProcess {
    /// The process generation.
    pub process: ProcessKey,
    /// The marker reading of the process.
    pub markers: SessionMarkers,
    /// The attribution.
    pub attribution: SessionAttribution,
    /// The agent process generation that the parent chain reaches, for an
    /// attached process.
    pub agent: Option<ProcessKey>,
    /// The process is a leftover of a closed session.
    pub leftover: bool,
    /// The sessions of the process, one for each kind of its markers.
    pub sessions: Vec<SessionId>,
}

/// The result of an attribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionReport {
    /// The sessions: open sessions, then the closed and the unknown sets,
    /// each in the order of their identity.
    pub sessions: Vec<Session>,
    /// The processes with a marker, sorted.
    pub processes: Vec<AttributedProcess>,
    /// The liveness of the agent of each kind of the table.
    pub liveness: BTreeMap<AgentKind, AgentLiveness>,
    /// The processes of the user whose marker reading or start time is not
    /// known: they can be processes of a session that the report does not
    /// show.
    pub unreadable: usize,
    /// The snapshot had each process of the user
    /// ([`SessionSnapshot::complete`]).
    pub complete: bool,
}

impl SessionReport {
    /// The process `key`, when it has a marker.
    pub fn process(&self, key: &ProcessKey) -> Option<&AttributedProcess> {
        self.processes
            .iter()
            .find(|process| &process.process == key)
    }

    /// The session `id`.
    pub fn session(&self, id: &SessionId) -> Option<&Session> {
        self.sessions.iter().find(|session| &session.id == id)
    }
}

/// How a process relates to the agent of one kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AgentClass {
    Agent,
    Possible,
    NotAgent,
}

/// The marker of `kind` in the reading: `Some(true)` with a marker,
/// `Some(false)` without, `None` when the reading is not known.
fn has_marker(process: &SessionProcess, kind: AgentKind) -> Option<bool> {
    match &process.markers {
        Reading::Available(markers) => Some(markers.of(kind).is_some()),
        Reading::Unavailable(_) | Reading::Unrecognized(_) => None,
    }
}

fn components(path: &LosslessPath) -> impl Iterator<Item = &[u8]> {
    path.as_bytes()
        .split(|byte| *byte == b'/')
        .filter(|component| !component.is_empty())
}

/// The class of `process` for `kind` from its own evidence.
fn classify(process: &SessionProcess, kind: AgentKind) -> AgentClass {
    let entry = kind.entry();
    let Some(executable) = &process.executable else {
        return AgentClass::Possible;
    };
    let has_command: bool = components(executable).any(|component| {
        entry
            .command_names
            .iter()
            .any(|name| component.eq_ignore_ascii_case(name.as_bytes()))
    });
    if has_command {
        return AgentClass::Agent;
    }
    let is_interpreter: bool = components(executable).last().is_some_and(|file_name| {
        entry
            .interpreter_names
            .iter()
            .any(|name| file_name.eq_ignore_ascii_case(name.as_bytes()))
    });
    if is_interpreter && has_marker(process, kind) != Some(true) {
        return AgentClass::Possible;
    }
    AgentClass::NotAgent
}

/// The end of the parent chain of one process for one kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChainEnd {
    Agent(ProcessKey),
    Detached,
    Unknown,
}

struct Index<'a> {
    by_pid: BTreeMap<Pid, &'a SessionProcess>,
    complete: bool,
    launchd_markers: &'a Reading<SessionMarkers>,
}

/// One step up the parent chain.
enum Step<'a> {
    /// The live parent and its start time.
    Parent(&'a SessionProcess, ProcessStartTime),
    /// The parent is `launchd`: it started the process, or it adopted the
    /// process when the parent exited.
    Launchd,
    /// The chain ends for another cause.
    End,
    /// The end is not known.
    Unknown,
}

impl<'a> Index<'a> {
    /// The live parent of `child`.
    fn parent(&self, child: &SessionProcess, child_start: ProcessStartTime) -> Step<'a> {
        let Some(parent_pid) = child.parent_pid else {
            return Step::End;
        };
        // `launchd` adopts a process whose parent exited.
        if parent_pid.get() <= 1 {
            return Step::Launchd;
        }
        let Some(parent) = self.by_pid.get(&parent_pid).copied() else {
            // A process of another user, or a process that exited.
            return if self.complete {
                Step::End
            } else {
                Step::Unknown
            };
        };
        let Some(parent_start) = parent.start_time else {
            return Step::Unknown;
        };
        // A parent starts before its child: a later process with the same
        // process ID is another process, and the parent exited.
        if parent_start > child_start {
            return Step::End;
        }
        Step::Parent(parent, parent_start)
    }

    /// The end of a chain of `kind` at `launchd`: detached only when the
    /// environment of the launchd user domain is known to have no marker
    /// of the kind.
    fn launchd_end(&self, kind: AgentKind) -> ChainEnd {
        match self.launchd_markers {
            Reading::Available(markers) if markers.of(kind).is_none() => ChainEnd::Detached,
            _ => ChainEnd::Unknown,
        }
    }

    /// The end of the parent chain of `process` for `kind`. Each process of
    /// the chain up to the end has the marker of the kind.
    fn chain(
        &self,
        process: &SessionProcess,
        start: ProcessStartTime,
        kind: AgentKind,
    ) -> ChainEnd {
        let mut current: (&SessionProcess, ProcessStartTime) = (process, start);
        for _ in 0..MAX_PARENT_CHAIN {
            let parent = match self.parent(current.0, current.1) {
                Step::Parent(parent, parent_start) => (parent, parent_start),
                Step::Launchd => return self.launchd_end(kind),
                Step::End => return ChainEnd::Detached,
                Step::Unknown => return ChainEnd::Unknown,
            };
            let key = ProcessKey {
                pid: parent.0.pid,
                start_time: parent.1,
            };
            match (classify(parent.0, kind), has_marker(parent.0, kind)) {
                (AgentClass::Agent, _) | (_, Some(false)) => return ChainEnd::Agent(key),
                (_, None) => return ChainEnd::Unknown,
                (AgentClass::Possible | AgentClass::NotAgent, Some(true)) => current = parent,
            }
        }
        ChainEnd::Unknown
    }
}

fn liveness(
    processes: &[&SessionProcess],
    agents: &BTreeSet<(AgentKind, ProcessKey)>,
    kind: AgentKind,
    complete: bool,
) -> AgentLiveness {
    if agents.iter().any(|(agent_kind, _)| *agent_kind == kind)
        || processes
            .iter()
            .any(|process| classify(process, kind) == AgentClass::Agent)
    {
        return AgentLiveness::Alive;
    }
    let possible: bool = processes
        .iter()
        .any(|process| classify(process, kind) == AgentClass::Possible);
    if possible || !complete {
        AgentLiveness::Unknown
    } else {
        AgentLiveness::NotAlive
    }
}

/// A process with a marker and a start time, with the end of its parent
/// chain for each kind of its markers.
struct Marked<'a> {
    key: ProcessKey,
    markers: &'a SessionMarkers,
    ends: Vec<(AgentKind, ChainEnd)>,
}

/// The processes with a marker and a start time.
fn marked_processes<'a>(own: &[&'a SessionProcess], index: &Index<'_>) -> Vec<Marked<'a>> {
    let mut marked: Vec<Marked<'a>> = Vec::new();
    for process in own {
        let (Some(start), Reading::Available(markers)) = (process.start_time, &process.markers)
        else {
            continue;
        };
        if markers.is_empty() {
            continue;
        }
        let ends: Vec<(AgentKind, ChainEnd)> = markers
            .kinds()
            .into_iter()
            .map(|kind| (kind, index.chain(process, start, kind)))
            .collect();
        marked.push(Marked {
            key: ProcessKey {
                pid: process.pid,
                start_time: start,
            },
            markers,
            ends,
        });
    }
    marked
}

/// The agent process generations: by their path, and the processes that
/// gave a marker to a process of a chain.
fn agent_generations(
    own: &[&SessionProcess],
    marked: &[Marked<'_>],
) -> BTreeSet<(AgentKind, ProcessKey)> {
    let mut agents: BTreeSet<(AgentKind, ProcessKey)> = BTreeSet::new();
    for process in own {
        let Some(start) = process.start_time else {
            continue;
        };
        for entry in &AGENT_TABLE {
            if classify(process, entry.kind) == AgentClass::Agent {
                agents.insert((
                    entry.kind,
                    ProcessKey {
                        pid: process.pid,
                        start_time: start,
                    },
                ));
            }
        }
    }
    for process in marked {
        for (kind, end) in &process.ends {
            if let ChainEnd::Agent(agent) = end {
                agents.insert((*kind, *agent));
            }
        }
    }
    agents
}

/// The attribution of one process with a marker.
fn attribute_process(
    marked: &Marked<'_>,
    liveness: &BTreeMap<AgentKind, AgentLiveness>,
) -> AttributedProcess {
    let ends: &[(AgentKind, ChainEnd)] = &marked.ends;
    let attached: Option<ProcessKey> = ends.iter().find_map(|(_, end)| match end {
        ChainEnd::Agent(agent) => Some(*agent),
        ChainEnd::Detached | ChainEnd::Unknown => None,
    });
    let attribution: SessionAttribution = if attached.is_some() {
        SessionAttribution::Attached
    } else if ends.iter().any(|(_, end)| *end == ChainEnd::Unknown) {
        SessionAttribution::Unknown
    } else {
        SessionAttribution::Detached
    };
    let leftover: bool = attribution == SessionAttribution::Detached
        && ends
            .iter()
            .all(|(kind, _)| liveness.get(kind) == Some(&AgentLiveness::NotAlive));
    let sessions: Vec<SessionId> = ends
        .iter()
        .map(|(kind, end)| match end {
            ChainEnd::Agent(agent) => SessionId::Open {
                kind: *kind,
                agent: *agent,
            },
            ChainEnd::Detached | ChainEnd::Unknown if leftover => SessionId::Closed(*kind),
            ChainEnd::Detached | ChainEnd::Unknown => SessionId::Unknown(*kind),
        })
        .collect();
    AttributedProcess {
        process: marked.key,
        markers: marked.markers.clone(),
        attribution,
        agent: attached,
        leftover,
        sessions,
    }
}

/// The session attribution of the processes of `snapshot`.
///
/// A process with no start time attributes nothing, and a name, a path, or
/// a command line never makes a process a member of a session: only the
/// marker does. See the module documentation for the agent process
/// generations and the leftovers.
pub fn attribute_sessions(snapshot: &SessionSnapshot) -> SessionReport {
    let own: Vec<&SessionProcess> = snapshot
        .processes
        .iter()
        .filter(|process| process.uid == snapshot.principal)
        .collect();
    let index: Index<'_> = Index {
        by_pid: own.iter().map(|process| (process.pid, *process)).collect(),
        complete: snapshot.complete,
        launchd_markers: &snapshot.launchd_markers,
    };
    let unreadable: usize = own
        .iter()
        .filter(|process| {
            !matches!(process.markers, Reading::Available(_))
                || (process.start_time.is_none()
                    && matches!(&process.markers, Reading::Available(markers) if !markers.is_empty()))
        })
        .count();
    let marked: Vec<Marked<'_>> = marked_processes(&own, &index);
    let agents: BTreeSet<(AgentKind, ProcessKey)> = agent_generations(&own, &marked);
    let liveness: BTreeMap<AgentKind, AgentLiveness> = AGENT_TABLE
        .iter()
        .map(|entry| {
            (
                entry.kind,
                liveness(&own, &agents, entry.kind, snapshot.complete),
            )
        })
        .collect();

    let mut members: BTreeMap<SessionId, BTreeSet<ProcessKey>> = agents
        .iter()
        .map(|(kind, agent)| {
            (
                SessionId::Open {
                    kind: *kind,
                    agent: *agent,
                },
                BTreeSet::new(),
            )
        })
        .collect();
    let mut processes: Vec<AttributedProcess> = marked
        .iter()
        .map(|process| attribute_process(process, &liveness))
        .collect();
    for process in &processes {
        for session in &process.sessions {
            members.entry(*session).or_default().insert(process.process);
        }
    }
    processes.sort_by_key(|process| process.process);
    let sessions: Vec<Session> = members
        .into_iter()
        .map(|(id, processes)| Session {
            id,
            kind: id.kind(),
            state: id.state(),
            agent: match id {
                SessionId::Open { agent, .. } => Some(agent),
                SessionId::Closed(_) | SessionId::Unknown(_) => None,
            },
            processes: processes.into_iter().collect(),
        })
        .collect();
    SessionReport {
        sessions,
        processes,
        liveness,
        unreadable,
        complete: snapshot.complete,
    }
}
