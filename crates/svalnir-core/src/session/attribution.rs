use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::{AGENT_TABLE, AgentKind, SessionMarkers};
use crate::file::LosslessPath;
use crate::observation::Reading;
use crate::process::{Pid, ProcessStartTime, Uid};

pub const MAX_PARENT_CHAIN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionProcess {
    pub pid: Pid,
    pub start_time: Option<ProcessStartTime>,
    pub parent_pid: Option<Pid>,
    pub uid: Uid,
    pub executable: Option<LosslessPath>,
    pub markers: Reading<SessionMarkers>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSnapshot {
    pub principal: Uid,
    pub processes: Vec<SessionProcess>,
    pub launchd_markers: Reading<SessionMarkers>,
    pub complete: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProcessKey {
    pub pid: Pid,
    pub start_time: ProcessStartTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Open,
    Closed,
    Unknown,
}

impl SessionState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionAttribution {
    Attached,
    Detached,
    Unknown,
}

impl SessionAttribution {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Attached => "attached",
            Self::Detached => "detached",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentLiveness {
    Alive,
    NotAlive,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SessionId {
    Open { kind: AgentKind, agent: ProcessKey },
    Closed(AgentKind),
    Unknown(AgentKind),
}

impl SessionId {
    pub const fn kind(&self) -> AgentKind {
        match self {
            Self::Open { kind, .. } | Self::Closed(kind) | Self::Unknown(kind) => *kind,
        }
    }

    pub const fn state(&self) -> SessionState {
        match self {
            Self::Open { .. } => SessionState::Open,
            Self::Closed(_) => SessionState::Closed,
            Self::Unknown(_) => SessionState::Unknown,
        }
    }
}

impl fmt::Display for SessionId {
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Session {
    pub id: SessionId,
    pub kind: AgentKind,
    pub state: SessionState,
    pub agent: Option<ProcessKey>,
    pub processes: Vec<ProcessKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttributedProcess {
    pub process: ProcessKey,
    pub markers: SessionMarkers,
    pub attribution: SessionAttribution,
    pub agent: Option<ProcessKey>,
    pub leftover: bool,
    pub sessions: Vec<SessionId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionReport {
    pub sessions: Vec<Session>,
    pub processes: Vec<AttributedProcess>,
    pub liveness: BTreeMap<AgentKind, AgentLiveness>,
    pub unreadable: usize,
    pub complete: bool,
}

impl SessionReport {
    pub fn process(&self, key: &ProcessKey) -> Option<&AttributedProcess> {
        self.processes
            .iter()
            .find(|process| &process.process == key)
    }

    pub fn session(&self, id: &SessionId) -> Option<&Session> {
        self.sessions.iter().find(|session| &session.id == id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AgentClass {
    Agent,
    Possible,
    NotAgent,
}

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

enum Step<'a> {
    Parent(&'a SessionProcess, ProcessStartTime),
    Launchd,
    End,
    Unknown,
}

impl<'a> Index<'a> {
    fn parent(&self, child: &SessionProcess, child_start: ProcessStartTime) -> Step<'a> {
        let Some(parent_pid) = child.parent_pid else {
            return Step::End;
        };
        if parent_pid.get() <= 1 {
            return Step::Launchd;
        }
        let Some(parent) = self.by_pid.get(&parent_pid).copied() else {
            return if self.complete {
                Step::End
            } else {
                Step::Unknown
            };
        };
        let Some(parent_start) = parent.start_time else {
            return Step::Unknown;
        };
        if parent_start > child_start {
            return Step::End;
        }
        Step::Parent(parent, parent_start)
    }

    fn launchd_end(&self, kind: AgentKind) -> ChainEnd {
        match self.launchd_markers {
            Reading::Available(markers) if markers.of(kind).is_none() => ChainEnd::Detached,
            _ => ChainEnd::Unknown,
        }
    }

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

struct Marked<'a> {
    key: ProcessKey,
    markers: &'a SessionMarkers,
    ends: Vec<(AgentKind, ChainEnd)>,
}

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
