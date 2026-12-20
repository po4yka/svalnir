use super::{ActionState, LiveFirstRunPort, home_gate, process_home};
use std::path::{Path, PathBuf};
use svalnir_agent::{
    client::{
        self, AgentPresence,
        service::{
            self, DefinitionState, ServiceHost, ServiceRun, ServiceStatus, SystemServiceHost,
        },
    },
    observe,
    runtime::journal_path,
};
use svalnir_core::config::MonitoringSchedule;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Monitoring {
    pub service: Option<ServiceStatus>,
    pub revision: Option<u64>,
    pub guards: Vec<String>,
    pub schedule: MonitoringSchedule,
}

impl Monitoring {
    pub(super) fn fixture(installed: bool) -> Self {
        let service = ServiceStatus {
            definition: if installed {
                DefinitionState::Managed
            } else {
                DefinitionState::Missing
            },
            run: Some(if installed {
                ServiceRun::Running
            } else {
                ServiceRun::Absent
            }),
            disabled: Some(false),
            program: Ok(PathBuf::from("/fixture/svalnir-agent")),
            coordinator: if installed {
                AgentPresence::Agent
            } else {
                AgentPresence::Absent
            },
        };
        Self {
            service: Some(service),
            revision: Some(0),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn healthy(&self) -> bool {
        self.service.as_ref().is_some_and(ServiceStatus::healthy)
    }

    #[must_use]
    pub fn can_start(&self) -> bool {
        self.revision.is_some() && self.service.as_ref().is_some_and(ServiceStatus::can_start)
    }

    pub(super) fn live(host: &dyn ServiceHost, home: &Path, directory: &Path) -> Self {
        let uid = observe::current_uid();
        let mut snapshot = Self {
            service: Some(service::service_status(host, home, directory, uid.get())),
            ..Self::default()
        };
        match observe::open_existing_journal_read_only(&journal_path(directory)) {
            Ok(None) => snapshot.revision = Some(0),
            Ok(Some(journal)) => {
                let Ok(stored) = observe::read_authority(&journal, uid) else {
                    return snapshot;
                };
                if stored.state.active.is_some() {
                    let Ok(active) = client::active_config(&journal, &stored.state) else {
                        return snapshot;
                    };
                    snapshot.schedule = MonitoringSchedule::from_config(&active.config);
                }
                snapshot.guards = stored
                    .state
                    .guards
                    .iter()
                    .filter(|guard| {
                        guard.enabled || guard.grant.as_ref().is_some_and(|grant| !grant.revoked)
                    })
                    .map(|guard| guard.policy.as_str().to_owned())
                    .collect();
                snapshot.revision = Some(stored.revision);
            }
            Err(_) => {}
        }
        snapshot
    }
}

impl LiveFirstRunPort {
    pub(super) fn service_snapshot(&self) -> Monitoring {
        match (process_home(), self.state_directory.as_deref()) {
            (Some(home), Some(directory)) => Monitoring::live(&SystemServiceHost, &home, directory),
            _ => Monitoring::default(),
        }
    }

    pub(super) fn start_service(&self, expected: &Monitoring) -> ActionState {
        if let Err(error) = home_gate() {
            return error;
        }
        let (Some(home), Some(directory), Some(service)) = (
            process_home(),
            self.state_directory.as_deref(),
            expected.service.as_ref(),
        ) else {
            return ActionState::refused("not_available");
        };
        if !expected.can_start()
            || &Monitoring::live(&SystemServiceHost, &home, directory) != expected
        {
            return ActionState::Refused {
                code: "service_changed".to_owned(),
                reason:
                    "The service or the active settings changed. Check again before confirming."
                        .to_owned(),
            };
        }
        let run = service::install_or_repair(
            &SystemServiceHost,
            &home,
            directory,
            observe::current_uid().get(),
            service,
        );
        match run {
            Ok(Some(ServiceRun::Running)) => ActionState::Accepted {
                detail: "The service manager started the agent. Check its status above.".into(),
            },
            Ok(_) => {
                let reason = "The definition is on disk. Startup could not be verified. Check Login Items in System Settings and Diagnostics, then check again.";
                ActionState::Refused {
                    code: "agent_not_running".into(),
                    reason: reason.to_owned(),
                }
            }
            Err(error) => ActionState::Refused {
                code: error.step.to_owned(),
                reason: error.detail,
            },
        }
    }
}
