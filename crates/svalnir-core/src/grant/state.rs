use serde::{Deserialize, Serialize};

use super::pause::{MeasurementFloor, Pause};
use super::scope::PolicyScope;
use crate::authority::{ActionGrant, PolicyRevision};
use crate::policy::PolicyId;
use crate::process::Uid;

pub(super) mod policy_id {
    use serde::de::Error;
    use serde::{Deserialize, Deserializer, Serializer};

    use crate::policy::PolicyId;

    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "serde gives the field as a reference"
    )]
    pub(in crate::grant) fn serialize<S: Serializer>(
        policy: &PolicyId,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(policy.as_str())
    }

    pub(in crate::grant) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<PolicyId, D::Error> {
        let text: String = String::deserialize(deserializer)?;
        PolicyId::from_text(&text).ok_or_else(|| D::Error::custom("the policy is not known"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveRevision {
    pub revision: PolicyRevision,
    pub scope: PolicyScope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardAuthority {
    #[serde(with = "policy_id")]
    pub policy: PolicyId,
    pub enabled: bool,
    #[serde(deserialize_with = "crate::authority::required_option::deserialize")]
    pub grant: Option<ActionGrant>,
    #[serde(deserialize_with = "crate::authority::required_option::deserialize")]
    pub reviewed: Option<PolicyScope>,
}

impl GuardAuthority {
    const fn new(policy: PolicyId) -> Self {
        Self {
            policy,
            enabled: false,
            grant: None,
            reviewed: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityState {
    pub principal: Uid,
    #[serde(deserialize_with = "crate::authority::required_option::deserialize")]
    pub active: Option<ActiveRevision>,
    pub guards: Vec<GuardAuthority>,
    #[serde(deserialize_with = "crate::authority::required_option::deserialize")]
    pub pause: Option<Pause>,
    #[serde(deserialize_with = "crate::authority::required_option::deserialize")]
    pub resume_floor: Option<MeasurementFloor>,
}

impl AuthorityState {
    pub const fn new(principal: Uid) -> Self {
        Self {
            principal,
            active: None,
            guards: Vec::new(),
            pause: None,
            resume_floor: None,
        }
    }

    pub fn guard(&self, policy: PolicyId) -> Option<&GuardAuthority> {
        let mut entries = self.guards.iter().filter(|guard| guard.policy == policy);
        let first: &GuardAuthority = entries.next()?;
        entries.next().is_none().then_some(first)
    }

    pub(super) fn guard_entry(&mut self, policy: PolicyId) -> &mut GuardAuthority {
        let count: usize = self
            .guards
            .iter()
            .filter(|guard| guard.policy == policy)
            .count();
        if count != 1 {
            self.guards.retain(|guard| guard.policy != policy);
            self.guards.push(GuardAuthority::new(policy));
        }
        let index: usize = self
            .guards
            .iter()
            .position(|guard| guard.policy == policy)
            .unwrap_or_default();
        &mut self.guards[index]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InhibitionCause {
    Disable,
    Revoke,
    Restriction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct InhibitedGuard {
    #[serde(serialize_with = "policy_id::serialize")]
    pub policy: PolicyId,
    pub cause: InhibitionCause,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InstanceInhibition {
    pub guards: Vec<InhibitedGuard>,
    pub pause: Option<Pause>,
    pub measurement_floor: Option<MeasurementFloor>,
}

impl InstanceInhibition {
    pub fn inhibits(&self, policy: PolicyId) -> bool {
        self.guards.iter().any(|guard| guard.policy == policy)
    }

    fn add_guard(&mut self, guard: InhibitedGuard) {
        if !self.guards.contains(&guard) {
            self.guards.push(guard);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Persistence {
    Durable,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AcknowledgementLevel {
    DurablyApplied,
    CurrentInstanceInhibition,
    NotApplied,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Fallback {
    pub(super) guards: Vec<InhibitedGuard>,
    pub(super) pause: Option<Pause>,
}

impl Fallback {
    fn is_empty(&self) -> bool {
        self.guards.is_empty() && self.pause.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Settled {
    pub(super) clear_guards: Vec<InhibitedGuard>,
    pub(super) clear_pause: bool,
    pub(super) floor: Option<MeasurementFloor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change<R> {
    previous: AuthorityState,
    pub next: AuthorityState,
    pub report: R,
    on_failure: Fallback,
    on_durable: Settled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acknowledged<R> {
    pub level: AcknowledgementLevel,
    pub state: AuthorityState,
    pub inhibition: InstanceInhibition,
    pub report: R,
}

impl<R> Change<R> {
    pub(super) fn new(
        previous: &AuthorityState,
        next: AuthorityState,
        report: R,
        on_failure: Fallback,
        on_durable: Settled,
    ) -> Self {
        Self {
            previous: previous.clone(),
            next,
            report,
            on_failure,
            on_durable,
        }
    }

    pub fn needs_persistence(&self) -> bool {
        self.next != self.previous
    }

    pub fn is_restriction(&self) -> bool {
        !self.on_failure.is_empty()
    }

    pub fn inhibit_now(&self, inhibition: &InstanceInhibition) -> InstanceInhibition {
        let mut inhibition: InstanceInhibition = inhibition.clone();
        for guard in &self.on_failure.guards {
            inhibition.add_guard(*guard);
        }
        if let Some(pause) = &self.on_failure.pause {
            inhibition.pause = Some(match inhibition.pause.take() {
                Some(current) => Pause::longer(current, pause.clone()),
                None => pause.clone(),
            });
        }
        inhibition
    }

    pub fn acknowledge(
        self,
        inhibition: &InstanceInhibition,
        persistence: Persistence,
    ) -> Acknowledged<R> {
        let durable: bool = persistence == Persistence::Durable || !self.needs_persistence();
        if durable {
            let mut inhibition: InstanceInhibition = inhibition.clone();
            inhibition
                .guards
                .retain(|guard| !self.on_durable.clear_guards.contains(guard));
            if self.on_durable.clear_pause {
                inhibition.pause = None;
            }
            if let Some(floor) = self.on_durable.floor {
                inhibition.measurement_floor = Some(floor);
            }
            return Acknowledged {
                level: AcknowledgementLevel::DurablyApplied,
                state: self.next,
                inhibition,
                report: self.report,
            };
        }
        if self.is_restriction() {
            let inhibition: InstanceInhibition = self.inhibit_now(inhibition);
            return Acknowledged {
                level: AcknowledgementLevel::CurrentInstanceInhibition,
                state: self.previous,
                inhibition,
                report: self.report,
            };
        }
        Acknowledged {
            level: AcknowledgementLevel::NotApplied,
            state: self.previous,
            inhibition: inhibition.clone(),
            report: self.report,
        }
    }
}
