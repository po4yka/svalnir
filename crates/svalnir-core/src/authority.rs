use serde::{Deserialize, Serialize};

use crate::action::{ActionClass, Escalation, WorkCharge};
use crate::digest::ContentDigest;
use crate::encoding::{checked_arithmetic, unsigned_quantity};
use crate::id::{ActionGrantId, PolicyRevisionId, PrivilegeGrantId, RootId};
use crate::process::Uid;
use crate::rule::RuleRef;
use crate::time::WallTime;

unsigned_quantity! {
    Generation
}
checked_arithmetic!(Generation);

impl Generation {
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        self.checked_add(Self::new(1))
    }
}

pub(crate) mod required_option {
    use serde::{Deserialize, Deserializer};

    pub(crate) fn deserialize<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
    where
        D: Deserializer<'de>,
        T: Deserialize<'de>,
    {
        Option::<T>::deserialize(deserializer)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRevision {
    pub revision_id: PolicyRevisionId,
    pub schema_version: u32,
    pub content: ContentDigest,
    pub activated_at: WallTime,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionGrantRef {
    pub grant_id: ActionGrantId,
    pub generation: Generation,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivilegeGrantRef {
    pub grant_id: PrivilegeGrantId,
    pub generation: Generation,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionGrant {
    pub grant_id: ActionGrantId,
    pub generation: Generation,
    pub principal: Uid,
    pub policy_revision: PolicyRevisionId,
    pub action_classes: Vec<ActionClass>,
    pub rules: Vec<RuleRef>,
    pub escalations: Vec<Escalation>,
    pub allow_volatile_journal_on_critical: bool,
    pub granted_at: WallTime,
    #[serde(deserialize_with = "required_option::deserialize")]
    pub expires_at: Option<WallTime>,
    pub revoked: bool,
}

impl ActionGrant {
    pub fn reference(&self) -> ActionGrantRef {
        ActionGrantRef {
            grant_id: self.grant_id.clone(),
            generation: self.generation,
        }
    }

    pub fn is_in_effect(&self, now: WallTime) -> bool {
        !self.revoked && self.expires_at.is_none_or(|expiry| now < expiry)
    }

    pub fn matches(&self, reference: &ActionGrantRef) -> bool {
        self.grant_id == reference.grant_id && self.generation == reference.generation
    }

    pub fn covers_class(&self, class: &ActionClass, now: WallTime) -> bool {
        self.is_in_effect(now) && class.is_recognized() && self.action_classes.contains(class)
    }

    pub fn covers_rule(&self, class: &ActionClass, rule: &RuleRef, now: WallTime) -> bool {
        let has_rule: bool = matches!(
            class,
            ActionClass::EvictRegenerableData | ActionClass::RunOwnerOperation
        );
        has_rule && self.covers_class(class, now) && self.rules.contains(rule)
    }

    pub fn permits_escalation(&self, escalation: &Escalation, now: WallTime) -> bool {
        let graceful: bool = self.covers_class(&ActionClass::RequestApplicationExit, now);
        let force: bool = self.covers_class(&ActionClass::ForceApplicationExit, now)
            && self.escalations.contains(escalation);
        match escalation {
            Escalation::None => graceful,
            Escalation::ForceAfterGrace => graceful && force,
            Escalation::ImmediateForce => force,
            Escalation::Unrecognized(_) => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivilegeGrant {
    pub grant_id: PrivilegeGrantId,
    pub generation: Generation,
    pub principal: Uid,
    pub action_classes: Vec<ActionClass>,
    pub roots: Vec<RootId>,
    pub ceiling: WorkCharge,
    pub allow_volatile_journal_on_critical: bool,
    pub approved_at: WallTime,
    #[serde(deserialize_with = "required_option::deserialize")]
    pub expires_at: Option<WallTime>,
    pub revoked: bool,
}

impl PrivilegeGrant {
    pub fn reference(&self) -> PrivilegeGrantRef {
        PrivilegeGrantRef {
            grant_id: self.grant_id.clone(),
            generation: self.generation,
        }
    }

    pub fn is_in_effect(&self, now: WallTime) -> bool {
        !self.revoked && self.expires_at.is_none_or(|expiry| now < expiry)
    }

    pub fn matches(&self, reference: &PrivilegeGrantRef) -> bool {
        self.grant_id == reference.grant_id && self.generation == reference.generation
    }

    pub fn covers(
        &self,
        principal: Uid,
        class: &ActionClass,
        root: &RootId,
        charge: &WorkCharge,
        now: WallTime,
    ) -> bool {
        self.is_in_effect(now)
            && self.principal == principal
            && class.is_recognized()
            && self.action_classes.contains(class)
            && self.roots.contains(root)
            && charge.fits_in(&self.ceiling)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityBinding {
    pub policy_revision: PolicyRevisionId,
    pub action_grants: Vec<ActionGrantRef>,
    #[serde(deserialize_with = "required_option::deserialize")]
    pub privilege_grant: Option<PrivilegeGrantRef>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        ActionGrant, ActionGrantRef, AuthorityBinding, Generation, PolicyRevision, PrivilegeGrant,
    };
    use crate::action::{ActionClass, Escalation, WorkCharge};
    use crate::digest::ContentDigest;
    use crate::id::{
        ActionGrantId, PolicyRevisionId, PrivilegeGrantId, RootId, RuleId, RuleRevisionId,
    };
    use crate::process::Uid;
    use crate::quantity::{Bytes, EntryCount};
    use crate::rule::RuleRef;
    use crate::time::WallTime;

    fn at(seconds: i64) -> WallTime {
        WallTime::from_unix(seconds, 0).unwrap()
    }

    fn rule(revision: &str) -> RuleRef {
        RuleRef {
            id: RuleId::new("svalnir.expired-temporary").unwrap(),
            revision: RuleRevisionId::new(revision).unwrap(),
        }
    }

    fn action_grant() -> ActionGrant {
        ActionGrant {
            grant_id: ActionGrantId::new("grant_1").unwrap(),
            generation: Generation::new(3),
            principal: Uid::new(501),
            policy_revision: PolicyRevisionId::new("policy_1").unwrap(),
            action_classes: vec![
                ActionClass::EvictRegenerableData,
                ActionClass::RequestApplicationExit,
                ActionClass::ForceApplicationExit,
            ],
            rules: vec![rule("r1")],
            escalations: vec![Escalation::ForceAfterGrace],
            allow_volatile_journal_on_critical: false,
            granted_at: at(100),
            expires_at: Some(at(200)),
            revoked: false,
        }
    }

    fn privilege_grant() -> PrivilegeGrant {
        PrivilegeGrant {
            grant_id: PrivilegeGrantId::new("privilege_1").unwrap(),
            generation: Generation::new(1),
            principal: Uid::new(501),
            action_classes: vec![ActionClass::EvictRegenerableData],
            roots: vec![RootId::new("root_1").unwrap()],
            ceiling: WorkCharge::new(Bytes::new(1_000), EntryCount::new(10)),
            allow_volatile_journal_on_critical: false,
            approved_at: at(100),
            expires_at: None,
            revoked: false,
        }
    }

    #[test]
    fn a_generation_counts_up_and_does_not_wrap() {
        assert_eq!(Generation::new(1).next(), Some(Generation::new(2)));
        assert_eq!(Generation::MAX.next(), None);
        assert_eq!(serde_json::to_string(&Generation::new(7)).unwrap(), "\"7\"");
    }

    #[test]
    fn an_action_grant_covers_only_its_scope_before_its_expiry() {
        let grant = action_grant();
        let evict = ActionClass::EvictRegenerableData;
        assert!(grant.covers_class(&evict, at(199)));
        assert!(!grant.covers_class(&evict, at(200)));
        assert!(!grant.covers_class(&ActionClass::DeleteSelectedFiles, at(150)));
        assert!(!grant.covers_class(&ActionClass::from_wire("EmptyTrash"), at(150)));
        assert!(grant.covers_rule(&evict, &rule("r1"), at(150)));
        assert!(!grant.covers_rule(&evict, &rule("r2"), at(150)));
        assert!(!grant.covers_rule(&evict, &rule("r1"), at(200)));
        assert!(!grant.covers_rule(&ActionClass::RunOwnerOperation, &rule("r1"), at(150)));
        assert!(!grant.covers_rule(&ActionClass::DeleteSelectedFiles, &rule("r1"), at(150)));

        let revoked = ActionGrant {
            revoked: true,
            expires_at: None,
            ..grant.clone()
        };
        assert!(!revoked.is_in_effect(at(150)));
        assert!(!revoked.covers_class(&evict, at(150)));
        assert!(!revoked.permits_escalation(&Escalation::None, at(150)));
        let standing = ActionGrant {
            expires_at: None,
            ..grant
        };
        assert!(standing.is_in_effect(at(i64::from(u32::MAX))));
    }

    #[test]
    fn an_action_grant_permits_only_the_escalation_that_it_names() {
        let grant = action_grant();
        assert!(grant.permits_escalation(&Escalation::None, at(150)));
        assert!(grant.permits_escalation(&Escalation::ForceAfterGrace, at(150)));
        assert!(!grant.permits_escalation(&Escalation::ImmediateForce, at(150)));
        assert!(!grant.permits_escalation(&Escalation::from_wire("kill_group"), at(150)));
        assert!(!grant.permits_escalation(&Escalation::ForceAfterGrace, at(200)));
        let no_force_class = ActionGrant {
            action_classes: vec![ActionClass::RequestApplicationExit],
            ..grant.clone()
        };
        assert!(no_force_class.permits_escalation(&Escalation::None, at(150)));
        assert!(!no_force_class.permits_escalation(&Escalation::ForceAfterGrace, at(150)));
        let force_only = ActionGrant {
            action_classes: vec![ActionClass::ForceApplicationExit],
            escalations: vec![Escalation::ForceAfterGrace, Escalation::ImmediateForce],
            ..grant.clone()
        };
        assert!(!force_only.permits_escalation(&Escalation::ForceAfterGrace, at(150)));
        assert!(!force_only.permits_escalation(&Escalation::None, at(150)));
        assert!(force_only.permits_escalation(&Escalation::ImmediateForce, at(150)));
        let cleanup_only = ActionGrant {
            action_classes: vec![ActionClass::EvictRegenerableData],
            ..grant
        };
        assert!(!cleanup_only.permits_escalation(&Escalation::None, at(150)));
    }

    #[test]
    fn a_reference_matches_one_generation() {
        let grant = action_grant();
        assert!(grant.matches(&grant.reference()));
        let earlier = ActionGrantRef {
            generation: Generation::new(2),
            ..grant.reference()
        };
        assert!(!grant.matches(&earlier));
        let privilege = privilege_grant();
        assert!(privilege.matches(&privilege.reference()));
        let later = PrivilegeGrant {
            generation: Generation::new(2),
            ..privilege.clone()
        };
        assert!(!later.matches(&privilege.reference()));
    }

    #[test]
    fn a_privilege_grant_covers_only_its_ceiling_and_its_scope() {
        let grant = privilege_grant();
        let evict = ActionClass::EvictRegenerableData;
        let root = RootId::new("root_1").unwrap();
        let fits = WorkCharge::new(Bytes::new(1_000), EntryCount::new(10));
        let user = Uid::new(501);
        assert!(grant.covers(user, &evict, &root, &fits, at(150)));
        let over = WorkCharge::new(Bytes::new(1_001), EntryCount::new(1));
        assert!(!grant.covers(user, &evict, &root, &over, at(150)));
        assert!(!grant.covers(Uid::new(502), &evict, &root, &fits, at(150)));
        assert!(!grant.covers(
            user,
            &ActionClass::DeleteSelectedFiles,
            &root,
            &fits,
            at(150)
        ));
        let other_root = RootId::new("root_2").unwrap();
        assert!(!grant.covers(user, &evict, &other_root, &fits, at(150)));
        let revoked = PrivilegeGrant {
            revoked: true,
            ..grant.clone()
        };
        assert!(!revoked.covers(user, &evict, &root, &fits, at(150)));
        let expired = PrivilegeGrant {
            expires_at: Some(at(150)),
            ..grant
        };
        assert!(!expired.covers(user, &evict, &root, &fits, at(150)));
    }

    #[test]
    fn each_record_round_trips() {
        let grant = action_grant();
        let value = serde_json::to_value(&grant).unwrap();
        assert_eq!(value["generation"], json!("3"));
        assert_eq!(value["principal"], json!(501));
        assert_eq!(value["action_classes"][0], json!("EvictRegenerableData"));
        assert_eq!(value["expires_at"], json!("1970-01-01T00:03:20Z"));
        assert_eq!(serde_json::from_value::<ActionGrant>(value).unwrap(), grant);

        let privilege = privilege_grant();
        let value = serde_json::to_value(&privilege).unwrap();
        assert_eq!(
            serde_json::from_value::<PrivilegeGrant>(value.clone()).unwrap(),
            privilege
        );
        assert!(serde_json::from_value::<ActionGrant>(value).is_err());

        let revision = PolicyRevision {
            revision_id: PolicyRevisionId::new("policy_1").unwrap(),
            schema_version: 1,
            content: ContentDigest::of_bytes(b"config"),
            activated_at: at(100),
        };
        let value = serde_json::to_value(&revision).unwrap();
        assert_eq!(
            serde_json::from_value::<PolicyRevision>(value).unwrap(),
            revision
        );

        let binding = AuthorityBinding {
            policy_revision: PolicyRevisionId::new("policy_1").unwrap(),
            action_grants: vec![grant.reference()],
            privilege_grant: Some(privilege.reference()),
        };
        let value = serde_json::to_value(&binding).unwrap();
        assert_eq!(
            value["action_grants"][0],
            json!({ "grant_id": "grant_1", "generation": "3" })
        );
        assert_eq!(
            serde_json::from_value::<AuthorityBinding>(value).unwrap(),
            binding
        );
    }

    #[test]
    fn an_unknown_class_in_a_grant_stays_unrecognized() {
        let mut value = serde_json::to_value(action_grant()).unwrap();
        value["action_classes"] = json!(["EmptyTrash"]);
        let grant: ActionGrant = serde_json::from_value(value).unwrap();
        assert!(!grant.action_classes[0].is_recognized());
        for class in &ActionClass::ALL {
            assert!(!grant.covers_class(class, at(150)));
        }
        assert!(!grant.covers_class(&grant.action_classes[0], at(150)));
    }
}
