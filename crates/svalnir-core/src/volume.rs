use serde::{Deserialize, Serialize};

use crate::encoding::wire_enum;
use crate::file::{DeviceNumber, LosslessPath};
use crate::id::{CapacityDomainId, MountId, VolumeId};

wire_enum! {
    CapacityDomainKind {
        ApfsContainer => "apfs_container",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "membership", rename_all = "snake_case")]
pub enum CapacityDomainMembership {
    Shared {
        domain_id: CapacityDomainId,
        domain_kind: CapacityDomainKind,
    },
    Exclusive,
    Unknown,
    #[serde(other)]
    Unrecognized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CapacityKey<'a> {
    Domain(&'a CapacityDomainId),
    Volume(&'a VolumeId),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VolumeIdentity {
    pub volume_id: VolumeId,
    pub mount_id: MountId,
    pub mount_point: LosslessPath,
    pub device: DeviceNumber,
    pub filesystem_type: String,
    pub volume_uuid: Option<String>,
    pub capacity_domain: CapacityDomainMembership,
}

impl VolumeIdentity {
    pub fn capacity_key(&self) -> Option<CapacityKey<'_>> {
        match &self.capacity_domain {
            CapacityDomainMembership::Shared {
                domain_id,
                domain_kind,
            } => domain_kind
                .is_recognized()
                .then_some(CapacityKey::Domain(domain_id)),
            CapacityDomainMembership::Exclusive => Some(CapacityKey::Volume(&self.volume_id)),
            CapacityDomainMembership::Unknown | CapacityDomainMembership::Unrecognized => None,
        }
    }

    pub fn shares_capacity_with(&self, other: &Self) -> bool {
        match (self.capacity_key(), other.capacity_key()) {
            (Some(own), Some(theirs)) => own == theirs,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use serde_json::{Value, json};

    use super::{CapacityDomainKind, CapacityDomainMembership, CapacityKey, VolumeIdentity};
    use crate::file::{DeviceNumber, LosslessPath};
    use crate::id::{CapacityDomainId, MountId, VolumeId};

    fn volume(
        name: &str,
        mount_point: &str,
        membership: CapacityDomainMembership,
    ) -> VolumeIdentity {
        VolumeIdentity {
            volume_id: VolumeId::new(format!("vol_{name}")).unwrap(),
            mount_id: MountId::new(format!("mount_{name}")).unwrap(),
            mount_point: LosslessPath::from_bytes(mount_point).unwrap(),
            device: DeviceNumber::new(16_777_234),
            filesystem_type: "apfs".to_owned(),
            volume_uuid: None,
            capacity_domain: membership,
        }
    }

    fn container(name: &str) -> CapacityDomainMembership {
        CapacityDomainMembership::Shared {
            domain_id: CapacityDomainId::new(name).unwrap(),
            domain_kind: CapacityDomainKind::ApfsContainer,
        }
    }

    #[test]
    fn a_volume_identity_round_trips() {
        let mut identity: VolumeIdentity =
            volume("data", "/System/Volumes/Data", container("domain_disk3"));
        identity.volume_uuid = Some("6F1E7C1A-0000-4000-8000-000000000001".to_owned());
        let value: Value = serde_json::to_value(&identity).unwrap();
        assert_eq!(
            value,
            json!({
                "volume_id": "vol_data",
                "mount_id": "mount_data",
                "mount_point": { "encoding": "utf8", "value": "/System/Volumes/Data" },
                "device": 16_777_234,
                "filesystem_type": "apfs",
                "volume_uuid": "6F1E7C1A-0000-4000-8000-000000000001",
                "capacity_domain": {
                    "membership": "shared",
                    "domain_id": "domain_disk3",
                    "domain_kind": "apfs_container"
                }
            })
        );
        assert_eq!(
            serde_json::from_value::<VolumeIdentity>(value).unwrap(),
            identity
        );
    }

    #[test]
    fn sibling_volumes_of_one_container_count_one_time() {
        let volumes: Vec<VolumeIdentity> = vec![
            volume("system", "/", container("domain_disk3")),
            volume("data", "/System/Volumes/Data", container("domain_disk3")),
            volume("external", "/Volumes/External", container("domain_disk5")),
            volume("usb", "/Volumes/USB", CapacityDomainMembership::Exclusive),
            volume(
                "network",
                "/Volumes/Share",
                CapacityDomainMembership::Unknown,
            ),
        ];
        assert!(volumes[0].shares_capacity_with(&volumes[1]));
        assert!(!volumes[0].shares_capacity_with(&volumes[2]));
        assert!(!volumes[3].shares_capacity_with(&volumes[0]));
        assert!(!volumes[4].shares_capacity_with(&volumes[4]));

        let keys: HashSet<CapacityKey<'_>> = volumes
            .iter()
            .filter_map(VolumeIdentity::capacity_key)
            .collect();
        assert_eq!(keys.len(), 3);
        assert_eq!(volumes[4].capacity_key(), None);
    }

    #[test]
    fn an_unknown_membership_is_not_verified() {
        let membership: CapacityDomainMembership =
            serde_json::from_value(json!({ "membership": "volume_group", "group_id": "g1" }))
                .unwrap();
        assert_eq!(membership, CapacityDomainMembership::Unrecognized);
        assert_eq!(volume("x", "/x", membership).capacity_key(), None);

        let shared: CapacityDomainMembership = serde_json::from_value(json!({
            "membership": "shared",
            "domain_id": "domain_x",
            "domain_kind": "core_storage_group"
        }))
        .unwrap();
        let CapacityDomainMembership::Shared { domain_kind, .. } = shared else {
            panic!("the membership is not shared");
        };
        assert!(!domain_kind.is_recognized());
        let shared: CapacityDomainMembership = CapacityDomainMembership::Shared {
            domain_id: CapacityDomainId::new("domain_x").unwrap(),
            domain_kind,
        };
        assert_eq!(volume("x", "/x", shared).capacity_key(), None);
        assert_eq!(
            serde_json::to_value(CapacityDomainMembership::Exclusive).unwrap(),
            json!({ "membership": "exclusive" })
        );
    }
}
