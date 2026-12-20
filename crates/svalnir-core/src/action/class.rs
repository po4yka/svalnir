use crate::encoding::wire_enum;

wire_enum! {
    ActionClass {
        MoveToTrash => "MoveToTrash",
        RestoreFromTrash => "RestoreFromTrash",
        DeleteSelectedFiles => "DeleteSelectedFiles",
        EvictRegenerableData => "EvictRegenerableData",
        RunOwnerOperation => "RunOwnerOperation",
        RequestApplicationExit => "RequestApplicationExit",
        ForceApplicationExit => "ForceApplicationExit",
    }
}

impl ActionClass {
    pub const ALL: [Self; 7] = [
        Self::MoveToTrash,
        Self::RestoreFromTrash,
        Self::DeleteSelectedFiles,
        Self::EvictRegenerableData,
        Self::RunOwnerOperation,
        Self::RequestApplicationExit,
        Self::ForceApplicationExit,
    ];

    pub fn is_filesystem(&self) -> bool {
        matches!(
            self,
            Self::MoveToTrash
                | Self::RestoreFromTrash
                | Self::DeleteSelectedFiles
                | Self::EvictRegenerableData
                | Self::RunOwnerOperation
        )
    }

    pub fn takes_file_target(&self) -> bool {
        matches!(
            self,
            Self::MoveToTrash
                | Self::RestoreFromTrash
                | Self::DeleteSelectedFiles
                | Self::EvictRegenerableData
        )
    }

    pub fn is_permanent_removal(&self) -> bool {
        matches!(
            self,
            Self::DeleteSelectedFiles | Self::EvictRegenerableData | Self::RunOwnerOperation
        )
    }

    pub fn is_application_intervention(&self) -> bool {
        matches!(
            self,
            Self::RequestApplicationExit | Self::ForceApplicationExit
        )
    }

    pub fn accepts_trigger(&self, trigger: &TriggerClass) -> bool {
        match trigger {
            TriggerClass::Manual => self.is_recognized(),
            TriggerClass::ScheduledEviction => matches!(self, Self::EvictRegenerableData),
            TriggerClass::DiskPressure => {
                matches!(self, Self::EvictRegenerableData | Self::RunOwnerOperation)
            }
            TriggerClass::GlobalCriticalMemory | TriggerClass::ApplicationBudget => {
                self.is_application_intervention()
            }
            TriggerClass::Unrecognized(_) => false,
        }
    }
}

wire_enum! {
    TriggerClass {
        Manual => "manual",
        DiskPressure => "disk_pressure",
        ScheduledEviction => "scheduled_eviction",
        GlobalCriticalMemory => "global_critical_memory",
        ApplicationBudget => "application_budget",
    }
}

impl TriggerClass {
    pub fn is_automatic(&self) -> bool {
        matches!(
            self,
            Self::DiskPressure
                | Self::ScheduledEviction
                | Self::GlobalCriticalMemory
                | Self::ApplicationBudget
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{ActionClass, TriggerClass};

    #[test]
    fn each_class_has_the_spelling_of_the_specification() {
        let spellings = [
            "MoveToTrash",
            "RestoreFromTrash",
            "DeleteSelectedFiles",
            "EvictRegenerableData",
            "RunOwnerOperation",
            "RequestApplicationExit",
            "ForceApplicationExit",
        ];
        for (class, text) in ActionClass::ALL.iter().zip(spellings) {
            let json = format!("\"{text}\"");
            assert_eq!(serde_json::to_string(class).unwrap(), json);
            assert_eq!(&serde_json::from_str::<ActionClass>(&json).unwrap(), class);
        }
    }

    #[test]
    fn an_unknown_class_is_in_no_family() {
        let class: ActionClass = serde_json::from_str("\"EmptyTrash\"").unwrap();
        assert!(!class.is_recognized());
        assert!(!class.is_filesystem());
        assert!(!class.is_permanent_removal());
        assert!(!class.is_application_intervention());
        assert!(!class.accepts_trigger(&TriggerClass::Manual));
        assert_eq!(serde_json::to_string(&class).unwrap(), "\"EmptyTrash\"");
        assert!(!ActionClass::from_wire("movetotrash").is_recognized());
    }

    #[test]
    fn the_families_are_disjoint() {
        for class in &ActionClass::ALL {
            assert_ne!(class.is_filesystem(), class.is_application_intervention());
        }
        assert!(!ActionClass::MoveToTrash.is_permanent_removal());
        assert!(ActionClass::DeleteSelectedFiles.is_permanent_removal());
        assert!(ActionClass::EvictRegenerableData.is_permanent_removal());
        assert!(ActionClass::RunOwnerOperation.is_permanent_removal());
        assert!(ActionClass::RunOwnerOperation.is_filesystem());
    }

    #[test]
    fn a_trigger_selects_only_its_classes() {
        use ActionClass::{
            DeleteSelectedFiles, EvictRegenerableData, ForceApplicationExit, MoveToTrash,
            RequestApplicationExit, RunOwnerOperation,
        };
        for class in &ActionClass::ALL {
            assert!(class.accepts_trigger(&TriggerClass::Manual));
        }
        let scheduled = TriggerClass::ScheduledEviction;
        assert!(scheduled.is_automatic());
        for class in &ActionClass::ALL {
            assert_eq!(
                class.accepts_trigger(&scheduled),
                *class == EvictRegenerableData
            );
        }
        let disk = TriggerClass::DiskPressure;
        assert!(EvictRegenerableData.accepts_trigger(&disk));
        assert!(RunOwnerOperation.accepts_trigger(&disk));
        for class in [
            MoveToTrash,
            DeleteSelectedFiles,
            RequestApplicationExit,
            ForceApplicationExit,
        ] {
            assert!(!class.accepts_trigger(&disk), "{class}");
        }
        for trigger in [
            TriggerClass::GlobalCriticalMemory,
            TriggerClass::ApplicationBudget,
        ] {
            assert!(RequestApplicationExit.accepts_trigger(&trigger));
            assert!(ForceApplicationExit.accepts_trigger(&trigger));
            for class in [
                MoveToTrash,
                DeleteSelectedFiles,
                EvictRegenerableData,
                RunOwnerOperation,
            ] {
                assert!(!class.accepts_trigger(&trigger), "{class}");
            }
        }
    }

    #[test]
    fn an_unknown_trigger_is_not_manual_and_not_automatic() {
        let trigger: TriggerClass = serde_json::from_str("\"thermal\"").unwrap();
        assert!(!trigger.is_recognized());
        assert!(!trigger.is_automatic());
        assert_ne!(trigger, TriggerClass::Manual);
        for class in &ActionClass::ALL {
            assert!(!class.accepts_trigger(&trigger));
        }
        assert!(!TriggerClass::Manual.is_automatic());
        assert!(TriggerClass::DiskPressure.is_automatic());
    }
}
