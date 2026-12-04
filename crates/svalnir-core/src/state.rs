use crate::encoding::wire_enum;

wire_enum! {
    PressureState {
        Normal => "normal",
        Warning => "warning",
        Critical => "critical",
    }
}

wire_enum! {
    CapabilityState {
        Available => "available",
        Denied => "denied",
        Unsupported => "unsupported",
        Unknown => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::{CapabilityState, PressureState};

    #[test]
    fn each_state_round_trips() {
        for (state, text) in [
            (PressureState::Normal, "\"normal\""),
            (PressureState::Warning, "\"warning\""),
            (PressureState::Critical, "\"critical\""),
        ] {
            assert_eq!(serde_json::to_string(&state).unwrap(), text);
            assert_eq!(serde_json::from_str::<PressureState>(text).unwrap(), state);
        }
        for (state, text) in [
            (CapabilityState::Available, "\"available\""),
            (CapabilityState::Denied, "\"denied\""),
            (CapabilityState::Unsupported, "\"unsupported\""),
            (CapabilityState::Unknown, "\"unknown\""),
        ] {
            assert_eq!(serde_json::to_string(&state).unwrap(), text);
            assert_eq!(
                serde_json::from_str::<CapabilityState>(text).unwrap(),
                state
            );
        }
    }

    #[test]
    fn an_unknown_state_is_not_a_known_state() {
        let pressure: PressureState = serde_json::from_str("\"urgent\"").unwrap();
        assert!(!pressure.is_recognized());
        assert_ne!(pressure, PressureState::Normal);
        assert_eq!(serde_json::to_string(&pressure).unwrap(), "\"urgent\"");
        assert!(!PressureState::from_wire("Normal").is_recognized());

        let capability: CapabilityState = serde_json::from_str("\"restricted\"").unwrap();
        assert!(!capability.is_recognized());
        assert_ne!(capability, CapabilityState::Unknown);
        assert_ne!(capability, CapabilityState::Available);

        assert!(serde_json::from_str::<PressureState>("0").is_err());
        assert!(serde_json::from_str::<PressureState>("null").is_err());
    }
}
