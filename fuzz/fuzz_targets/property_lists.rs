//! The property list parsers of `svalnir-agent`: the XML parsers of the
//! Xcode rules (`info.plist` of a `DerivedData` project directory) and the
//! binary parser of `simulator.devices` (`device.plist`), through
//! `fuzzing::fuzz_xml_plist` and `fuzzing::fuzz_binary_plist`.
//!
//! Properties: no panic; an accepted dictionary has no key two times; an
//! accepted XML dictionary has 64 keys at most.

#![no_main]

use libfuzzer_sys::fuzz_target;
use svalnir_agent::fuzzing::{fuzz_binary_plist, fuzz_xml_plist};

fn assert_unique(keys: &[String]) {
    for (index, key) in keys.iter().enumerate() {
        assert!(!keys[..index].contains(key), "a key two times");
    }
}

fuzz_target!(|data: &[u8]| {
    let (keys, _project_info) = fuzz_xml_plist(data);
    if let Some(keys) = keys {
        assert!(keys.len() <= 64, "more than 64 keys");
        assert_unique(&keys);
    }
    if let Some(keys) = fuzz_binary_plist(data) {
        assert_unique(&keys);
    }
});
