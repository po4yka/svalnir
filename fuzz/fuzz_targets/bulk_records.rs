//! The `getattrlistbulk(2)` record parser of the scanner of
//! `svalnir-agent` (`fuzzing::fuzz_bulk_records`). The kernel packs the
//! records, but each file name in them is chosen by whoever named the
//! file, so a scan of a shared or downloaded folder reads names of a
//! different person.
//!
//! The first byte is the number of records that the batch claims; the
//! other bytes are the batch. Properties: no panic; no more entries than
//! the claimed count and than the batch holds (each record has at least 24
//! bytes); each name ends with its one NUL and has no other NUL; and an
//! exact record never names a directory, which the scanner always measures
//! with `fstatat`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use svalnir_agent::fuzzing::fuzz_bulk_records;

fuzz_target!(|data: &[u8]| {
    let Some((&first, buffer)) = data.split_first() else {
        return;
    };
    let count: usize = usize::from(first);
    let entries = fuzz_bulk_records(buffer, count);
    assert!(entries.len() <= count, "more entries than the claimed count");
    assert!(
        entries.len().saturating_mul(24) <= buffer.len(),
        "more entries than the batch holds"
    );
    for entry in &entries {
        let Some((&last, text)) = entry.name.split_last() else {
            panic!("a name with no NUL terminator");
        };
        assert_eq!(last, 0, "a name with no NUL terminator");
        assert!(!text.contains(&0), "a name with a NUL inside");
        assert!(entry.name.len() <= buffer.len(), "a name outside the batch");
        assert!(!entry.exact_directory, "an exact record of a directory");
    }
});
