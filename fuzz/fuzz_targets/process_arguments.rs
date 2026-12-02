//! The `KERN_PROCARGS2` parsers of the process collector of
//! `svalnir-agent` (`fuzzing::fuzz_procargs`). The argument and
//! environment area of a process is written by that process, so it is
//! input of a different program.
//!
//! The first byte selects whether the buffer is complete; the other bytes
//! are the buffer. Properties: no panic; each argument has no NUL; the
//! environment parser gives only names of the list that the caller gives,
//! each one time at most, and it refuses a buffer that is not complete.

#![no_main]

use libfuzzer_sys::fuzz_target;
use svalnir_agent::fuzzing::fuzz_procargs;

const NAMES: [&str; 3] = ["CLAUDE_CODE_SESSION_ID", "GEMINI_CLI", "CODEX_SANDBOX"];

fuzz_target!(|data: &[u8]| {
    let Some((&first, buffer)) = data.split_first() else {
        return;
    };
    let complete: bool = first & 1 == 1;
    let (arguments, names) = fuzz_procargs(buffer, complete, &NAMES);
    if let Some(arguments) = arguments {
        for value in &arguments.values {
            assert!(!value.contains(&0), "an argument has a NUL");
        }
    }
    if let Some(names) = names {
        assert!(complete, "a buffer that is not complete was accepted");
        for (index, name) in names.iter().enumerate() {
            assert!(NAMES.contains(name), "a name that was not asked for");
            assert!(!names[..index].contains(name), "a name two times");
        }
    }
});
