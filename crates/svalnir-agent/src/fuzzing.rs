//! The entries of the fuzz targets of `fuzz/` (VAL-14) for the private
//! parsers of input that a different program writes. Only a build with the
//! feature `test-support` has this module.
//!
//! | Entry | Parser | Input |
//! | --- | --- | --- |
//! | [`fuzz_procargs`] | The `KERN_PROCARGS2` parsers of the process collector | The argument and environment area of a process of the user |
//! | [`fuzz_index`] | The Git index parser of `git.linked-worktree` | The index file of a linked worktree |
//! | [`fuzz_xml_plist`] | The XML property list parsers of the Xcode rules | `info.plist` of a `DerivedData` project directory |
//! | [`fuzz_binary_plist`] | The binary property list parser of `simulator.devices` | `device.plist` of a simulator device |
//! | [`fuzz_paseo_listing`] | The parser of `paseo ls --json` | The output of the Paseo executable |
//! | [`parse_pins`] | The `Package.resolved` parser | A file of Swift Package Manager |
//! | [`fuzz_bulk_records`] | The `getattrlistbulk(2)` record parser of the scanner | A batch of directory entries, whose names the owners of the files chose |

#[cfg(target_os = "macos")]
pub use crate::platform::process::fuzz_procargs;
#[cfg(unix)]
pub use crate::rules::fuzz_xml_plist;
pub use crate::rules::nested_git::swiftpm::parse_pins;
pub use crate::rules::owner_tools::fuzz_binary_plist;
pub use crate::rules::projects::fuzz_paseo_listing;
pub use crate::rules::worktrees::fuzz_index;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use crate::scan::{FuzzBulkEntry, fuzz_bulk_records};
