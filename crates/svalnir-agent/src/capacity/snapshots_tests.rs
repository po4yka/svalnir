//! The list of the local snapshots from recorded tool outputs (`STOR-17`).

use std::path::Path;

use super::snapshots::{
    SnapshotCount, SnapshotTool, SnapshotTools, ToolFailure, parse_diskutil, parse_tmutil,
    read_snapshots, time_machine_date,
};

const TMUTIL_OUTPUT: &[u8] = b"Snapshots for disk /System/Volumes/Data:\n\
com.apple.TimeMachine.2026-11-30-101112.local\n\
com.apple.TimeMachine.2026-12-01-090807.local\n";

const DISKUTIL_OUTPUT: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Snapshots</key>
	<array>
		<dict>
			<key>Purgeable</key>
			<true/>
			<key>SnapshotName</key>
			<string>com.apple.TimeMachine.2026-11-30-101112.local</string>
			<key>SnapshotUUID</key>
			<string>00000000-0000-0000-0000-000000000001</string>
		</dict>
		<dict>
			<key>SnapshotName</key>
			<string>backup &amp; more</string>
		</dict>
	</array>
</dict>
</plist>
"#;

const DISKUTIL_EMPTY: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>Snapshots</key>
	<array/>
</dict>
</plist>
"#;

/// Tools with fixed results.
struct Recorded {
    tmutil: Result<&'static [u8], ToolFailure>,
    diskutil: Result<&'static [u8], ToolFailure>,
}

impl SnapshotTools for Recorded {
    fn output(&self, tool: SnapshotTool, _mount_point: &Path) -> Result<Vec<u8>, ToolFailure> {
        match tool {
            SnapshotTool::Tmutil => self.tmutil.map(<[u8]>::to_vec),
            SnapshotTool::Diskutil => self.diskutil.map(<[u8]>::to_vec),
        }
    }
}

fn read(tools: &Recorded) -> super::snapshots::SnapshotReading {
    read_snapshots(tools, Path::new("/System/Volumes/Data"))
}

#[test]
fn the_recorded_outputs_give_the_names_and_the_dates() {
    assert_eq!(
        parse_tmutil(TMUTIL_OUTPUT).unwrap(),
        [
            "com.apple.TimeMachine.2026-11-30-101112.local",
            "com.apple.TimeMachine.2026-12-01-090807.local"
        ]
    );
    assert_eq!(
        parse_diskutil(DISKUTIL_OUTPUT).unwrap(),
        [
            "com.apple.TimeMachine.2026-11-30-101112.local",
            "backup & more"
        ]
    );
    assert_eq!(
        parse_diskutil(DISKUTIL_EMPTY).unwrap(),
        Vec::<String>::new()
    );
    assert_eq!(
        time_machine_date("com.apple.TimeMachine.2026-11-30-101112.local"),
        Some("2026-11-30-101112")
    );
    assert_eq!(
        time_machine_date("com.apple.TimeMachine.2026-11-30.local"),
        None
    );
    assert_eq!(time_machine_date("backup"), None);
    // An output of another form is not supported.
    assert_eq!(
        parse_tmutil(b"Snapshots for disk /:\nsomething else\n"),
        Err(ToolFailure::OutputNotSupported)
    );
    assert_eq!(
        parse_diskutil(b"<plist><dict></dict></plist>"),
        Err(ToolFailure::OutputNotSupported)
    );
    assert_eq!(
        parse_diskutil(b"<plist><key>Snapshots</key><key>SnapshotName</key><integer>1</integer>"),
        Err(ToolFailure::OutputNotSupported)
    );
}

#[test]
fn the_two_lists_give_one_count_of_each_name() {
    let reading = read(&Recorded {
        tmutil: Ok(TMUTIL_OUTPUT),
        diskutil: Ok(DISKUTIL_OUTPUT),
    });
    assert_eq!(reading.count, SnapshotCount::All(3));
    let both = &reading.list.entries[1];
    assert_eq!(both.name, "com.apple.TimeMachine.2026-11-30-101112.local");
    assert_eq!(both.date.as_deref(), Some("2026-11-30-101112"));
    assert_eq!(
        both.listed_by,
        [SnapshotTool::Tmutil, SnapshotTool::Diskutil]
    );
    assert_eq!(reading.list.entries[0].name, "backup & more");
    assert_eq!(reading.list.entries[0].date, None);
    assert!(
        reading
            .list
            .tools
            .iter()
            .all(|tool| tool.result == "listed")
    );
}

#[test]
fn a_tool_failure_or_a_timeout_is_unavailable_and_never_zero() {
    // Only `tmutil`: the Time Machine snapshots only.
    let partial = read(&Recorded {
        tmutil: Ok(TMUTIL_OUTPUT),
        diskutil: Err(ToolFailure::Timeout),
    });
    assert_eq!(partial.count, SnapshotCount::TimeMachineOnly(2));
    assert_eq!(partial.list.tools[1].result, "diskutil_timeout");
    // No list: unavailable with the failure of `tmutil`.
    for (failure, name) in [
        (ToolFailure::Timeout, "tmutil_timeout"),
        (ToolFailure::Failed, "tmutil_failed"),
        (ToolFailure::NotTrusted, "tool_not_trusted"),
        (ToolFailure::OutputTooLong, "tmutil_output_too_long"),
    ] {
        let none = read(&Recorded {
            tmutil: Err(failure),
            diskutil: Err(ToolFailure::Failed),
        });
        assert_eq!(none.count, SnapshotCount::Unavailable(name));
        assert_eq!(none.list.entries, []);
    }
    // An output that does not parse is a failure of its tool too.
    let garbled = read(&Recorded {
        tmutil: Ok(b"\xff\xfe"),
        diskutil: Ok(b"not a plist"),
    });
    assert_eq!(
        garbled.count,
        SnapshotCount::Unavailable("tmutil_output_not_supported")
    );
    // An empty list of `diskutil` is a count of zero: the tool listed it.
    let empty = read(&Recorded {
        tmutil: Err(ToolFailure::Failed),
        diskutil: Ok(DISKUTIL_EMPTY),
    });
    assert_eq!(empty.count, SnapshotCount::All(0));
}
