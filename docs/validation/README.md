# Validation records

This directory has the promotion records of [VALIDATION.md](../VALIDATION.md#13-rule-promotion-record-and-host-procedure) section 13 and their evidence files.

**Status:** No promotion record exists. [xcode.inactive-derived-data-r4.md](xcode.inactive-derived-data-r4.md) is an empty template, and each layout of each rule is `proposed`. [val-15-budget-proposal.md](val-15-budget-proposal.md) is a draft of the VAL-15 limits that the owner has not approved.

## Owner checklist: promotion run of `xcode.inactive-derived-data`

**Only the project owner runs this checklist**, on a host that the owner selects. The run removes files on that host. No contributor, automated agent, or test runner runs it, and no agent session runs a step of it for the owner.

Section 13 of [VALIDATION.md](../VALIDATION.md#13-rule-promotion-record-and-host-procedure) owns the procedure and the expected result of each step. This checklist adds the commands, the JSON fields to examine, and the file of each output. When this checklist and section 13 disagree, section 13 applies; correct this checklist.

### Where the outputs go

- Put the evidence files of the run in `docs/validation/xcode.inactive-derived-data-r4/`, beside the record. Name each file after its step: for example `step09-plan.json`.
- For each command, keep a command record as section 14 of [VALIDATION.md](../VALIDATION.md#14-host-validation-records) describes: the command, the UTC time, the standard output, the exit status, and the standard error. One way:

  ```sh
  date -u +%Y-%m-%dT%H:%M:%SZ > step09-plan.time
  svalnir clean plan --mode evict --rule xcode.inactive-derived-data --format json \
    > step09-plan.json 2> step09-plan.err
  echo $? > step09-plan.status
  ```

- Before you commit an evidence file, read it. The account of the run has no personal data, but each path names its home directory.
- Write the result of each step in `observed_results` of the record, and each file in `evidence_paths`.

### Run the steps with the script

`scripts/xcode-promotion-run.sh` runs each step of the tables below that a script can run, in the dedicated account. It shows each manual step and waits for Enter, and it writes each output into one directory, by default `docs/validation/xcode.inactive-derived-data-r4/`. For each command, the script writes `NAME.cmd` (the command, the start and end time in UTC, and the exit status), the standard output in `NAME.json` or `NAME.txt`, and the standard error in `NAME.err`. `manual-steps.txt` has each manual step and each note with its time, and `derived-data-manifest.txt` has each entry of the `DerivedData` root that the builds of the run made.

The script does not start, and changes nothing, when one of these is true:

- The user is the superuser or a member of the group `admin`. The account of step 1 is a standard account.
- The file `~/.svalnir-xcode-validation-account` does not exist. Make it in the new account only, after step 1: `touch ~/.svalnir-xcode-validation-account`.
- Xcode has a custom `DerivedData` location.
- The `DerivedData` root has an entry that is not in `derived-data-manifest.txt`. Before the first run, the root must be absent or empty. The script adds an entry only when it appears after a build or a manual step of the run and its `info.plist` names a project of the projects file, or when its name ends with `.noindex`. The script does this check again before each step.

To run the procedure:

1. Do step 1 of section 13, log in as the new user, clone the repository, and make the marker file.
2. Write the projects file before the first run, one line for each project of step 5, with four fields: `NAME|PATH.xcodeproj|SCHEME|DESTINATION`. The first project is the long project of steps 9, 17, and 23: before each of these steps, the script asks you to change one of its source files, so that its build takes more than one minute. Make the projects themselves at the prompt of step 5, not before the first run: the `DerivedData` root must be empty when the script starts, and the script accepts the entries that Xcode makes during step 5.

   ```text
   macapp|/Users/val/Validation/MacApp/MacApp.xcodeproj|MacApp|platform=macOS
   iosapp|/Users/val/Validation/IOSApp/IOSApp.xcodeproj|IOSApp|platform=iOS Simulator,name=iPhone 17
   ```

3. Run the first part: `scripts/xcode-promotion-run.sh --projects ~/projects.txt --steps 2-12`. Step 12 records the times of each entry and stops the script.
4. Wait 14 days with no build and no Xcode in the account (the first wait). The age of a unit is the time since the newest modification time and status change time (`ctime`) of its content, and `touch` sets the `ctime` to now. So the `touch` method of section 13 step 12 cannot make a unit old enough (host run 5, defect D-19 in [VALIDATION.md](../VALIDATION.md#14-host-validation-records) section 14); the wait is the only method.
5. Run the second part: `scripts/xcode-promotion-run.sh --projects ~/projects.txt --steps 13-19`. Step 16 removes each aged unit except the replaced one and those of step 15, so steps 17 and 18 usually have no plan; the script then writes a note and goes on (D-22). Step 19 makes new units and stops the script.
6. Wait 14 days again (the second wait), then run the third part: `scripts/xcode-promotion-run.sh --projects ~/projects.txt --steps 20-24`. Steps 21 to 24 use the agent that step 21 starts, so run them in one invocation. When the script ends early, it disables the disk guard and stops the agent that it started.
7. For each further Xcode version, set `DEVELOPER_DIR` and run `--steps 6-8` with a new output directory (`--out DIR`).
8. The script does not do the steps of the orphan layout; it shows them after step 19.
9. Read each output, then fill in the record as "After the run" below says.

Before the run, make sure that no process of the account runs an executable whose file was removed or replaced, for example a tool that a package manager updated while it ran. Such a process made the process inventory of the rule incomplete, and each unit was then blocked with `activity_unknown` (host run 5, D-20). The build corrects this: the inventory reads the text image of such a process, and is incomplete only when that image cannot be read or has no path ([CLEANUP_RULES.md](../CLEANUP_RULES.md) section 11). The correction is not validated on a host, so the precaution stays.

The script uses the binaries of step 3 in `target/release` (or `--bin DIR`) and `SVALNIR_STATE_DIR` (default `~/svalnir-validation-state`). It never installs a service. It is not evidence by itself: the record is the evidence. In the account of the project owner, the script stops at its first check (host run 5 of [VALIDATION.md](../VALIDATION.md#14-host-validation-records) section 14).

### Preparation (steps 1 to 5)

| Step | Command | Output |
| --- | --- | --- |
| 1 | Make a standard user account with no personal data, and log in as that user | `limitations`: the account name, not its password |
| 2 | `sw_vers`; `xcodebuild -version`; `diskutil info /System/Volumes/Data`; `git rev-parse HEAD` | `step02-*.txt`; `host_versions`, `producer_versions`, `filesystems` |
| 3 | On a branch, set the lifecycle state of the layout in `crates/svalnir-agent/src/rules/xcode.rs` to `automatic_eviction_validated`, with the `record_id` of the record as its reference. Then `scripts/check.sh`; `cargo build --release --locked --workspace --bins`; `shasum -a 256 target/release/svalnir target/release/svalnir-agent` | `step03-check.cmd` (with the exit status), `step03-shasum.txt`; `fixture_test_revision`, `artifact_digest`, `source_revision` |
| 4 | `export SVALNIR_STATE_DIR="$HOME/svalnir-validation-state"` | Use the same value in each later command |
| 5 | Make two or more disposable Xcode projects, as section 13 step 5 describes | `fixture_manifest` |

Use the `svalnir` and `svalnir-agent` binaries of step 3 in each later step, and no other build.

### Inspection stage (steps 6 to 12)

| Step | Command | JSON fields to examine | Output |
| --- | --- | --- | --- |
| 6 | `xcodebuild -scheme SCHEME -configuration Debug build`; the same with `Release`; `xcodebuild -scheme SCHEME test`; open the project in Xcode until the indexing ends | None | `step06-*.txt` |
| 7 | `find "$HOME/Library/Developer/Xcode/DerivedData" -mindepth 2 -maxdepth 4 -print` | None. Compare with the allow-list of [CLEANUP_RULES.md](../CLEANUP_RULES.md#11-initial-automatic-targets) section 11 | `step07-find.txt`; `allow_list_observations` |
| 8 | `plutil -p PROJECT_DIRECTORY/info.plist` for each project directory | None | `step08-*.txt` |
| 9 to 11 | `svalnir clean plan --mode evict --rule xcode.inactive-derived-data --format json` | No plan: `explanation.targets` is empty. The reason of each unit is in `discovery.blocked[].reasons` or in `discovery.roots[].skipped[].reasons`: `active_producer` in steps 9 and 10, `retention_not_elapsed` in step 11 | `step09-plan.json`, `step10-plan.json`, `step11-plan.json` |
| 12 | The wait of 14 days. The `touch` and `plutil -replace` commands of section 13 step 12 do not change the `ctime` of the content, so they do not make a unit old enough (D-19) | None. Record the dates of the wait | `limitations` |

### Manual stage (steps 13 to 19)

| Step | Command | JSON fields to examine | Output |
| --- | --- | --- | --- |
| 13 | `svalnir config validate --config ./config.toml`, then `svalnir config apply --config ./config.toml --expected-revision none` | The exit status | `step13-*.json` |
| 14 | `svalnir clean plan --mode evict --rule xcode.inactive-derived-data --format json` | `explanation.plan.plan_id`; `explanation.targets` (one for each unit); `cleanup_roots` (`~/Library/Developer/Xcode/DerivedData` only); `discovery.complete` is `true` | `step14-plan.json` |
| 15 | Add the exclusion fixtures of section 13 step 15, then the same `clean plan` command | The unit is not in `explanation.targets`, and its reasons are in `discovery` | `step15-plan.json` |
| 16 | Make a plan, replace one unit as section 13 step 16 describes, then `svalnir clean apply --plan PLAN_ID` | The question names permanent removal and each target | `step16-*.json`, `step16-find.txt` |
| 17 | Make a plan, start a build, then `svalnir clean apply --plan PLAN_ID` | Each target is skipped with `producer_active` | `step17-*.json` |
| 18 | `svalnir clean apply --plan PLAN_ID`, then `svalnir history --format json` | In the record of the operation: `effects.permanently_removed` is the count of units, `effects.moved_to_trash` is `0` | `step18-apply.json`, `step18-history.json` |
| 19 | Build and test each project again with each Xcode version | None. Record the time of the first build and of the indexing | `step19-*.err` (the `time -p` lines) |

### Automatic stage (steps 20 to 23)

| Step | Command | JSON fields to examine | Output |
| --- | --- | --- | --- |
| 20 | `svalnir status --format json`; write the configuration of section 13 step 20; `svalnir config validate --config FILE`; `svalnir config apply --config FILE --expected-revision REVISION`; `svalnir policy enable disk-guard --accept-permanent-eviction` | `disk.available` of `status` | `step20-*.json` |
| 21 | In a second terminal: `svalnir-agent --foreground --state-dir "$SVALNIR_STATE_DIR"`. Do not run `agent install`. Then `svalnir agent status --format json` | `lock_holder` and `coordinator` show the agent; the `controller` value shows the state of the disk guard | `step21-agent-status.json`, the standard error of the agent |
| 22 | Apply the second configuration of section 13 step 22, enable the disk guard again, then `svalnir history --format json` after `sustain_for` | One automatic operation of the disk guard; `effects.permanently_removed`; `resource_effects` | `step22-*.json` |
| 23 | Repeat step 22 with a build in progress | Nothing removed; the reason in `svalnir agent status --format json` | `step23-*.json` |
| 24 | Stop the agent with Control-C; `svalnir agent status --format json`; then remove the account and its home directory after the record is complete | Exit status 0 of the agent; a clean stop | `step24-*.json` |

### After the run

1. Fill in each field of the record, the gate table, and the stage table. A case with no qualifying execution is `not_run`; do not write `passed` for it.
2. Set `lifecycle_target` and the last part of `record_id` as the subsection "Stages and the build of the run" of section 13 says.
3. Name the fixture tests for the cases that the procedure does not run (section 13, "Not in this procedure"), with their revision.
4. Write `owner_approval` with your name and the date. A record with no approval promotes nothing.
5. Merge the branch of step 3 together with the approved record, with the state of the record.
