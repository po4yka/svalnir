# Validation records

This directory has the promotion records of [VALIDATION.md](../VALIDATION.md#13-rule-promotion-record-and-host-procedure) section 13 and their evidence files.

**Status:** No promotion record exists. [xcode.inactive-derived-data-r4.md](xcode.inactive-derived-data-r4.md) is an empty template, and each layout of each rule is `proposed`. [val-15-budget-proposal.md](val-15-budget-proposal.md) is a draft of the VAL-15 limits, with the measurements of 2026-12-02, that the owner has not approved.

## Python project outputs

On macOS with the developer tools, run this check from the workspace root.

```sh
build-gate -- cargo test --locked -p svalnir-cli --lib project_evict_tests
```

The test `python_outputs_are_removed_measured_and_rebuilt_from_the_same_sources` invokes `/usr/bin/python3` with isolated settings. It uses a temporary home and Git project. It compiles a module and creates a virtual environment without pip. It plans and applies the manual eviction of `__pycache__` and `.venv` through the coordinator, checks the original source and the recorded volume measurements, and runs Python again to rebuild both directories. The volume can gain or lose space during the operation. Only the signed difference of the two samples is an observed change.

This test does not grant the `pycache` or `python-venv` layout a production mode. For each layout, record the tested versions, complete the applicable cases in [CLEANUP_RULES.md](../CLEANUP_RULES.md#15-verification-and-promotion) with real process evidence and obtain the owner approval required by section 13. Review the record with the declaration change. The Xcode procedure below applies only to Xcode.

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

- Read each evidence file before you commit it. Remove personal data, unrelated paths and process arguments. The run uses the account of the owner.
- Write the result of each step in `observed_results` of the record, and each file in `evidence_paths`.

### Run the steps with the script

`scripts/xcode-promotion-run.sh` runs each step of the tables below that a script can run, in the account of the owner. It shows each manual step and waits for Enter, and it writes each output into one directory, by default `docs/validation/xcode.inactive-derived-data-r4/`. For each command, the script writes `NAME.cmd` (the command, the start and end time in UTC, and the exit status), the standard output in `NAME.json` or `NAME.txt`, and the standard error in `NAME.err`. `manual-steps.txt` has each manual step and each note with its time, `fixture-directories.txt` has each fixture directory of the `DerivedData` root, `own-exclusions.txt` has each path exclusion that the script added and did not remove yet, and `exclusions/` has the list of the excluded paths of each protection and of each release.

The script protects each project that is not a fixture, as section 13 says: before each step from step 9 on, before each plan, and before each apply, it adds a path exclusion for each entry of the `DerivedData` root that is not a fixture directory, and it stops before an apply when a target of a plan is not in a fixture directory. At the end, and after an error or Control-C, it removes only its own exclusions. Do each step that makes or applies a plan through the script, not by hand: a command that you type has no such protection.

**Use an isolated default DerivedData root for steps 20 to 24.** Reserve this root for the fixtures on the Mac of the owner. Do not move, rename or delete existing projects to make this check pass. If the default root contains unrelated projects, leave the automatic cases at `not_run`. A separate state directory does not isolate DerivedData. The procedure does not change accounts, permissions or the Xcode location.

The script checks the root before the automatic stage, before each enable, before the agent starts and at each exclusion check. It verifies ownership and compares the device, inode and name of each project directory with the first check. It permits only known fixtures of this run, the four shared caches excluded by rule `r4` and a regular `.DS_Store`. Orphan fixtures remain excluded. A foreign project, a symbolic link or a different directory stops the run.

The check runs outside the agent. During steps 21 to 23 the script repeats the check about every 10 seconds. It cannot prevent a concurrent process from inserting a project between checks. Do not run these steps if another process can add, restore or replace unrelated projects. For a shared root the agent would need to enforce the fixture list before each removal.

The script checks the fixture marker before each build. It excludes orphan projects during the project run and excludes other projects during the orphan run. The activity check waits for the build database of the selected fixture. A build of another project cannot supply that evidence.

For each nonempty plan, the script checks that discovery finished, that the target count agrees with the list and that each target has the expected absolute and relative paths, rule revision and charge. For a project, only `Build/Products`, `Build/Intermediates.noindex` and `Index.noindex` qualify. The orphan run accepts only the fixture directory of a listed orphan project. The interactive apply command binds the plan identifier, digest and `evict` mode. It still requires the owner to confirm the removal.

The script does not start, and changes nothing, when one of these is true:

- The user is the superuser.
- The run marker `~/.svalnir-xcode-promotion-run` does not exist or has no run identifier on its first line.
- Xcode has a custom `DerivedData` location.
- The `DerivedData` root is a symbolic link or cannot be read.
- `SVALNIR_STATE_DIR` is not absolute, or is the default state directory of a release build or of a debug build.
- The projects file has no project with no role, or does not have exactly one reserve project, or the reserve project is the first project.

To run the procedure:

1. Do step 1 of section 13: make the run marker.
2. Write the projects file before the first run, one line for each project of step 5, with four fields and an optional role: `NAME|PATH.xcodeproj|SCHEME|DESTINATION[|ROLE]`. The role is empty for a main project, `reserve` for the one reserve project, and `orphan` for a project of the orphan layout. The first project with no role is the long project of steps 9, 17, and 23: before each of these steps, the script asks you to change one of its source files, so that its build takes more than one minute. Make the projects at the prompt of step 5, each with the file `.svalnir-promotion-fixture` that has the run identifier.

   ```text
   macapp|/Users/me/PromotionFixtures/MacApp/MacApp.xcodeproj|MacApp|platform=macOS
   iosapp|/Users/me/PromotionFixtures/IOSApp/IOSApp.xcodeproj|IOSApp|platform=iOS Simulator,name=iPhone 17
   reserve|/Users/me/PromotionFixtures/Reserve/Reserve.xcodeproj|Reserve|platform=macOS|reserve
   ```

3. Run the first part: `scripts/xcode-promotion-run.sh --projects ~/projects.txt --steps 2-12`. Step 12 records the times of each fixture directory and stops the script.
4. Wait 14 days with no build of a fixture project and with no fixture project open in Xcode (the first wait). The age of a unit is the time since the newest modification time and status change time (`ctime`) of its content, and `touch` sets the `ctime` to now. So the `touch` method of section 13 step 12 cannot make a unit old enough (host run 5, defect D-19 in [VALIDATION.md](../VALIDATION.md#14-host-validation-records) section 14); the wait is the only method.
5. Run the second part: `scripts/xcode-promotion-run.sh --projects ~/projects.txt --steps 13-19`. Step 15 adds an exclusion for the reserve project, so step 16 does not remove its aged units, and step 17 removes that exclusion before its plan (D-22). When the reserve project has no aged unit, steps 17 and 18 have no plan; the script then writes a note and goes on. Step 19 makes new units and stops the script.
6. Run the orphan layout: add the four orphan projects with the role `orphan` to the projects file, then `scripts/xcode-promotion-run.sh --projects ~/projects.txt --orphan`.
7. Wait 14 days again (the second wait), then run the third part: `scripts/xcode-promotion-run.sh --projects ~/projects.txt --steps 20-24`. Steps 21 to 24 use the agent that step 21 starts, so run them in one invocation. When the script ends early, it disables the disk guard, stops the agent that it started, and then removes its exclusions.
8. For each further Xcode version, set `DEVELOPER_DIR` and run `--steps 6-8` with a new output directory (`--out DIR`).
9. Read each output, then fill in the record as "After the run" below says.

### Limits and conditions for a valid run

- Step 3 stops if the checks or the release build fail. The tests of the main branch expect the layouts to be `proposed`. On the isolated validation branch, verify the exact candidate state and record reference for the selected layout and preserve the checks for all other layouts. The orphan layout needs its own manual validation and record. Never merge a candidate state without the corresponding approval.
- Step 3 builds in `target/release` with at most two jobs. If you specify `--bin` for this step, the binaries must match those of the build. Each Xcode build uses at most four jobs. The script uses `build-gate` when available. When you resume the run for a plan or an orphan case, use the same output directory. The script compares the run identifier, paths and digests of the binaries and the state directory with steps 2 to 4. If the isolated state has no configuration revision before the first plan, the script applies the base configuration with all current exclusions.
- A unit of revision `r4` can have at most 20 GiB of work and 100,000 entries. The executor permits 32 directory levels including the unit. Record units that discovery skips or cannot measure.
- Before it enables the disk guard, step 20 makes a manual plan without applying it. Keep `step20-preflight.json`. Check `admission_charge.work_bytes` and `admission_charge.items` for each target. At least one complete unit must fit **both** limits of the automatic batch, 1 GiB and 256 entries. The script sets these limits in each automatic configuration. A larger unit cannot be split. If no unit fits, record the automatic case as `not_run`. Use a smaller disposable fixture and repeat the applicable age checks. Do not increase the limits to obtain a result.
- Passing this check gives no credit for an automatic removal. Verify the operation and its effects in step 22. Step 23 also needs an eligible unit left when the build starts. If no such unit remains, record that case as `not_run`.

Before the run, make sure that no process of the account runs an executable whose file was removed or replaced, for example a tool that a package manager updated while it ran. Such a process made the process inventory of the rule incomplete, and each unit was then blocked with `activity_unknown` (host run 5, D-20). The build corrects this: the inventory reads the text image of such a process, and is incomplete only when that image cannot be read or has no path ([CLEANUP_RULES.md](../CLEANUP_RULES.md) section 11). The correction is not validated on a host, so the precaution stays.

The script uses the binaries of step 3 in `target/release` (or `--bin DIR`) and `SVALNIR_STATE_DIR` (default `~/svalnir-validation-state`). It never installs a service. It is not evidence by itself: the record is the evidence. `scripts/xcode-promotion-run.sh --self-test --bin DIR` (the `promotion` step of `scripts/check.sh`) checks temporary fixture exclusions, their release, plan validation and batch limits. It runs no host step and grants no access.

### Preparation (steps 1 to 5)

| Step | Command | Output |
| --- | --- | --- |
| 1 | `printf 'RUN_ID\n' > ~/.svalnir-xcode-promotion-run` | `step02-run-id.txt` |
| 2 | `sw_vers`; `xcodebuild -version`; `diskutil info /System/Volumes/Data`; `git rev-parse HEAD` | `step02-*.txt`; `host_versions`, `producer_versions`, `filesystems` |
| 3 | On a branch, set the lifecycle state of the layout in `crates/svalnir-agent/src/rules/xcode.rs` to `automatic_eviction_validated`, with the `record_id` of the record as its reference. Then `scripts/check.sh`; `cargo build --release --jobs 2 --locked --workspace --bins --target-dir target`; `shasum -a 256 target/release/svalnir target/release/svalnir-agent` | `step03-check.cmd` (with the exit status), `step03-shasum.txt`; `fixture_test_revision`, `artifact_digest`, `source_revision` |
| 4 | `export SVALNIR_STATE_DIR="$HOME/svalnir-validation-state"` | Use the same value in each later command |
| 5 | Make three or more disposable Xcode projects with the fixture marker, one of them the reserve project, as section 13 step 5 describes | `step05-fixture-manifest.txt`; `fixture_manifest` |

Use the `svalnir` and `svalnir-agent` binaries of step 3 in each later step, and no other build.

### Inspection stage (steps 6 to 12)

| Step | Command | JSON fields to examine | Output |
| --- | --- | --- | --- |
| 6 | `xcodebuild -scheme SCHEME -configuration Debug build`; the same with `Release`; `xcodebuild -scheme SCHEME test`; open the project in Xcode until the indexing ends | None | `step06-*.txt` |
| 7 | `find FIXTURE_DIRECTORY -mindepth 1 -maxdepth 3 -print` for each fixture directory | None. Compare with the allow-list of [CLEANUP_RULES.md](../CLEANUP_RULES.md#11-initial-automatic-targets) section 11 | `step07-find-*.txt`; `allow_list_observations` |
| 8 | `plutil -p PROJECT_DIRECTORY/info.plist` for each project directory | None | `step08-*.txt` |
| 9 to 11 | `svalnir clean plan --mode evict --rule xcode.inactive-derived-data --format json` | No plan: `explanation.targets` is empty. The reason of each unit is in `discovery.blocked[].reasons` or in `discovery.roots[].skipped[].reasons`: `active_producer` in steps 9 and 10, `retention_not_elapsed` in step 11 | `step09-plan.json`, `step10-plan.json`, `step11-plan.json` |
| 12 | The wait of 14 days. The `touch` and `plutil -replace` commands of section 13 step 12 do not change the `ctime` of the content, so they do not make a unit old enough (D-19) | None. Record the dates of the wait | `limitations` |

### Manual stage (steps 13 to 19)

| Step | Command | JSON fields to examine | Output |
| --- | --- | --- | --- |
| 13 | `svalnir config validate --config ./config.toml`, then `svalnir config apply --config ./config.toml --expected-revision REVISION`; the document has each exclusion in effect | The exit status | `step13-*.json` |
| 14 | `svalnir clean plan --mode evict --rule xcode.inactive-derived-data --format json` | `explanation.plan.plan_id`; `explanation.targets` (one for each unit of a fixture directory, none in another directory); `cleanup_roots` (`~/Library/Developer/Xcode/DerivedData` only); `discovery.complete` is `true` | `step14-plan.json` |
| 15 | Add the exclusion fixtures of section 13 step 15 and the exclusion of the reserve project, then the same `clean plan` command | The unit with the fixtures and the units of the reserve project are not in `explanation.targets`, and their reasons are in `discovery` | `step15-plan.json` |
| 16 | Make a plan, replace one unit as section 13 step 16 describes, then `svalnir clean apply --plan PLAN_ID` | The question names permanent removal and each target | `step16-*.json`, `step16-find.txt` |
| 17 | Remove the exclusion of the reserve project, make a plan, start a build, then `svalnir clean apply --plan PLAN_ID` | The plan has the units of the reserve project; each target is skipped with `producer_active` | `step17-*.json` |
| 18 | `svalnir clean apply --plan PLAN_ID`, then `svalnir history --format json` | In the record of the operation: `effects.permanently_removed` is the count of units, `effects.moved_to_trash` is `0` | `step18-apply.json`, `step18-history.json` |
| 19 | Build and test each project again with each Xcode version | None. Record the time of the first build and of the indexing | `step19-*.err` (the `time -p` lines) |

### Automatic stage (steps 20 to 23)

| Step | Command | JSON fields to examine | Output |
| --- | --- | --- | --- |
| 20 | `svalnir status --format json`; write the configuration of section 13 step 20; `svalnir config validate --config FILE`; `svalnir config apply --config FILE --expected-revision REVISION`; `svalnir policy enable disk-guard --accept-permanent-eviction` | `disk.available` of `status` | `step20-*.json` |
| 21 | In a second terminal: `svalnir-agent --foreground --state-dir "$SVALNIR_STATE_DIR"`. Do not run `agent install`. Then `svalnir agent status --format json` | `lock_holder` and `coordinator` show the agent; the `controller` value shows the state of the disk guard | `step21-agent-status.json`, the standard error of the agent |
| 22 | Apply the second configuration of section 13 step 22, enable the disk guard again, then `svalnir history --format json` after `sustain_for` | One automatic operation of the disk guard; `effects.permanently_removed`; `resource_effects` | `step22-*.json` |
| 23 | Repeat step 22 with a build in progress | Nothing removed; the reason in `svalnir agent status --format json` | `step23-*.json` |
| 24 | Stop the agent with Control-C; `svalnir agent status --format json`; the script removes its exclusions. After the record is complete, remove the run marker, the fixture projects, the unit that step 16 moved, and the state directory | Exit status 0 of the agent; a clean stop | `step24-*.json`, `exclusions/released-*.txt` |

### After the run

1. Fill in each field of the record, the gate table, and the stage table. A case with no qualifying execution is `not_run`; do not write `passed` for it.
2. Set `lifecycle_target` and the last part of `record_id` as the subsection "Stages and the build of the run" of section 13 says.
3. Name the fixture tests for the cases that the procedure does not run (section 13, "Not in this procedure"), with their revision.
4. Write `owner_approval` with your name and the date. A record with no approval promotes nothing.
5. Merge the branch of step 3 together with the approved record, with the state of the record.
