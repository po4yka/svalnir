# Feature backlog

Date: 2026-11-30. Svalnir revision at that date: `cb994a8`.

This document is one backlog of proposed tasks, with the owner decisions of 2026-11-30. It merges the task sets of local feature analyses, which are untracked research notes and are not necessary to read this document. Each task is written in Svalnir terms only: no title, ID, or text of a task names a project that an analysis examined. Only the untracked notes record the source of a task.

This document is not a specification. A task is a proposal: nothing here is implemented, and nothing here is evidence for a validation family. Where this document differs from a specification, the specification applies until the task that changes it is done. [ROADMAP.md](../ROADMAP.md) owns the milestones.

## How to read a task

The line below a title gives: priority (P1 to P3), size (S, M, L), milestone (M3 = Milestone 3, M4 = Milestone 4, Later = after the first release), and the number of tasks of the analyses that the task merges (0 for a task that comes from an owner decision). A "Decision" line gives the owner decision of 2026-11-30 that applies to the task; where it differs from another field of the task, the decision applies.

Each task has these fields:

- **Behavior**: what Svalnir does after the task.
- **Changes**: the crates that change, and the specification to change first.
- **Accept**: the check that shows the behavior, with fixtures.
- **Depends**: the tasks that come first. No field means no dependency.
- **Safety**: only when the task has a constraint beyond the common ones below.
- **State**: only when a part of the task is done; it says what is done and what is not.

## Common constraints

Each task obeys these constraints. A task repeats one only to make it more specific.

- **C-SPEC.** Change the owning specification first. Align each other document in the same change. Keep the stable identifiers.
- **C-PLAN.** A file removal, a Trash transfer, and a signal are steps of a sealed plan that the journal has, that the user approved, and that the coordinator admitted. No new path deletes or signals outside a plan.
- **C-CHECK.** Each file cleanup rule keeps the catalog of protected file locations, the use check, the repository check, and the marker of its producer, at discovery, at admission, and before each step.
- **C-LIFE.** A new rule starts in the lifecycle state `proposed`. A released build evicts nothing under it. A new mode is manual only unless the task says otherwise.
- **C-READ.** A read-only task changes no file outside the state directory. It runs no producer tool, unless the task names a fixed, root-owned system tool and starts it with the constraints of an owner-operation executable.
- **C-ACCT.** Logical size, allocated size, private allocated size, the reclaim estimate, a Trash transfer, and the observed capacity change are separate figures. An unavailable figure is not zero.
- **C-GUI.** A view uses the tokens, surfaces, and patterns of `DESIGN.md`, and records a new one there in the same change. The check is a screenshot in the two themes and with Reduce Motion. No work blocks the event thread.
- **C-FIX.** Tests use temporary directories, disposable child processes, injected observations, and controlled clocks. No test touches real user data or an unrelated application.
- **C-ORIGIN.** Each task is an independent implementation. No task copies code, rule text, or assets from another project.

## Owner decisions of 2026-11-30

The owner answered each open point of this backlog and of the analyses. A task that a decision changes has a "Decision" line. Six tasks are withdrawn and keep their ID. Six tasks are new (`CLN-20`, `EXE-05`, `RULE-25`, `GUI-09`, `DEV-08`, `DEV-09`).

Decisions that change a present statement of a specification. Each one needs the specification change before the code:

- A coding agent can apply a worktree removal plan for `no_work_seen` and `landed = yes` (`WT-01`, `WT-03`).
- The worktree rule gets default locations: the catalog of tool folders that exist (`WT-05`).
- Svalnir runs fixed `simctl` and `docker` commands as owner operations and, for `docker`, as a read (`RULE-11`, `RULE-13`, `RULE-14`).
- A saved scan of the window stores an FSEvents identifier (`SCAN-08`).
- The agent can scan on a schedule, and a time-based eviction of approved rules comes back to the roadmap (`SCAN-11`, `CLN-20`).
- The capacity report reads local snapshots through system tools, and a manual snapshot removal exists (`STOR-17`, `STOR-18`).
- Svalnir empties reviewed Trash entries and puts back its own transfers; the window gets one `permanent` mode (`TRASH-02`, `TRASH-03`).
- A leftover of a closed session that runs a system executable is not hard-protected for a manual stop, and the session attribution orders the candidates of the memory guard (`SES-01`, `SES-06`, `SES-12`).
- Svalnir can read the content of a transcript of a coding agent, and can show the command line of one process on request (`SES-05`, `GUI-09`).
- A manual plan accepts a unit with a hard link name outside the unit, and the executor can add mode bits to a directory inside a target (`EXE-05`, `EXE-04`).
- Named editors and Electron applications get cache rules; aged logs and crash reports get rules; browser profiles stay protected (`RULE-20`, `RULE-21`, `RULE-22`).
- Content-signature build directories and four more unmarked names are accepted for a manual plan (`RULE-05`, `RULE-25`).
- A stop of many processes is one plan with several targets, which changes the plan schema (`SES-06`).
- The clear rules are a new implementation, and the specification must not call them a port (`DEV-09`).

Decisions with no task:

- Downloaded cloud data is outside the product.
- Svalnir installs no hook in another tool.
- The update check stays outside the roadmap.
- No Shortcuts integration. The CLI and `svalnir mcp` are the automation interfaces.
- No security reports (credential search in transcripts, key file audit, permissions of coding agents).
- No scan sounds, no cleanup streak, and no scripted demo mode.
- The interface is English only. No localization task exists.
- `doctor` gives a hint for the Paseo source (`CLN-19`).

## Owner decisions of 2026-12-01

The owner answered the open points of the plan after the first wave. A task that a decision changes has a "Decision (2026-12-01)" line; the session that implements the task records the decisions for `DEV-08`, `SES-02`, `SES-03`, `SES-06`, and `WT-04`.

- Developer ID: the owner gets a Developer ID before the first release. The signing and notarization steps of `scripts/package.sh` run when the certificates are present; until then, each artifact has an ad-hoc signature.
- Host validation on the owner's Mac: a session can make fixtures in temporary directories and disposable test processes, install and remove the `LaunchAgent` of a debug build, and take screenshots. It touches no real data of the user and no other application, and it changes no system setting and makes no user account.
- The first rule to promote is `xcode.inactive-derived-data`. Its procedure (`docs/VALIDATION.md` section 13) runs in a dedicated user account, which the owner makes; it does not run in the owner's account.
- `SES-06`: a leftover that macOS attributes to an application is shown with that reason and is not stopped.
- `SES-02` and `SES-03`: when the session marker is in the environment of the user domain of launchd, a marked process whose parent is launchd and whose parent chain reaches no agent is `unknown`.
- `WT-04`: a configured fallback list of branch names (default `main`, `master`) for a repository with no `refs/remotes/origin/HEAD`.
- `DEV-08`: the deployment target of the artifacts is the current major release of macOS now, not only at the release.
- `WT-03`, `SES-12`, and `DEV-04`: see their "Decision" lines.

## Owner decisions of 2026-12-02

The owner answered the open points of the analysis of the remaining work. Each decision that needs work has a task in the area `REL` or the task `SES-13`.

- Promotion of `xcode.inactive-derived-data`: the procedure runs in the account of the owner, with no dedicated account, and evicts no unit of a project that is not a fixture. This replaces the decision of 2026-12-01 about the account. For D-22, step 15 also makes a reserve project for steps 17 and 18 (`REL-01`).
- Supported environment: the first release declares each Mac with Apple Silicon and macOS 27. The physical evidence comes from the Mac of the owner (`REL-02`).
- G-04 is `excluded` from the first-release scope: the release has one user, and no host account is made for a second user (`docs/VALIDATION.md` section 9).
- Evidence files of a host run are tracked in `docs/evidence/RUN/`, with the paths, the names, and the identifiers of the host replaced (`REL-03`).
- Stored versions: the versions of the first release are the base. The development build can migrate catalog version 4 to 5. After the release, each change of a stored format has a migration and a test of VAL-16. A command sets aside a state directory that a build refuses (`REL-04`).
- Performance budgets: a session proposes them from measurements, and they apply after the owner approves them (`REL-05`).
- Packaging: the binaries archive keeps the four executables. A second job of the release workflow, in a protected environment, signs and notarizes (`REL-06`).
- Disk guard: when the guard has no candidate below `reclaim_below`, it starts one bounded discovery for each disk incident (`REL-07`).
- An acknowledgment of an operation resolves the unknown outcome of its incident for a rearm (`REL-08`).
- The agent keeps one earlier log file, `agent.log.1` (`REL-09`).
- `xcode.inactive-derived-data`: the revision that is promoted keeps the property that the other units of a project wait for a new build database after the eviction of `Build/Intermediates.noindex`.
- Stop and cancel: a membership check before each signal; both clients write the stop fence when the agent does not answer a cancel; a wait of 10 s in both clients; `--timeout` bounds the whole wait; the waits of a stop in the GUI use a monotonic clock (`REL-10`).
- More than 64 leftovers: several plans, each with its own approval (`SES-13`).
- Milestone 4: the code of its P2 tasks starts now, beside the release work, which comes first. Each new rule stays `proposed`.
- `REL-11` to `REL-14` (fuzzing, the crash-boundary matrix, the upgrade tests, and the keyboard and labels of the client) come from the analysis of the remaining work. They have no owner decision of their own.

## Owner decisions of 2026-12-05

The owner answered the points that blocked four Milestone 4 tasks.

- `RULE-12`: an owner operation may take `/Library/Developer/CoreSimulator` (owned by the system, outside the home directory) as its scope root for `simctl runtime delete`, and no other system path. The operation stays manual and `proposed`, with the marker and the checks before the step.
- `RULE-12` design (A): the root is `/Library/Developer/CoreSimulator` with the marker `Images/images.plist`; the runtime is selected by the image UUID that `images.plist` lists; a runtime whose runtime identifier a `device.plist` of the user names is refused; the effect is the size that `simctl` reports for the image, apart from the observed capacity change. The `xcodebuild` component part stays out: its manual page has no component deletion command.
- `RULE-14` (a): the effect of a prune of the container engine is the estimate that `docker system df` reports before and after (a fixed read), recorded apart from the observed capacity change.
- `SCAN-12`: the entry budget is split in equal shares across the units before the walk; a unit that uses all of its share is incomplete; the result is deterministic.
- `RULE-23`: the Conda root comes only from `pkgs_dirs` of `.condarc` and from `[[cleanup.caches.locations]]`; with neither, the rule finds no root.

## Open owner steps

Date: 2026-12-05, revision `00f3c38`. The code of each Milestone 3 task and of each task of Milestone 4 is on `main`, some P3 tasks in part. No task is validated on a host. The steps below need the owner: a session can prepare a step, but only the owner starts it. The "State" line of each task has the detail.

1. Approve the performance budgets (`REL-05`). Before the approval, measure each timing figure again on a host with no other load, and measure the frame time of the window, which has no measurement. The proposal is [val-15-budget-proposal.md](validation/val-15-budget-proposal.md). After the approval, [VALIDATION.md section 10](VALIDATION.md#10-performance-evidence) gets the limits.
2. Run the promotion of `xcode.inactive-derived-data` (`REL-01`): `scripts/xcode-promotion-run.sh` in the account of the owner, with the procedure of [VALIDATION.md section 13](VALIDATION.md#13-rule-promotion-record-and-host-procedure). Record the run in [`docs/evidence/`](evidence/README.md) (`REL-03`). No session starts this run.
3. Get the Developer ID. Then give its certificates to the environment `developer-id` of the release workflow, and run the job `sign` on a test tag (`REL-06`). The notarization, the host check of the urgent dialog of an installed signed agent, and the Homebrew cask (`DEV-07`, after the first release) need the signature.
4. Do the host checks on the Mac of the owner, with fixtures only, and record each in [VALIDATION.md section 14](VALIDATION.md#14-host-validation-records):
   - The menu bar item in the dark menu bar, with Increase Contrast, and with VoiceOver (cases `R4-10b` and `R5-4g`).
   - VoiceOver and Increase Contrast in the window (`REL-14`, case `R4-11b`).
   - The FSEvents invalidation of the candidate catalog.
   - A host run of the code after host run 5: the `REL` tasks and the Milestone 4 tasks. Defect D-21 (an urgent dialog that closed before its timeout) has no cause in the code, so this run examines it again.
5. Complete the first-release acceptance of [VALIDATION.md section 9](VALIDATION.md#9-release-gates-and-traceability): the installed workflow with standing policies, and the evidence for the gates G-01 to G-09 (G-04 is `excluded`). Each gate stays unverified until these runs have records.

The code work that remains (2026-12-05): each P3 task of Milestone 4 has code on `main`, and the "State" line of each task says what is left. Parts of `RULE-04`, `RULE-05`, `RULE-09`, `RULE-12`, `RULE-16`, and `RULE-23` are still open, each with its reason, and `CLN-19` (c) waits for the banners of the agent, which come after the first release. The 24 tasks after the first release and the 7 `CMT` tasks are not started.

## Areas

| Prefix | Area | Tasks |
| --- | --- | --- |
| `ACC` | Access and privacy consent | 5 |
| `SETUP` | First run and install lifecycle | 6 |
| `SCAN` | Scanner engine and saved scans | 12 |
| `STOR` | Storage attribution and browsing | 18 |
| `TRASH` | Trash | 3 |
| `DUP` | Duplicate files | 3 |
| `APP` | Application storage and uninstall | 10 |
| `PRIV` | Privileged helper | 2 |
| `CLN` | Cleanup overview, selection, and results | 20 |
| `HIST` | History | 2 |
| `EXE` | Executor and admission contracts | 5 |
| `WT` | Git worktrees | 5 |
| `RULE` | Rule catalog | 25 |
| `AGT` | Coding agents and the MCP server | 8 |
| `SES` | Coding-agent sessions | 13 |
| `GUI` | Client interface | 9 |
| `DEV` | Engineering practice and release | 9 |
| `REL` | First-release decisions and evidence | 14 |
| `CMT` | Defects that code comments admitted (comment review, `/delete-comment`) | 7 |

Total: 176 active tasks (6 more are withdrawn). 233 tasks of the analyses and the owner decisions of 2026-11-30 gave 154 of them; the owner decisions of 2026-12-02 and the analysis of the remaining work gave 15 more; the comment review of 2026-12-04 gave 7 more. By priority: 46 P1, 64 P2, 66 P3. By milestone: 58 in Milestone 3, 87 in Milestone 4, 31 after the first release. Only `REL-05` waits for an owner decision, the approval of the budgets; "Open owner steps" lists the other steps of the owner.

## Recommended first wave

The 33 P1 tasks, in an order that respects their dependencies:

1. Foundations that other tasks need: `SCAN-01`, `STOR-01`, `WT-01`, and the P2 task `RULE-01`.
2. Access and first run: `ACC-01`, `ACC-03`, `ACC-04`, `SETUP-01`, `SETUP-03`, `SETUP-02`, `SETUP-04`.
3. One view of the cleanup: `CLN-01`, `CLN-02`, `CLN-14`, `CLN-07`, `CLN-10`.
4. Units that the present contract refuses: `EXE-01`, `EXE-02`.
5. Storage attribution: `STOR-02`, `STOR-03`, `STOR-04`, `STOR-05`, `STOR-06`, `STOR-13`.
6. Worktrees: `WT-04`, `WT-05`, `WT-02`.
7. Coding agents as an origin: `AGT-01`, `AGT-02`.
8. Sessions, in Milestone 4, after the specification of `SES-01`: `SES-02`, `SES-03`, `SES-04`, `SES-06`.

## ACC: Access and privacy consent

### ACC-01 — Consent-gated folders in a scan

P1 · M · M3 · merges 2

- **Behavior**: When the scanning process has no Full Disk Access, the scan does not open a consent-gated directory of the home directory. It records the directory as a region that it did not measure, with the cause `consent_required`, and continues. A small table gives each gated area a name (Mail, Messages, Safari, the iCloud Drive folder, Photos libraries, Calendars, Contacts, device backups, the Trash), and the scan output shows that name for a denied region.
- **Changes**: `svalnir-agent` (`scan`, `capability`), `svalnir-cli`, `svalnir-gui`. Specification first: `docs/RESOURCE_MODEL.md` (regions and coverage).
- **Safety**: The scan never causes a privacy prompt. A gated region makes the coverage partial; it is not zero bytes.
- **Accept**: With an injected probe "no Full Disk Access", a fixture home with a gated folder gives one region with `consent_required`, no open of that folder, and partial coverage. With the probe "granted", the folder is measured.
- **State**: Done in code on 2026-11-30, not validated on a host. `ScanRequest::consent` (`ConsentGate`: the home directory and `FullDiskAccess`) closes the nine areas of `docs/RESOURCE_MODEL.md` section 8, "Consent-gated areas"; a closed area is a region with `consent_required` and `area`, and a root in one fails with `RootConsentRequired`. `svalnir_agent::capability::full_disk_access` classifies the probe of the protected locations; "unknown" closes the gate. `svalnir scan` (with a test seam for the state) and the window scan of Storage set the gate; the GUI shows the cause as text only, and its views are unchanged (`ACC-03`, `STOR-05`). The saved-scan schema version is 4. `ACC-04` can add the folders that the user leaves out to the same gate.

### ACC-02 — Rule roots in locations that macOS guards

P2 · M · M4 · merges 1

- **Behavior**: A root of a rule declaration can carry `needs_full_disk_access`. A discovery or an inspection skips such a root with the reason `access_not_granted` when the capability probe does not report Full Disk Access, and does not open it.
- **Changes**: `svalnir-core` (`rule`), `svalnir-agent` (`rules`, `capability`). Specification first: `docs/CLEANUP_RULES.md` (rule declaration).
- **Accept**: A fixture rule with a guarded root gives no unit and the stable reason without the capability, and its units with the capability.
- **State**: In code on 2026-12-02, not validated on a host. The flag comes from the path of the root (`ApprovedRoot::needs_full_disk_access` and `GUARDED_HOME_LOCATIONS` of `svalnir_core::rule`: `Library/Containers`, `Library/Group Containers`, and the consent-gated areas), so no declaration field changes and a declaration cannot leave it out (`docs/CLEANUP_RULES.md` section 4). `DiscoveryHost`, `InspectionHost`, and `OwnerToolHost` carry the state of Full Disk Access (the probe of `capability`; `unknown` in a test build; the CLI sets it from its test seam). The discovery for an eviction, the inspection of a cache rule, the container inspection of `container.build-cache` (the Docker Desktop image), and `application.cache-inventory` skip a guarded root with `access_not_granted` and read no metadata of it; the set of approved roots of an automatic operation has no guarded root; `policy rules --format json` shows the flag. Tests: the container root of `application.cache-inventory` gives no unit and the reason without the capability and its unit with it; the Docker Desktop image is not read without it; the path table.

### ACC-03 — Open System Settings from a capability row

P1 · S · M3 · merges 4

- **Behavior**: A capability row of Diagnostics with a privacy cause gets a button "Open System Settings". It opens the Full Disk Access pane or the Files and Folders pane with a fixed URL. When the window becomes active again, the client runs the probes of the window process again and reads the status record of the agent again. A scan with denied regions shows the same control.
- **Changes**: `svalnir-gui` (Diagnostics, Storage, the one platform module). Specification first: `DESIGN.md` (Diagnostics), `docs/INTERFACES.md` (capability report).
- **Safety**: The client opens a fixed URL only. It changes no permission and no system setting.
- **Accept**: A fixture capability state "denied" shows the button; a model test shows that an activation event starts one new probe run. C-GUI screenshots.
- **State**: In code and not validated on a host: the Diagnostics part. A row of "This window" with `privacy.full_disk_access` in the state `denied` has "Open System Settings", which opens the fixed URL of the Full Disk Access pane through the settings port of `platform` (the URL of the Files and Folders pane is there, and no row uses it yet); a test with a recording port shows the button and the request, and a port that refuses gives a problem line. When the window becomes active again while Diagnostics is in front, the model runs the probes and reads the status record again on a background thread; a model test with a counting source shows one new probe run for each activation. Screenshots of the fixture `healthy` in the dark and the light theme and with `--reduce-motion` were taken and examined on 2026-11-30, and the caption of the button was moved below it after the first one cut it. The Storage part is in code on 2026-11-30, not validated on a host: a finished scan with regions of the cause `consent_required` has the same button below its stat row, through the same settings port, with the caption and a problem line (`DESIGN.md` section 12, "Screens"); window tests with a recording port and a refusing port show the request and the problem line, and a scan with no such region has no button. Fixture screenshots of the Storage control exist in the dark and the light theme and with `--reduce-motion`. Not done: a check with Increase Contrast and with a live source.

### ACC-04 — Consent for guarded folders before the first scan

P1 · M · M3 · merges 1

- **Decision (2026-11-30)**: The choice is in the configuration. `svalnir scan` leaves out the same folders by default, so the CLI and the window agree.
- **Behavior**: Before the first scan of the home directory, the window shows one step that lists Desktop, Documents, and Downloads. The user includes or leaves out each folder. A folder that the user leaves out is not opened and is a region with a stated cause. macOS thus shows at most the prompts that the user asked for, one at a time.
- **Changes**: `svalnir-gui` (Storage, `data/live.rs`), `svalnir-agent` (`scan` request). Specification first: `DESIGN.md` (Storage), `docs/INTERFACES.md` (configuration, if the choice is stored there).
- **Accept**: With all folders left out, a fixture scan opens none of the three. The stored choice applies to the next scan. C-GUI screenshots.
- **Depends**: `ACC-01`.
- **State**: In code on 2026-11-30, not validated on a host. `[scan].guarded_folders` in `svalnir_core::config` (`GuardedFolder`, `set_guarded_folders`; `docs/POLICY_SPEC.md` section 3, "Guarded folders of a scan"); `ConsentGate::left_out` and the region cause `left_out` in the scanner; `client::storage::folder_choice_in_effect` reads the choice of the revision in effect for `svalnir scan` and the window; `config show` has `scan`. Storage shows the step before the first scan of the home folder while no choice is in effect, and writes the choice through validation and the activation of `config apply` (`DESIGN.md` section 12, "Guarded folders"). Tests: a fixture scan opens none of the three folders that the choice leaves out; `config apply` of a choice changes the next `svalnir scan`; a window write gives a revision in effect with the choice; the fixture window saves the choice and scans.

### ACC-05 — Drag helper for Full Disk Access

P3 · M · Later · merges 1

- **Behavior**: After "Open System Settings" for the Full Disk Access pane, the window shows a small panel with one sentence and the Svalnir application icon, which the user can drag into the list of the pane.
- **Changes**: `svalnir-gui`. Specification first: `DESIGN.md`.
- **Accept**: Host check only, with a signed build. C-GUI screenshots of the panel.
- **Depends**: `ACC-03`, the Developer ID signature.

## SETUP: First run and install lifecycle

### SETUP-01 — `svalnir setup`: a guided first run in the CLI

P1 · M · M3 · merges 1

- **Behavior**: `svalnir setup` on a TTY runs these steps: the capability report (Full Disk Access, notifications, agent state); the candidate project folders that exist; a proposal for `[cleanup.projects]` search roots; the state of the agent with the install command. Each write is a configuration document that `config apply` validates, after a confirmation. With no TTY the command prints the proposal and writes nothing.
- **Changes**: `svalnir-cli`, `svalnir-agent` (`client`). Specification first: `docs/INTERFACES.md` (command list, configuration).
- **Safety**: The command enables no guard and no rule. It installs no service without the explicit `agent install` step.
- **Accept**: With a fixture home, the command proposes the existing folders only, writes nothing on a refusal, and writes one validated revision on an approval.
- **State**: In code and not validated on a host: `svalnir setup` (`docs/INTERFACES.md` section 4) with the shared functions of `client::setup` (the candidate folders, the document with new search roots, and `activate_revision`, which `config apply` now also calls). Tests in a fixture home: the proposal of the existing folders only, no write with no terminal and on a refusal, one revision on an approval that `config show --effective` shows, no guard enabled, and nothing to propose on a second run. The capability probes of the tests read the host as `doctor` does. Not done: `SETUP-05` (the folders with a project marker); a check of the questions on a real terminal.
- **Depends**: `SETUP-05` (optional).

### SETUP-02 — First-run flow in the GPUI client

P1 · L · M3 · merges 2

- **Behavior**: When the client finds no state directory or no installed agent, it shows a setup view in place of an empty Overview. The view has the steps of `SETUP-01`: the capability summary with the fix for each denied capability, the project folders with a folder picker, the state of the agent, and the link of the CLI (`SETUP-03`). The user can leave the view at each step.
- **Changes**: `svalnir-gui`. Specification first: `DESIGN.md` (a new first-run surface).
- **Safety**: Each write uses the path that the CLI uses (`client`). The client is never a transient coordinator.
- **Accept**: Fixture states "no state directory" and "no agent" show the view; a complete state shows Overview. C-GUI screenshots.
- **State**: In code and not validated on a host: the first-run view (`screens::first_run`, `data::first_run`; `DESIGN.md` sections 11 and 12, `docs/INTERFACES.md` section 4) with the four steps, "Show Overview", the folder picker, and the writes through `client::setup` and `client::link`. First run and Automation also show the service diagnosis, confirm installation or repair, and save a revision of the monitoring schedule. Window tests with fixtures show the view for "no state directory" and "no agent", Overview for a complete state, the two writes, a picked folder outside the home directory, and the exit to Overview. The launch option `--first-run` gives the fixture states. Screenshots of the fixture state `no-state-directory` in the dark and the light theme and with `--reduce-motion` were taken and examined on 2026-11-30; the first one showed a title twice and two buttons that filled the card width, which are corrected. Not done: a check with Increase Contrast and with VoiceOver, and a run of the live port with a real state directory.
- **Depends**: `ACC-03`, `SETUP-01`, `SETUP-03`.

### SETUP-03 — Link the CLI from the application bundle

P1 · S · M3 · merges 1

- **Behavior**: An action of the client and a CLI command make a symbolic link `~/.local/bin/svalnir` to the `svalnir` executable of the bundle. The action never replaces a file or a link that it did not make, and reports when the directory is not in `PATH`. A second command removes the link that it made.
- **Changes**: `svalnir-cli`, `svalnir-gui`, `svalnir-agent` (`client`). Specification first: `docs/INTERFACES.md`.
- **Accept**: Fixture home: a new link is made; an existing foreign file gives a refusal with a stable reason; the removal deletes only a link whose target is the bundle executable.
- **State**: In code and not validated on a host: `svalnir cli link` and `svalnir cli unlink` with the shared functions of `client::link` (`docs/INTERFACES.md` section 4), with tests in a fixture home for a new link, a link that exists, a foreign file and a foreign link (`link_path_occupied`, `link_not_made_by_svalnir`), and a removal that keeps the executable. The action of the GPUI client is the link step of the first-run view of `SETUP-02`. Not done: a run from an installed application bundle.

### SETUP-04 — Complete uninstall of Svalnir

P1 · M · M3 · merges 1

- **Behavior**: `svalnir uninstall` lists each registered part of Svalnir on the host (the `LaunchAgent` definition and its service, the status item process, the CLI link, later the helper and the login item), removes each one through the `ServiceHost` interface, and then reads the state again to confirm. The state directory and the log stay unless the user gives an explicit option, and the command prints their paths.
- **Changes**: `svalnir-cli`. Specification first: `docs/INTERFACES.md` (command list and section 4).
- **Safety**: The removal of the state directory needs a second explicit option and a confirmation that states that the journal is lost.
- **Accept**: With a fake `ServiceHost`, the command removes each part, reports a part that stays, and is idempotent on a second run.
- **State**: In code and not validated on a host: `svalnir uninstall` with `--yes` and `--remove-state` (`docs/INTERFACES.md` section 4). The `ServiceHost` interface has two more methods, `client_processes` (a read of the process table that signals nothing) and `remove_directory`. Tests with a fake `ServiceHost` in a fixture home: each part removed with the state kept, a part that stays (a running client, a failed unload, a foreign file at the link path) with exit `4`, an idempotent second run, and the state directory removed only with `--remove-state` and a second approval on a terminal, and kept while a client runs or when it is not private. Not done: a run against a real host (not authorized); the helper and the login item, which this build does not install.

### SETUP-05 — Suggested search roots for the project rules

P3 · S · M4 · merges 1

- **Behavior**: `clean inspect --suggest-roots` lists the directories of a fixed list of usual names in the home directory that exist and hold one or more project markers. It writes nothing.
- **Changes**: `svalnir-agent` (`rules::projects`), `svalnir-cli`. Specification first: `docs/CLEANUP_RULES.md` (search roots).
- **Accept**: Fixture home with two marked folders and one unmarked folder gives the two.
- **State**: In code on 2026-12-05, not validated on a host. `clean inspect --suggest-roots` (`rules::projects::suggest_roots`, `SUGGESTED_ROOT_NAMES`) lists the folders of 16 usual names in the home directory that are directories of the user, not a symbolic link, and hold a project marker or `.git` in the folder or a direct child (at most 1024 children read). It writes nothing. The text of `docs/CLEANUP_RULES.md` section 4 waits for the owner of that file.

### SETUP-06 — Login item of the GPUI client

P3 · S · Later · merges 1

- **Behavior**: A "Start at login" item in the menu of the status item, off by default. It registers and unregisters the main application with the service-management API of the platform and shows the state that the platform reports.
- **Changes**: `svalnir-gui` (`status_item`). Specification first: `docs/INTERFACES.md` section 4.
- **Accept**: With a fake registration port, the item shows each state; `SETUP-04` removes the registration.
- **Depends**: the Developer ID signature.

## SCAN: Scanner engine and saved scans

### SCAN-01 — Benchmark fixture, result digest, and parity tool

P1 · M · M3 · merges 2

- **Decision (2026-11-30)**: The benchmarks are in a sixth workspace crate for development only.
- **Behavior**: A development-only harness generates a deterministic directory tree from a seed (file count, files for each folder, a share of hard links, symbolic links, an unreadable folder, and APFS clones when the volume supports them) in a temporary directory and deletes it. A benchmark program runs the scan and prints the time, the system-call counts, and a digest of the result. A parity tool compares the digests of two scan methods.
- **Changes**: a sixth workspace crate for development only (not published, in no artifact), `svalnir-agent` (`scan`). Specification first: `docs/VALIDATION.md` section 10.
- **Accept**: The same seed gives the same digest in two runs. The harness is in no release artifact.
- **State**: Done in code on 2026-11-30, not run on a measurement host. The crate `crates/svalnir-bench` (development only, `publish = false`, excluded from the build of `scripts/package.sh`) has the fixture generator, the measurement (duration, scanner calls, system calls of `TASK_EVENTS_INFO`, digest), and the parity tool; `svalnir_agent::scan::result_digest` gives the digest (version 1, and version 2 since `STOR-03`). `docs/VALIDATION.md` section 10, "Scan benchmark and parity", has the procedure. The parity tool has one scan method (`fstatat`) until `SCAN-03` adds a second one. Tests show equal digests for one seed in two fixture directories and different digests for two seeds.

### SCAN-02 — Benchmark suites and a budgets file

P2 · M · M3 · merges 1

- **Decision (2026-11-30)**: The suites also measure the removal of a tree of 100,000 entries by the filesystem executor, with a budget. An optimization of the executor needs that measurement first.
- **Behavior**: Suites for the measures of `docs/VALIDATION.md` section 10: scan throughput, peak footprint, and cancellation latency on generated trees; policy evaluation; journal writes. A tracked budgets file gives a limit for each measure, and a run reports each measure against its limit.
- **Changes**: the harness of `SCAN-01`. Specification first: `docs/VALIDATION.md`.
- **Accept**: A run prints each measure and its budget; an injected slow path fails the budget check.
- **Depends**: `SCAN-01`.
- **State**: Done in code on 2026-12-01, not run as a recorded measurement. `svalnir-bench suites` has the suites `scan` (throughput, peak footprint, cancellation latency), `policy`, `journal`, and `removal` (a tree of 100,000 entries removed by the filesystem executor in a temporary directory); the tracked `crates/svalnir-bench/budgets.toml` gives a development budget for each measure, and the report gives each value against its budget. `--slow MEASURE:MILLISECONDS` injects a delay; a test shows that it fails the budget check. `docs/VALIDATION.md` section 10, "Benchmark suites and development budgets", has the procedure. No budget is an approved release limit.

### SCAN-03 — Bulk directory listing in the scanner

P2 · M · M3 · merges 5

- **Decision (2026-11-30)**: The task is in the first release.
- **Behavior**: The scanner reads the names and the metadata of the entries of an open directory in batches with `getattrlistbulk(2)` on the directory descriptor (name, type, device, file identifier, link count, logical and allocated size, flags, times). It keeps the per-entry path for a volume that does not support the call. The result, the regions, and the totals stay equal to the present method.
- **Changes**: `svalnir-agent` (`scan`, `platform`). Specification first: `docs/RESOURCE_MODEL.md` section 8.
- **Safety**: The FFI is small, with documented buffer and lifetime invariants. Private allocated bytes keep their present source, or the task states the new source.
- **Accept**: The parity tool of `SCAN-01` shows equal digests for the two methods on each fixture. The benchmark shows the change in system calls.
- **Depends**: `SCAN-01`.
- **State**: Done in code on 2026-12-01, not validated on a host. The scanner reads each directory with `getattrlistbulk` (`DirectoryListing::Bulk`, the default; `docs/RESOURCE_MODEL.md` section 8, "Directory listing"), measures with `fstatat` each directory, compressed file, multiply linked object, and record with an error or a missing attribute, and reads a directory with `readdir` when the first bulk call fails. The private allocated bytes keep their `getattrlistat` source. `svalnir-bench` has the method `bulk`; tests show equal digests of the two methods on four fixture shapes and on a tree with hard links, symbolic links, a FIFO, and an unreadable folder, and the fallback with an injected refusal. The benchmark numbers of this host are in the commit message.

### SCAN-04 — Bounded parallel traversal

P2 · L · M3 · merges 4

- **Decision (2026-11-30)**: The task is in the first release. The dependency `rayon` is permitted for the agent library, after the `cargo-deny` check.
- **Behavior**: The scanner can measure sibling subtrees on a bounded pool of worker threads. The worker count is a field of `ScanLimits` with a hard maximum; the default is 1 for the agent and a small number for a scan that the user starts. The result equals the sequential result for totals, hard-link deduplication, regions, and bounded lists. Cancellation and the entry limit apply to all workers.
- **Changes**: `svalnir-agent` (`scan`). Specification first: `docs/RESOURCE_MODEL.md`, `docs/ARCHITECTURE.md` (bounded background work).
- **Safety**: The agent stays at one worker in a resource emergency.
- **Accept**: Equal digests for 1 and N workers on each fixture; a cancel stops all workers in the latency budget. 
- **Depends**: `SCAN-01`, `SCAN-03`.
- **State**: Done in code on 2026-12-01, not validated on a host. `ScanLimits::workers` (1 to 8, `MAX_SCAN_WORKERS`; saved-scan schema version 8, no migration; the result digest does not include it and keeps version 4) makes a `rayon` pool of that many threads for the scan (`scan::batch`; `scripts/check.sh deny` exit 0). The pool measures each listing batch of up to 64 entries (`fstatat` for an entry that the listing does not describe exactly, and the private-size attributes of a regular file), and the scan thread keeps the traversal, the opening of each directory, and the aggregation, so the result equals the result of one worker by construction. The parallel unit is the entries of one directory batch, not a sibling subtree: a subtree pool would need a merge of hard-link deduplication, bounded lists, and the entry limit in the sequence of one worker. The agent and the window scan of Storage use 1; `scan` uses the smaller of 4 and the processor count, and `scan --workers N` sets it. Tests: equal results for 0, 1, 2, 4, and 8 workers with both listings, the same stop at the entry limit, a cancel that returns in under 100 ms with the result of one worker, a pool batch after a cancel that measures no entry, the refusal of 9 workers, and the materialization policy of each pool thread; no test has a kernel that refuses the clone count with more than one worker; `svalnir-bench` has the method `parallel` (4 workers), and the parity of `bulk` and `parallel` is equal on the four fixture shapes of its test. No time measurement of the pool on a host is recorded.

### SCAN-05 — Time limit of a scan

P2 · S · M3 · merges 1

- **Behavior**: `ScanLimits` gets an optional longest duration, measured on the scan clock. At the limit the scan stops as it does at the entry limit and records the stop cause `deadline`; the result has partial coverage and its totals so far. `scan` and the MCP `scan` tool accept the limit.
- **Changes**: `svalnir-agent` (`scan`), `svalnir-cli`. Specification first: `docs/RESOURCE_MODEL.md`, `docs/INTERFACES.md`.
- **Accept**: With a controlled clock, a scan stops at the limit with the cause and partial coverage.
- **State**: Done in code on 2026-12-01, not validated on a host. `ScanLimits::max_duration` (saved-scan schema version 7, result digest version 4, no migration) is measured on the scan clock of the caller (monotonic, else wall, else the process clock), read before each name only when a limit is set; at the limit the scan stops with the completion `deadline_reached` and a region with the cause `deadline`. `scan --max-duration DURATION` and the `max_duration` argument of the MCP `scan` tool give it. Tests with a step clock and with a wall clock that goes back show the stop, the partial coverage, and the totals of the measured part. The window scan sets no limit.

### SCAN-06 — Two-phase scan with a provisional result

P2 · M · M4 · merges 1

- **Behavior**: A scan request can name deferred subtrees. The default for a scan that contains `~/Library/Containers` is the children of that folder. The scan measures all other entries first and publishes a result marked provisional, then measures the deferred subtrees and publishes the final result.
- **Changes**: `svalnir-agent` (`scan`), `svalnir-gui` (Storage). Specification first: `docs/RESOURCE_MODEL.md`.
- **Accept**: A fixture scan gives two results; the provisional one carries the mark and the list of open regions; the final totals equal a one-phase scan.
- **Depends**: `SCAN-01`.
- **State**: In code on 2026-12-02, not validated on a host. `ScanRequest::deferred` names the deferred folders; the first phase does not open a child directory of one, gives the observer a provisional result (`ScanPhase::Provisional`, partial coverage, one region with the new cause `deferred` for each deferred directory, which are the open regions), and the second phase opens each deferred directory again from the root one name at a time with no symbolic link followed, compares each directory with its object of the first phase, measures it, and adds it to the directories above it, which give their records only at the end (`docs/RESOURCE_MODEL.md` section 8, "Two-phase scan"; saved-scan schema version 9, no migration). `default_deferred_folders` gives `~/Library/Containers` when it is strictly below the root; the window scan of Storage uses it, and the running chart shows the pill "Provisional", the first-phase total, and up to 8 open regions. Tests: a fixture scan gives one provisional and one final result whose totals, categories, private allocation, lists, and index equal a one-phase scan; a cancel after the first phase leaves the deferred directories as `cancelled` regions; a deferred directory that another object replaced is an `identity_changed` region; 1 and 4 workers give equal results; the fixture note of the window has 37 open regions. Not done: a host run with the real `~/Library/Containers`.

### SCAN-07 — Directory index of a saved scan

P2 · M · M4 · merges 2

- **Decision (2026-11-30)**: The bound is a count of 200,000 directories for each scan.
- **Behavior**: A scan can keep a bounded index of its directories: for each directory up to a count limit of 200,000 directories for each scan (the largest first), its parent, its name, the logical and allocated totals, the entry count, and the bytes of its direct files. The Storage screen opens a child folder from the index with no new scan. A directory outside the bound says so.
- **Changes**: `svalnir-agent` (`scan`, `store`), `svalnir-gui`. Specification first: `docs/RESOURCE_MODEL.md` (saved scan).
- **Accept**: The index totals of each directory equal a direct scan of it on the fixture; the bound is enforced; a stored scan of another schema version is refused.
- **Depends**: `SCAN-01`.
- **State**: In code on 2026-12-02, not validated on a host. `ScanLimits::max_indexed_directories` (at most `MAX_INDEXED_DIRECTORIES`, 200,000) keeps the largest directories in a bounded heap, in an order that keeps the parent of each kept directory, with the parent, the name, the totals, the entry count, the direct files, the subdirectory count, the time, the category, and the coverage of each (`docs/RESOURCE_MODEL.md` section 8, "Directory index"). The catalog store is version 2 with the table `scan_directory` and refuses version 1 with `OlderVersion` and the set-aside hint, with no migration; `state set-aside` now also moves a state directory with an earlier catalog store. `client::storage::save_scan` and `index_rows` save the index with the record in one transaction; the window scan of Storage and `scan --save` keep an index of 200,000. The Storage screen opens a folder of the index with no new scan (also from the index of the newest saved scan), with the caption "From the index of the scan of …" and the rows "Files in this folder (N)" and "Folders not in the index (N)"; a folder with no record is scanned, and a caption says why. Tests: the index totals of each directory of a fixture equal a scan of that directory; the bound of 4 keeps the four largest as a tree; a limit above the bound is refused; the store round trip, the cascade delete, a refused index that is not a tree, and an earlier store version refused with no change; a window test opens a folder from the index with no scan, goes back to the root with no scan, and scans a folder with no record.

### SCAN-08 — New scan that measures only changed subtrees

P3 · L · M4 · merges 2

- **Decision (2026-11-30)**: A stored FSEvents identifier is permitted for the saved scan of the window only.
- **Behavior**: With the index of `SCAN-07`, a new scan of the same root measures again only the subtrees that changed since the saved scan, and takes the other records from the index. A lost or coalesced event, another volume identity, or an index of another version gives a full scan. The result states which parts are from the index and their age.
- **Changes**: `svalnir-agent` (`scan`, `platform::fsevents`, `runtime::invalidation`). Specification first: `docs/RESOURCE_MODEL.md`. The decision that the agent stores no event identifier changes for the saved scan only: the saved scan stores the event identifier from before its start and the identity of the volume. The candidate catalog of the agent stays as it is.
- **Accept**: Fixture: a change in one subtree gives one new measurement and equal totals to a full scan; an injected lost event gives a full scan.
- **Depends**: `SCAN-07`.
- **State**: In code on 2026-12-05, not validated on a host. The window scan of Storage calls `client::storage::incremental_scan`: it reads `FSEventsGetCurrentEventId` before the start and stores it in the result with a digest of the classifier (`change_basis`, saved-scan schema version 12), takes the newest saved scan of the root as the base when it is complete and has an event start, and reads the changed directories since that event through the history stream of `platform::fsevents` until `HistoryDone` (`runtime::invalidation::history`: at most 100,000 directories, 30 s, cancelable). A lost or coalesced event (`MustScanSubDirs`, `UserDropped`, `KernelDropped`, `RootChanged`, a mount or unmount, an event ID wrap), a timeout, another volume identity or root object, other limits, another classifier, an index row with no sums, or a base that is not complete gives a full scan with the reason in `index_reuse`. Each index row now has the inode and the subtree sums of its directory (catalog store version 4, no migration); the walk opens each directory that it reuses, compares its inode, and takes the sums of the row when no changed directory is at or below it or below the anchor of the layout markers (`docs/RESOURCE_MODEL.md` section 8, "Incremental scan"). The result states `index_reuse` with the base scan, its finish time, and the reused directories, entries, and bytes; private allocation is unavailable with the cause `from_index`. `scan --save` stays a full scan with no event start. Tests: a change in one subtree opens only the root, its parent, and that directory, and gives the totals, categories, kinds, lists, index, and coverage of a full scan; the same with the layout markers; each mismatch and an injected `MustScanSubDirs` give a full scan that opens each directory; a replaced directory is measured; the history reader with a fake stream for each loss flag, an ID that goes back, a lost batch, a timeout, a refusal, a cancel, and the bound; the client function with a fake history over a store. Not done: the window does not show the reuse state and its age; a host run of the FSEvents history.

### SCAN-09 — Saved scans in the GPUI client and the age of a result

P2 · M · M3 · merges 1

- **Behavior**: When a scan of the Storage screen ends complete, the client saves it in the store through the function that `scan --save` uses. At the start, the client loads the newest saved scan of the default root on a background thread and shows it with its age and a control for a new scan.
- **Changes**: `svalnir-gui` (`data`), `svalnir-agent` (`store`). Specification first: `DESIGN.md` (Storage), `docs/INTERFACES.md`.
- **Safety**: The `HOME` check applies before the save, as for `scan --save`.
- **Accept**: A fixture store with one saved scan shows it with its age; a canceled scan saves nothing.
- **State**: In code on 2026-12-05, not validated on a host. The window saves each scan of Storage that was not cancelled, also a partial one, through the function that `scan --save` uses, after the `HOME` check (`STOR-13`, `LiveSource::save_scan`), and the Overview cell band reads the storage categories of the newest saved scan of the default root with its age (`STOR-04`). At the start, the data port `newest_saved_scan` reads the newest saved scan of the default root on the background thread of the start probe (`svalnir_agent::client::storage::newest_saved_scan`, which reads no record of another schema version), and the model shows it as the result of the folder chart while the window has no scan (`ScanSummary::saved`), with its age in the caption and the footer and "Rescan" as the control for a new scan. With the directory index of the record (`SCAN-07`), the segments are the children of the root in the index: the folders, "Files in this folder (N)" with the bytes of the direct files of the root, and "Folders not in the index (N)", and the caption says that the chart is from the index of the saved scan; a record with no index rows keeps the segments from its lists of the largest items and the caption with the bytes in no named item (`DESIGN.md`, row "Saved scan as the result"; `docs/INTERFACES.md`, row "Catalog store"). The fixture option `--saved-scan` gives a saved scan with an index. Tests: a catalog store in a temporary state directory with a real scan saved with its index gives each direct child of the root and the direct files from the index; a record with no index and a newer record of another schema version give the named children of the lists; a cancelled scan of the window saves nothing and makes no store; a window test with the saved fixture shows the index segments, the age, and the caption, and "Rescan" replaces it. Screenshots of Storage with `--saved-scan` in the two themes and with Reduce Motion show the caption and the index segments.

### SCAN-10 — List and difference of saved scans

P3 · M · M4 · merges 1

- **Behavior**: `svalnir scan list` prints the saved scans with the root, the time, the totals, and the coverage. `svalnir scan diff A B` prints the change of the totals, of each category, and of each direct child of the root, or "not comparable" with a reason.
- **Changes**: `svalnir-cli`, `svalnir-agent` (`store`). Specification first: `docs/INTERFACES.md`.
- **Accept**: Two fixture scans give the expected differences; scans of different roots are not comparable.
- **Depends**: `SCAN-09`; `STOR-03` for the category rows.
- **State**: In code on 2026-12-05, not validated on a host. `svalnir scan list [--limit N]` (1 to 100, default 20) and `svalnir scan diff A B` read the catalog store and never create it (`docs/INTERFACES.md` section 4, rows `scan list` and `scan diff`); both have the `report` kind, exit `0`, and the text and JSON forms. `svalnir_agent::client::scan_compare::saved_scan_list` gives each saved scan, newest first, with its totals (logical size, allocated size, and entries as separate figures), the completion, the coverage, and the causes of its regions, or `unreadable_record` for a record of another schema version. `compare_saved_scans` gives the change (after minus before) of the totals, of each storage category (or `no_categories`, `list_version_differs`), and of the direct files and each direct subdirectory of the root from the directory index (`changed`, `added`, `removed`, or `not_in_before_index`/`not_in_after_index` with no change when the other index does not have each direct subdirectory of its root; `no_index` with no index rows), or `not_comparable` with `scan_not_found`, `unreadable_record`, or `different_roots`. No store change. Tests: `client::scan_compare::tests` (two real scans of a temporary tree saved with `save_scan` into a catalog store in a temporary directory: the totals, the category sum, and `keep`/`gone`/`new` with their changes; an index bound of 2 gives `not_in_before_index`, a scan with no categories and a scan with no index give unavailable rows; different roots, an earlier schema version, and a missing ID are not comparable; the list order and limit) and `scan_history_tests` in `svalnir-cli` (the same through `scan --save`, `scan list`, and `scan diff` in JSON and text; an empty list and a not-comparable diff with no state directory create nothing; `--limit 101` is refused).

### SCAN-11 — Scheduled read-only scan by the agent

P3 · M · Later · merges 1

- **Decision (2026-11-30)**: Accepted. The agent can run a read-only scan on a schedule; the table is off by default.
- **Behavior**: A configuration table (off by default) lets the agent run a saved scan of one root each day or each week when the background scan is due. The scan runs with one worker, at low I/O priority, and not in a resource emergency.
- **Changes**: `svalnir-agent` (`runtime`), `svalnir-core` (`config`). Specification first: `docs/POLICY_SPEC.md`, `docs/INTERFACES.md`.
- **Accept**: With a controlled clock, the scan starts only when due, and never in the warning band or in an incident.
- **State**: The agent reserves independent scan and inspection intervals in its private schedule record. Each worker uses the active settings and stops on pressure. The CLI and Storage show attempts, successes, due times and reasons for deferral. A controlled-clock test covers the interval, and a temporary project test covers a warning, a saved result and a restart. Long-term host validation remains open.
- **Depends**: `SCAN-09`.

### SCAN-12 — Parallel measurement of the units of an inspection

P3 · M · M4 · merges 1

- **Decision (2026-12-05)**: The entry budget is split in equal shares across the units before the walk. A unit that uses all of its share is incomplete. The result is deterministic.
- **Behavior**: The inspection and the discovery for a manual eviction measure up to N units at the same time (the smaller of 8 and the available parallelism), with the present result order and the present bounds for each unit.
- **Changes**: `svalnir-agent` (`rules`). Specification first: `docs/CLEANUP_RULES.md` (inspection).
- **Accept**: The result of 1 and N workers is equal on the fixtures; a cancel stops all workers.
- **State**: In code on 2026-12-05, not validated on a host. `rules::workers` has the bounded pool (the smaller of 8 and the available parallelism; utility disk I/O and no materialization on each thread; a test-only override of the count). `Collector::assess_units` of `rules::unit` splits `max_entries` in equal shares across the units of one pass before the walk (the first `max_entries % units` units get one more entry), measures up to N units at the same time in groups that the candidate limit bounds, and adds the results in the order of the listing; a unit that needs more than its share is skipped with `measurement_incomplete`, and the completion is `entry_limit_reached`. The clear rules and `project.dependency-directory` use it for the discovery, and `rules::caches` inspects the units of a root on the same pool. Tests compare 1 and 4 workers, the remainder rule, and a cancel during the walks. Remaining: the discoveries of `svalnir.expired-temporary` and `xcode.inactive-derived-data` stay sequential with one budget and the old entry stop (the second runs in the disk guard); the inspections of `project.dependency-directory`, `git.linked-worktree`, `simulator.devices`, `homebrew.cleanup`, and of the clear rules stay sequential.

## STOR: Storage attribution and browsing

### STOR-01 — Storage categories in the resource model

P1 · S · M3 · merges 3

- **Decision (2026-11-30)**: A list of Svalnir with developer categories, in the first release, as `README.md` states.
- **State**: The specification change is made on 2026-11-30: `docs/RESOURCE_MODEL.md` section 8 ("Storage categories", list version 1 with twelve categories), `DESIGN.md` sections 2, 10, and 12, `docs/INTERFACES.md` section 4, and `README.md`. Owner decision of the same day: the categorical palette gets a ninth color. After the fixture screenshots of `STOR-04` and a check of the color difference, the owner chose the bronze `#a08850` (dark) and `#6b4226` (light) and refused a copper value that is close to color 8 (`DESIGN.md` section 2).
- **Behavior**: A specification change. Define the storage categories as a closed, versioned list with stable identifiers, a display name, and a one-sentence definition (a proposal to review: applications, developer data, caches, build output, container storage, documents, pictures, media, cloud folders, Trash, system, other). Each counted byte belongs to exactly one category. `DESIGN.md` section 10 takes the categories from this list.
- **Changes**: `docs/RESOURCE_MODEL.md` first, then `DESIGN.md` sections 2, 10, and 12, and `README.md`.
- **Accept**: The consistency check of the specifications passes; the gap note in `DESIGN.md` section 12 is corrected.

### STOR-02 — Path classifier in the core

P1 · L · M3 · merges 1

- **Behavior**: A pure classifier. A rule has a stable identifier, a matcher, a kind, a category, a label, an explanation, and a confidence (`high`, `medium`, `low`). Matchers are a path relative to the home directory (with a one-component wildcard), a directory name with a marker, and a file extension. The first rule that matches gives the category; no match gives the category of the parent.
- **Changes**: `svalnir-core` (a new module). Specification first: `docs/RESOURCE_MODEL.md`.
- **Safety**: The classifier is not a policy input. A category never permits a removal.
- **Accept**: Table tests for each rule; a property test shows one category for each path; the rule identifiers are unique.
- **Depends**: `STOR-01`.
- **State**: Done in code on 2026-11-30, not validated on a host. `svalnir_core::storage` has the list (version 1), 67 built-in rules (home paths with a one-name wildcard, absolute paths, the Trash of a volume, the configured search roots, and file extensions), one rule for each layout of `project.dependency-directory` from the context, and the classifier with the precedence rule. `docs/RESOURCE_MODEL.md` section 8, "Classifier rules", describes it. Correction of that section: a marker is checked with a metadata read of its name, or for a pattern a read of the names of one directory, relative to a directory that the scan has open; the scan does not read all names of a directory before it enters a child. The scanner does not use the classifier yet (`STOR-03`).

### STOR-03 — Category totals in the scan result

P1 · M · M3 · merges 3

- **Behavior**: The traversal carries the classification context down the stack and adds each counted object to one category. The scan result gets the totals of each category (logical, allocated, entries) and a bounded list of the recognized locations with their rule, label, and size. A hard-linked object is counted one time.
- **Changes**: `svalnir-agent` (`scan`, `store`). Specification first: `docs/RESOURCE_MODEL.md`.
- **Accept**: The sum of the category totals equals the scan total on each fixture; the saved-scan schema version changes with no migration.
- **Depends**: `SCAN-01`, `STOR-02`.
- **State**: Done in code on 2026-11-30, not validated on a host. `ScanRequest::categories` takes the classifier context; `ScanResult::categories` has the twelve totals, the recognized locations (default bound 100), and `unavailable` with `not_requested` or `inconsistent`. The saved-scan schema version is 3, and `report --scan` refuses another version. `svalnir scan` asks for the categories and prints them; the window scan of Storage does not ask for them (`STOR-04`, `STOR-05`). The benchmark fixtures and the scanner tests check that each sum equals the scan total; the result digest binds the categories (digest version 2).

### STOR-04 — Category breakdown in the CLI, the report, and the charts

P1 · M · M3 · merges 3

- **Behavior**: `scan` and `report` print the category totals of the newest saved scan with its age, in text and JSON; the MCP `report` tool returns them. Storage gets a grouping choice: by child folder or by category. The cell band of Overview and the capacity grid show the categories in the fixed order of the categorical palette, with a legend.
- **Changes**: `svalnir-cli`, `svalnir-gui`. Specification first: `docs/INTERFACES.md`, `DESIGN.md` sections 2 and 10.
- **Accept**: JSON schema test; fixture screenshots (C-GUI); an old scan shows its age and no fresh claim.
- **Depends**: `STOR-03`.
- **State**: In code on 2026-11-30, not validated on a host. `report` has `storage`: the categories of the saved scan of `--scan`, or of the newest saved scan of this schema version, with `scan_id`, `root`, `finished_at`, and `age_ns`, or `storage_unavailable` (`docs/INTERFACES.md` section 4); the MCP `report` tool returns it, and `scan` prints the categories of its own scan, as before. `svalnir_agent::client::storage` has the shared classifier context and the read of the newest saved scan. The theme has color 9. The scan of the Storage screen asks for the categories; the folder chart has the grouping "Folders" or "Categories" (launch option `--grouping`); the cell band of Overview splits the used space by the categories of the latest window scan of the default root, else of its newest saved scan, with a legend and a caption with the age, and a saved scan says that the files can be different now (`DESIGN.md` section 12, "Storage breakdown"). Not done: the categories in the volume strip of Storage and in the capacity grid (the legend did not fit the Storage card above the folder chart); the load of a saved scan of `SCAN-09` other than its categories.

### STOR-05 — Largest items in the Storage screen

P1 · M · M3 · merges 2

- **Behavior**: After a scan, Storage shows a section "Largest items" with two bounded lists of the scan result: files and directories. Each row has the name, the parent path with a middle ellipsis, the size in the shown metric in mono text, and the modification time.
- **Changes**: `svalnir-gui`, `svalnir-agent` (`scan`, if the directory list is not in the result). Specification first: `DESIGN.md` (Storage).
- **Accept**: A fixture scan shows the two lists in order; keyboard navigation reaches each row. C-GUI screenshots.
- **State**: In code on 2026-11-30, not validated on a host. Each `LargeDirectory` of a scan has `modified` (saved-scan schema version 6, no migration; the result digest does not include it). Storage has the card "Largest items" with the item lists "Files" and "Folders" (`DESIGN.md` section 5, "Item list"; section 12, "Largest items"): at most 12 rows each, in the shown metric, with the name, the parent path, the size, and the date of the modification time. A window test with a fixture moves the mark through the rows with the arrow keys, Home, and End after a click focuses the list; Tab into the list was not shown in the test window. Not done: the filters of `STOR-06` in the window.

### STOR-06 — Large-file review with filters

P1 · M · M3 · merges 1

- **Behavior**: The saved scan keeps for each large file its kind (video, audio, image, PDF, archive, document, model, virtual machine, other, from the extension), its modification time, and its access time as a separate reading. `scan` and `report` can filter the list by kind, minimum size, and age. The list in Storage has the same filters.
- **Changes**: `svalnir-agent` (`scan`, `store`), `svalnir-cli`, `svalnir-gui`. Specification first: `docs/RESOURCE_MODEL.md`, `docs/INTERFACES.md`.
- **Safety**: The access time is evidence for a review only. It is not a policy input and permits nothing.
- **Accept**: Fixture files of each kind and age give the expected filter results.
- **State**: Done in the scanner and the CLI on 2026-11-30, not validated on a host. Each `LargeFile` has `kind` (`svalnir_core::storage::FileKind`, nine kinds from the extension), `modified`, and `accessed`; the saved-scan schema version is 5 and the result digest version is 3. `scan` and `report --scan` take `--kind`, `--min-size`, and `--older-than` and give `file_review`. Not done: the filters of the list in the Storage screen (the views of the GPUI client belong to `STOR-05`), and the filters of the MCP tools.

### STOR-07 — Labels and reports of special large items

P3 · M · M4 · merges 3

- **Behavior**: The large-file list labels: a restore image, a virtual machine bundle as one row, an unfinished download by its extension, and a macOS installer application by its bundle identifier. A read-only filter over a saved scan lists installer images (`.dmg`, `.pkg`, `.iso`, `.xip`, `.ipsw`) and device software updates. A second report lists each device backup folder with the device name, the system version, and the date from its `Info.plist`, with a bound on the file size that is read.
- **Changes**: `svalnir-agent` (`scan`, `capacity`), `svalnir-cli`, `svalnir-gui`. Specification first: `docs/RESOURCE_MODEL.md`.
- **Safety**: A device backup is personal data. It is listed and is never a unit of a rule.
- **Accept**: Fixtures for each label; a malformed or oversized `Info.plist` gives "unknown", not an error.
- **Depends**: `STOR-06`; `ACC-01` for the backup folder.
- **State**: In code on 2026-12-05, not validated on a host. `svalnir_core::storage::ItemLabel` (`restore_image`, `virtual_machine_bundle`, `unfinished_download`, `macos_installer`) and `is_installer_item`; each `LargeFile` has `label` and `entries` (saved-scan schema version 10, no migration). The scan labels an `ipsw` file, a `crdownload`, `part`, or `partial` file, and gives a `utm`, `pvm`, or `vmwarevm` directory, a Safari `download` folder, and an `app` whose `Contents/Info.plist` (bounded read of `apps::bundle`) has a `com.apple.InstallAssistant.` identifier as one row with its subtree totals, with no row for the files below it; the Trash selection of scan entries binds such a row one time, as a directory. `scan` and `report --scan` have the review filter `--installers`, and the text tables have a LABEL column. `report --device-backups` lists the backup folders through `svalnir_agent::capacity::read_device_backups` (device name, system version, last backup date from `Info.plist` up to 4 MiB, at most 256 folders; a malformed or oversized file gives unknown values; without Full Disk Access it is unavailable with `consent_required` and opens nothing). The Storage rows of "Largest items" show the label after the name and in the accessible label. Tests: `special_items_have_labels_and_a_bundle_is_one_row` (scan fixtures for each label), `capacity::backups_tests` (consent gate, empty folder, valid, malformed, oversized, and absent `Info.plist`), the label tests of `svalnir-core`, and the row label test of Storage. Fixture screenshots of "Largest items" (`--saved-scan --section largest-items`) in the two themes and with Reduce Motion show the label. The backup list gives no size of a backup folder.

### STOR-08 — Totals and a view of personal files by kind

P3 · M · M4 · merges 2

- **Behavior**: A scan can add, for six kinds by file extension (video, image, audio, archive, installer image, document), the total size, the file count, and a bounded list of the largest files. `scan` prints the kind totals. Storage gets a view "By kind" with filters by name, by the first folder below the home directory, and by age.
- **Changes**: `svalnir-agent` (`scan`), `svalnir-cli`, `svalnir-gui`. Specification first: `docs/RESOURCE_MODEL.md`, `DESIGN.md`.
- **Accept**: Fixture totals by kind; the bound of each list holds.
- **Depends**: `STOR-02`, `STOR-03`, `STOR-13`.
- **State**: In code on 2026-12-05, not validated on a host. `svalnir_core::storage::PersonalKind` has the six kinds from the extension (it reuses `FileKind`; `pdf` is a document, and `dmg`, `pkg`, `iso`, `xip`, and `ipsw` are installer images). `ScanLimits::kind_files` asks for the totals; `ScanResult::kinds` (`KindBreakdown`) has for each kind the logical and the allocated bytes as two figures, the file count, the largest files (`TopList`, bound `kind_files`), and `largest_omitted`, or `not_requested` or `overflow` (saved-scan schema version 11, no migration; the result digest does not include the kinds). A hard-linked object counts one time, and a file below a bundle row does not count. `svalnir scan` and the window scan of Storage ask for 50 files of each kind (`DEFAULT_KIND_FILES`); `scan` and `report --scan` print the table "Personal files by kind", and the JSON has `scan.kinds`. Storage has the card "Files by kind" (`screens/storage_kinds.rs`, the nested item "By kind", `--section by-kind`; `DESIGN.md` §12, "Files by kind") with the kind control, the totals line, and the filters by name, by the first folder below the home directory, and by age. Tests: `kind_totals_equal_a_hand_count_and_each_list_keeps_its_bound` (a fixture tree with a hard link and a bundle, a bound of 2, and the limit check), `each_personal_kind_has_an_example`, the CLI text and JSON tests, the filter model tests of `storage_kinds.rs`, and the window test `the_filters_of_the_kind_view_select_the_rows`. Fixture screenshots of the card (`--saved-scan --section by-kind`) in the two themes and with Reduce Motion. Not done: a host run of a scan of a real home directory.

### STOR-09 — Folder table with sort, filter, share bars, and a details panel

P2 · M · M4 · merges 1

- **Behavior**: Below the folder chart, a table lists the children of the open folder: name, size in the shown metric with a share bar, entry count, modification time, and category. The headers sort the table, a field filters by name, and a selected row opens a details panel.
- **Changes**: `svalnir-gui`. Specification first: `DESIGN.md` (Storage, table component).
- **Accept**: Fixture screenshots (C-GUI); sort and filter model tests.
- **Depends**: `SCAN-07` for sizes without a new scan; `STOR-11`.
- **State**: In code on 2026-12-02, not validated on a host. Below the folder chart, the folder table (`screens/storage_table.rs`; `DESIGN.md` §5, "Folder table") lists the children of the open folder with the name, the size in the shown metric with a share bar, the item count, the modification time, the category, and the tags of `STOR-14`; the header buttons sort (a second press reverses), a text field filters by name with no case, and a selected row shows a detail panel with "Open folder", "Show in Finder", and "Copy path". The rows are one focus stop with the arrow keys, Home, End, Space, and Enter. The live scan gives the item count and the time of a file child, and the index gives the item count, the time, and the category of a folder child. Tests: sort and filter model tests (unknown values last in both directions, the groups of the index last) and a window test that sorts, selects a row, and opens it from the index.

### STOR-10 — Selection of the scan root in the Storage screen

P2 · S · M3 · merges 1

- **Behavior**: The idle state and the breadcrumb of Storage get "Choose folder…", which opens the system folder dialog through the path prompt of the pinned GPUI and scans the selected folder. The client keeps the last roots in its preferences.
- **Changes**: `svalnir-gui`. Specification first: `DESIGN.md`. Check the API of the pinned `gpui-kit` first.
- **Accept**: A model test with an injected selection starts one scan of that root.
- **State**: In code on 2026-12-01, not validated on a host. Storage has "Choose folder…" next to the scan button of the idle state and next to "Rescan" and "Try again", and "Recent folders" with the home folder and the last five chosen folders (`DESIGN.md` §4, "Folder choice"). The dialog is `prompt_for_paths` of the pinned GPUI with folders only and one selection. The recent folders are in the standard user defaults of the client through a preferences port of the platform module (`PreferencesPort`), not in the configuration. A chosen folder that is or is in a guarded folder that the choice of `[scan].guarded_folders` leaves out is not scanned, and a problem line says why (`ACC-04`); a root in a consent-gated area without Full Disk Access stays a region of the scanner (`ACC-01`). Tests: window tests that answer the path prompt of the test platform (one scan of the selected root and the root in the preferences port; a refused folder in Documents with no scan; a cancel with no change; a scan from the recent list), and unit tests of the bounded recent list and of the guarded-folder match. Not done: a host run of the system dialog and of the user defaults.

### STOR-11 — Row actions: Show in Finder and Copy path

P2 · S · M3 · merges 2

- **Behavior**: Each row of the GUI that has one path (a Storage segment, a large-file row, a unit of an inspection, a target of a plan, a target in History) gets "Show in Finder" and "Copy path", with key bindings. Show in Finder uses the workspace API through the one platform module of the client.
- **Changes**: `svalnir-gui`. Specification first: `DESIGN.md` (row actions).
- **Safety**: The action opens no file and follows no link in the path.
- **Accept**: A model test with a fake platform port records the selected path for each row kind.
- **State**: In code on 2026-12-01, not validated on a host. `svalnir_gui::ui::row_actions` gives the row menu with the path group "Show in Finder" (Option-Command-R) and "Copy path" (Option-Command-C) on the five row kinds (`DESIGN.md` §4, "Row menu"); a later group such as "Exclude" follows after a separator. The platform module has a desktop port (`DesktopPort`): the system port checks the path with `lstat` (absolute, no `.` or `..`, no link above the item, the item exists) and selects the item through `NSWorkspace`, and it writes the pasteboard through `NSPasteboard`. A History target gets its path from the file binding of the plan in the journal. Tests: a window test for each row kind with a port that records each path, the keys on the marked row of "Largest items", the toast reason of a refusing port, and the path check with a temporary directory. Not done: a host run that shows Finder and the pasteboard; the screenshots show the rows, not the open menu.

### STOR-12 — Quick Look preview of a listed file

P3 · M · M4 · merges 2

- **Behavior**: A row of a listed file has "Preview" (Space), which shows the system Quick Look panel for that file. The client keeps no thumbnail cache and decodes no file itself.
- **Changes**: `svalnir-gui` (platform module). Specification first: `DESIGN.md`.
- **Accept**: A model test with a fake panel port; a host check of the panel.
- **Depends**: `STOR-11`.
- **State**: In code on 2026-12-05, not validated on a host. A row of one file (a row of the largest files in "Largest items" and a file row of the folder table) has "Preview" in a group after the path group of its row menu, and the key Command-Y (`row_actions::PREVIEW_KEYS`) on the marked row of the list (`DESIGN.md` §4, "Row menu"). Space keeps its earlier meaning in these two lists (a Trash selection, a detail panel), so Preview has Command-Y, the Quick Look key of Finder, and not Space. The platform module has a panel port (`PreviewPort`): the system port (`SystemPreview`) checks the path with `lstat` (`preview_check`: the conditions of `reveal_check`, and a regular file, so a link is refused) and shows the shared `QLPreviewPanel` with a data source of one file URL, through the crate `objc2-quick-look-ui` (`docs/adr/0006-quick-look-panel.md`). The client keeps no thumbnail and does not read or decode the file. Tests (`tests/quick_look.rs`): with a port that records each path, the key previews the marked file of the largest files, and does nothing with no marked row and on the largest folders; the row menu of a file previews it, and a folder row has no "Preview"; the key previews a file row of the folder table and not a folder row; and `preview_check` with a temporary directory. Not done: a host run that shows the Quick Look panel. On 2026-12-05 the debug binary ran on a scan of a temporary folder, but it is not an application bundle, so the desktop automation of the session could not send it a key or a click; a run from `Svalnir.app` must open the panel.

### STOR-13 — Manual Trash plan of scan entries in the GPUI client

P1 · L · M3 · merges 2

- **Behavior**: In "Largest items" (and later in the folder table), the user selects entries of a saved scan and opens "Review Trash plan…". The client calls the shared functions that `clean plan --mode trash --scan SCAN_ID --entry PATH` uses, shows the sealed plan with each target and the repository warning, and applies it as a request of the queue of the journal after a confirmation.
- **Changes**: `svalnir-gui`, `svalnir-agent` (`client::cleanup`). Specification first: `DESIGN.md` section 12 (it records the gap), `docs/INTERFACES.md`.
- **Safety**: The mode is `trash` only; the window offers no `permanent` plan. The client needs an agent as the holder of the coordinator lock and is never a transient coordinator. A Trash transfer is not reported as reclaimed capacity.
- **Accept**: Fixture: a selection gives a plan with exactly the named entries; with no agent the apply is refused and nothing is written; a selected directory with a repository shows the warning.
- **Depends**: `STOR-05`, `SCAN-09`.
- **State**: In code on 2026-11-30, not validated on a host. `svalnir_agent::client::cleanup::trash` has the plan of scan entries that `clean plan --mode trash|permanent --scan` used in the CLI; the CLI calls it now, with the same error codes. The window saves each scan of Storage that was not cancelled, as `scan --save` does (the save part of `SCAN-09`), and "Largest items" has the selection and "Review Trash plan…", which uses the plan dialog of the Cleanup section with `PlanKind::Trash` (`docs/INTERFACES.md` section 14; `DESIGN.md` section 12, "Largest items"). Tests: with a fake agent presence (the coordinator lock), a selection gives a plan of exactly the selected entries with no reclaim estimate and a repository warning for a selected clone; an entry outside the scan record is refused; with no agent the plan and the apply are Unavailable and write nothing; the fixture window opens the plan of the selected rows and shows the warning and "Move 2 entries to the Trash". The final state line of a Trash operation says "Moved to the Trash" with the sealed size of the verified targets and that the Trash keeps the bytes; it never says "Removed" (a review finding, corrected with a test). Not done: the folder table of `STOR-09`.

### STOR-14 — Stale marks and a bounded new measurement after an operation

P2 · M · M4 · merges 1

- **Behavior**: When an operation of the journal settles, the client marks each segment and each row of the shown scan that contains a target of that operation as stale. It then measures only the affected direct children again, with a bound, and shows the new figures.
- **Changes**: `svalnir-gui` (`data`), `svalnir-agent` (`scan`). Specification first: `DESIGN.md`.
- **Accept**: A fixture operation marks the right rows; the new measurement touches only those subtrees.
- **Depends**: `STOR-13` or the present Cleanup section.
- **State**: In code on 2026-12-02, not validated on a host. Storage reads the history topic. Missing plan paths are checked again on a later read. When a scan predates operations outside the latest 50, Storage marks the whole result for a rescan. A rule inspection uses the start of the read to detect a concurrent cleanup. After each read, the model marks each direct child with a row of its own of the shown folder that contains a target path of an operation that settled and whose last recorded effect overlaps or follows the scan, or has an unknown end time (each operation one time for each folder), and measures at most 16 of them again on a background thread (`DataSource::measure_child`: a scan of the child alone with at most 2,000,000 names, no category, the consent gate); a new mark restarts the measurement, the totals change by the difference, a child that is gone leaves the list, and a measurement that fails or stops before its end keeps the mark. A target in a group row of the index has no row to mark; Rescan measures it. A folder of the index keeps its marks and new figures when the user comes back to it. No new measurement runs under memory pressure. The chart, the legend, and the table show "changed" and then "measured again" (`DESIGN.md` §8). Tests: the pure selection of the stale children (a settled operation after the scan start, not one before it, not one that runs, one time only), the update of the totals, a test that Storage reads the history, and a window test in which two children get the marks of an operation and the new measurement measures exactly those two.

### STOR-15 — Expansion of the "Other" segment

P2 · M · M4 · merges 1

- **Behavior**: In the tiles layout, the segment "Other (N items)" can expand in place. A click, or Enter with the keyboard mark on it, gives the segment a larger rectangle of the lattice and shows its members as tiles. A second action closes it.
- **Changes**: `svalnir-gui`. Specification first: `DESIGN.md` (LED matrix layouts, motion).
- **Accept**: C-GUI screenshots of the open and closed state; with Reduce Motion the change has no animation.
- **State**: In code on 2026-12-02, not validated on a host. In the tiles layout, a click on "Other (N items)" or on its legend row opens it: its members (at most 24, the largest first, the rest in a smaller "Other") become neutral tiles that take two thirds of the area of the chart (`viz::breakdown::open_other`, `open_areas`; `ChartItem::area`), and "Close Other", another folder, another layout, or a new scan closes it; the fill restarts as for a new result, and with Reduce Motion it is complete at once (`DESIGN.md` §5 and §6). Tests: the members, the smaller "Other", the two-thirds areas, and window tests of the open, the close, no open in the ring layout, and the full fill with Reduce Motion.

### STOR-16 — Groups of the capacity that the scan does not explain

P2 · M · M4 · merges 2

- **Decision (2026-11-30)**: The report also has a read-only entry for the size of the Apple Intelligence models, with the mark "not supported by a documented interface". A failed read is "unavailable".
- **Behavior**: The capacity report gets labeled entries beside the one unexplained figure: the other volumes of the APFS container, the installed applications, the media libraries of the user as one size each, the mail and message stores as one size each, and the system data. Each entry has its source and its sample time, or "unavailable" with a reason.
- **Changes**: `svalnir-agent` (`capacity`), `svalnir-cli`, `svalnir-gui`. Specification first: `docs/RESOURCE_MODEL.md` (capacity report).
- **Safety**: Shared APFS storage is not counted two times. A library is one size; the report lists nothing inside it.
- **Accept**: Injected readings give the entries; the sum never exceeds the used capacity of the container.
- **Depends**: `ACC-01`, `APP-01`.
- **State**: In code on 2026-12-02, not validated on a host. `svalnir_agent::capacity::groups` reads the other volumes of the APFS container and the system volumes (`ATTR_VOL_SPACEUSED`), the bundles of the inventory of `APP-01` on the volume, each media library (`Pictures/*.photoslibrary`, `Music/Music`, `Movies/TV`), the mail and the message stores, and the model assets `/System/Library/AssetsV2/com_apple_MobileAsset_UAF_FM_*` with the mark `not_supported_by_a_documented_interface` (on this host the system refuses that read, so it is `permission_denied`). Each size is a bounded scan with the consent gate, 30 s for all the sizes of one report; an entry that would make the sum larger than the used capacity of the container is unavailable (`group_sum_exceeds_used_capacity`) (`docs/RESOURCE_MODEL.md` section 7, "Capacity groups"). `svalnir report` shows `capacity.groups` (capacity schema version 2). Tests: injected readings give the entries in sequence, the sum never exceeds the used capacity for a range of used values, no domain makes the volume groups unavailable, and fixture paths give one size each with and without Full Disk Access. Not done: the window has no view of the capacity report, so no screen shows the groups.

### STOR-17 — List of the local snapshots through system tools

P2 · S · M4 · merges 2

- **Decision (2026-11-30)**: A read through the fixed system tools is accepted.
- **Behavior**: The capacity report fills the local snapshot entry: the count and the date of each snapshot from `/usr/bin/tmutil listlocalsnapshots` (and the APFS snapshot list of `diskutil` in property-list form). The report states that a snapshot has no size in this reading.
- **Changes**: `svalnir-agent` (`capacity`, a tool adapter). Specification first: `docs/RESOURCE_MODEL.md`. The present statement "always unavailable" changes.
- **Safety**: C-READ: both are fixed, root-owned system tools, started with a constrained environment and a time limit.
- **Accept**: Recorded tool outputs give the list; a tool failure or a timeout gives "unavailable" with a reason, not zero.
- **State**: In code on 2026-12-02, not validated on a host: `svalnir_agent::capacity::snapshots` runs `/usr/bin/tmutil listlocalsnapshots` and `/usr/sbin/diskutil apfs listSnapshots -plist` on the mount point (root-owned tools only, an empty environment, 10 s, 256 KiB), and `report` has the count of `local_snapshots` (with the detail `time_machine_snapshots_only` when only `tmutil` gave a list) and `snapshot_list` with the name, the date of a Time Machine name, the tools that listed it, and the statement that a snapshot has no size (capacity schema version 3; `docs/RESOURCE_MODEL.md` section 7, "Local snapshots"). Tests: recorded outputs of each tool give the names and the dates; two lists give one count of each name; a failure, a timeout, an untrusted tool, and an output of another form give unavailable with a reason, never zero. A test build of the CLI runs no tool. On the host of this session both tools listed no snapshot. The window has no view of the capacity report.

### STOR-18 — Manual removal of local snapshots

P3 · M · Later · merges 1

- **Decision (2026-11-30)**: Accepted as a manual operation after the first release. The automatic removal of local snapshots stays excluded.
- **Behavior**: An owner operation of the kind `clear` that runs the fixed snapshot deletion command of `tmutil` for one snapshot date of the list of `STOR-17`. The plan never has the newest snapshot or the snapshot of the last completed backup.
- **Changes**: `svalnir-agent` (`rules::producers`), `svalnir-core`. Specification first: `docs/CLEANUP_RULES.md` section 9, `docs/ACTION_CONTRACTS.md` section 7.
- **Safety**: Manual only, with `--include-clear`. The result is `UnknownOutcome` unless the tool exits with status 0 and the snapshot is gone from a new list.
- **Accept**: With a fake tool: the protected snapshots are refused at the plan and at admission.
- **Depends**: `STOR-17`.

### STOR-19 — Inspection of downloaded cloud data

Withdrawn · owner decision of 2026-11-30

- **Reason**: Downloaded cloud data is outside the product.

### STOR-20 — Eviction of the local copy of a cloud file

Withdrawn · owner decision of 2026-11-30

- **Reason**: Downloaded cloud data is outside the product. An executor touches no dataless object.

## TRASH: Trash

### TRASH-01 — Trash usage reading

P2 · M · M3 · merges 4

- **Behavior**: A read-only reading of the Trash of the user on the startup data volume: the number of top-level entries, the allocated bytes, and the private allocated bytes when available, from a bounded scan, with its sample time. A separate reading covers the Trash of iCloud Drive when it exists. `disk`, `report`, Overview, and Storage show it with the label "in Trash". Without access it is unavailable with the cause.
- **Changes**: `svalnir-agent` (`capacity`, `observe`), `svalnir-cli`, `svalnir-gui`. Specification first: `docs/RESOURCE_MODEL.md`.
- **Safety**: The figure is not reclaimed capacity and not a reclaim estimate.
- **Accept**: Fixture Trash gives the figures; the consent case gives "unavailable"; the scan bound is enforced.
- **Depends**: `ACC-01`.
- **State**: In code on 2026-12-01, not validated on a host. `svalnir_agent::capacity::read_trash` scans `~/.Trash` and, when it exists, the Trash of iCloud Drive with the scanner and the consent gate of `ACC-01`, bounded to 250,000 names, 256 levels, and 10 s for each location (`docs/RESOURCE_MODEL.md` section 7, "Trash reading"). `disk` (not with `--warn-below`) and `report` have the field `trash`, the Headroom card of Overview has the stat "In Trash", and the "Startup volume" card of Storage has a pill with the same figure or the cause (`DESIGN.md` section 12). Tests: a fixture Trash gives the top-level entries with no `.DS_Store` and the allocated bytes; without Full Disk Access (and with "unknown") each Trash is unavailable with `consent_required` and is not opened (a folder with mode `000` does not give a permission error); the entry bound and the time bound give a partial reading; a missing Trash is `absent`, not zero; the iCloud Drive Trash has its own reading; the CLI text says "in Trash", "at least" for a partial reading, and no `0 B` for an unavailable one; the GUI fixtures give the stat and the pill ("at least" for a partial reading, "needs Full Disk Access" with no access), the topic list of Overview has the Trash, and the window reads the Trash at most one time in 60 s.

### TRASH-02 — Removal of reviewed Trash entries as a sealed plan

P2 · L · Later · merges 2

- **Decision (2026-11-30)**: Accepted. The action class is `DeleteSelectedFiles` with the Trash as the root, with no new grant rules. The window also gets this plan; it is the one `permanent` file mode of the window.
- **Behavior**: `clean plan --mode permanent --trash [--entry NAME ...]` makes a plan of entries of the Trash reading: with no entry, it lists the entries and makes no plan; one explicit selection binds each entry that the listing showed. An entry that appeared after the listing is not in the plan.
- **Changes**: `svalnir-core` (`plan`), `svalnir-agent` (`client::cleanup`, `executor`), `svalnir-cli`. Specification first: `docs/ACTION_CONTRACTS.md`, `docs/INTERFACES.md`.
- **Safety**: Each entry is bound by identity. The plan is manual, permanent, and never available to a coding agent. The repository check and the use check apply.
- **Accept**: Fixture Trash: a replaced entry is refused at the step; a new entry stays; the result has the observed capacity change.
- **Depends**: `TRASH-01`.
- **State**: Implemented for local Trash on the startup volume. The CLI supports `clean plan --mode permanent --trash` and explicit entry names. Storage has a separate list and confirmation in "Review Trash…". The window uses its own Full Disk Access and a local coordinator for this plan only. A running agent blocks submission. See [DESIGN.md](../DESIGN.md) section 7 and [INTERFACES.md](INTERFACES.md). Host validation remains open.

### TRASH-03 — Put-back of a Trash transfer

P3 · M · Later · merges 1

- **Decision (2026-11-30)**: Accepted. The specification must state that a put-back is a new approved plan and that the journal stays "not an undo mechanism".
- **Behavior**: A new manual plan mode restores entries that Svalnir moved to Trash, from the journal evidence of the transfer. For each entry: the Trash item must have the recorded identity, the original path must be vacant, and the parent directory must exist. Each failed condition is a refusal with a reason.
- **Changes**: `svalnir-core` (`plan`, `action`), `svalnir-agent` (`executor`), `svalnir-cli`. Specification first: `docs/ACTION_CONTRACTS.md`.
- **Safety**: A restore never replaces an existing file. The specification must state that this is a new operation and not an undo of the journal.
- **Accept**: Fixture: a restore to a vacant path; refusals for a changed identity, an occupied path, and a missing parent.
- **State**: Implemented for recorded transfers to local Trash in the CLI. The new operation uses an exclusive rename and verifies the result. History uses the verified destination. Host validation remains open.

## DUP: Duplicate files

### DUP-01 — Duplicate detection

P2 · L · M4 · merges 3

- **Decision (2026-11-30)**: The scope is each file below the folder that the user names, personal files also. A new hash dependency (for example BLAKE3) is permitted after the `cargo-deny` check.
- **Behavior**: A read-only, bounded, cancellable job finds the groups of identical regular files below one root that the user names, or among the large files of a saved scan. Stages: candidates with the same logical size above a minimum size; then a hash of samples (start, middle, end); then a full hash of the remaining candidates. A file with a link count above 1, a dataless file, and a file in a protected location or in a repository are not candidates. A group reports the bytes that a removal returns as the private figure.
- **Changes**: `svalnir-agent` (a new module beside `scan`), `svalnir-core` (result types). Specification first: `docs/RESOURCE_MODEL.md`, `ROADMAP.md` Milestone 4 ("duplicate review").
- **Safety**: The job opens files read-only with no link followed. APFS clones are reported as groups with no reclaim.
- **Accept**: Fixtures: equal files, equal size with different content, hard links, clones, a file that changes during the job (the group is dropped), and a cancel.
- **Depends**: `SCAN-01`, `ACC-01`.
- **State**: In code on 2026-12-02, not validated on a host: `svalnir_core::duplicate` (the result types, schema version 1, and the reclaim of a group as the lower figure from the private allocated bytes) and `svalnir_agent::duplicates` (`find_duplicates`: the walk of the scanner with the consent gate, or the large files of a saved scan, then the stages by size, by three samples of 16 KiB, by the full SHA-256, and the confirmation; a hard-linked, dataless, protected, repository, or Trash file is not a candidate; a member in `[protections].excluded_paths` is marked; the bounds of the candidates, the names, the duration, the groups, and the members; the cancellation; `store` for the saved results). The hash is SHA-256 of the existing `sha2` dependency, so no new dependency. Fixture tests (`duplicates::tests`) cover equal files, equal size with different content, hard links, a symbolic link, clones, the minimum size, a repository, the state directory, an excluded path, a file that changes during the content stage and before the confirmation, a cancel in each stage, the bounds, a saved scan as the source, and the saved result. No benchmark of the detection exists.

### DUP-02 — Duplicates in the CLI and the MCP server, with a Trash plan that keeps one copy

P2 · M · M4 · merges 4

- **Behavior**: A command prints the groups in text and JSON and can save the result with an identity. `clean plan --mode trash --duplicates RESULT --entry PATH...` makes a sealed plan. For each target the plan binds a kept copy: a second file identity that must exist and have equal content at the step. The planner refuses a selection that names each copy of a group.
- **Changes**: `svalnir-cli`, `svalnir-core` (`plan`), `svalnir-agent` (`executor`, `client::cleanup`). Specification first: `docs/ACTION_CONTRACTS.md`, `docs/INTERFACES.md`.
- **Safety**: The content of the target and of the kept copy is compared again immediately before the step. The MCP server reads the result and makes no plan of this kind unless the owner decides so.
- **Accept**: Fixture: a kept copy that changed or is gone refuses the step; a selection of all copies is refused at the plan.
- **Depends**: `DUP-01`.
- **State**: In code on 2026-12-02 for the CLI and the MCP server, not validated on a host: `svalnir duplicates find` (text and JSON, `--save`) and `duplicates show`; `clean plan --mode trash --duplicates RESULT_ID --entry PATH` with the duplicate binding of the plan (`action::duplicate`, plan schema version 10, no migration), `client::cleanup::duplicates` for the selection and the kept copies, and the check of the coordinator before each step (`duplicates::recheck`: the kept copy and the target are read again in full, the reads stop at a stop condition, and the final check runs again before the Trash call; a copy in a Trash is never kept); the MCP tool `duplicates`, which reads and makes no plan, with `docs/contracts/mcp-tools.json`. A duplicate plan that a terminal prepared is a `trash` plan for `clean apply --coding-agent`, with its limits. Fixture tests: the coordinator (`coordinator::tests::duplicates`: a kept copy that changed, is gone, was replaced, or is a symbolic link, a target that changed, was replaced, has a new hard link, or is gone, a clone, two copies of one group, and the seal that refuses a plan that moves a kept copy) and the CLI (`duplicate_tests`: the apply to the Trash of the test, a selection of all copies, a path that is not a member, a kept copy that changed or is gone before the step, a member that changed after the detection, and an excluded path). The GUI section is `DUP-03`.

### DUP-03 — Duplicate review in Storage

P3 · M · M4 · merges 3

- **Behavior**: Storage gets a Duplicates section: start a detection for a folder, show progress with the stage, and list the groups with the bytes that a removal returns. Each group has one suggested copy to keep, from a fixed order (a copy outside Downloads and outside a temporary directory, then a name with no copy suffix, then the shortest path). The user marks copies; at least one stays unmarked in each group. The marked copies go to the plan of `DUP-02`.
- **Changes**: `svalnir-gui`. Specification first: `DESIGN.md`.
- **Accept**: C-GUI screenshots; a model test shows that the last copy of a group cannot be marked.
- **Depends**: `DUP-02`, `STOR-13`.
- **State**: In code on 2026-12-05, not validated on a host: the card "Duplicates" at the end of Storage (`screens::storage::duplicates`) runs the detection of `duplicates find` for the folder of Folder sizes or a chosen folder on a background thread, with the stage, the file count, and Cancel, and saves a result that is not canceled as `duplicates find --save` does (`data::duplicates::detect_live`); the groups show the figure of the detection as the bytes that a removal returns, or unavailable with the cause; the model (`DuplicateReview`) suggests one copy to keep in the fixed order of `DESIGN.md` (`suggested_keep`, `has_copy_suffix`), refuses to mark the last unmarked copy and an excluded path, and has "Mark all but the suggested copies" and "Clear marks"; "Review Trash plan" builds the plan of `clean plan --mode trash --duplicates RESULT_ID --entry PATH` through `client::cleanup::duplicates` and `build_duplicate_scan_plan` (`actions::live_duplicates`, plan key `duplicate-copies`) and applies it through the confirmation and the request queue of the other Trash plans. Fixture `--storage-view duplicates`. Tests: the model (last copy, suggested order, Downloads only below the home folder), the plan of the live port with a temporary home (no agent, the kept copy in each target row, all copies refused, a path that is not a member, a result that is gone), and the window (`tests/duplicates.rs`). Not done: a host run.

## APP: Application storage and uninstall

### APP-01 — Inventory of installed applications and of their data

P2 · L · M4 · merges 3

- **Decision (2026-11-30)**: Entries of the class `name_only` are listed with the mark of weak evidence and are never selected by default.
- **Behavior**: A read-only inventory of the application bundles in `/Applications`, `/System/Applications`, and `~/Applications` (one level of subfolders). For each application: the bundle identifier, the team identifier, the application groups, the allocated size of the bundle, and a list of the data that evidence connects to it. Each data entry has an evidence class: `identifier_exact` (a Library entry with the exact bundle identifier), `app_group` (a group container that the entitlements name), or `name_only` (a name match with no identifier).
- **Changes**: `svalnir-agent` (a new inventory module), `svalnir-core` (types). Specification first: `docs/RESOURCE_MODEL.md`, `ROADMAP.md` Milestone 4 ("application storage maps").
- **Safety**: C-READ. A name match is never treated as identifier evidence. Apple system applications are listed and are never a target.
- **Accept**: Fixture bundles and Library entries give each evidence class; a bundle with no `Info.plist` gives "unknown".
- **Depends**: `ACC-01`.
- **State**: In code on 2026-12-02, not validated on a host. `svalnir_agent::apps` reads the three folders (one level of subfolders, no symbolic link followed, at most 4,096 bundles), `Info.plist` through `CFPropertyListCreateWithData` (XML and binary), and the team identifier, the platform identifier, and the application groups of the signature through `SecStaticCodeCreateWithPath` and `SecCodeCopySigningInformation`; `svalnir_core::app` has the folders, the evidence classes, the eleven data locations, and the form check of an identifier, so an identifier such as `../x` gives no data entry. Each size is a bounded scan (250,000 names and 10 s for one object, 120 s for one inventory); without Full Disk Access an entry in `Library/Containers` or `Library/Group Containers` is listed from the metadata of its name and its size is `consent_required` (`docs/RESOURCE_MODEL.md` section 8, "Application inventory"). Tests: fixture bundles and Library entries give each evidence class; a bundle with no `Info.plist` and an identifier that is not one name are `unknown` with no data; a guarded entry is not opened without Full Disk Access; a group that two bundles declare is shared; Apple applications are marked; links are not followed; and a read-only check of the signature of `/System/Applications/Calculator.app`. No command and no screen shows the inventory (`APP-02`).

### APP-02 — Application storage in the CLI and the client

P3 · M · M4 · merges 1

- **Decision (2026-11-30)**: An application row can show the Finder icon of the bundle, read through the workspace API. Record the exception in `DESIGN.md`. Tool logos are not used.
- **Behavior**: `svalnir apps storage` prints the inventory in text and JSON. The Applications screen gets a second view "Storage" beside the process groups: a table with the application, the bundle size, the data size, a two-part bar, and the time of the last use when it is available.
- **Changes**: `svalnir-cli`, `svalnir-gui`. Specification first: `docs/INTERFACES.md`, `DESIGN.md` (Applications).
- **Accept**: JSON schema test; C-GUI screenshots.
- **State**: In code on 2026-12-05, not validated on a host. `svalnir apps storage` prints the inventory with the bundle size, the data size, and the folder of each application in text and JSON, sorted by the sum of the sizes (`apps::storage`); a JSON schema test covers it. The Applications screen has the card "Application storage" (`screens::app_storage`): after "Read", a background read fills a table with the Finder icon of each of the first 64 applications (`NSWorkspace.iconForFile`, the `DESIGN.md` exception of 2026-11-30), the name and identifier, the bundle size, the data size, a two-part bar, and the time of the last use. `last_used` is `null` in this build, so the column shows "Not read". Fixture screenshots in both themes and with Reduce Motion were taken on 2026-12-05; a fixture has no icons.
- **Depends**: `APP-01`, `STOR-11`.

### APP-03 — Read-only inventory of application caches

P2 · M · M4 · merges 1

- **Decision (2026-11-30)**: The inspection is in Milestone 4.
- **Behavior**: An inspection that lists each child of `~/Library/Caches` and each cache directory of a sandbox container, with its measured size and its owner evidence: the bundle identifier in the name, the installed application of that identifier, or "no owner found". It has no removal mode.
- **Changes**: `svalnir-agent` (`rules`). Specification first: `docs/CLEANUP_RULES.md`.
- **Accept**: Fixture caches give each evidence case; the unit count is bounded.
- **Depends**: `APP-01` for the full attribution; it can start with the identifier in the name only.
- **State**: In code on 2026-12-02, not validated on a host. The rule `application.cache-inventory` (revision `r1`, layouts `library-caches-entry` and `container-caches-directory`, each `proposed`, the inspection mode only; `rules::app_caches`, `docs/CLEANUP_RULES.md` section 12) lists each child of `~/Library/Caches` and the `Data/Library/Caches` directory of each container, at most 2,048 units of one root, each with a bounded size and the owner evidence `installed_application` (from the inventory of `APP-01`, read with no size), `identifier_in_name`, or `no_owner_found`. The container root carries `needs_full_disk_access` (`ACC-02`). `clean inspect --rule application.cache-inventory` and `clean inspect --all` show it; no screen does. Tests: fixture caches give each evidence case, a symbolic link is not followed, an excluded unit is not measured, the unit count is bounded, and the CLI report and the `--all` row.

### APP-04 — Explanation catalog for attributed caches

P3 · M · M4 · merges 1

- **Behavior**: A data file in the repository with one entry for each known cache family: a key, the bundle identifiers and aliases, a display name, a kind, and one sentence on the consequence of a removal. The inspection of `APP-03` shows the entry of a unit.
- **Changes**: `svalnir-agent`, a tracked data file. Specification first: `docs/CLEANUP_RULES.md`.
- **Safety**: C-ORIGIN: each sentence is written for Svalnir from the documentation of the producer.
- **Accept**: A test checks that each entry has all fields and a unique key.
- **State**: In code on 2026-12-05, not validated on a host. `crates/svalnir-agent/data/cache-families.toml` has 17 cache families, parsed by `rules::cache_families`; a unit of `application.cache-inventory` has `family` when its name matches an identifier or an alias, and `clean inspect` prints the display name, the kind, and the consequence. A test checks the fields, the unique keys and identifiers, and the lookup.
- **Depends**: `APP-03`.

### APP-05 — Uninstall plan for one application

P2 · L · M4 · merges 2

- **Decision (2026-11-30)**: A Trash plan with no helper, in Milestone 4. An application that the user cannot move (an App Store or installer-package application) is refused with a stated reason.
- **Behavior**: `apps uninstall APP` and the row action "Move to Trash…" make one sealed `MoveToTrash` plan with the bundle and the data entries that the user selects. Entries of the classes `identifier_exact` and `app_group` are selected by default; a `name_only` entry needs an explicit selection. A running application is refused; the plan does not stop it.
- **Changes**: `svalnir-core` (`plan`), `svalnir-agent` (`client`), `svalnir-cli`, `svalnir-gui`. Specification first: `docs/ACTION_CONTRACTS.md`, `ROADMAP.md` Milestone 4 ("uninstall assistance").
- **Safety**: Trash only, manual only, never for a coding agent. Each target is bound by identity. A group container that a second installed application also names is refused. A hard-protected application is refused.
- **Accept**: Fixtures: a shared group container, a running application, a replaced bundle, and a bundle that the user cannot move (the step fails with a stated reason; see `PRIV-01`).
- **Depends**: `APP-01`, `STOR-13`.
- **State**: In code on 2026-12-02 for the CLI, not validated on a host. `apps uninstall APP [--entry PATH]... [--without PATH]...` makes a sealed manual `MoveToTrash` plan (`client::cleanup::uninstall`, `build_uninstall_plan` of `svalnir_core::plan`) with the bundle first and the selected data entries, each bound by its object, owner, and root; `clean apply` applies it, and `--coding-agent` is refused. The plan seals the uninstall binding (plan schema version 11; version 10 is the duplicate binding of `DUP-02`). The plan refuses an Apple application, Svalnir, a protected bundle, a bundle with an App Store receipt or of another owner, a running application (the use check), a shared group container, and a guarded entry without Full Disk Access; before each step the coordinator runs the use check of the bundle and of the target and moves a data entry only after the bundle (`docs/ACTION_CONTRACTS.md` section 7, "Uninstall plan of one application"). Tests: core seal checks (bundle first, sealed object, earlier schema refused); agent fixtures for each class, a shared group container, a running application, protected and App Store bundles, and guarded entries; CLI runs with a fixture Trash: the default plan, a coding agent refused, an application that starts after the plan (`application_running`, nothing moved), a replaced bundle (identity refusal, data kept), a bundle whose folder the user cannot change (the step fails, data kept), and a stale plan (`plan_expired`). An independent review found five defects, corrected with regression tests: a second bundle with the same identifier (its data is now refused with `identifier_shared`), a group of a bundle whose signature cannot be read (`group_container_unknown`) or an incomplete inventory (`inventory_incomplete`), the first target of the plan check and of the dispatch, a coding-agent principal in a stored plan, and the Full Disk Access of the process that makes the Trash call (`access_not_granted` before the step). The use check after the transfer of the bundle covers only its old path, a recorded residual risk. Not done: the row action "Move to Trash…" of the window, which needs the storage view of `APP-02`.

### APP-06 — Report of data that removed applications left

P3 · L · M4 · merges 4

- **Behavior**: A read-only report lists the Library entries whose name has the form of a bundle identifier that no installed application, no application group, and no Launch Services record claims, and that did not change in a quiet period. It covers containers, group containers, application support, caches, logs, HTTP storages, and WebKit data. Apple identifiers are left out. A unit can go to a manual Trash plan through `STOR-13`; the report has no removal mode of its own.
- **Changes**: `svalnir-agent` (inventory), `svalnir-cli`, `svalnir-gui`. Specification first: `docs/RESOURCE_MODEL.md`.
- **Safety**: The absence of an application is weak evidence: an application on another volume or a command-line tool can own the data. Each row states this.
- **Accept**: Fixtures: an owned entry, an orphan, a recently changed orphan (not listed), and an Apple identifier (not listed).
- **State**: In code on 2026-12-05, not validated on a host. `svalnir apps orphans` (`apps::orphans`) lists the entries of the seven Library locations whose name has the form of a bundle identifier that no installed application, no application group, and no Launch Services record claims (`NSWorkspace.URLForApplicationWithBundleIdentifier` for the name and each prefix of three or more components; `launch_services_claimed` counts the entries it leaves out, and `launch_services` is `read` or `unavailable`), that is not an Apple identifier, and that did not change in 30 days; each row has the weak-evidence statement, and a guarded location without Full Disk Access is `consent_required`. A fixture test covers an owned entry, an orphan, a recent orphan, an Apple identifier, and an entry that Launch Services claims. The Applications screen has the card "Data of removed applications" from the same read. Fixture screenshots in both themes and with Reduce Motion were taken on 2026-12-05.
- **Depends**: `APP-01`, `ACC-02`.

### APP-07 — Owner operations for a package-manager uninstall

P3 · M · Later · merges 1

- **Behavior**: The inventory records when a package manager installed an item: a Homebrew cask that links exactly one application, a formula installed on request, a global npm package, a pipx environment, a uv tool, or a Cargo-installed binary. The uninstall of such an item is an owner operation with the fixed uninstall command of that manager.
- **Changes**: `svalnir-agent` (`rules::producers`, inventory). Specification first: `docs/CLEANUP_RULES.md` section 9.
- **Safety**: The item name is an argument. The declaration must bind it from the inventory record and validate its form; no free text reaches the command.
- **Accept**: With fake tools: the command is rebuilt at admission; an item that the inventory does not have is refused.
- **Depends**: `APP-01`, `APP-05`.

### APP-08 — Uninstall plan for a command-line tool that a script installed

P3 · M · Later · merges 1

- **Behavior**: The inventory lists a tool when a shim in `~/.local/bin` leads, through its link chain or its script, into one hidden folder of the home directory that has the name of the tool. The Trash plan has the folder, the shims, and the service definitions that name the folder.
- **Changes**: `svalnir-agent` (inventory), `svalnir-core` (`plan`). Specification first: `docs/ACTION_CONTRACTS.md`.
- **Safety**: The usual locations of credentials stay protected. A shell profile line is reported and is never edited.
- **Accept**: Fixture tool folder with two shims and one service definition gives one plan; a folder with a credentials file is refused.
- **Depends**: `APP-01`, `APP-05`.

### APP-09 — Notice when an application is removed

P3 · M · Later · merges 1

- **Behavior**: A configuration option, off by default, makes the agent watch the application folders with its FSEvents adapter. When a bundle of the inventory is gone after a quiet period, the agent records a notice with the data entries of that application. The client shows the notice and offers the review of `APP-06`.
- **Changes**: `svalnir-agent` (`runtime`, `notify`), `svalnir-gui`. Specification first: `docs/INTERFACES.md`, `docs/POLICY_SPEC.md`.
- **Safety**: The notice starts no plan. It is not one of the urgent dialog kinds.
- **Accept**: With injected events and a controlled clock, one notice is recorded after the quiet period; an update of the bundle in place gives none.
- **Depends**: `APP-01`, `APP-06`.

### APP-10 — Finder Services item and a drop on the Dock icon

P3 · S · Later · merges 1

- **Behavior**: `Svalnir.app` declares a Services item for an application bundle and accepts a bundle that the user drops on its Dock icon. Each one opens the Applications screen with the storage of that application and the uninstall plan view. Nothing is planned without the review.
- **Changes**: `svalnir-gui`, `packaging/`. Specification first: `docs/INTERFACES.md`.
- **Accept**: A model test with an injected open event; the artifact test checks the bundle declaration.
- **Depends**: `APP-05`.

## PRIV: Privileged helper

### PRIV-01 — Helper operation: move an administrator-owned bundle to the Trash of the user

P3 · L · Later · merges 1

- **Behavior**: A third typed operation of the helper protocol for a step of an uninstall plan whose target the user cannot move. The helper opens each path component with no link followed, checks that the source is an application bundle directory in an application folder with the identity that the plan binds, and moves it to the Trash of the calling user.
- **Changes**: `svalnir-privileged` (`request`, `validation`, `executor`), `svalnir-core`. Specification first: `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`, `docs/ACTION_CONTRACTS.md`.
- **Safety**: The operation is typed and narrow: it is not a general move or delete service. It needs the registration, the grant enrollment, and the durable record store of the helper, which are planned after the first release.
- **Accept**: Failure-path tests: a replaced component, a link in the path, a source outside an application folder, and a caller that is not verified.
- **Depends**: `APP-05`, the helper registration.

### PRIV-02 — Helper lifecycle: administrator gate, idle exit, and version check

P3 · M · Later · merges 1

- **Behavior**: The helper serves a caller in the group `admin` directly; for another caller it needs an authorization right that the helper defines, and it validates the request again after the authorization. It exits after an idle period. The agent compares the version of the helper with its own before a request and reports a mismatch.
- **Changes**: `svalnir-privileged` (`service`, `transport`). Specification first: `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`.
- **Accept**: Tests with a fake transport for each caller class, the idle exit, and a version mismatch.
- **Depends**: the helper registration.

## CLN: Cleanup overview, selection, and results

### CLN-01 — One inspection summary of all rules

P1 · M · M3 · merges 3

- **Behavior**: `svalnir clean inspect --all` (no `--rule`) runs the inspection of each registered rule with the roots of the configuration and gives one result with one row for each rule: the rule ID, the kind (`evict`, `clear`, owner `prune`, owner `clear`, inspection only), the lifecycle state, the resolved root or the stable reason for no root, the number of units, and the sum of the reclaim figures. A second table sums by mode class: automatic under an enabled guard, manual eviction, manual eviction with consent, owner operation, inspection only. The MCP `inspect` tool accepts the same request. The summary is bounded and cancellable, and a rule that fails gives a row with the error.
- **Changes**: `svalnir-agent` (`rules`, `client::cleanup`), `svalnir-cli`. Specification first: `docs/INTERFACES.md` (the command and section 17), `docs/CLEANUP_RULES.md` (inspection).
- **Safety**: C-READ. The sums are estimates and carry that label; shared bytes are shown apart, as for one rule.
- **Accept**: A fixture registry with rules of each kind gives one row each; a failing rule does not stop the others; JSON schema test.
- **State**: In code, not validated on a host: `svalnir_agent::client::cleanup::summary` (`inspect_each_rule`, `summarize`), `clean inspect --all`, and `all` of the MCP `inspect` tool, with the fields of `docs/INTERFACES.md` section 4 and the rules of `docs/CLEANUP_RULES.md` section 13, "Inspection summary". The four rules with no inspection in this build give the status `not_available`. The GPUI client does not show the summary yet (`CLN-06`).

### CLN-02 — `clean explain PATH`: which rule claims a path and why

P1 · M · M4 · merges 1

- **Behavior**: `svalnir clean explain PATH` answers for one path: the rule and layout that would make it a unit (or the unit that holds it), each predicate of `docs/CLEANUP_RULES.md` section 6 with its result and stable reason, the protection of the catalog or of the configuration that applies, and the modes that the rule permits. A path that no rule claims says so.
- **Changes**: `svalnir-agent` (`rules`, `protection`), `svalnir-cli`. Specification first: `docs/INTERFACES.md`, `docs/CLEANUP_RULES.md`.
- **Safety**: C-READ. The output has no raw process arguments.
- **Accept**: Fixtures for a unit, a path in a unit, a protected path, a unit that a process uses, and an unclaimed path.
- **State**: In code, not validated on a host: `svalnir_agent::client::cleanup::explain` and `svalnir clean explain PATH` (`docs/CLEANUP_RULES.md` section 13, "Explanation of a path"). A unit of a clear rule has the evidence of the discovery for each predicate; a unit of an inspection has the evidence that the inspection gives, and each other predicate is `unknown` with the reason `not_evaluated_by_inspection`. The MCP server has no tool for it.

### CLN-03 — A common order of regret for cleanup candidates

P2 · M · M4 · merges 1

- **Behavior**: A pure function in the core gives each candidate a class from facts that Svalnir already has: `nothing_to_redo` (the declaration says that no tool needs the data again), `orphan` (the project is gone), `quiet` (the project is quiet), `rebuild` (a tool builds the data again at a time cost), and `download` (a tool downloads the data again). The class orders a list and a selection; it permits nothing.
- **Changes**: `svalnir-core` (`rule`, `policy`). Specification first: `docs/CLEANUP_RULES.md`, `docs/POLICY_SPEC.md`.
- **Accept**: Table tests for each class; the order is total and stable.
- **State**: In code on 2026-12-02, not validated on a host: `svalnir_core::rule::regret` (`regret_class`, `RegretKey`, the classes and their stable names) and `svalnir_agent::rules::regret` (the regeneration of each rule from its kind, the orphan layout of `xcode.inactive-derived-data`, and the order of the candidates of a discovery); each discovered candidate has the project fact (`DiscoveredCandidate::project`) (`docs/CLEANUP_RULES.md` section 13, "Order of regret"). The disk guard does not use the order. Tests: a table of each class, the total and stable order, and the regeneration of each kind of rule. The window does not show the class yet (`CLN-06`).

### CLN-04 — Manual plans from more than one rule, with selection presets

P2 · M · M4 · merges 1

- **Decision (2026-11-30)**: Accepted for the CLI: a preset builds one plan from more than one rule. The window uses the queue of `CLN-09`.
- **Behavior**: `clean plan --mode evict --profile NAME` with no `--rule` builds one plan from the discovery of each rule that the preset names. Presets in code select by the class of `CLN-03`. A rule of the kind `clear` is in a plan only with `--include-clear`.
- **Changes**: `svalnir-core` (`plan`), `svalnir-agent` (`client::cleanup`), `svalnir-cli`. Specification first: `docs/INTERFACES.md`, `docs/ACTION_CONTRACTS.md`.
- **Safety**: Each target keeps the admission of its own rule. A released build still refuses each rule that is `proposed`.
- **Accept**: A fixture registry gives one plan with targets of two rules; the plan lists the rule of each target.
- **Depends**: `CLN-01`, `CLN-03`.
- **State**: In code on 2026-12-02, not validated on a host: `ModeSelection::EvictRules` of the plan builder (the checks and the pass ceiling of the rule of each entry, `docs/ACTION_CONTRACTS.md` section 7, "Plan of more than one rule"), `svalnir_agent::client::cleanup::profile` (the presets `developer`, `low-regret`, and `rebuildable`, the rules of a preset, one discovery of the rules, and the selection by class in the order of regret), and `clean plan --mode evict --profile NAME` with no `--rule` (`docs/INTERFACES.md` section 4). Tests: core tests of a plan of two rules, a rule that the registry refuses, a rule that the request does not name, the checks of the rule of each entry, the pass ceiling of each rule, and a target that two rules select; an authorization test in which the step of a proposed rule is refused and the step of the other rule is not; CLI tests of a plan of `project.dependency-directory` and `deno.gen` with its apply, the consent of a clear rule, a stale plan after a new revision, a changed target that skips only its step, and the refusal of each proposed rule of a build. Each rule stays `proposed`, so a released build refuses each preset with `rule_mode_not_validated`. The MCP `plan` tool has no plan of more than one rule.

### CLN-05 — A manual plan to a free-space target

P2 · S · M4 · merges 1

- **Behavior**: `clean plan --mode evict --profile NAME --until-available SIZE` selects candidates in the order of `CLN-03` until the sum of their reclaim estimates reaches the difference between the target and the available capacity now. The plan states that the sum is an estimate.
- **Changes**: `svalnir-agent` (`client::cleanup`), `svalnir-cli`. Specification first: `docs/INTERFACES.md`.
- **Accept**: Fixture candidates: the selection stops at the target; a target that the candidates cannot reach gives all candidates and a note.
- **Depends**: `CLN-03`, `CLN-04`.
- **State**: In code on 2026-12-02, not validated on a host: `profile::select_for_profile` with `FreeSpaceTarget` (the eligible candidates on the startup data volume in the order of regret until the sum of their estimates reaches the target minus the available capacity), and `clean plan --mode evict --profile NAME --until-available SIZE` with `discovery.profile.target`, whose sum and result count the targets of the sealed plan (`profile::confirm_target`), and the note of a target that is not reached (`docs/INTERFACES.md` section 4). Tests: the selection stops at the target, an unreachable target selects each candidate, a target that is reached now selects nothing, and a candidate on another volume is never selected; a CLI test of the three cases and of a capacity that cannot be read (`capacity_unavailable`).

### CLN-06 — Cleanup browser in the GPUI client

P2 · L · M4 · merges 1

- **Behavior**: The Cleanup section of Storage gets a list of the units of all rules from `CLN-01`, with a group control (rule, project, class of `CLN-03`), a sort control (reclaim figure, age, name), a text filter, and a detail view of one unit: path, rule, layout, facts, predicates, and the reason of a refusal.
- **Changes**: `svalnir-gui`. Specification first: `DESIGN.md` (Storage, Cleanup).
- **Accept**: C-GUI screenshots; model tests for the group, sort, and filter; a canceled inspection keeps no partial result.
- **Depends**: `CLN-01`, `CLN-03`.
- **State**: In code on 2026-12-02, not validated on a host: the card "Units of all rules" of the Cleanup section (`DESIGN.md`, "Cleanup browser"; `actions::browser`): the units of each rule of the inspection of the window with the group (rule, project, class of regret), the sort (reclaim figure, age, name), a text filter, at most 200 rows, and the detail of one unit with its facts and the ten predicates (a refusal sets its predicate through the reason table of `clean explain`). Each unit has its facts (`UnitFacts`: layout, project, class, last activity); the units of `project.dependency-directory` have the class of their project state, and each other unit the class of the regeneration of its rule. The list reads only the snapshot of a complete inspection: a canceled inspection records no snapshot. Model tests: the group, the sort, the filter, the bound, and the predicates. Local screenshots of the fixture window (`--scroll-end`) in the two themes and with Reduce Motion show the list; no screenshot shows the detail of a unit, which opens with a click. The view is not checked against `DESIGN.md`.

### CLN-07 — Reclaim chart in the Cleanup section

P1 · M · M4 · merges 1

- **Decision (2026-11-30)**: The chart is built now, on fixtures, before the first rule promotion. In a released build each tile is dim and states the lifecycle reason.
- **Behavior**: The Cleanup section gets one chart above the rule list: the tiles layout of the LED matrix with one tile for each rule that has a reclaim figure. The area of a tile is the sum of the reclaim figures of the rule. A tile selects its rule block; the keyboard reaches each tile.
- **Changes**: `svalnir-gui`. Specification first: `DESIGN.md` (data visualization).
- **Safety**: The chart label says "estimate". A rule with no figure has no tile and stays in the list.
- **Accept**: C-GUI screenshots with a fixture inspection; accessible labels for each tile.
- **State**: In code, not validated on a host: the reclaim chart above the rule list of the Cleanup section (`DESIGN.md` §5, "Reclaim chart"), with one tile for each rule with a figure, a dim tile with the lifecycle reason for a rule that permits no plan, a key with one button for each tile, and the selection of the rule block (with no scroll to it). Local screenshots of the fixture chart exist in the dark and the light theme and with `--reduce-motion`; the fixture rules have a validated fixture state, so no screenshot shows a dim tile. The view is not checked against `DESIGN.md`.

### CLN-08 — Reclaim mark in the storage charts

P3 · M · M4 · merges 1

- **Behavior**: A segment of the folder chart shows the part of it that eligible units of the summary of `CLN-01` cover, as a texture at the end of the segment. The legend row adds "NN reclaimable (estimate)".
- **Changes**: `svalnir-gui`. Specification first: `DESIGN.md`.
- **Accept**: C-GUI screenshots; a segment with no unit has no mark.
- **State**: In code on 2026-12-05, not validated on a host. The folder chart of Storage (band, tiles, and columns) stripes the cells at the end of a segment for the bytes of the eligible units of the cleanup inspection below its folder, and the legend row adds "NN reclaimable (estimate)" (`screens::reclaim_mark`, `LedSegment::reclaim_cells`). The ring has no mark. A unit test covers a segment with units, a segment with no unit, and a chart with no inspection. Fixture screenshots in both themes and with Reduce Motion were taken on 2026-12-05.
- **Depends**: `CLN-01`.

### CLN-09 — Approval queue for several rule plans

P2 · L · M4 · merges 1

- **Decision (2026-11-30)**: Accepted. One queue dialog replaces the rule "the window has at most one plan dialog" for cleanup plans; each plan still needs its own approval.
- **Behavior**: Build the "Approval queue" of `DESIGN.md` section 7 for the Cleanup section. Each rule block and each tile gets a selection checkbox. "Review N plans" makes one sealed plan for each selected rule, one after the other, on a background thread, and shows them as a queue. The user approves or dismisses each plan; nothing is applied as a group.
- **Changes**: `svalnir-gui`, `svalnir-agent` (`client::cleanup`). Specification first: `DESIGN.md` section 7.
- **Safety**: Each plan is a separate request of the queue of the journal with its own confirmation. A plan that expires in the queue is refused and made again on request.
- **Accept**: Model tests: dismissal of one plan leaves the others; a closed window cancels the preparation.
- **Depends**: `CLN-07`.
- **State**: In code on 2026-12-02, not validated on a host: a "Select for review" checkbox on each rule with a plan, "Review N plans", and the queue dialog of `DESIGN.md` §7 (`actions::queue`, `AppModel::review_queue`): one plan for each selected rule, made one after the other on one background task, the highest risk first, each row with "Dismiss" and "Apply" (one `Action::Clean` request of the queue of the journal), "Make again" for an expired plan, and no decision for a rule that the checks refuse. The queue takes the place of the plan dialog, and a close of the dialog or of the window cancels the preparation and records nothing. Model tests: the plans are made one at a time, a dismissal leaves the other plans, each apply is its own and happens one time, an expired plan is refused and made again, and a close cancels the preparation and keeps no result of an earlier queue. Local screenshots of the fixture window (`--open-queue project.dependency-directory,go.build-cache`) in the two themes and with Reduce Motion show the dialog with one ready plan and one refused rule. No host run applied a plan from the queue.

### CLN-10 — Outcome line with the observed capacity change

P1 · S · M3 · merges 1

- **Behavior**: Build the "Outcome line" pattern of `DESIGN.md` section 6 for a cleanup plan. Before the apply, the plan dialog shows the estimate with the measure name. After the operation has a final state, the rule block shows one line with the removed bytes that the executor verified and the observed capacity change from the journal, each with its label, or the state `UnknownOutcome`.
- **Changes**: `svalnir-gui`. Specification first: `DESIGN.md` section 6.
- **Safety**: C-ACCT. An animated value ends at the measured value.
- **Accept**: Fixture operations for a complete, a partial, and an unknown result; C-GUI screenshots.
- **State**: In code, not validated on a host: the outcome line of `DESIGN.md` §6 in the rule block of the Cleanup section, with the removal that the executor verified (the sealed sizes of the targets with a verified removal, or the scope measurement of an owner command) and the observed capacity change from the journal, each with its label; the plan dialog names the measure of its estimate. The values do not move. Local screenshots of the fixture window (`--send-plan project.dependency-directory`) in the dark and the light theme and with `--reduce-motion` show the state pill of the completed operation, but the outcome line is below the visible area of a window of the screen height, so no screenshot shows it; a GUI test reads its accessible label. The view is not checked against `DESIGN.md`.

### CLN-11 — Stable tile geometry and the Removal pattern

P2 · M · M4 · merges 1

- **Behavior**: Build the "Removal" pattern of `DESIGN.md` section 6 for the reclaim chart. While an operation of a rule runs and after it ends, the tile of the rule loses cells from its end, in steps that follow the recorded target results. The other tiles keep their place until a new inspection.
- **Changes**: `svalnir-gui`. Specification first: `DESIGN.md` section 6.
- **Accept**: C-GUI screenshots at three points of a fixture operation; with Reduce Motion the tile changes in one step.
- **Depends**: `CLN-07`.
- **State**: In code on 2026-12-02, not validated on a host: the Removal pattern of `DESIGN.md` §6 in the reclaim chart (`apply_removals`, `CleanupBook::set_removal`): while a cleanup operation of a rule runs, the window reads its target results (`ActionPort::cleanup_progress`) and, at its end, its outcome, and the fill of the tile is the share of its targets with no verified removal; the other tiles keep their place, and only an inspection that replaces a shown one clears the marks. The change has no tween, so Reduce Motion changes nothing. Tests: the fill of each share, the marks until a later inspection, and a chart test at three points (0, 1, and 3 of 3) in which each tile keeps its cells. Local screenshots of the fixture window (`--removal project.dependency-directory:N/3` for 1, 2, and 3) in the two themes and with Reduce Motion show the three points.

### CLN-12 — Settled after-sample of the available capacity

P2 · S · M3 · merges 1

- **Behavior**: After the last step of a filesystem operation, the coordinator takes the after-sample again at an interval until two samples in sequence differ by less than a bound, or until a limit of samples. The result records the state of the sample: settled or not settled.
- **Changes**: `svalnir-agent` (`coordinator`, `journal`). Specification first: `docs/ACTION_CONTRACTS.md` (resource observations). The journal version changes, with no migration.
- **Safety**: The wait does not hold a lease that blocks another operation longer than the present bound.
- **Accept**: With injected samples and a controlled clock: a settled case, a not-settled case at the limit.
- **State**: In code on 2026-12-01, not validated on a host. `svalnir-core` has `AfterSample` and `AfterSampleState` on each `CapacityEffect`; the coordinator (`coordinator::settle`) takes the after-sample again every 2 s after the record of a filesystem operation, until two samples of each volume differ by less than 16 MiB or 5 samples, and rewrites the record of the observations with `settled` or `not_settled` (`docs/ACTION_CONTRACTS.md` section 9, "Settled after-sample"). The leases are released at the settlement as before, and each sample is one call in a step that never sleeps. A coordinator that stops records each open sample as `not_settled`. The journal version is 8, with no migration. `operations show` prints the state. Tests with injected samples and the controlled clock: a settled case after two samples, one interval later; a not-settled case at the limit with exactly the limit of samples; a sample with no value; a plan on the same root admitted while the sample waits; a stop of the coordinator; a limit of one sample.

### CLN-13 — Explanation when the observed capacity did not grow

P2 · S · M4 · merges 1

- **Behavior**: The result of a cleanup operation compares the removed private bytes with the observed capacity change. When the change is less than a quarter of the removed bytes, the result adds a note with the likely causes that Svalnir can read: local snapshots exist, or writes of other processes in the same interval.
- **Changes**: `svalnir-agent` (`coordinator`), `svalnir-cli`, `svalnir-gui`. Specification first: `docs/ACTION_CONTRACTS.md`.
- **Safety**: The note is a hint, labeled as such. It changes no result state.
- **Accept**: Injected observations give the note only below the bound.
- **Depends**: `CLN-12`; `STOR-17` (optional).
- **State**: In code on 2026-12-02, not validated on a host: `svalnir_core::action::capacity_shortfall` (a hint when the known change is less than a quarter of the removed bytes, with the causes `local_snapshots`, `local_snapshots_unknown`, `not_settled`, and `other_writes`; `docs/ACTION_CONTRACTS.md` section 9, "Capacity shortfall hint"), `capacity_hint` of `operations show` with the snapshot list of `STOR-17`, and a "Hint:" line of the outcome line of the window (`DESIGN.md`, "Outcome line"), which reads no snapshot list. The hint changes no result state and no journal record, so the coordinator is unchanged. Tests: the core table (below, at, and above the bound, a negative change, no removal, an unknown change, the causes), a CLI view test, and a window model test. No screenshot shows the hint: no fixture operation has a shortfall.

### CLN-14 — Exclusion editor in the GUI and in the CLI

P1 · M · M3 · merges 1

- **Behavior**: A list of the path exclusions of the configuration in effect, each with its scope and its measured size or the reason for no size. A row action "Exclude" on a Storage segment and on a unit of an inspection adds a path. Each change is a new configuration document that goes through validation and `config apply`. The CLI has the same list, add, and remove commands.
- **Changes**: `svalnir-gui`, `svalnir-cli`, `svalnir-core` (`config`). Specification first: `docs/POLICY_SPEC.md`, `docs/INTERFACES.md`.
- **Safety**: An exclusion only adds protection. The default protections of the personal folders cannot be removed through this editor.
- **Accept**: Fixture configuration: an add and a remove give a validated revision; an invalid path is refused with a reason; a default protection has no remove control.
- **State**: In code, not validated on a host: `svalnir_core::config` (`add_exclusion`, `remove_exclusion`, `exclusions`, with `toml_edit`, so the edit keeps the comments of the document), the activation of `config apply` (`svalnir_agent::client::setup::activate_revision`, which `svalnir setup` also uses), the bounded size measurement `client::cleanup::exclusions`, `svalnir config exclusions list|add|remove`, and in the GPUI client the exclusion list at the end of the Cleanup section with a remove control for a path that the user added, the pill "Default protection" with no remove control, and an "Exclude" control on each unit of an inspection. On 2026-12-01, in code and not validated on a host: the row menu of a segment of the Storage chart and of its legend row has "Exclude" after a separator, after the path group of `STOR-11` (`ui::row_actions::exclude_group`, `path_menu_with_exclude`); it runs the same `Action::Exclude` (scope manual and automatic) as the "Exclude" control of a unit, is disabled with no single path or with a path that is not absolute UTF-8 text, and shows its state line below the chart. A window test (`tests/row_actions.rs`) takes the path of a legend row and checks that "Exclude" gives the accepted state of that path. Screenshots of Storage after a fixture scan (`scripts/screenshots.sh --client-args "--scan /Users/fixture"`) in the two themes and with Reduce Motion show the chart and the legend rows; the row menu opens only with a secondary click, so no screenshot shows the entry itself. The local screenshots of the fixture window show the "Exclude" controls in both themes; the exclusion list is below the visible area, so no screenshot shows it. The view is not checked against `DESIGN.md`.

### CLN-15 — Report of large generated directories that no layout explains

P2 · M · M4 · merges 1

- **Behavior**: `clean inspect --rule project.dependency-directory --unexplained [--min-size SIZE]` lists the directories in the search roots that Git ignores, that no layout claims, and that are larger than the size (default 200 MB), with the project markers beside them. The report is the review input for new layouts.
- **Changes**: `svalnir-agent` (`rules::projects`, `rules::git`), `svalnir-cli`. Specification first: `docs/CLEANUP_RULES.md` section 12.
- **Safety**: C-READ. The Git query is the read-only query with the constrained environment.
- **Accept**: Fixture project with one claimed and one unclaimed ignored directory lists the unclaimed one only.
- **State**: In code on 2026-12-02, not validated on a host: `svalnir_agent::rules::projects::unexplained` (a bounded walk of the examined search roots for work trees, one read-only `git ls-files --others --ignored --exclude-standard --directory` query of each with the fixed environment, a bounded measurement of each ignored directory that no unit is, holds, or is in, and the markers of the layout catalog beside it) and `clean inspect --rule project.dependency-directory --unexplained [--min-size SIZE]` (`docs/CLEANUP_RULES.md` section 12, "Unexplained directories"). Tests: an agent fixture with a claimed `node_modules`, an unclaimed ignored directory, and a small ignored directory under the minimum lists only the unclaimed one; with no Git executable the report is empty and not complete; a CLI test of the option and of its refusal for another rule.

### CLN-16 — Checkout recency rank of one repository

P2 · M · M4 · merges 1

- **Decision (2026-11-30)**: For a manual plan, a checkout below the newest N of its repository counts as quiet before the quiet period ends. An automatic path does not use the rank.
- **Behavior**: The project activity assessment groups the main checkout and the linked worktrees of one repository through the common Git directory, ranks them by their newest activity time, and gives each unit the evidence `checkout_rank`. A selection preset can keep the newest N checkouts of a repository.
- **Changes**: `svalnir-agent` (`rules::projects`). Specification first: `docs/CLEANUP_RULES.md` (project activity).
- **Accept**: A fixture repository with three checkouts gives the ranks; a checkout with unknown activity has no rank.
- **Depends**: `CLN-03`.
- **State**: In code on 2026-12-02, not validated on a host: the common Git directory of each checkout from the file `commondir` (no Git command), `CheckoutRank` and `checkout_rank` of the project activity of each unit of `project.dependency-directory`, and `keep_newest_checkouts` of a manual request, which makes a checkout below the newest N count as quiet for the manual plan only (`docs/CLEANUP_RULES.md` section 13, "Checkout rank"); the preset `low-regret` keeps 1. Tests: a fixture repository with a main checkout and three linked worktrees gives the ranks 1 to 3 and no rank for the checkout with unknown activity, and the kept number makes the older checkouts candidates.

### CLN-17 — Growth by rule

P3 · M · M4 · merges 1

- **Behavior**: Store at most one set of unit totals per hour for each inspection source. `report` and Storage compare complete measurements with the same rule revision, roots and settings.
- **Changes**: `svalnir-agent` (`capacity`, `store`), `svalnir-cli`. Specification first: `docs/RESOURCE_MODEL.md`.
- **Safety**: The history is bounded. The note authorizes no action.
- **Accept**: With a controlled clock and injected totals: the retention bound and the growth order.
- **State**: In code with fixture tests. Catalog version 5 stores up to 256 rules per inspection and retains 30 days of totals. Version 4 totals remain separate because their scope cannot be verified. The version 6 capacity report labels the source of each growth estimate and lists up to five positive changes. A change above 5 GB adds a note. Tests cover source separation, changes of scope, partial readings, migration, retention and growth order. Long-running validation on a host remains open.
- **Depends**: `CLN-01`.

### CLN-18 — Projects view

P3 · M · M4 · merges 1

- **Behavior**: `clean inspect --projects` and a GUI view give one row for each project in the search roots: its repository, its checkouts, the activity state, the unit total, and, for a linked worktree, the branch, the verdict, and the fact `landed`.
- **Changes**: `svalnir-agent` (`rules`), `svalnir-cli`, `svalnir-gui`. Specification first: `docs/INTERFACES.md`, `DESIGN.md`.
- **Accept**: A fixture root with two repositories gives the rows; C-GUI screenshots.
- **State**: In code on 2026-12-05, not validated on a host. `clean inspect --projects` (`rules::projects_view`) joins the inspections of `project.dependency-directory` and `git.linked-worktree` over the same search roots as one row for each project directory or repository: the repository, the checkouts with the branch, the verdict, and `landed`, the busiest activity state, and the unit total. A CLI test with two fixture repositories gives the rows. The Cleanup section of Storage shows the table "Projects" from the same join of the inspection of the window (`screens::projects`). Fixture screenshots in both themes and with Reduce Motion were taken on 2026-12-05.
- **Depends**: `CLN-01`, `WT-04`, `CLN-16`.

### CLN-19 — Small inputs and notes of the inspection

P3 · S · M4 · merges 3

- **Behavior**: Four small additions. (a) `[cleanup.projects].busy_markers`: a list of at most 8 relative file paths; a project whose root has a regular, not empty file at such a path has the activity state `busy`. (b) `clean inspect` in the CLI process adds a note to the row of a rule when an environment variable of the documented list would move the cache of its producer; Svalnir keeps its decision that no root comes from the environment. (c) After the banners of the agent exist, a notice kind for reclaimable space, at most one time in seven days. (d) `doctor` and the inspection of `project.dependency-directory` print one line with the key `paseo_agents` when a trusted Paseo executable exists and the source is off; the default of the key does not change.
- **Changes**: `svalnir-core` (`config`), `svalnir-agent` (`rules::projects`, `notify`), `svalnir-cli`. Specification first: `docs/POLICY_SPEC.md` section 3, `docs/CLEANUP_RULES.md`.
- **Safety**: The value of an environment variable is not printed in a log.
- **Accept**: A fixture for each part; split the task into four changes.
- **State**: Parts (a), (b), and (d) in code on 2026-12-05, not validated on a host. (a) `[cleanup.projects].busy_markers` (`MAX_BUSY_MARKERS` 8, relative paths) gives the state `busy` with the reason `busy_marker` at discovery and inspection, not in the check before each step. (b) `rules::cache_variables` has the list of variables for 28 rules; `clean inspect` adds `environment_note` with the names only. (d) `doctor` and the inspection of `project.dependency-directory` print `paseo_agents` (`PaseoAgents::off_with_trusted_executable`). (c) is blocked: it needs the banners of the agent, which come after the first release (owner decision of 2026-11-20).
- **Depends**: (c) needs `CLN-01` and the banner work of the agent.

### CLN-20 — Scheduled eviction under approved rules

P2 · L · Later · merges 0

- **Decision (2026-11-30)**: Time-based cleanup comes back to the roadmap as an automatic eviction of approved rules. The update check stays outside the roadmap.
- **Behavior**: A new standing policy, off by default. At a configured interval (minimum one day), the agent evicts the units of the approved rules that the policy names, with a byte budget and a unit budget for each run, the quiet period, and each check of the rule. The policy needs no disk pressure. A run does not start in a memory incident or while the agent is paused. With no promoted rule, a run does nothing.
- **Changes**: `svalnir-core` (`config`, `policy`, `grant`), `svalnir-agent` (`controller`, `runtime`), `svalnir-cli`, `svalnir-gui` (Automation). Specification first: `ROADMAP.md` (the decision of 2026-11-20 on time-based schedules changes), `docs/POLICY_SPEC.md`, `docs/ACTION_CONTRACTS.md` (budgets).
- **Safety**: Only a rule in an approved lifecycle state with an automatic mode. A clear rule, an owner operation, and a user-configured layout are never in a run. The activation is an explicit grant, as for a guard. Each run is an automatic plan that only the controller of the agent admits, with outcome verification.
- **Accept**: Policy simulation with a controlled clock: due and not due, the pause, an exhausted budget, and a restart in the middle of a run with no repeated removal.
- **State**: The [schedule](SCHEDULED_EVICTION.md) has configuration, separate acceptance, a controller trigger and a bounded automatic path. The production rule registry has no promoted layout. A run on a host with approval remains open.
- **Depends**: the promotion of one or more rules (`docs/VALIDATION.md` section 13).

## HIST: History

### HIST-01 — Deletion of the local history

P2 · S · M3 · merges 1

- **Behavior**: `history prune --before TIME` and a control in History delete the settled operation records and the metric samples before a time. The command prints the count first and needs a confirmation.
- **Changes**: `svalnir-agent` (`journal`, `store`), `svalnir-cli`, `svalnir-gui`. Specification first: `docs/ACTION_CONTRACTS.md` (journal), `docs/INTERFACES.md`.
- **Safety**: An operation that is not settled, an `UnknownOutcome` operation that holds leases, and the usage rows of an open incident are never deleted.
- **Accept**: Fixture journal: only settled records before the time are gone; a second run deletes nothing.
- **State**: In code on 2026-12-01, not validated on a host. `svalnir_agent::client::history::{count, prune}` is the one function of the CLI and the window (`docs/ACTION_CONTRACTS.md` section 12, "Deletion of the local history"): `OperationJournal::prune` with the open incidents of the controller record (an unreadable record deletes nothing), its count `prune_preview` (the same statements in a transaction that is rolled back), the deletion in batches of 500 records of each kind, and `Store::count_samples_before` and `delete_samples_before` for the metric samples; the time is at least one day before the present time, and it makes no file. `history prune --before TIME` (an RFC 3339 time or a duration, with `--yes` or a question on the terminal) and the History card "Local history" with "Delete history…" and its confirmation (`DESIGN.md` section 12) call it. Tests: the preview counts what the prune removes and removes nothing; a deletion keeps the operation that is not settled, the `UnknownOutcome` operation, and the usage row of the open incident of the controller record, and a second deletion deletes nothing; with no controller record the usage row of the closed incident and the samples of a catalog store go; an unreadable controller record and a time of less than one day before now delete nothing; a state directory with no files makes nothing; the samples before a time are counted, then deleted in batches, once; the CLI refuses with no terminal and no `--yes`, deletes nothing after "no", deletes after "yes" or `--yes`, and refuses a later time, a time of less than one day before now, and text that is not a time; the window shows the count and the question, sends nothing before the confirmation, and has no delete button when the count fails.

### HIST-02 — Totals of the effects of all operations

P3 · M · M4 · merges 2

- **Behavior**: A small counter record for each action class and year: the count of operations, the bytes of verified removals, the bytes moved to the Trash, the sum of the observed capacity changes, and the count of results that are not established. `history --totals` and a stat row on the History screen show it. The counters stay when `HIST-01` deletes records.
- **Changes**: `svalnir-agent` (`journal`), `svalnir-cli`, `svalnir-gui`. Specification first: `docs/ACTION_CONTRACTS.md`.
- **Safety**: C-ACCT: the four byte figures are never added together.
- **Accept**: Fixture operations of each class give the counters; a prune keeps them.
- **State**: In code on 2026-12-05, not validated on a host. Journal version 9 has the table `operation_totals` (action class, year); a prune folds each deleted operation into it (`journal::totals`), and `OperationJournal::operation_totals` adds the live operations. The byte figures come from the work charge of the sealed plan for each verified `Removed` or `Trashed` result; a result with no readable charge counts in `unmeasured_results`. `history --totals` shows the rows. History shows the totals in a stat row; fixture screenshots in both themes and with Reduce Motion were taken on 2026-12-05.
- **Depends**: `HIST-01`.

## EXE: Executor and admission contracts

### EXE-01 — Admit a unit whose hard links are all in the unit

P1 · M · M4 · merges 1

- **Behavior**: A rule declaration gets a third hard-link policy, "confined": a unit is accepted when the scan finds each name of each hard-linked object in the unit. Now a unit with a hard-linked file is refused whole, so a layout whose producer makes hard links (for example the `target` directory of Cargo) gives no candidate on a usual host. The measurement counts such an object one time.
- **Changes**: `svalnir-core` (`rule`), `svalnir-agent` (`rules`, `scan`). Specification first: `docs/CLEANUP_RULES.md` section 6, `docs/RESOURCE_MODEL.md` section 8.
- **Safety**: A link count that is larger than the names found in the unit refuses the unit, as now. The policy is set for each layout in the declaration; the default stays "refuse".
- **Accept**: Fixtures: links confined to the unit (accepted, counted one time), one name outside the unit (refused), and a link added between discovery and admission (refused).
- **State**: In code, not validated on a host. `svalnir-core` has the policy `HardLinkPolicy` (`refuse`, `confined`) on each layout of a rule declaration, with `refuse` for each layout except `cargo-target` of `project.dependency-directory` (revision r8). The unit measurement of `svalnir-agent` counts the names of each hard-linked object by device and inode and refuses a unit with a name outside it, a link count that changes during the measurement, or more than 262,144 such objects; the scanner counts the object one time. Fixture tests cover links in the unit, a name outside it, and a name added after a discovery (refused at the next discovery). A known candidate whose measurement a discovery carries is not counted again; the executor check of `EXE-02` covers it.

### EXE-02 — Remove a unit with confined hard links in the filesystem executor

P1 · M · M4 · merges 1

- **Behavior**: The file binding of a plan target records the hard-link policy of its rule. For the confined policy, the measurement before the first removal call counts the names of each object in the tree and refuses the tree when a count differs from the link count of the object. The removal then proceeds as for a unit with no hard links.
- **Changes**: `svalnir-core` (`plan`, `action`), `svalnir-agent` (`executor`). Specification first: `docs/ACTION_CONTRACTS.md`. The plan schema version changes, with no migration.
- **Safety**: The check runs in the executor on descriptors, not on path strings, and before any removal call.
- **Accept**: Failure-path tests: a name added outside the tree after admission refuses the step with nothing removed; a stored plan of the old schema version is refused.
- **Depends**: `EXE-01`.
- **State**: In code, not validated on a host. The file binding has `hard_links` (plan schema version 6, no migration); the plan builder and the discovery copy the policy of the layout from the declaration; sealing refuses `confined` for another class or with no rule; the authorization refuses a bound policy that differs from the declaration (`hard_link_policy_mismatch`). The filesystem executor counts the names of each hard-linked file of a confined tree by inode in its descriptor-relative measurement and refuses the tree with `target_hard_linked` before the first call when a name is outside it; during the removal, it stops before the call of a regular file whose link count is larger than the names that remain. Fixture tests cover links in the tree, a name outside it, a name added after admission and one added after the measurement (nothing of that file removed), the `refuse` policy, the authorization mismatch, and a stored plan of version 5. No layout is promoted, so a released build evicts nothing. The baseline paragraph of `AGENTS.md` still names plan schema version 5 and is left for the lead session. On 2026-12-01, end-to-end tests through the coordinator (`svalnir-cli`, `project_evict_tests.rs`, a test build with the fixture lifecycle `manual_action_validated`): a unit of the layout `cargo-target` with a hard-linked file whose two names are in the unit is planned, admitted, and removed by `clean apply`; and when the fixture adds a third name outside the unit at the use check before the step, which runs after admission (`FixtureEnvironment::before_next_use_check`), the step is `Skipped` with `target_hard_linked` and `not_submitted`, the operation is `NoAction`, and each name of the unit stays.

### EXE-03 — Admit the submodules of a clean Swift Package Manager checkout

P2 · L · M4 · merges 1

- **Behavior**: In the repository-check exception of `docs/CLEANUP_RULES.md` section 6, a submodule of an admitted checkout does not refuse the unit when each condition is true: `.gitmodules` at the `HEAD` of the checkout gives the path one name and one URL; the submodule is at the commit that the checkout records; and the submodule is clean, with no local commit, by the same Git checks as the checkout. The sealed plan lists the submodule with the identity of its Git directory.
- **Changes**: `svalnir-agent` (`rules::git`, `rules::projects`, `executor`), `svalnir-core` (`plan`). Specification first: `docs/CLEANUP_RULES.md` section 6.
- **Safety**: Manual eviction only. The check before each step runs the Git checks again and needs the same list. The executor removes only a Git object of that list, compared by identity.
- **Accept**: Fixtures: a clean submodule (accepted), a dirty one, one at another commit, one with a local commit, and a nested submodule (each refused or handled as the specification states).
- **Depends**: land after `EXE-02`, which also raises the plan schema version.
- **State**: In code on 2026-12-02, not validated on a host. `docs/CLEANUP_RULES.md` section 6 ("Submodules of a checkout") has the seven conditions; a relative URL in `.gitmodules` and a nested submodule are refused. `svalnir-core`: the kinds `submodule` and `submodule_git_file` of an admitted repository (plan schema version 12, no migration), and the plan check refuses a submodule entry with no `checkout` entry that contains it. `svalnir-agent`: `nested_git` groups each `.git` file below a checkout with that checkout, walks `.git/modules`, reads `.gitmodules` and the submodule entry from the commit of `HEAD`, and runs the Git checks of the checkout on each submodule; the check before each step needs the same list; the filesystem executor admits each Git object only with a kind for its type. A listed submodule that is not initialized needs an absent or empty directory. Fixture tests: a clean submodule (two records, and the same recheck), a changed and an untracked file, another commit, a local commit, a stash, another remote, a relative URL, a local URL with no pins, a nested submodule, a Git directory in `modules` with no work tree, a `modules` directory that is a symbolic link, a `.git` file that names another directory or goes through a symbolic link before `..`, a file in a submodule directory that is not initialized, a commit and a replaced `.git` file after the plan, the executor with each record, a kind that does not fit, and a replaced `.git` file after the measurement, and two end-to-end tests through the coordinator (`project_evict_tests.rs`: removed; a commit in the submodule after the plan gives `repository_changed`).

### EXE-04 — Remove a unit that holds a directory with no write permission

P3 · S · M4 · merges 1

- **Decision (2026-11-30)**: Accepted, inside the bound target only.
- **Behavior**: When `unlinkat` in a directory of the target fails with `EACCES`, and the directory is below the target, has the owner of the plan, and has no owner write or search bit, the executor adds those two bits to that directory through its descriptor and tries one more time. Some producers make read-only directories in a cache.
- **Changes**: `svalnir-agent` (`executor`). Specification first: `docs/ACTION_CONTRACTS.md`.
- **Safety**: The mode change is through the open descriptor of a directory inside the bound target only, never on the target root and never on a file of another owner.
- **Accept**: Fixture with a read-only inner directory is removed; a directory of another owner gives the present error.
- **State**: In code on 2026-12-05 (commit `ec6035e`), not validated on a host. When an `unlinkat` call in a directory of a removal tree fails with `EACCES`, the executor adds the owner write and search bits to that directory with `fchmod` on the descriptor that it holds, and makes the call one more time. This applies only to a directory below the target root that has the owner of the plan; the target root and a directory of another owner keep the error `PERMISSION_DENIED`. The mode is not restored. Fixture tests cover a read-only inner directory, a target root with no write bit, and a directory of another owner.

### EXE-05 — Manual plan for a unit with a hard link name outside the unit

P2 · M · M4 · merges 0

- **Decision (2026-11-30)**: A manual plan accepts such a unit with a reclaim estimate of 0 for those objects.
- **Behavior**: For a manual eviction only, a unit is accepted when a hard-linked object has a name outside the unit, for example a dependency directory that a package manager linked from its store. The reclaim estimate of such an object is 0, and the plan shows those bytes apart. The executor removes only the names in the unit; the object stays through its other name.
- **Changes**: `svalnir-core` (`rule`, `plan`), `svalnir-agent` (`rules`, `executor`). Specification first: `docs/CLEANUP_RULES.md` section 6, `docs/RESOURCE_MODEL.md` section 8.
- **Safety**: No automatic path accepts such a unit. The policy is set for each layout in the declaration. The store of the package manager is never a target through this path.
- **Accept**: Fixture with a store and a linked unit: after the removal the store content is equal, the link counts are one less, and the result reports 0 reclaimed bytes for those objects.
- **Depends**: `EXE-01`, `EXE-02`.
- **State**: In code on 2026-12-02, not validated on a host. `svalnir-core`: the hard-link policy `shared` (plan schema version 13, no migration); the declaration check refuses it in a rule with an automatic eviction mode or with no bounded unlink of regular files, and sealing refuses it for another class, a target with no rule, and an automatic trigger. `svalnir-agent`: `project.dependency-directory` revision r10 gives `shared` to `node-modules`, `python-venv`, `python-venv-plain`, `tox`, `nox`, and `pixi` (the layouts linked from a store); the unit measurement accepts a name outside the unit for these layouts, leaves such an object out of the estimate also with no private bytes, and gives its allocated bytes as `linked_outside_bytes`; the filesystem executor removes only the names in the tree and stops when a name appears after its measurement. `clean plan --mode evict` shows `linked_outside_bytes` apart from the estimate; the sealed plan explanation, `clean show`, and the window show only the estimate, which leaves such objects out. A coding agent can apply such a plan through `svalnir mcp` with the limits of `docs/INTERFACES.md` section 17, as each manual eviction. An independent review found no important defect; its minor findings are corrected. Fixture tests: the declaration and sealing rules, the measurement of a store link and of links in the unit, the executor (the store keeps its content with fewer links and no bytes of it are removed bytes; a name added after the measurement stops the removal; the confined policy still refuses), and an end-to-end eviction through the coordinator (`project_evict_tests.rs`). The project inspection reports the private bytes, which leave such objects out; it shows no `linked_outside_bytes`.

## WT: Git worktrees

### WT-01 — Worktree removal: specification

P1 · S · M4 · merges 1

- **Decision (2026-11-30)**: The design is the Trash transfer. A plan exists for the verdict `no_work_seen`, and also for `has_work` after a confirmation that lists each changed and untracked item. A coding agent can apply a plan only for a worktree with `no_work_seen` and `landed = yes`; this is the one exception to the rule `coding_agent_repository_target`.
- **State**: The specification change is made on 2026-11-30: `docs/CLEANUP_RULES.md` section 12 (`git.linked-worktree`, "Planned removal mode"), `docs/ACTION_CONTRACTS.md` section 7 ("MoveToTrash"), `docs/INTERFACES.md` section 17, and `ROADMAP.md`. The plan uses the class `MoveToTrash`, with no new action class. The specification adds two limits to the decision: a worktree with a commit that no branch has is always refused, because the Trash does not keep such a commit, and a worktree with a submodule is refused. The fact `landed` is specified there; its code is `WT-04`. Staged content that differs from the work tree is not kept, which the confirmation states. The command form of the plan in the CLI is decided in `WT-02`; the MCP form belongs to `WT-03`.
- **Behavior**: A specification change. Decide and write the removal mode of `git.linked-worktree` (the open point of `ROADMAP.md` Milestone 4 item 7 and of `docs/CLEANUP_RULES.md` section 12). The design is a manual plan with ordered Trash transfers of the work tree and of the worktree record, so the Trash keeps the files of the work tree. The specification states the facts that admission needs, the durable record, what "work at risk" is, the confirmation for a worktree with work, and the exception for a coding agent.
- **Changes**: `docs/CLEANUP_RULES.md`, `docs/ACTION_CONTRACTS.md`, `ROADMAP.md`.
- **Accept**: The consistency check of the specifications; the open point is closed with the decision and its reason.

### WT-02 — Worktree removal: plan and executor

P1 · L · M4 · merges 2

- **Decision (2026-11-30)**: A plan for a worktree with the verdict `has_work` needs a confirmation that lists the work. The tests cover that confirmation and its refusal.
- **Behavior**: `clean plan --mode trash --rule git.linked-worktree --worktree PATH` makes a sealed plan for one linked worktree from a new inspection. The plan binds the identity of the work tree directory, of the record directory below `.git/worktrees`, and of the `.git` file. Admission needs the verdict of the inspection (no work seen, or the explicit consent that the design of `WT-01` defines) and runs the Git checks again. The executor does the steps in the order of the specification and verifies each one.
- **Changes**: `svalnir-core` (`action`, `plan`), `svalnir-agent` (`rules::worktrees`, `executor`, `coordinator`). Specification first: `WT-01`.
- **Safety**: Manual only. The main work tree is never a target. A locked worktree and a worktree that a process uses are refused. The Git queries are read-only with the constrained environment; the executor runs no Git command that writes.
- **Accept**: Failure-path tests: a new commit or a changed file between plan and step, a replaced directory, a partial effect after the first step (the result states what stays), and a locked worktree.
- **Depends**: `WT-01`, `WT-04`.
- **State**: In code on 2026-11-30 for the CLI, with fixture tests, and not validated on a host. `svalnir-core`: the worktree binding (`action::worktree`, field `worktree` of the plan content, plan schema version 9) with its seal checks, and the plan builder `plan::build_worktree_plan`. `svalnir-agent`: the rule `git.linked-worktree` revision r2 with the manual Trash mode (its layout stays `proposed`, so a released build refuses the plan; a test build gets at most `manual_action_validated`), the inspection of one worktree with its work items (`WorktreeRule::subject`), the check before each step (`WorktreeRule::recheck`, the port `AuthoritySource::worktree_recheck`, and the coordinator: the directory needs the sealed inspection again, and the record needs the complete transfer of the directory, its identity, and the commit of its `HEAD`), and `client::cleanup::plan_worktree` with the refusals of the specification. The executor is not changed: its Trash path issues the Trash call only, runs no Git command, and walks no tree. `svalnir-cli`: `clean plan --mode trash --rule git.linked-worktree --worktree PATH [--with-work]`, the `worktree` confirmation in `clean plan`, `clean show`, and the question of `clean apply`, `clean apply --with-work` for a worktree with work, and the refusal of each worktree plan for `--coding-agent`. Not in code: the MCP request, the exception for a coding agent, and a GUI control (`WT-03`; the second confirmation of a worktree with work is in `clean apply` of the CLI only, so a client of `WT-03` must add it); a refusal or a warning for a repository or a linked worktree nested in the directory of the worktree (it goes to the Trash as one entry that Git ignores); the host evidence of `docs/CLEANUP_RULES.md` section 12 ("Required evidence").

### WT-03 — Worktree removal in the CLI, the MCP server, and the GUI

P2 · M · M4 · merges 1

- **Decision (2026-12-01)**: The MCP `plan` tool accepts the `trash` mode with the rule `git.linked-worktree` and a worktree path; a coding agent has no option for a worktree with work. `apply` accepts the plan of a coding agent only for `no_work_seen` and `landed = yes`, as `docs/CLEANUP_RULES.md` section 12 says. The window gets a plan control for one worktree.
- **Decision (2026-11-30)**: The MCP `apply` tool accepts a worktree plan only for `no_work_seen` and `landed = yes`.
- **Behavior**: `clean inspect --rule git.linked-worktree` marks each worktree that can get a plan. The Cleanup section gets a plan control for one worktree and a confirmation that lists the branch, the facts, the targets, and the place where the work stays. The MCP `plan` tool can make the plan; `apply` follows the limits of `clean apply --coding-agent`.
- **Changes**: `svalnir-cli`, `svalnir-gui`. Specification first: `docs/INTERFACES.md` section 17, `DESIGN.md`.
- **Accept**: JSON schema test; C-GUI screenshots of the confirmation; an agent request for a worktree with work is refused.
- **Depends**: `WT-02`.
- **State**: In code on 2026-12-02, not validated on a host. CLI: `clean inspect --rule git.linked-worktree` gives each worktree the mark `removal_plan` (`available`, `needs_with_work`, `refusal`, `coding_agent`) from `svalnir_agent::rules::worktrees::removal_mark`, from the facts of the inspection; the plan makes the use check and the protections, and can still refuse a marked worktree (the byte bound of the work lists, `head_not_known`, the owner of the Git directory). MCP: the `plan` tool takes `worktree` with the mode `trash` and the rule `git.linked-worktree` only, and never gives `--with-work`; `clean apply --coding-agent` and the `apply` tool accept a worktree plan only with two targets, `no_work_seen`, and `landed = yes`, permit only the record in a Git directory and the own `.git` file of the directory (a walk refuses each other Git object, for example an ignored nested clone), and keep each other limit; `--with-work` with `--coding-agent` is a usage error; `docs/contracts/mcp-tools.json` and its test agree. GUI: each worktree row of the Cleanup section has "Plan removal…" or "Plan removal with work…" from the mark; the dialog shows the branch, the verdict, the facts, the two targets, and where the work stays, and a plan with work lists each changed and untracked file and needs the second confirmation (a checkbox) before "Move the worktree to the Trash" (`DESIGN.md` §7, "Confirmation"). Tests: the inspect mark, the MCP tool errors and plan, the coding-agent refusals (`has_work`, `landed` no and unknown, a record-only plan, an ignored nested clone, a protected location) and the usage error, and GUI unit tests of the confirmation and its reset. Three independent reviews: the CLI/MCP review found the nested-clone gap, and the GUI review found that a plan of a worktree whose directory is gone named the directory, that the state of a sent plan was not shown, and that a second plan while one was sent was dropped; each is corrected with tests. The GUI is checked with fixture screenshots in the two themes and with Reduce Motion (`--open-plan git.linked-worktree[:with-work]`). Not done: the preparation of a worktree plan does not stop at the close of its dialog (its result is dropped); no host run.

### WT-04 — Worktree fact "landed"

P1 · S · M4 · merges 1

- **Decision (2026-12-01)**: A configuration key with a fallback list of branch names, default `["main", "master"]`, for a repository with no `refs/remotes/origin/HEAD`: the first local branch of the list that exists is the comparison. Each name of the list is validated as a branch name; the Git query keeps the constrained environment and runs no fetch.
- **Behavior**: The inspection of `git.linked-worktree` gets a fact `landed`: `yes` when the `HEAD` of the worktree is an ancestor of the default branch, `no`, or `unknown` with a reason. The default branch is the target of `refs/remotes/origin/HEAD`, or a configured name.
- **Changes**: `svalnir-agent` (`rules::worktrees`, `rules::git`). Specification first: `docs/CLEANUP_RULES.md`.
- **Safety**: A read-only Git query with the constrained environment and a time limit. No fetch.
- **Accept**: Fixture repositories for each value; a repository with no remote gives `unknown`.
- **State**: In code on 2026-11-30 (`rules::worktrees`), not validated on a host: the inspection reports `landed` for each worktree from `symbolic-ref -q refs/remotes/origin/HEAD` and `merge-base --is-ancestor`, with the constrained environment and the deadline of the Git queries and no fetch; `unknown` has the reason (`default_branch_not_known` for a repository with no remote, `default_branch_not_valid`, a failed query, or no Git). `clean inspect` shows it in JSON and in one text line for each worktree. On 2026-12-01, in code and not validated on a host: the key `[cleanup.projects].worktree_default_branches` (`docs/POLICY_SPEC.md` section 3; template value `["main", "master"]`, template revision 6; each name validated as a branch name, at most 8, no duplicate) and the rule of `docs/CLEANUP_RULES.md` section 12: for a repository with no `refs/remotes/origin/HEAD`, the first name of the list whose local branch exists (`show-ref --verify --quiet refs/heads/NAME`, with the constrained environment of the Git queries and no fetch) is the comparison. `clean inspect`, the Storage inspection of the GPUI client, the cleanup summary, and a worktree plan read the list of the configuration; the check before a worktree step reads the list of the configuration in effect (`AuthorityRecords::worktree_default_branches`), so it reads the sealed fact with the same list. `config show` gives the list. Tests: the validation of the key in `svalnir-core`, and fixture repositories with no remote for the first name that exists, no name that exists, an empty list, a name that is not a branch name, and a remote `HEAD` that comes first.

### WT-05 — Worktree locations of coding tools as optional search roots

P1 · M · M4 · merges 3

- **Decision (2026-11-30)**: The catalog is on by default for the folders that exist. `docs/CLEANUP_RULES.md` must change its statement that the rule has no default location.
- **Behavior**: A catalog in code of the documented worktree folders of coding tools (for example `~/.claude/worktrees`, `~/.codex/worktrees`, `~/.cursor/worktrees`, `~/conductor/workspaces`, `~/.t3/worktrees`), each with a tool name. The catalog is on by default for the folders that exist, and a configuration key turns it off. The inspection of `git.linked-worktree` then reads these folders also, and marks a worktree whose repository is gone or whose record is gone as orphaned.
- **Changes**: `svalnir-agent` (`rules::worktrees`), `svalnir-core` (`config`). Specification first: `docs/CLEANUP_RULES.md`, `docs/POLICY_SPEC.md`.
- **Safety**: A catalog root is a search root only. It permits no automatic mode.
- **Accept**: Fixture home with two tool folders: the default gives the worktrees with the tool name and the orphan mark; the key set to off gives nothing; a catalog folder that does not exist gives no root and no error.
- **State**: In code on 2026-11-30 (`rules::worktrees`, `client::cleanup::worktree_roots`, `[cleanup.projects].worktree_tool_folders`), not validated on a host. The catalog has the four folders that the documentation of a tool names: `~/.codex/worktrees`, `~/.cursor/worktrees`, `~/conductor/workspaces`, and `~/.grok/worktrees` (`docs/CLEANUP_RULES.md` section 4 has the sources). `~/.claude/worktrees` and `~/.t3/worktrees` are not in it: Claude Code makes its worktrees in `.claude/worktrees` of each repository, and no documentation of T3 Code names its folder. `clean inspect` and the Storage screen use the catalog; the report has the tool of each worktree and the orphaned worktrees (`record_gone`, `repository_gone`). A folder that a tool setting moves is not found.

### WT-06 — Preservation store for worktree files, with a durable record

Withdrawn · owner decision of 2026-11-30

- **Reason**: The removal of a worktree uses Trash transfers (`WT-01`). The Trash keeps the work, so Svalnir needs no preservation store.

### WT-07 — Preservation of uncommitted work and of commits on no branch

Withdrawn · owner decision of 2026-11-30

- **Reason**: As `WT-06`. Svalnir runs no Git command that writes.

### WT-08 — List, restore, and prune the preserved work

Withdrawn · owner decision of 2026-11-30

- **Reason**: As `WT-06`. There is no preserved set to list or restore.

## RULE: Rule catalog

Each task of this area obeys C-CHECK and C-LIFE. A new rule comes only after a check of the documentation of its producer: the default root, the marker, the unit, the kept children, the producer executables, and the consequence of a removal. A clear rule is for a manual eviction with `--include-clear` only. Where a producer has a safe cleanup command of its own, prefer an owner operation.

### RULE-01 — Check of the rule registry against the specification

P2 · S · M3 · merges 2

- **Behavior**: `svalnir policy rules --format json` prints each rule declaration of the registry: identity, revision, lifecycle state, modes, roots, markers, and owner command. Tests read `docs/CLEANUP_RULES.md` with `include_str!` and compare its tables with the registry: the rule IDs, the revisions, the layout names, and the owner commands.
- **Changes**: `svalnir-cli`, `svalnir-agent` (`rules`, tests). Specification first: `docs/INTERFACES.md` (the command).
- **Accept**: A rule that is in the code and not in the table, or a different revision, fails the test.
- **State**: In code, not validated on a host. `svalnir_agent::rules::export` (`export_rules`, schema version 1) and `svalnir policy rules` print each registered rule revision with its family, producer, layouts (lifecycle state, hard-link policy, permitted modes), modes, approved roots, deletion method, executor, marker requirements, and owner operation with its command line (`docs/INTERFACES.md` section 4). `docs/CLEANUP_RULES.md` section 10 has the new table "Registry export" (rule ID, revision, layouts). The tests of `rules::export_tests` read `docs/CLEANUP_RULES.md` with `include_str!` and compare that table, the layout table and the unmarked list of section 12, the table of section 10, and the owner command table of section 9 with the registry; a removed row, a different revision, a different layout name, and a different owner command each fail a test. The comparison found one document error, which this change corrects: section 10 said that `git.linked-worktree` has the inspection mode only and no removal, but revision `r2` has the manual Trash mode. The project baseline of `AGENTS.md` names revision `r7` of `project.dependency-directory`; the registry and `docs/CLEANUP_RULES.md` have `r8`. The markers of the owner-tool rules and of `git.linked-worktree` are not in the export, because their modules check the data with no marker constant.

### RULE-02 — A fixture pair check for each layout

P3 · S · M4 · merges 1

- **Behavior**: A test reads the layout catalog and fails when a layout has no fixture that matches and no fixture that does not match (a directory with the name and no marker). The fixtures are data.
- **Changes**: `svalnir-agent` (`rules::projects` tests).
- **Accept**: A new layout with no pair fails the test.
- **State**: In code on 2026-12-05, not validated on a host. `rules/projects/layout_pairs_tests.rs` has one fixture pair for each layout of the catalog (106 pairs: a directory with its marker, and the same directory with no marker). One test fails when a layout has no pair or more than one, and one test checks that each pair is a unit with its marker and no unit without it.

### RULE-03 — Layout additions for JavaScript and web projects

P2 · M · M4 · merges 1

- **Behavior**: Layouts of `project.dependency-directory` for generated directories of web frameworks and bundlers that the catalog does not have, each with a project marker and, where one exists, an inner marker. The task starts from the report of `CLN-15` and the documentation of each producer.
- **Changes**: `svalnir-agent` (`rules::projects`). Specification first: `docs/CLEANUP_RULES.md` section 12 (the catalog and the names that stay outside the rule).
- **Accept**: A fixture pair for each layout (`RULE-02`); the overlap check across nested project directories still passes; the rule revision changes.
- **State**: In code on 2026-12-02, not validated on a host: revision `r9` of `project.dependency-directory` adds eleven layouts (`wxt-output`, `vitepress-cache`, `vitepress-dist`, `vuepress-temp`, `vuepress-dist`, `expo`, `wxt`, `bower-components`, `rollup-typescript-cache`, `react-router-types`, `nyc-output`), each `proposed`, with the documentation check of each producer in `docs/CLEANUP_RULES.md` section 12. The catalog tests give each layout a fixture with its marker and a fixture with the name and no marker. `.vuepress/.cache`, a project-root `.nitro`, and `.quasar` stay outside the rule. The report of `CLN-15` was not available, so the selection comes from the documentation only.

### RULE-04 — Layout additions for the other ecosystems

P3 · L · M4 · merges 1

- **Behavior**: As `RULE-03`, for Python environments and tool outputs, JVM, Elixir, Haskell, native build systems, game engines, infrastructure tools, and documentation generators. Split the task by language family when it starts.
- **Changes**: `svalnir-agent` (`rules::projects`). Specification first: `docs/CLEANUP_RULES.md` section 12.
- **Accept**: As `RULE-03`.
- **Depends**: `RULE-02`.
- **State**: Partly in code on 2026-12-05, not validated on a host. Python family: revision `r13` of `project.dependency-directory` adds `coverage-html` (`htmlcov` with the inner marker `status.json`), `pdm-build` (`.pdm-build`), and `pyre` (`.pyre` beside `.pyre_configuration`), each `proposed`, with the source check of each producer in `docs/CLEANUP_RULES.md` section 12 and a fixture pair for each layout. JVM family: revision `r14` adds `scala-cli-build` (`.scala-build`), `clojure-cpcache` (`.cpcache` beside `deps.edn`), and `shadow-cljs-cache` (`.shadow-cljs`, with `config.edn` protected), with the same checks and fixture pairs. Documentation generators: revision `r15` adds `jekyll-site` (`_site`), `mdbook-output` (`book` beside `book.toml`), and `quarto-scratch` (`.quarto`); `_freeze` of Quarto stays outside the rule. Elixir and native build tools: revision `r16` adds `mix-cover` (`cover` beside `mix.exs`), `clangd-index` (`.cache/clangd/index` at the root of a compilation database), and `ccls-cache` (`.ccls-cache`). No addition for Haskell, game engines, and infrastructure tools: the catalog has their documented directories, and the remaining candidates have no fixed default (the `.hie` files of GHC), hold a configuration that a person made (`.xmake`, `Binaries` of Unreal), or come from a deprecated producer (`cdktf.out` of CDK for Terraform). Not done: a host run of each layout.

### RULE-05 — Build directories found by content, for a manual plan only

P3 · M · M4 · merges 1

- **Decision (2026-11-30)**: Accepted, for a manual plan only. Section 12 changes for the content-signature form.
- **Behavior**: A layout form with a content signature in place of a name: for example a directory with a valid `CACHEDIR.TAG` file and the internal files of one build tool. The unit is for a manual plan only, as the unmarked layouts are.
- **Changes**: `svalnir-agent` (`rules::projects`). Specification first: `docs/CLEANUP_RULES.md` section 12.
- **Accept**: Fixtures: a valid signature, a tag file with wrong content, and a directory with the tag and foreign files (refused).
- **State**: In code on 2026-12-05, not validated on a host. `cargo-target` has a content signature (revision r12 of `project.dependency-directory`): with `--allow-unmarked`, a directory `target` with no project marker and a valid `CACHEDIR.TAG` is a unit of `cargo-target+unmarked` (manual plan only, `confined` hard-link policy) when each of its entries is an internal entry of Cargo; a tag with wrong content or a foreign entry gives `content_signature_mismatch`, and the check before each step reads the signature again (`docs/CLEANUP_RULES.md` section 12, "Content signature"). Fixture tests cover a valid signature, a wrong tag, a foreign entry, a directory with no tag, and the recheck. Not done: a content signature for other build tools, and a directory found by content with a name other than `target`.

### RULE-06 — Clear rules for JavaScript, TypeScript, and web tool caches

P2 · L · M4 · merges 5

- **Behavior**: Clear rules for the documented global caches of tools of this family that the registry does not have: package-runner caches, downloaded browser builds of test tools (a unit is one build directory; a build that a project lockfile in the search roots names is kept), downloaded engine binaries, Electron and native-header download caches, framework caches, and emulator downloads.
- **Changes**: `svalnir-agent` (`rules::clear`). Specification first: `docs/CLEANUP_RULES.md` section 12 ("Clear rules").
- **Accept**: For each rule: a fixture root with the marker, a root with no marker (refused), a unit in use (refused), and the kept children.
- **State**: In code on 2026-12-02, not validated on a host: six clear rules, each `proposed` and manual only (`rules::clear`, `docs/CLEANUP_RULES.md` section 12): `npm.npx-cache`, `playwright.browsers` (a unit is a complete browser build with `INSTALLATION_COMPLETE`, so another child, such as the browser profile of a tool, stays; a build that the `browsers.json` of an installation that `.links` names needs is kept; a project lockfile is not read, because `.links` is the record of Playwright of each installation), `node-gyp.headers`, `electron.download-cache`, `firebase.emulators`, and `corepack.cache`. The fixture tests of `rules::clear::catalog_tests` give each rule a root with its marker (or units with the evidence of their guard), a root with no marker (`clear_root_unmarked`) or a unit with no evidence (`protected_data`), a unit whose use the use check cannot exclude (`unit_use_unknown`; the fixture of a process that uses a unit has no form for a unit below a root), and the kept children. Not covered, with the reason in the specification: Puppeteer, Cypress, the `dlx` cache of pnpm, the Electron headers, and Prisma.

### RULE-07 — Clear rules for Python tool caches

P2 · M · M4 · merges 3

- **Behavior**: Clear rules for the package and environment caches of Python tools that the registry does not have (for example Poetry, Conda packages, and pre-commit environments). A cache whose units are cloned repositories needs an analysis of the repository check first; without an exception the rule is an inspection only.
- **Changes**: `svalnir-agent` (`rules::clear`). Specification first: `docs/CLEANUP_RULES.md` section 12.
- **Accept**: As `RULE-06`; the repository case gives a refusal with the stable reason.
- **State**: In code on 2026-12-02, not validated on a host: `poetry.artifacts`, `conda.package-archives` (the downloaded archives that `urls.txt` names with an `http` or `https` address only; the extracted package directories stay, because an environment can link them, and an archive from a local file stays), and `pyenv.download-cache`, each a `proposed` clear rule with the manual eviction, and `pre-commit.repositories` with the inspection mode only: each hook repository is a Git clone, and the inspection refuses it with `nested_repository`. The fixture tests are those of `RULE-06`. Hatch, PDM, and the `pipx run` cache are not covered (the reasons are in `docs/CLEANUP_RULES.md` section 12).

### RULE-08 — Clear rules for JVM, Android, Dart, and mobile tool caches

P3 · M · M4 · merges 4

- **Behavior**: Clear rules for the parts that `gradle.caches` keeps on purpose (wrapper distributions, downloaded JDKs), each with its own rule and its own consequence text, and for the Android build cache, the Dart pub cache, and the Coursier and Ivy caches.
- **Changes**: `svalnir-agent` (`rules::clear`). Specification first: `docs/CLEANUP_RULES.md` section 12.
- **Accept**: As `RULE-06`.
- **State**: In code on 2026-12-05, not validated on a host. Five clear rules in revision `r1`: `gradle.jdks` (a JDK with `provisioned.ok`), `android.build-cache` (an entry with `inputs`), `dart.pub-cache` (a hosted package version with `pubspec.yaml`; the listing cache stays), `coursier.cache` (a root with a protocol directory), and `ivy.cache` (a root with a `resolved-` descriptor). Each is manual only with `--include-clear` and has no configured location. Fixture tests cover the units, the kept entries, the markers, a running producer, and a unit in use.

### RULE-09 — Clear rules for native, systems, and other language tool caches

P3 · L · M4 · merges 3

- **Behavior**: Clear rules, in groups by producer, for compiler caches, build-system disk caches, the Git checkouts cache of Cargo (with the repository-check analysis), and the package caches of Haskell, PHP, Julia, and similar tools. Split by producer group.
- **Changes**: `svalnir-agent` (`rules::clear`). Specification first: `docs/CLEANUP_RULES.md` section 12.
- **Accept**: As `RULE-06`.
- **Depends**: `RULE-23` for a producer with an owner command.
- **State**: Partly in code on 2026-12-05, not validated on a host. First group: `composer.files` (the package archives of Composer, a vendor directory as the unit, the marker `repo`) and `cabal.packages` (the Hackage source archives of cabal, a package directory as the unit, the marker `01-index.tar`; the index files stay), each revision `r1`, manual only with `--include-clear`. Fixture tests cover the units, the kept entries, the markers, a running producer, and a unit in use. Second group: `sccache.cache` (one first-level directory of `~/Library/Caches/Mozilla.sccache`, `preprocessor` stays, a running `sccache` blocks each unit), revision `r1`, manual only with `--include-clear`, from the source code of sccache, with a fixture test; ccache already has the owner operation of `ccache.cache` and gets no clear rule. Third group: `julia.compiled` (one package directory below a version directory of `~/.julia/compiled`, the marker `environments` or `registries` beside the root, a running `julia` blocks each unit), revision `r1`, manual only with `--include-clear`, from the source code of Julia and Pkg.jl, with a fixture test; a depot of `JULIA_DEPOT_PATH` is not read. Not done: build-system disk caches (Bazel has no default root in the home directory), the Git checkouts of Cargo with the repository-check analysis, and the packages and artifacts of a Julia depot.

### RULE-10 — Rules for the Xcode and Apple tool cache family

P2 · L · M4 · merges 4

- **Decision (2026-11-30)**: A device support folder is regenerable data: a manual eviction with consent.
- **Behavior**: Rules with the inspection and the manual eviction with consent: `xcode.device-support` (a unit is one OS version directory of a platform folder, with the mark "older than the newest of this platform"), the cache directory of Xcode, the module caches and the compilation cache of the DerivedData root, the preview and Interface Builder support data, the documentation cache, the simulator caches, and old archives as an inspection only.
- **Changes**: `svalnir-agent` (`rules::clear`, `rules`). Specification first: `docs/CLEANUP_RULES.md`.
- **Safety**: The process evidence of `xcode.inactive-derived-data` applies: a running Xcode or build service refuses the units. An archive is user data and has no removal mode.
- **Accept**: Fixtures for each rule; with injected process evidence of a running Xcode each unit is refused.
- **State**: In code on 2026-12-02, not validated on a host. `docs/CLEANUP_RULES.md` section 12, "Xcode and Apple tool caches", has seven clear rules in revision `r1` (`xcode.device-support`, `xcode.cache`, `xcode.module-cache`, `xcode.compilation-cache`, `xcode.preview-support`, `xcode.documentation-cache`, `simulator.caches`) and the inspection `xcode.archives`, which has the inspection mode only and stays `proposed` also with a fixture lifecycle state. Each rule takes the executables of Xcode (`XCODE_PRODUCER_EXECUTABLES`) as its process evidence, with more names for the debugger, the compilers, and the simulator. `clean inspect --rule xcode.device-support` marks each unit `newest`, `older_than_newest`, or `version_unknown` among the units of its platform folder (`svalnir_core::rule::version`). The tests of `rules::clear::xcode_tests` make a marked and an unmarked fixture root for each rule and inject the evidence of a running Xcode. The documentation check of 2026-12-02 found no Apple reference for these folders; the roots and the markers come from forum answers and the public knowledge of the layout, and a promotion record must confirm them.

### RULE-11 — Simulator owner operations

P2 · M · M4 · merges 3

- **Decision (2026-11-30)**: Both operations are accepted. The specification changes its statement that Svalnir runs no `simctl` command.
- **Behavior**: A revision of `simulator.devices` with two owner operations: `xcrun simctl delete unavailable` (kind `prune`: the devices whose runtime is not installed) and `xcrun simctl delete UDID` (kind `clear`) for one selected device whose `device.plist` has the state "shut down". The plan is made from the device records; no lookup command runs.
- **Changes**: `svalnir-agent` (`rules::owner_tools`, `rules::producers`). Specification first: `docs/CLEANUP_RULES.md` section 9, `ROADMAP.md` Milestone 4 item 3.
- **Safety**: The UDID argument is bound from the device record and has a fixed form. The executable is verified before the suspended start, as for each owner operation. A booted device is refused at the plan and at admission.
- **Accept**: With a fake tool: the command is rebuilt at admission; a device that booted after the plan is refused; a non-zero exit gives `UnknownOutcome`.
- **State**: In code on 2026-12-02, not validated on a host. `simulator.devices` revision `r2` (`rules::producers`, `SIMULATOR_DEVICES`) has the owner operations `xcrun simctl delete unavailable` (kind `prune`, scope root the device set with the marker `device_set.plist`) and `xcrun simctl delete UDID` (kind `clear`, scope root the one device directory, `clean plan --mode owner --rule simulator.devices --device UDID --include-clear`). The UDID is the typed parameter `ROOT_NAME` (`svalnir_core::rule::owner::ParameterPart::ScopeRootName`) with the fixed form of a device identity; the guard reads `device.plist` (state shut down, same identity) at the plan, at admission, and before the step (`scope_evidence` now takes the kind of the binding), and refuses with `device_not_shut_down`. Each command is `unbounded` and manual only. The tests of `rules::producers::tests` (section `simulator.devices`) bind both commands with a fake `xcrun`, rebuild them with `binding_agrees`, and refuse a device that booted after the plan; a non-zero exit gives `UnknownOutcome` through the class-wide test `coordinator::tests::owner::a_failed_command_is_unknown_and_keeps_the_lease`, which has no simulator layout. The GUI plans only the `prune` command; it has no device selection.

### RULE-12 — Owner operations for simulator runtimes and Xcode components

P3 · M · M4 · merges 1

- **Decision (2026-12-05)**: The owner operation may take `/Library/Developer/CoreSimulator`, which the system owns and which is outside the home directory, as its scope root for `simctl runtime delete`. No other system path. The operation stays manual and `proposed`, with the marker and the checks before the step. The runtime identifier and the `xcodebuild` component command come from primary sources; a part that no source confirms stays out and is named.
- **Behavior**: Two owner operations of the kind `clear`: the runtime deletion command of `simctl` for one runtime that no device of the user names, and the component deletion command of `xcodebuild` for a named component of the selected Xcode.
- **Changes**: `svalnir-agent` (`rules::owner_tools`). Specification first: `docs/CLEANUP_RULES.md` section 9.
- **Accept**: With fake tools: a runtime that a device names is refused.
- **Decision (2026-12-05)**: Design (A). The scope root is `/Library/Developer/CoreSimulator` with the marker `Images/images.plist`; the runtime is selected by the image UUID that `images.plist` lists; a runtime whose runtime identifier a `device.plist` of the user names is refused; the effect is recorded as the size that `simctl` reports for the image (a tool-reported estimate), apart from the observed capacity change.
- **State**: In code on 2026-12-05, not validated on a host. The rule `simulator.runtimes` (revision `r1`, layout `coresimulator-runtime-images`, `rules::producers`) has the owner operation `xcrun simctl runtime delete UUID` (kind `clear`, manual only, `proposed`) on the system scope root, with the guard on the selection at the plan, at admission, and before the step (`runtime_image_not_listed`, `runtime_in_use_by_device`), the read query `xcrun simctl runtime list -j` for the estimate, the binding fields `root_owner`, `selection`, and `tool_estimate` (plan schema version 14), and the resource effect `tool_estimate` for backlog task `RULE-14` (a) to reuse. The `xcodebuild` component part stays out: the manual page of the selected Xcode has no component deletion command.
- **Depends**: `RULE-11`.

### RULE-13 — Read-only usage report of a container engine

P2 · M · M4 · merges 1

- **Decision (2026-11-30)**: Accepted. The executable must pass the present trust rule of the owner-operation executables, with no relaxation; an executable that fails it gives "tool not trusted" and no command runs.
- **Behavior**: A revision of `container.build-cache` adds an optional inspection through the engine: the usage query of the engine in JSON form. It reports the totals and the reclaimable figure of the engine for images, containers, volumes, and the build cache, each labeled as a figure of the engine.
- **Changes**: `svalnir-agent` (`rules::owner_tools`). Specification first: `docs/CLEANUP_RULES.md`.
- **Safety**: The executable follows the trust rule of the owner-operation executables. A stopped engine is not started: the query has a short time limit and gives "engine not running".
- **Accept**: Recorded outputs give the report; a timeout and a malformed output give "unavailable".
- **State**: In code on 2026-12-02, not validated on a host. `container.build-cache` revision `r2` has the usage report of the engine (`rules::owner_tools::engine`, `OwnerToolRules::inspect_container_with_engine`): the query `docker system df --format json` from the first fixed location whose file passes the trust rule of the owner-operation executables (`examine_program`, no interpreter, so a script is not trusted), started as an owner command starts (`executor::owner::run_read_query`: responsibility disclaim, suspended start, comparison of the main text, own process group), with a deadline of 5 s and the environment `HOME` and `PATH` only. Each figure has the source `container_engine`. A tool that fails the rule gives `tool_not_trusted` and runs no command; a status other than 0 gives `engine_not_running`; a timeout gives `query_timeout`; a malformed output gives `output_malformed`. The tests of `rules::owner_tools::engine_tests` use fixture scripts with `/bin/sh` as a test interpreter. No command or screen shows the report yet, as for the other inspections of the owner tools.

### RULE-14 — Container build cache: owner operation and user-side caches

P3 · M · M4 · merges 3

- **Decision (2026-11-30)**: Accepted, the prune command also, with the trust rule of `RULE-13`.
- **Decision (2026-12-05)**: (a) The effect of the prune comes from the report of the engine: `docker system df` before and after, as a fixed read, recorded as an estimate that the engine reports, apart from the observed capacity change.
- **Behavior**: (a) An owner operation of the kind `prune` for `container.build-cache` with the fixed build-cache prune command of the engine, and a separate rule for dangling images. (b) Clear rules for files of the user that are outside the engine VM: the local buildx cache and the caches and logs of local VM tools.
- **Changes**: `svalnir-agent` (`rules::owner_tools`, `rules::clear`). Specification first: `docs/CLEANUP_RULES.md` section 9.
- **Safety**: Volumes and containers are never a target. Images that a container uses are never a target.
- **Accept**: With a fake tool for (a); fixtures as `RULE-06` for (b).
- **Depends**: `RULE-13`.
- **State**: In code on 2026-12-05, not validated on a host. (b): two clear rules of `rules::clear`, each `proposed` and manual only with `--include-clear`: `lima.download-cache` (one directory of `~/Library/Caches/lima/download/by-url-sha256` whose name is 64 hexadecimal digits) and `colima.download-cache` (one file of `~/Library/Caches/colima/caches` whose name is 64 hexadecimal digits, so a partial download stays); a running `limactl` or `colima` blocks each unit. The layouts come from the source code of Lima and Colima (`docs/CLEANUP_RULES.md` section 12, "Caches of local VM tools"), and fixture tests cover both rules. (a), in code on 2026-12-05, not validated on a host: `container.build-cache` revision `r3` runs `docker builder prune --force` and the new rule `container.dangling-images` (revision `r1`) runs `docker image prune --force`, each an owner operation of the kind `prune`, `proposed` and manual only, with the trust rule of `RULE-13`, the scope root of Docker Desktop with the marker `Docker.raw`, and no `--all`, `--volumes`, or `--filter`. The executor reads `docker system df --format json` with the bound executable before the command and, after an exit with status 0 and a second check of the executable, again; the fall of the build-cache (or images) figure is recorded as a `tool_estimate` effect (sources `container_build_cache_report` and `container_image_report`), and a failed read or a figure that did not fall gives no estimate (`docs/CLEANUP_RULES.md` section 12, `container.build-cache`; `docs/ACTION_CONTRACTS.md` section 7). Tests with a fake `docker` cover the estimate, a failed read, a figure that rose, and an executable that the group can change. Owner decision of 2026-12-05: for these two rules only, by identity and revision, the scope root is an observation, so the check before the step skips the use check and the growth check of the root (the running VM keeps `Docker.raw` open and growing) and keeps the other checks. The command goes to the engine of the current context of the client, which can be Colima; Colima has no scope root of its own. Not done: the local cache of BuildKit, which has no fixed location.

### RULE-15 — A rule family for superseded versions

P2 · L · M4 · merges 4

- **Behavior**: A declaration form "versioned installation": a directory whose children are versions, an optional link or pointer file that names the active version, and a count of the newest versions to keep. A unit is one version directory that is not active and not in the kept count. First users: the old versions of self-updating command-line tools, the cache and log directories of older IDE versions, old NDK versions and system images that no virtual device names, and old wrapper distributions.
- **Changes**: `svalnir-core` (`rule`), `svalnir-agent` (`rules`). Specification first: `docs/CLEANUP_RULES.md` (a new declaration form).
- **Safety**: The active version is read again before each step. A version that a process uses is refused by the use check. A settings directory is listed and is never a unit.
- **Accept**: Fixtures: the active link moves between plan and step (refused); the version order handles pre-release names; a directory with no parseable version is not a unit.
- **State**: In code on 2026-12-02, not validated on a host. `svalnir_core::rule::version` has the version order (pre-releases, a leading `v`, a build) and the form `VersionedInstallation` with `standings`; the clear module applies it at discovery and again before each step (`docs/CLEANUP_RULES.md` section 12, "Superseded versions"), with the skip reasons `active_version`, `kept_version`, and `version_unknown` and the codes `unit_active_version`, `unit_kept_version`, `unit_version_unknown`, and `unit_versions_not_readable`. First users, each a `proposed` clear rule: `gradle.wrapper-dists`, `android.ndk`, `jetbrains.caches`, and `claude-code.versions` (the one rule with an active link). Only a child with the unit form and the marker entry counts as a version. Not done: the system images that no virtual device names, other IDE families, and the log directories of older IDE versions, which are not regenerable data and belong to `RULE-22`. The tests of `rules::clear::version_tests` and of `svalnir_core::rule::version` cover the Accept cases.

### RULE-16 — Inventories of toolchains and version managers (inspection only)

P3 · M · M4 · merges 4

- **Behavior**: Inspection-only rules for the fixed documented locations of installed language versions and SDK parts: version managers, toolchain managers, JDK folders, Android virtual devices (with "running" from process evidence), and the installed tool versions of `mise.installs` with the target of each `latest` link. Each lists the versions with their size, marks the default or in-use version from the configuration files, and prints the owner command that removes one. Svalnir makes no statement about which version is safe to remove.
- **Changes**: `svalnir-agent` (`rules`). Specification first: `docs/CLEANUP_RULES.md`.
- **Accept**: Fixture installs give the lists with a bound of entries; no tool runs.
- **State**: In code on 2026-12-05, not validated on a host (first group). Seven inspection-only rules of `rules::clear` (`pyenv.versions`, `rbenv.versions`, `nodenv.versions`, `rustup.toolchains`, `android.avd`, `nvm.versions`, `java.user-jdks`) list the installed versions and the virtual devices at their documented roots, mark the default from the file `version` of the manager, the `default_toolchain` of `settings.toml`, or the `alias/default` of nvm (`rules::clear::version_entry`, at most 16 KiB), block each device with `active_producer` while an emulator process runs, and give the owner command in the field `version` of `clean inspect`; no tool runs, and fixture tests cover each rule (`docs/CLEANUP_RULES.md` section 12, "Inventories of toolchains and version managers"). Second group, in code on 2026-12-05, not validated on a host: the unit form of a grouped directory (a group, then a version, two levels below the root) and three more inspection-only rules, `sdkman.candidates`, `asdf.installs`, and `mise.installed-versions`, with the default mark from the link `current` of SDKMAN!, the `.tool-versions` of the home directory for asdf, or the link `global` of mise, and the owner commands `sdk uninstall CANDIDATE VERSION`, `asdf uninstall PLUGIN VERSION`, and `mise uninstall TOOL@VERSION`; the layouts come from the source code of each manager, and fixture tests cover each rule. Not done: the JDK folder of the system (root-owned, outside the home directory), and the version that a project file selects.

### RULE-17 — Inventory of local model stores

P2 · M · M4 · merges 3

- **Behavior**: An inspection-only rule for the documented stores of local model runners and of the model hub cache. For a store with manifests and shared blobs: one entry for each manifest with the bytes of the blobs that only this manifest names, and the shared bytes apart. A second rule lists the blobs that no manifest names, for a manual eviction with consent.
- **Changes**: `svalnir-agent` (`rules`). Specification first: `docs/CLEANUP_RULES.md`.
- **Safety**: A model is large and slow to download again: the consequence text says so. A running model server refuses the units.
- **Accept**: Fixture store with two manifests and one shared blob gives the right private and shared figures.
- **State**: In code on 2026-12-02, not validated on a host: `models.store-inventory` (`rules::models`, inspection only, layouts `ollama-manifest` and `huggingface-revision`) gives one entry for each Ollama manifest and each revision of the Hugging Face hub cache with its private and shared blob bytes, the unreferenced bytes of each store, and the state of the Ollama server; `clean inspect --rule models.store-inventory` and `clean inspect --all` show it. A store with the tree `manifests-v2` of a newer Ollama is refused (`manifest_layout_unsupported`). The clear rule `models.unreferenced-blobs` (`proposed`, manual with consent) has the blobs that no manifest or revision names as units; a running `ollama` blocks each unit, and the check before a step reads the references again. The fixture test with two manifests and one shared blob passes. LM Studio is not covered: its models are not content-addressed.

### RULE-18 — Caches and logs of coding-agent tools

P2 · M · M4 · merges 2

- **Behavior**: Clear rules with a minimum age for the scratch and log folders of coding agents: shell snapshots, debug files, paste caches, and tool logs. Transcripts, settings, credentials, and memory files are never a unit.
- **Changes**: `svalnir-agent` (`rules::clear`). Specification first: `docs/CLEANUP_RULES.md`.
- **Safety**: The kept children are an explicit list in the declaration, and the test fixtures include each of them. The transcript folders are also an activity source of the project rule and must stay.
- **Accept**: Fixture tool folder: only aged scratch files are units; each kept child stays.
- **State**: In code on 2026-12-02, not validated on a host: `claude-code.scratch`, a `proposed` clear rule with a minimum age of seven days, has the regular files of `.claude/debug`, `.claude/shell-snapshots`, and `.claude/paste-cache` as units; `debug/latest` is in the kept list of the declaration, and the transcripts, the memory, the settings, the credentials, `CLAUDE.md`, `plans`, and `file-history` are outside the roots. The fixture test has each kept path and a recent file, which is blocked with `retention_not_elapsed`. The rule names no producer executable, because Claude Code runs during the work of the user. Codex and Gemini CLI are not covered: the default log directory of Codex is not documented, and the temporary folder of Gemini CLI holds the chats and the checkpoints.

### RULE-19 — Inspection of editor workspace storage

P3 · M · M4 · merges 2

- **Behavior**: An inspection-only rule that lists each entry of the workspace storage directory of the editors of one family with the project folder that its `workspace.json` names, and marks an entry whose local folder is absent.
- **Changes**: `svalnir-agent` (`rules`). Specification first: `docs/CLEANUP_RULES.md`.
- **Safety**: The storage can hold unsaved state and chat history: no removal mode. A remote or virtual folder is "not checked", not "absent".
- **Accept**: Fixtures: a present folder, an absent folder, and a remote URI.
- **State**: In code on 2026-12-05, not validated on a host. `editor.workspace-storage` (revision `r1`) has the inspection mode only. Its roots are the `User/workspaceStorage` folders of Code, Code - Insiders, VSCodium, Cursor, and Windsurf, with the marker `globalStorage`; a unit is an entry with `workspace.json`. `clean inspect` gives the folder of each unit with the state `present`, `absent`, or `not_checked` (a remote or virtual URI, or a record that cannot be read) in the field `folder`. Fixture tests cover a present folder, an absent folder and workspace file, and a remote URI.

### RULE-20 — Rules for editor and IDE caches

P3 · M · M4 · merges 3

- **Decision (2026-11-30)**: Accepted for named editors, in Milestone 4.
- **Behavior**: Clear rules for the documented cache directories of code editors and IDEs. A unit is one cache directory of one product. A running product refuses its units.
- **Changes**: `svalnir-agent` (`rules::clear`). Specification first: `docs/CLEANUP_RULES.md`.
- **Accept**: As `RULE-06`, with injected process evidence of the running product.
- **Depends**: `RULE-21` for the editors that have the Chromium cache shape.
- **State**: In code on 2026-12-05, not validated on a host. `editor.caches` (revision `r1`) has the data folders of Code, Code - Insiders, VSCodium, Cursor, and Windsurf as roots, with the marker `User`, and the closed list of `electron.http-caches` plus `CachedData`, `CachedExtensionVSIXs`, and `CachedProfilesData`. `User`, `Backups`, and `logs` stay. Fixture tests cover the units, the kept folders, injected process evidence of a running editor, and a unit in use. The JetBrains IDEs keep `jetbrains.caches`; other editors have no rule.

### RULE-21 — Rule for the HTTP caches of Electron applications

P3 · M · M4 · merges 4

- **Decision (2026-11-30)**: Electron applications only. A browser profile stays protected with its caches.
- **Behavior**: A clear rule for the HTTP cache, the code cache, and the GPU cache directories of the data folder of an Electron application, with the marker of the producer. A unit is one cache directory. The profile folder of a browser stays protected whole, with its caches. Cookies, history, storage, and extension data are never a unit. A running process of the application refuses its units.
- **Changes**: `svalnir-agent` (`rules::clear`). Specification first: `docs/CLEANUP_RULES.md`.
- **Safety**: The allowed directory names are a closed list. A profile directory itself is never a unit.
- **Accept**: Fixture profile: only the listed cache directories are units; a running application refuses them.
- **State**: In code on 2026-12-05, not validated on a host. `electron.http-caches` (revision `r1`) has the data folders of Slack, Discord, Notion, Obsidian, Postman, Signal, and Figma as roots, with the marker `Local State`. A unit is a directory child whose name is in the closed list (the guard `name_in`); each other child is `protected_data`, and the root is never a unit. A running application refuses each unit. No browser profile is a root. Fixture tests cover the closed list, a browser profile, a running application, and a unit in use.

### RULE-22 — Rules for logs, crash reports, and stale temporary files

P3 · M · Later · merges 3

- **Decision (2026-11-30)**: Aged log files (default 30 days, minimum 7), completed crash reports, and the diagnostic reports of the user, for a manual eviction.
- **Behavior**: Rules with a minimum age for a manual eviction: completed crash reports of a crash database with its settings file, the diagnostic reports of the user, and aged regular files below `~/Library/Logs` (the directories stay; the folders of producers that have their own rule are left out).
- **Changes**: `svalnir-agent` (`rules`). Specification first: `docs/CLEANUP_RULES.md`.
- **Safety**: The minimum age has a floor in code. The log of the Svalnir agent is never a unit.
- **Accept**: With a controlled clock: only aged files are units; a file that a process has open is refused.

### RULE-23 — Owner operations for more producers

P3 · M · M4 · merges 1

- **Decision (2026-12-05)**: The Conda root comes only from `pkgs_dirs` of `.condarc` and from `[[cleanup.caches.locations]]`. With neither, the rule finds no root.
- **Behavior**: Owner-operation declarations in the form of section 9 for cleanup commands that take no free argument, for producers that the registry does not have (for example the package cleanup of Conda and the garbage collection of a toolchain manager).
- **Changes**: `svalnir-agent` (`rules::producers`). Specification first: `docs/CLEANUP_RULES.md` section 9.
- **Accept**: With fake tools, as for the present ten owner operations.
- **State**: Partly in code on 2026-12-05, not validated on a host. `ccache.cache` (revision `r1`) runs `ccache --clear` with `CCACHE_DIR` set to the measured root (default `~/Library/Caches/ccache`), of the kind `clear` with `--include-clear`, `unbounded`, with a hashed first-level directory as the marker and no configured location. A fake-tool test covers the marker, the clear consent, the command, and the environment. `conda.packages` (revision `r1`, layout `conda-pkgs-root`, decision of 2026-12-05) runs `conda clean --packages --tarballs --yes` with `CONDA_PKGS_DIRS` set to the scope root; the root is the first entry of `pkgs_dirs` in `~/.condarc` (block or flow form; a scalar is refused) or a `[[cleanup.caches.locations]]` entry, there is no default root, the root needs the marker `urls.txt`, and the rule is manual only. Not done: the garbage collection of a toolchain manager.

### RULE-24 — Configured locations for two more rules

P3 · S · M4 · merges 1

- **Behavior**: `[[cleanup.caches.locations]]` accepts `mise.installs` and `nuget.http-cache`, which validation now refuses with `unknown_value`. The configured path names the directory of the producer and needs its marker.
- **Changes**: `svalnir-core` (`config`), `svalnir-agent` (`rules`). Specification first: `docs/POLICY_SPEC.md` section 3, `docs/CLEANUP_RULES.md` section 4.
- **Safety**: A configured location never permits an automatic mode.
- **Accept**: A configuration with each rule validates; a path with no marker gives no root.
- **Depends**: `RULE-01` first is useful.
- **State**: In code on 2026-12-05, not validated on a host. `[[cleanup.caches.locations]]` accepts `nuget.http-cache` (to the clear rule limit) and `mise.installs` (one location). A configured `mise.installs` directory is the scope root of the owner operation, with `MISE_INSTALLS_DIR` set to it and the marker `.mise-installs.toml`; `mise.installs` is revision `r3`. A configured `nuget.http-cache` directory is a root only with its marker. Fixture tests cover a path with and with no marker. `swiftpm.cache` stays refused with `unknown_value`.

### RULE-25 — Four more unmarked layouts for a manual plan

P3 · S · M4 · merges 0

- **Decision (2026-11-30)**: `--allow-unmarked` also covers `node_modules`, `__pycache__`, `.nox`, and `.turbo`.
- **Behavior**: The four names get a layout with `+unmarked` for a directory with no project marker, for a manual plan with `--allow-unmarked` only. `.build` and `DerivedData` stay outside the list (owner decision of 2026-11-23).
- **Changes**: `svalnir-agent` (`rules::projects`). Specification first: `docs/CLEANUP_RULES.md` section 12; `AGENTS.md` (the count of unmarked layouts becomes fourteen).
- **Safety**: No automatic path can bind an unmarked layout. The use check and the repository check apply.
- **Accept**: A fixture pair for each name; with no option there is no unit; the rule revision changes.
- **State**: In code on 2026-12-05, not validated on a host. `node-modules`, `pycache`, `nox`, and `turbo-cache` have the unmarked layout names `node-modules+unmarked`, `pycache+unmarked`, `nox+unmarked`, and `turbo-cache+unmarked`, so the catalog has fourteen unmarked layouts. `project.dependency-directory` is revision `r11`. The unmarked layout tests cover the four names: with `--allow-unmarked` an unmarked directory is a unit of a manual plan, and with no option it is not a unit.

## AGT: Coding agents and the MCP server

### AGT-01 — Switch for changes from coding agents

P1 · S · M3 · merges 1

- **Decision (2026-11-30)**: The default of the key is on, as the present behavior.
- **Behavior**: A configuration key decides if a request of a coding agent can change state. `clean apply --coding-agent` and the MCP `apply` tool read the key from the configuration revision in effect at each call. With the key off, each apply is refused with a stable reason; the read-only tools and `plan` continue to work. The Automation screen shows the state.
- **Changes**: `svalnir-core` (`config`), `svalnir-cli`, `svalnir-gui`. Specification first: `docs/INTERFACES.md` section 17, `docs/POLICY_SPEC.md`.
- **Safety**: The MCP server cannot change the key.
- **Accept**: With the key off, an apply with a valid digest is refused and the journal has no request.
- **State**: In code, not validated on a host. The key is `[coding_agents].allow_changes` (template value `true`, template revision 5; `docs/POLICY_SPEC.md` section 3, "Coding agents"). `clean apply --coding-agent` reads it from the revision in effect at each call, through `svalnir_agent::client::coding_agent_changes`, before it reads the stored plan and before each other check, and refuses with `coding_agent_changes_disabled`; `config show` gives the table. The Automation screen of the GPUI client shows the state of the key as a fact of the Automation card ("Permitted", "Permitted (template value)", "Refused", or "Not read"), with a note only when the key refuses. A test of `svalnir-cli` shows that, with the key off, `plan` works, an MCP `apply` with a valid digest is refused while an agent serves the queue, the queue has no request, and a terminal apply works. On 2026-12-01, screenshots of the Automation screen (`scripts/screenshots.sh`, fixtures `healthy` ("Permitted"), `agent-absent` ("Permitted (template value)"), `pressure` ("Refused"), and `unavailable` ("Not read"), each in the two themes and with Reduce Motion) show the fact as the other facts of the card. They showed one defect: the states "Refused" and "Not read" had the same note, which mixed the two ("is false, or this window could not read it"); each state now has its own note (`coding_agents_note`, with a unit test), and the images were taken again. A check with Increase Contrast needs a system setting and was not done.

### AGT-02 — Coding-agent origin in the journal

P1 · M · M3 · merges 1

- **Behavior**: A request that comes through `svalnir mcp` is recorded as such: a client role `coding_agent` and an optional declared client name from the MCP `initialize` (bounded length, printable characters only). `history`, `operations show`, and the History screen show the origin and can filter by it.
- **Changes**: `svalnir-agent` (`client`, `journal`), `svalnir-cli`, `svalnir-gui`. Specification first: `docs/ACTION_CONTRACTS.md` (principal of a request), `docs/INTERFACES.md`. The journal version changes, with no migration.
- **Safety**: The declared name is a label that the client gives. It is not an identity and is not a policy input.
- **Accept**: A request through the MCP path has the role; an overlong or non-printable name is cut or refused as the specification states.
- **State**: In code, not validated on a host. `ClientRole` has `coding_agent`, and `Principal` has an optional declared `client_name` (`svalnir_core::action::ClientName`: 1 to 64 characters with no control character and no character of the invisible list of a path display label; a stored principal with a name and a different role is not decoded; the journal compares principals without the name, so a repeated apply with another name finds the same operation); the plan and envelope schema is 8, and the journal is version 7 with the copy columns `client_role` and `client_name` of `operation`, with no migration. `clean apply --coding-agent` makes the request principal `coding_agent`, with the hidden option `--client-name`; `svalnir mcp` gives it the `clientInfo.name` of `initialize`, cut to 64 characters, and gives no name for a name with a character that is not printable, an empty name, or a value that is not a string, with one log line. The plan keeps the principal of the client that prepared it; the origin of an operation is the principal of the apply that admitted it. `history --origin ROLE`, `history`, and `operations show` show the origin; the History screen shows it below the trigger and in the detail view and has an "Origin" filter; the window of the GUI action tests is 1100 px high, so that the fourth filter row fits. Tests: the name rules and the decode in `svalnir-core`, the origin record and the filter before the limit in the journal, the MCP request with a cut and a refused name, `history --origin` and `operations show` after a transient apply of a coding agent, and the History filter. On 2026-12-01, screenshots of the History screen (fixture `healthy`, the two themes and Reduce Motion) show the "Origin" filter row and the origin "Started by a coding agent (declares itself "claude-code")" of a row; they showed no defect. A check with Increase Contrast needs a system setting and was not done. The agent does not read `[coding_agents].allow_changes` at admission (`AGT-01`).

### AGT-03 — MCP contract file and tests

P2 · S · M3 · merges 1

- **Behavior**: A tracked file holds each MCP tool name, its input schema, its annotations, and the error codes. A test compares it with the live tool list. A removed or renamed tool or field fails the test; an addition needs an update of the file.
- **Changes**: `svalnir-cli` (`mcp`, tests). Specification first: `docs/INTERFACES.md` section 17.
- **Accept**: A renamed field fails the test.
- **State**: In code, not validated on a host. The contract file is `docs/contracts/mcp-tools.json` (`contract_version` 1; `docs/INTERFACES.md` section 17, "Contract file"): the eight tools of `tools/list` as the server gives them (name, title, description, input schema, annotations), the six JSON-RPC error codes, and the refusal codes that the tool descriptions name, with their meaning. `mcp_contract_tests` of `svalnir-cli` compares each field of each tool with the live `tools/list` at each depth, the protocol codes with `mcp::ERROR_CODES` and with the codes that crafted requests get (all except `-32603`, which needs a response of more than 8 MiB), and each refusal code with the descriptions of its tools. A test on an altered copy shows that a renamed input field, a removed tool, and a changed annotation are each a difference. The file has no output schema (`AGT-05`).

### AGT-04 — Complete the skill and the MCP tool descriptions

P2 · S · M3 · merges 1

- **Behavior**: `skills/svalnir/SKILL.md` and the tool descriptions get: the summary inspection of `CLN-01` as a step; the three project states (`quiet`, `active`, `busy`) and what each means for a plan; the options `include_active` and `min_size` as choices that the user makes; and the meaning of each refusal reason.
- **Changes**: `skills/svalnir/SKILL.md`, `svalnir-cli` (`mcp`). Specification first: `docs/INTERFACES.md` section 17.
- **Accept**: The skill pin check passes; the contract test of `AGT-03` is updated.
- **State**: Done for the behavior that is in code. `skills/svalnir/SKILL.md` has the summary inspection (`clean inspect --all`) as the first inspection step, the three project states and what each means for a plan, `--include-active` and `--min-size` as choices of the user, the refusal of a worktree plan for a coding agent, a table "Refusals" with the meaning of each refusal code and the action to take, and the skip reasons of a candidate. The descriptions of the MCP tools `inspect`, `plan` (`include_active`, `min_size`), and `apply` say the same (`docs/INTERFACES.md` section 17), and `docs/contracts/mcp-tools.json` has the new descriptions and four more refusal codes. Not in it: the worktree plan through the MCP `plan` tool and its exception for a coding agent (`WT-03`, decision of 2026-12-01), which are not in code.
- **Depends**: `CLN-01` for the summary step.

### AGT-05 — MCP output schemas and cursors

P3 · M · Later · merges 1

- **Behavior**: Each tool publishes an output schema for its structured content (the JSON envelope of `docs/INTERFACES.md` section 7 with the response type of the command). The schemas are open: a client must accept an unknown field. `inspect` and `operations` get a cursor for a long result.
- **Changes**: `svalnir-cli` (`mcp`). Specification first: `docs/INTERFACES.md` section 17.
- **Accept**: Each live response validates against its schema; a cursor walk returns each row one time.
- **Depends**: `AGT-03`.

### AGT-06 — Install the skill and the MCP entry for coding agents

P2 · M · Later · merges 2

- **Decision (2026-11-30)**: The command prints by default and writes with `--write`.
- **Behavior**: `svalnir mcp status` lists the coding agents that Svalnir knows, with the state of the skill and of the MCP entry. `svalnir mcp setup --client NAME` prints the exact command or the configuration snippet. With `--write` it makes the change: through the CLI of the client when the client owns its file, or as a merge that keeps each other key. A second command removes the entry that Svalnir made.
- **Changes**: `svalnir-cli`. Specification first: `docs/INTERFACES.md`.
- **Safety**: The default prints and writes nothing. A write keeps a copy of the file and refuses a file that it cannot parse.
- **Accept**: Fixture configuration files of each client: add, add again (no change), remove, and a file that the command cannot parse (refused).
- **Depends**: `AGT-03`.

### AGT-07 — An `owner` mode for prune rules in the MCP `plan` tool

P3 · S · Later · merges 1

- **Decision (2026-11-30)**: Accepted for each rule whose command has the kind `prune`.
- **Behavior**: The MCP `plan` tool accepts the mode `owner` for a rule whose command has the kind `prune`. A `clear` command stays out. `apply` then permits a stored plan of that kind.
- **Changes**: `svalnir-cli` (`mcp`), `svalnir-agent` (`client::cleanup`). Specification first: `docs/INTERFACES.md` section 17.
- **Accept**: A `clear` rule is refused at the plan and at the apply.

### AGT-08 — A brief for a coding agent

P3 · S · Later · merges 1

- **Behavior**: `svalnir mcp brief [TARGET]` prints a text for a coding agent: the readings of `CLN-01` for the target, the rules of use (inspect, plan, show to the user, apply only with the digest), and the open choices. The client gets "Copy brief" in the Cleanup section.
- **Changes**: `svalnir-cli`, `svalnir-gui`. Specification first: `docs/INTERFACES.md`.
- **Accept**: A snapshot test of the text for a fixture summary.
- **Depends**: `CLN-01`.

### AGT-09 — A session-end hook that prepares a plan

Withdrawn · owner decision of 2026-11-30

- **Reason**: Svalnir installs no hook in another tool.

## SES: Coding-agent sessions

`ROADMAP.md` records the attribution of processes to a coding-agent session as considered, with no milestone. The owner decision of 2026-11-30 puts the area in Milestone 4. Each code task of this area waits for the specification of `SES-01`. Each stop task obeys C-PLAN: identity evidence checked again before a signal, hard protections, the configured protections, and exit verification.

### SES-01 — Specify the coding-agent session as an evidence source

P1 · S · M3 · merges 1

- **Decision (2026-11-30)**: The area is in Milestone 4. The marker list has several coding agents from the start. A leftover of a closed session that runs a system executable can be stopped by hand: the catalog of hard protections gets that one exception. Svalnir can read the content of a transcript of a coding agent; the statement "by name and time only" changes for the session functions. The attribution is a policy input only for the candidate order of `SES-12`.
- **State**: The specification change is made on 2026-11-30: `docs/RESOURCE_MODEL.md` section 11 ("Coding-agent sessions"), `docs/ACTION_CONTRACTS.md` section 8 (the limit of the rule "System executable"), `docs/POLICY_SPEC.md` section 10, `docs/INTERFACES.md` section 15, `docs/CLEANUP_RULES.md` section 6, and `ROADMAP.md`. The specification gives no marker name: each name comes with its adapter (`SES-02`). A process that is detached from an open session is not a leftover. The target form of the idle-session preference (`SES-12`) is an open point of `docs/POLICY_SPEC.md` section 10.
- **Behavior**: A specification change only. Move the subject to a milestone in `ROADMAP.md`. Define in `docs/RESOURCE_MODEL.md` the session as an evidence source of a process generation: the marker, the session record, the states `open`, `closed`, and `unknown`, and what "leftover" means. State in `docs/POLICY_SPEC.md` that the attribution is not a policy input unless a later decision says so.
- **Changes**: `ROADMAP.md`, `docs/RESOURCE_MODEL.md`, `docs/POLICY_SPEC.md`, `docs/INTERFACES.md`.
- **Accept**: The consistency check of the specifications.

### SES-02 — Read the session marker of one process generation

P1 · M · M4 · merges 1

- **Decision (2026-11-30)**: The marker list covers several coding agents from the start, each from its documentation.
- **Decision (2026-12-01)**: When the session marker is in the environment of the user domain of launchd, each process whose parent is launchd and whose parent chain reaches no agent is `unknown`, so it is never a leftover. Use a supported read of that environment, checked on this macOS release; with no supported read, each marked process whose parent is launchd is `unknown`.
- **Behavior**: A collector function reads, for one process generation on request, the environment marker that a coding agent gives to the processes that it starts. It reads the `KERN_PROCARGS2` buffer after the arguments and compares each string with the fixed marker names only.
- **Changes**: `svalnir-agent` (`platform`, `ProcessCollector`). Specification first: `SES-01`.
- **Safety**: No other environment string is kept, logged, or returned. A process that refuses the query is `unknown`, not "no marker".
- **Accept**: Disposable child processes with and without the marker; a buffer that is cut gives `unknown`.
- **Depends**: `SES-01`.
- **State**: In code, not validated on a host: the agent table `svalnir_core::session::AGENT_TABLE` with two agents, `claude_code` (`CLAUDE_CODE_CHILD_SESSION`, and `CLAUDE_CODE_SESSION_ID` as the name of a session identifier) and `gemini_cli` (`GEMINI_CLI`), each name with its documentation in `docs/RESOURCE_MODEL.md` section 11; the source query `ProcessSource::environment_names` (`KERN_PROCARGS2` with a buffer of `kern.argmax` bytes); and `ProcessCollector::collect_session_markers` and `read_session_markers`, which give the kinds and no value. The documentation of the other agents that were read gives no marker, so the table has no entry for them. No command reads the marker before `SES-04`. On 2026-12-01, in code and not validated on a host: the source query `ProcessSource::launchd_environment_names` reads the presence of each marker name in the environment of the launchd domain of the caller with `launchctl getenv NAME` (`platform::process::launchd`), the documented subcommand of the root-owned `/bin/launchctl`, after the ownership checks of `rules::git::verified`, with an empty environment and one deadline of 2 s for the read, and keeps at most one byte of the output; `launchd_domain_markers` gives the reading for the snapshot. A check of the developer on macOS 27.2.1, which is not recorded under `docs/VALIDATION.md`, saw that `launchctl getenv` of a variable that is not set prints nothing with status 0. Tests use root-owned system tools in the place of `launchctl` for a failed status, an output, and no output. The `print` subcommand was not chosen, because its documentation says that its output is not an interface.

### SES-03 — Session attribution as a pure function

P1 · M · M4 · merges 1

- **Behavior**: A pure function in the core takes one process snapshot (generations with the parent and the start time), the marker readings, and optional session records, and returns a report: the sessions, each with its state and its processes, and the processes with a marker and no live session ("leftovers").
- **Changes**: `svalnir-core`. Specification first: `SES-01`.
- **Safety**: A PID that was used again is told apart by the start time. A process is never attributed by its name.
- **Accept**: Table tests with synthetic snapshots: an open session, a closed session with leftovers, a reused PID, and unknown readings.
- **Depends**: `SES-02`.
- **State**: In code, not validated on a host: the pure function `svalnir_core::session::attribute_sessions` on a `SessionSnapshot`, with the agent process generations, the parent chain, the liveness of each kind, the leftovers, and the session identities of `docs/RESOURCE_MODEL.md` section 11, and the snapshot of the process adapter (`session_snapshot`). With no session record source (`SES-05`), a session with an identifier is known to be `closed` only when no agent of its kind is alive; else it is `unknown`. An unmarked `node` process makes the liveness of both kinds `unknown`, so no process is then a leftover. On 2026-12-01, in code and not validated on a host: the snapshot has the marker reading of the environment of the launchd user domain (`SessionSnapshot::launchd_markers`), and a chain of a kind that ends at `launchd` is `unknown` when that reading has a marker name of the kind or is not known; a chain that ends for another cause does not change. Table tests with injected readings cover a marker of the kind, a marker of another kind, and a reading that is not known.

### SES-04 — `svalnir processes sessions` (read-only)

P1 · M · M4 · merges 1

- **Behavior**: A read-only command in the process of the CLI. Options select the state (`closed` by default) and add the working directory and the listening TCP ports of each process. Text and JSON output.
- **Changes**: `svalnir-cli`, `svalnir-agent` (`observe`). Specification first: `docs/INTERFACES.md`.
- **Accept**: JSON schema test with a fixture report; the output has no raw arguments and no environment.
- **Depends**: `SES-03`.
- **State**: In code, not validated on a host: `svalnir processes sessions` with `--state` (`closed` by default, `open`, `unknown`, `all`) and `--context`, text and JSON, from one inventory and `svalnir_agent::observe::session_report` in the process of the CLI (`docs/INTERFACES.md` section 4). The output has the agent kinds of the markers and no argument, no environment string, and no value.

### SES-05 — Session record and project name source

P2 · M · M4 · merges 1

- **Decision (2026-11-30)**: The source can read the content of the transcript of the session, for example for the session title. The content is not written to a log, the journal, or a diagnostics export.
- **Behavior**: A source in the agent library gives, for one agent process generation, the optional record that the coding agent keeps for its session: the session ID, the working directory, and the status (`busy`, `idle`, another text, or absent). The record is trusted only when its PID and start time match the process generation.
- **Changes**: `svalnir-agent`. Specification first: `SES-01`.
- **Safety**: The file is read with a size bound and no link followed. The format belongs to another tool and can change: an unknown form gives "unavailable".
- **Accept**: Fixture home with a valid record, a stale record of another generation, and a malformed file.
- **Depends**: `SES-03`.
- **State**: In code on 2026-12-02, not validated on a host: the record source of Claude Code (`AgentEntry::record`: the folder `.claude/sessions` and the form `claude_code_v1`, seen on 2026-12-02 and not documented), the parser `svalnir_core::session::parse_record` (four fields: the session ID, the working directory, the status `busy`, `idle`, another text, or absent, and the time of the status; a record of another process ID or start time is `stale`, each other form `malformed`), the reader `platform::process::read_session_record` and `session_records` (no link followed below the home directory, a regular file of the user, at most 64 KiB), the project name (the last component of the working directory), and the fields `record` and `project` of `processes sessions`. The record does not change the attribution, because the marker reading gives no session identifier. Tests: core table tests with fixture records (valid, stale, malformed, too large) and agent tests with a fixture home (valid, stale, malformed, absent, a link at the file and at the folder, too large). No transcript content is read.

### SES-06 — Stop the leftovers of closed sessions from the CLI

P1 · L · M4 · merges 1

- **Decision (2026-11-30)**: One plan has several process targets, under one approval. A leftover that runs a system executable is not hard-protected for this manual stop.
- **Decision (2026-12-01)**: A leftover that macOS attributes to an application (for example the terminal application that runs the coding agent, through the responsible process) is shown and not stopped: `processes sessions` and the question of `processes stop --session` and `--closed-sessions` list it with the reason "attributed to application NAME" and the PID, and the plan does not bind it. Each leftover that the inventory does not have is also named, with its reason.
- **Behavior**: `processes stop --session SESSION_ID` and `processes stop --closed-sessions`, each exclusive with the present target options. From one process reading, a shared client function takes the leftover processes, removes each protected one with its reason, and builds one sealed stop plan with one process target for each leftover. The confirmation lists each bound process. The plan schema version changes, with no migration.
- **Changes**: `svalnir-agent` (`client`), `svalnir-cli`. Specification first: `docs/INTERFACES.md`, `docs/ACTION_CONTRACTS.md`.
- **Safety**: The marker is read again immediately before each signal, with the identity evidence. A process of a session that became open again is refused.
- **Accept**: Disposable child processes: a verified exit, a protected process (skipped with a reason), and a process whose session opened again (refused).
- **Depends**: `SES-03`, `SES-04`.
- **State**: In code, not validated on a host: `processes stop --session SESSION_ID` and `--closed-sessions`; `client::select_leftovers`, `client::leftover_stop`, and `client::build_leftover_stop` with `plan::build_leftover_stop_plan` (one plan, at most 64 process targets, under one approval); the sealed session facts of a process target (`ProcessBinding::session`, plan schema version 7); the limit of the rule "System executable" (`LeftoverLimit`, manual plans only); and the check of the executor before each signal (`session_changed`, `session_fact_unknown`). The tests signal disposable children only: the executor tests read the host through a source that lists the processes of the test, and the CLI tests use a seam for the session report of the plan. The GPUI client has no stop of leftovers (`SES-08`). Open points from the review: a leftover that macOS attributes to the application of its terminal through the responsible process (for example Terminal or the terminal of an editor) has an application association, so the builder leaves it out with `membership_not_verified`; a marker name in the environment of the launchd user domain would mark the processes that launchd starts; a selection with more than 64 leftovers is refused as a whole; and the leftovers that the inventory does not have are not named in the question. On 2026-12-01, two of these points are corrected, in code and not validated on a host: `client::select_leftovers` puts each leftover with an application association apart (`LeftoverSelectionResult::attributed`), and no plan binds it; `processes sessions` has the field `application` and a text line for each leftover that a stop does not stop; and the question, the error message, and the warning `leftover_not_in_plan` of `processes stop` name each such leftover and each leftover that the inventory does not have, with the PID and the reason. The tests use the fixture inventory and one disposable child with an injected application association, which gets no signal. The marker in the environment of the launchd user domain is `SES-02`/`SES-03`; the limit of 64 leftovers is not changed.

### SES-07 — Sessions section in the Applications screen (read-only)

P2 · L · M4 · merges 1

- **Behavior**: A "Coding-agent sessions" section below the application groups. A card for each session: closed sessions first, then open ones (the longest idle first), then unknown ones. A card has the project name or the working directory, the state, and the process rows with the footprint.
- **Changes**: `svalnir-gui`. Specification first: `DESIGN.md` (Applications).
- **Accept**: C-GUI screenshots with fixtures for each state and for "unavailable".
- **Depends**: `SES-03`; `SES-05` for the status fields.
- **State**: In code on 2026-12-02, not validated on a host: the card "Coding-agent sessions" of Applications (`screens::sessions`, `data::sessions`, topic `Sessions`), one inset for each session in the order closed, open with the longest idle first, unknown, with the project name or the working directory, the state, the record status, the processes with their footprint, the leftovers that a stop does not stop with their reason, and the fixtures for each state, no session, and no reading. Model tests cover the order, the titles, and the labels.

### SES-08 — Stop controls for closed sessions in the window

P2 · M · M4 · merges 1

- **Behavior**: On the card of a `closed` session, "Stop leftovers"; above the section, "Stop all leftovers". Each opens the stop dialog of `DESIGN.md` section 7 with the sealed plans of `SES-06`. The rule of one stop confirmation at a time applies.
- **Changes**: `svalnir-gui`. Specification first: `DESIGN.md` section 7.
- **Safety**: The requests go through the queue of the journal and need an agent as the holder of the coordinator lock.
- **Accept**: Model tests: with no agent the control is refused and nothing is written.
- **Depends**: `SES-06`, `SES-07`.
- **State**: In code on 2026-12-02, not validated on a host: "Stop leftovers…" on a closed card and "Stop all leftovers…" in the header open the stop dialog with the quit plan and the force-quit plan of the first batch of the selection (`actions::live_sessions`, with `client::select_leftovers`, `client::leftover_capacity`, and `client::build_leftover_stop`); the dialog names each leftover that the plans do not bind and the leftovers of a later plan; one stop confirmation at a time across groups and sessions. Test: with no agent, the preparation of each selection and the send of a plan are `Unavailable` (no agent), nothing is written, and a disposable child gets no signal.

### SES-09 — End an open session by hand

P2 · M · M4 · merges 1

- **Behavior**: An explicit option of the stop command for an `open` session: plans for the agent process generation and for its listed background processes. A `busy` session needs a second explicit option, and the confirmation states that work in progress is lost.
- **Changes**: `svalnir-cli`, `svalnir-gui`, `svalnir-agent` (`client`). Specification first: `docs/INTERFACES.md`.
- **Safety**: Manual only. No timer and no schedule ends a session.
- **Accept**: Disposable processes for an idle and a busy fixture session.
- **Depends**: `SES-05`, `SES-06`.
- **State**: In code on 2026-12-02, not validated on a host: `processes stop --end-session SESSION_ID` with `--allow-busy` (`client::session_end`: `select_session_end` and `build_session_end`, core `build_session_end_plan`; process targets with no sealed session facts, so each hard protection applies with no limit), the question with the status of the record and the statement that work in progress is lost, and "End session…" on an open card of the window with a checked consent for a session whose record does not say `idle`. The status is read at the plan, not again before a signal. Tests with disposable children: an idle session ends with one plan for the agent and its attached process and verified exits; a busy session is refused with `session_busy` and no plan, and ends with `--allow-busy`; the question states the loss; an agent that macOS attributes to an application gives `session_agent_not_target`, and no process gets a signal; an earlier declined plan of a session that became busy is refused with `session_busy` and not applied; closed, invalid, and missing sessions are refused. The process detail of the window identifies a process by its PID and its start time. Core tests: no session facts, each hard protection, at most 64 targets.

### SES-10 — Result summary of a session stop

P3 · S · M4 · merges 1

- **Behavior**: After the operations of one session stop settle, the CLI result and the History detail show the count of verified exits, of skipped, and of unknown outcomes, and the footprint of the stopped processes before the stop, with that label.
- **Changes**: `svalnir-cli`, `svalnir-gui`. Specification first: `docs/INTERFACES.md`.
- **Safety**: The footprint before the stop is not reported as reclaimed memory.
- **Accept**: Fixture operations give the counts and the label.
- **Depends**: `SES-06`.
- **State**: In code on 2026-12-05, not validated on a host. Before a stop with a process target that has session facts, the coordinator records the effect `footprint_before_stop` in the journal: the count of planned processes and the footprint of each measured process (`docs/ACTION_CONTRACTS.md` section 9). After the operation settles, `processes stop` and `operations show` print "Session stop: N verified exits, N skipped, N unknown outcomes" and "Footprint before the stop: SIZE" with "(M of N processes measured)" when a process was not measured, and "(not reclaimed memory)"; the JSON output has `session_stop`. The History detail shows the same line, and the effect row says "not reclaimed memory". An application stop records no such effect. Tests: fixture operations in the coordinator, the CLI operation view, and the History screen. Screenshots with the fixture operation `op_fixture_00ww` (fixture `healthy`, light and dark, each with and without Reduce Motion) show the session stop line and the footprint line in the History table and its detail; they are a review aid, not a validation.

### SES-11 — Leftover count in the menu of the status item

P3 · S · M4 · merges 1

- **Behavior**: One line in the menu of the item with the count of processes of closed sessions, or no line when the count is 0 or the report is unavailable, and a command that opens the window at the sessions section.
- **Changes**: `svalnir-gui` (`status_item`). Specification first: `DESIGN.md`.
- **Accept**: Model tests for the three cases.
- **Depends**: `SES-07`.
- **State**: In code on 2026-12-05, not validated on a host. The menu of the item has the row "N processes of closed sessions", with "(stale)" after a stale reading, and no row for a count of 0 or a reading that is unavailable or loading. Its command `ShowSessions` opens the main window and scrolls it to the new section `Section::Sessions` of Applications. Model tests cover the three cases. Screenshots of Applications (fixture `healthy`, light and dark, each with and without Reduce Motion) show the caret of the new nested item and the sessions card; no screenshot shows the menu of the item, because `scripts/screenshots.sh` runs the client with `--no-status-item`.

### SES-12 — Idle coding-agent session as a preferred candidate of the memory guard

P3 · L · M4 · merges 1

- **Decision (2026-12-01)**: The guard can select one process target with a session marker for this table, not the instance of a terminal or an editor. The rule of `docs/ACTION_CONTRACTS.md` section 3 that a guard never selects one process changes with this task; `docs/POLICY_SPEC.md` section 10 has the decision. The limit of the rule "System executable" stays manual only.
- **Decision (2026-11-30)**: Accepted: an idle session is a preferred candidate under pressure. No timer ends a session.
- **Behavior**: An optional configuration table (agent kind, an idle period with a minimum of 30 minutes) makes the background processes of an idle session preferred candidates of the memory guard in a pressure incident. Without pressure nothing is stopped.
- **Changes**: `svalnir-core` (`policy`, `config`), `svalnir-agent` (`controller`). Specification first: `docs/POLICY_SPEC.md`.
- **Safety**: System pressure stays the trigger. The incident budgets, the observation windows, and the protections apply unchanged.
- **Accept**: Policy simulation with recorded observations: no pressure gives no action; pressure selects the idle session first.
- **Depends**: `SES-03`, `SES-05`.
- **State**: In code on 2026-12-05, not validated on a host. `[[memory_guard.idle_sessions]]` (agent kind and `idle_period`, 30 minutes to 7 days, one entry for each kind) is parsed and validated. Policy evaluation ranks an attached background process of an idle session after a managed job and before an application, never admits a process with a hard protection, a foreground process, a busy session, or a session idle for less than its period, and admits nothing without pressure. The plan builder seals the automatic plan of one process (`build_idle_session_stop_plan`, `AutomaticSeal`), the controller selects it, the process executor reads the session facts again before the signal and refuses a process that is no longer attached, and the agent reads the session markers only while the pressure is not normal. Tests: policy simulation with injected observations (no pressure, pressure, no table entry, protection, short idle, busy), the plan seal, the executor recheck, and the controller.

### SES-13 — Several plans for more than 64 leftovers

P2 · S · M3 · merges 0

- **Decision (2026-12-02)**: A selection of more than 64 leftovers becomes several plans, each with its own approval.
- **Behavior**: `processes stop --closed-sessions` with more than 64 leftovers makes plans of at most 64 process targets in a fixed order (by session, then by process ID) and asks for each plan in turn. A refusal of one plan makes no later plan. With `--yes`, each plan is applied in turn, and the JSON result lists each plan and its operation.
- **Changes**: `svalnir-agent` (`client`), `svalnir-cli`. Specification first: `docs/INTERFACES.md` section 4 (row `processes stop`).
- **Accept**: A test with an injected inventory of 130 leftovers gives three plans of 64, 64, and 2 targets; a refusal of the second plan makes no third plan; no process gets a signal in the test.
- **Depends**: `SES-06`.
- **State**: In code on 2026-12-02, not validated on a host. `client::select_leftovers` sorts the leftovers by session, then by process ID (`SelectedLeftover::session`); `client::leftover_capacity` gives the most leftovers of one plan: 64, and fewer when the execution deadline of 64 does not end before a manual plan expires (with the default `manual_plan_ttl` of 10 minutes, 64 never fit, which was a limit of `SES-06` also); `client::leftover_batches` cuts the selection; the capacity keeps a margin of 60 s of the plan lifetime for the question and the admission wait. A batch whose leftovers are each protected, or gone from the new reading, gets no plan and a warning `batch_not_planned`. `processes stop` makes a later plan only after the earlier one was approved and applied, from a new reading of the leftovers of its batch, with the request identity `REQUEST-N`; the JSON result has `batches` and `plans` (`plan_id`, `targets`, `response`), and an error after the first plan has a warning `earlier_plan_applied` for each earlier plan. `apply::run_to` collects the response of each plan. Tests (`leftover_stop_tests`): 130 synthetic leftovers with a plan lifetime of 1 hour give plans of 64, 64, and 2 targets in their order; the answers "y" and "n" give `approval_declined` for the second plan and no third plan; at the default lifetime, the plans are smaller; a first batch of protected leftovers is skipped and the next batches are planned; an agent that serves no request holds the lock, so no plan runs and no process gets a signal.

## GUI: Client interface

### GUI-01 — Protection controls for an executable in the window

P2 · M · M4 · merges 1

- **Behavior**: In the detail of a process row and of an application group: "Protect this executable" and, for a configured protection that matches, "Remove protection". The control makes a configuration document that differs from the active one in that one entry and sends it through validation and `config apply`.
- **Changes**: `svalnir-gui`, `svalnir-agent` (`client`). Specification first: `docs/POLICY_SPEC.md`, `DESIGN.md`.
- **Safety**: A hard protection has no remove control and shows its reason.
- **Accept**: Fixture configuration: add and remove give a validated revision; a hard-protected row has no control.
- **State**: In code on 2026-12-02, not validated on a host: "Details…" on each process row of Memory and each group row of Applications opens the process detail (`screens::detail`, `actions::detail`, `actions::live_detail`) with each executable, its hard protection, the covering entries of `[protections].protected_executable_paths` (`svalnir_core::plan::executable_protections`), and "Protect this executable" or "Remove protection" (`Action::Protect`, with `config::add_protected_executable` and `remove_protected_executable` and the activation of `config apply`). Tests: the core edit keeps the rest of the document and refuses a repeated add and a missing remove; a live port test makes a validated revision for an add and for a remove; a hard-protected row has no control and gives its reason. No CLI command edits this list in this build.

### GUI-02 — Copy control for detail values

P3 · S · M3 · merges 1

- **Behavior**: A copy control on the mono values that a person uses in a terminal: a target ID, a PID, an executable path, a working directory, a port, an operation ID, and a plan digest.
- **Changes**: `svalnir-gui`. Specification first: `DESIGN.md` (a component).
- **Accept**: A model test with a fake pasteboard port; accessible label for each control.
- **State**: In code on 2026-12-01, not validated on a host. `svalnir_gui::ui::copy_value::CopyButton` is the copy control (`DESIGN.md` §4, "Copy control"): on the operation ID of a History row and of its detail, the plan ID and each target ID of the detail, the PID of a process row of Memory, the PID and the executable path of each process of the stop dialog, and the plan ID and the plan digest of the plan dialog of a cleanup rule (the proposal now carries the digest of the sealed plan). It writes plain text through the desktop port of the platform module. Tests: window tests with a pasteboard port that records each text check the accessible label "Copy the {name} {value}" and the copied text of each kind. Not done: the working directory and the port, because the window does not show them in this build; a host run that writes the pasteboard.

### GUI-03 — About view of the window

P3 · S · M3 · merges 1

- **Behavior**: An About dialog from the application menu and the menu of the status item: the name, the client version and the agent version of the status record, the license name (GPL-3.0-only) with the no-warranty statement, and a link to the notices file of the bundle.
- **Changes**: `svalnir-gui`. Specification first: `DESIGN.md`.
- **Accept**: C-GUI screenshots; a version mismatch of client and agent is shown.
- **State**: In code (2026-12-01), not validated on a host. `screens::about` opens a dialog from About Svalnir in the new application menu (with Quit Svalnir, Command-Q) and in the menu of the status item: the name, the version of the window, the agent version of the status record (record version 3 adds `agent_version`), a problem line for a mismatch, `GPL-3.0-only` with the no-warranty statement, and a button that opens `THIRD_PARTY_LICENSES.txt` of the bundle or of the binaries archive. `--about` opens it at launch; the fixture `stale` has an older agent, so it shows the mismatch. Model tests cover the mismatch, the unavailable version, and the notices path.

### GUI-04 — Command table, palette, and keyboard commands

P3 · M · Later · merges 2

- **Behavior**: The window defines each command one time (identity, title, default keys, when it applies). The key bindings, a command palette, and a sheet that lists each binding read that table. New bindings: stop a running scan or inspection, and focus the filter of the front screen. The menu of the status item gets links to Storage and to History.
- **Changes**: `svalnir-gui`. Specification first: `DESIGN.md` (keyboard).
- **Accept**: A test shows that each binding of the window comes from the table and that no two commands share keys in one context.

### GUI-05 — Journal change watch of the window

P3 · S · Later · merges 1

- **Behavior**: The data layer of the window watches the journal file, its write-ahead log file, and the state directory for a change and starts one refresh when an event arrives, with a minimum interval between two refreshes. The timer refresh stays as the fallback.
- **Changes**: `svalnir-gui` (`data`). Specification first: `docs/ARCHITECTURE.md`.
- **Safety**: The watch is read-only and bounded; a burst of events gives one refresh.
- **Accept**: With injected events and a controlled clock: the debounce and the fallback.

### GUI-06 — Menu bar item: selectable title parts and a low-space tone

P3 · S · Later · merges 1

- **Behavior**: A preference of the client for the title of the item: the grid only (now), or the grid with the available capacity as text, or with the percent. The grid gets the documented low-space tone when the disk guard is in its warning band or in an incident.
- **Changes**: `svalnir-gui` (`status_item`). Specification first: `DESIGN.md`.
- **Accept**: Model tests for each title form; a host check in the light and the dark menu bar.

### GUI-07 — Terminal dashboard

P3 · L · Later · merges 1

- **Behavior**: `svalnir ui`: a read-only terminal dashboard with the readings of `status`, `monitor`, and the summary of `CLN-01`, and a detail of one rule. Plans and applies stay in the ordinary commands. Color follows `--color` and `NO_COLOR`.
- **Changes**: `svalnir-cli`. Specification first: `docs/INTERFACES.md`. A new dependency needs the `cargo-deny` license check.
- **Accept**: Snapshot tests of the frames with fixture readings; with no TTY the command refuses with a stated reason.
- **Depends**: `CLN-01`.

### GUI-08 — A redacted diagnostics text for a problem report

P3 · S · M3 · merges 1

- **Behavior**: `svalnir doctor --report` and a Diagnostics button "Copy report": the capability summary, the versions, and the agent state as text, with the home path replaced by `~` and the account name and host name replaced by placeholders. The user reviews the text before it leaves the host; Svalnir sends nothing.
- **Changes**: `svalnir-cli`, `svalnir-gui`. Specification first: `docs/INTERFACES.md`.
- **Accept**: A test with a fixture account shows that the name, the host name, and the home path are not in the text.
- **State**: In code (2026-12-01), not validated on a host. `svalnir_agent::client::report` has the redaction (home directory to `~`, account names to `<account>`, host names to `<host>`) and the text frame; `svalnir doctor --report` prints the report, and the Diagnostics button "Copy report" copies it to the pasteboard. Tests with a fixture account (agent library, CLI, and GPUI client) and with the identity of the test process show that none of the values is in the text. Svalnir sends nothing.

### GUI-09 — Command line of one process on request

P2 · S · M4 · merges 0

- **Decision (2026-11-30)**: An on-request display of the full command line of one process is accepted.
- **Behavior**: An explicit option of `processes show` and a control in the detail of one process show the full command line of that one process generation, read at the time of the request.
- **Changes**: `svalnir-agent` (`ProcessCollector`), `svalnir-cli`, `svalnir-gui`. Specification first: `docs/RESOURCE_MODEL.md`, `docs/INTERFACES.md`, `docs/THREAT_MODEL.md` (the statement on raw process arguments).
- **Safety**: The value is not stored, not written to a log, the journal, or a diagnostics export, and is not a policy input. The MCP server does not return it.
- **Accept**: A disposable child process shows its arguments with the option and not without it; the log and the journal of the test have no argument text.
- **State**: In code on 2026-12-02, not validated on a host: `ProcessCollector::collect_command_line` (identity checks before and after the read, no environment string, `permission_denied` for another user, a `Debug` form with no argument text), `processes show --command-line` (`command_line` in the result only with the option), and "Show command line" in the process detail of the window, which keeps the line only while the dialog is open. Test with a disposable child: the arguments show with the option and not without it, and no file of the state directory of the test has the argument text. The MCP server has no process tool, so it returns no command line.

## DEV: Engineering practice and release

### DEV-01 — Design-token lint

P3 · S · M3 · merges 2

- **Behavior**: A new step of `scripts/check.sh` fails on a literal color, a literal font or pixel size outside the spacing scale, a literal corner radius, or a literal duration in `crates/svalnir-gui/src` outside the theme and motion modules. A marker comment permits one line with a reason.
- **Changes**: `scripts/`, `CONTRIBUTING.md` (static checks).
- **Accept**: A fixture file with each literal fails; the present code passes or each exception has a reason.
- **State**: In code (2026-12-01). `scripts/design-lint.sh` is the step `design` of `scripts/check.sh` and runs in the text-lint job of CI; its self-test checks `scripts/fixtures/design-lint/` (each rule fires, and the allowed forms pass). The present code passes: the font sizes use the new `TEXT_*` tokens, the white of the charts uses `tokens::white`, the edge of the primary button is the token `primary_edge`, three motion delays moved to `theme::motion`, and each other exception has a `design-lint: allow` marker with its reason. The view of the edits was not checked in a screenshot: the values do not change.

### DEV-02 — Snapshot renderer of the screens

P3 · M · M3 · merges 2

- **Behavior**: A script or an example target renders each of the seven screens for each named fixture, in the light and the dark theme and with Reduce Motion, to image files in a run directory that Git ignores. Check first if the pinned GPUI has a headless renderer; if not, the script starts the client with a fixture and captures the window.
- **Changes**: `svalnir-gui` (example target), `scripts/`, `CONTRIBUTING.md`.
- **Accept**: One run gives the full set of images; the images are not evidence for a validation family.
- **State**: In code (2026-12-01). The pinned GPUI has an offscreen renderer for tests (`VisualTestAppContext::capture_screenshot` behind `test-support`), but the main window of the client is built in `app::run` with the real run loop, so `scripts/screenshots.sh` starts the client with each fixture and captures its window (6 fixtures, 7 screens, 4 variants: 168 images in `target/screenshots/RUN_ID/`). An example target with the offscreen renderer is not done; it needs the main window to be built outside `app::run`.

### DEV-03 — Render benchmarks of the client and a comparison of two builds in CI

P3 · M · M4 · merges 1

- **Behavior**: GPUI benchmarks with a fixture model: the first render of Overview, a switch to each screen, a Storage chart with 1,000 children, and a History table at its bound. A script runs the scan benchmark and these benchmarks for two revisions and reports the difference against the budgets.
- **Changes**: `svalnir-gui` (benches), `scripts/`, `.github/workflows/`. Check the bench API of the pinned `gpui-kit` first.
- **Accept**: The comparison reports an injected regression.
- **Depends**: `SCAN-01`, `SCAN-02`.
- **State**: In code on 2026-12-05, not validated in CI. `crates/svalnir-gui/benches/render.rs` has Criterion benchmarks with a fixture model: the first render of Overview, a switch to each screen, a Storage chart with 1,000 children, and History at its bound; `crates/svalnir-gui/benches/budgets.toml` has development budgets of about 4 times the means of one local run. `scripts/bench-compare.sh BASE HEAD` runs the scan suite and the render benchmarks at two revisions in temporary worktrees and compares them with `svalnir-bench compare` against the budgets; `--self-test` compares a fixture pair with an injected regression and needs the report `REGRESSION render.history_at_bound`. The job `bench-compare` of `.github/workflows/ci.yml` runs the self-test and the comparison on a pull request. The job has not run on GitHub.

### DEV-04 — `SECURITY.md`

P2 · S · M3 · merges 1

- **Decision (2026-12-01)**: The private vulnerability reporting of GitHub was enabled for the repository on 2026-12-01 (the repository API reports `enabled: true`).
- **Decision (2026-11-30)**: The channel is the private vulnerability reporting of GitHub for the repository. The file comes before the first release.
- **Behavior**: A root `SECURITY.md`: a private report path, the facts that a report needs, and the classes that the project wants reports for (a deletion or a signal that no approved plan has, a path replacement, a bypass of a protection, a caller that the helper does not verify).
- **Changes**: `SECURITY.md`, `README.md`, `CONTRIBUTING.md`.
- **Accept**: The Markdown link check passes.
- **State**: Done in the repository (2026-12-01): the root `SECURITY.md` names the private vulnerability reporting of GitHub as the channel, lists the facts that a report needs and the classes that the project wants reports for, and `README.md` and `CONTRIBUTING.md` link to it. The private reporting is on since 2026-12-01 (Decision line above); this change did not change a setting.

### DEV-05 — State directory of a debug build

P3 · S · M3 · merges 1

- **Behavior**: A debug build of the three executables uses a separate default state directory and a separate `LaunchAgent` label, unless an environment variable names a directory. A development run thus never reads or writes the journal of an installed release.
- **Changes**: `svalnir-agent` (`client`, `runtime`). Specification first: `docs/INTERFACES.md` section 4, `CONTRIBUTING.md`.
- **Accept**: A debug build resolves the development directory; a release build resolves the present one.
- **State**: In code (2026-12-01), not validated on a host. `svalnir_agent::client::location` has the build profile (`debug_assertions` selects the development profile), the state directory `Svalnir Development`, the log directory `Library/Logs/Svalnir Development`, and the label `dev.po4yka.svalnir.development.agent` of a debug build, and the one resolution of the state directory with `SVALNIR_STATE_DIR`, which the CLI and the GPUI client call. Unit tests resolve both profiles. No service was installed or removed to test it.

### DEV-06 — Installer package artifact

P3 · S · Later · merges 2

- **Decision (2026-11-30)**: The added artifact of the first release is an installer package, not a disk image.
- **Behavior**: `scripts/package.sh` also makes an installer package that installs `Svalnir.app` in `/Applications`, with the system tools `pkgbuild` and `productbuild` only. The package has no install script that runs with root rights. `scripts/check-artifacts.sh` tests the package: its payload has the bundle with the four executables, and the signature of the bundle verifies. No disk image is made.
- **Changes**: `scripts/`, `packaging/README.md`.
- **Accept**: The artifact test passes for an unsigned package of the ad-hoc signed bundle.
- **Depends**: the Developer ID application signature and the Developer ID installer signature for a release.

### DEV-07 — Release workflow for the Homebrew cask

P2 · S · Later · merges 1

- **Behavior**: A job of the release workflow that runs for a release that is not a prerelease, takes the checksum of the signed application archive from the checksums file, and opens a pull request with the new version and checksum in the cask repository.
- **Changes**: `.github/workflows/release.yml`. Specification first: `CONTRIBUTING.md` (CI and releases).
- **Safety**: The job needs a token with access to the cask repository only. A remote write needs the authorization of the owner.
- **Accept**: Workflow lint; a dry run on a test tag.
- **Depends**: the Developer ID signature and the notarization.

### DEV-08 — Record the platform decisions

P2 · S · M3 · merges 0

- **Decision (2026-11-30)**: The first release supports Apple silicon only and the current major release of macOS only.
- **Decision (2026-12-01)**: Raise the deployment target now, to macOS 27.0, the current major release.
- **State**: The specification change is made on 2026-11-30: `README.md`, `CONTRIBUTING.md`, `docs/ARCHITECTURE.md`, `docs/INTERFACES.md` section 4, and `packaging/README.md`. `scripts/check-artifacts.sh` had the architecture check before. On 2026-12-01, `MIN_MACOS` of `scripts/package-layout.sh` is `27.0`, the `actool` command of `packaging/README.md` uses that target and the compiled icon files are made again with it, and the `artifacts` job of `.github/workflows/ci.yml` and the `build` job of `.github/workflows/release.yml` run on the GitHub-hosted image `xcode-27` (macOS 27 with Xcode 27), because the image of `macos-latest` is macOS 26 and cannot start the executables that the artifact check runs; `.github/actionlint.yaml` declares that label. The nightly test images do not change. `scripts/package.sh` and `scripts/check-artifacts.sh` passed on a macOS 27.2.1 host with Xcode 27.2; no CI run on `xcode-27` is recorded.
- **Behavior**: A specification change. `README.md` and `CONTRIBUTING.md` state the architecture and the macOS version, which `README.md` now leaves open. The packaging contract states the one architecture.
- **Changes**: `README.md`, `CONTRIBUTING.md`, `packaging/README.md`, `scripts/check-artifacts.sh`.
- **Accept**: The consistency check of the specifications; the artifact test fails for an executable of another architecture.

### DEV-09 — Correct the origin statement of the clear rules

P2 · S · M3 · merges 0

- **Decision (2026-11-30)**: The clear rules are a new implementation from the documentation of each producer, not a port.
- **State**: The specification change is made on 2026-11-30: two sentences of "Clear rules" in `docs/CLEANUP_RULES.md` section 12. The other sentences that compare a behavior with another tool are not changed.
- **Behavior**: A specification change. Reword the sentence of `docs/CLEANUP_RULES.md` section 12 that calls the clear rules a port of the rules of another project, and search each document for the same statement about the owner commands. `THIRD_PARTY_NOTICES.md` does not change.
- **Changes**: `docs/CLEANUP_RULES.md`, and each document that the search finds.
- **Accept**: The consistency check of the specifications; the search shows no occurrence that contradicts the new sentence.

## REL: First-release decisions and evidence

Each task of this area is in Milestone 3: it gives a release gate its evidence or applies an owner decision of 2026-12-02. A task that changes behavior changes the owning specification first.

### REL-01 — Promotion procedure in the account of the owner

P1 · M · M3 · merges 0

- **Decision (2026-12-02)**: The procedure for `xcode.inactive-derived-data` runs in the account of the owner, with no dedicated account, and evicts no unit of a project that is not a fixture. Steps 17 and 18 get a reserve project (D-22).
- **Behavior**: `docs/VALIDATION.md` section 13 and `scripts/xcode-promotion-run.sh` change. Before each eviction step, the script adds a path exclusion (`config exclusions add`) for each directory of the `DerivedData` root that is not the directory of a fixture project, and it stops when it cannot read the root. Step 15 also makes a reserve project with an aged unit; an exclusion protects it at step 16, and the script releases it before step 17. The script removes only its own exclusions, at the end and after an error. A marker of the run replaces the marker of the dedicated account.
- **Changes**: `scripts/xcode-promotion-run.sh`, `docs/VALIDATION.md` section 13. No crate changes.
- **Accept**: ShellCheck; a test of the exclusion step and of the release step against a fixture `DerivedData` directory lists each excluded path; an independent review of the script finds no step that can evict a directory that is not a fixture.
- **Safety**: The run removes files in the account of the owner, so only the owner starts it. An exclusion only adds protection.
- **State**: In code on 2026-12-02, not run on a host: `scripts/xcode-promotion-run.sh` and `docs/VALIDATION.md` section 13 run the procedure in the account of the owner with a run marker and a fixture marker in each fixture project. Before each step from step 9 on, before each plan, and before each apply, the script adds an exclusion for each entry of the `DerivedData` root that is not a fixture directory, verifies it, and stops when it cannot read the root; each plan target must be in a fixture directory; step 15 holds a reserve project under an exclusion until step 17; `--orphan` runs the orphan layout with the same protection; at the end and after an error the script disables its guard, stops its agent, and removes only its own exclusions. `scripts/xcode-promotion-run.sh --self-test` (the `promotion` step of `scripts/check.sh`, in CI) tests the exclusion step and the release step against a fixture `DerivedData` root and lists each excluded path. An independent review of the script found no path that evicts a directory that is not a fixture in a normal run; its findings (an agent of an earlier run, the guard after the end, waits of the agent, target paths, and more) are corrected. The procedure itself was not run.

### REL-02 — Record of the supported environment

P1 · S · M3 · merges 0

- **Decision (2026-12-02)**: Each Mac with Apple Silicon and macOS 27; the physical evidence comes from the Mac of the owner.
- **Behavior**: A specification change. `docs/VALIDATION.md` section 8 gets a table: the macOS release, the SDK, the Xcode version, the Rust toolchain of `rust-toolchain.toml`, the `gpui-kit` revision, the architecture, the distribution channel (the archives and the installer package), and the model of the host of each record.
- **Changes**: `docs/VALIDATION.md`; `CONTRIBUTING.md` where it names the same values.
- **Accept**: The consistency check of the specifications.
- **State**: Done on 2026-12-02 as a specification change: `docs/VALIDATION.md` section 8 has the table of the supported environment with the values of `rust-toolchain.toml`, `Cargo.lock`, `scripts/package-layout.sh`, and the host of the owner (`Mac16,7`, Apple M4 Pro, macOS 27.2.1, Xcode 27.2); `CONTRIBUTING.md` refers to it. An installer package is planned and is not in the table as a channel of this build.

### REL-03 — Tracked evidence files

P1 · S · M3 · merges 0

- **Decision (2026-12-02)**: The evidence files of a host run are tracked in `docs/evidence/RUN/`.
- **Behavior**: A directory for each host run with its logs, JSON results, and screenshots. A script replaces the home directory, the user name, the host name, and the hardware identifiers in each text file before it is added, and it refuses an image that it cannot examine unless the owner approves it. `scripts/check.sh` fails for a run directory above its size limit (a proposal of 20 MiB) and for a text file with a path of the home directory of the host. Section 12 of `docs/VALIDATION.md` names the directory, and each later record of section 14 refers to its files.
- **Changes**: `scripts/`, `scripts/check.sh`, `docs/VALIDATION.md` sections 12 and 14, `CONTRIBUTING.md`.
- **Accept**: The check fails for a fixture file above the limit and for a fixture file with a home path; the redaction script replaces each listed value in a fixture log.
- **State**: In code on 2026-12-02: `docs/evidence/` with its README, `scripts/evidence.sh` (`add` with the redaction and the approval of an image, `check`, and `--self-test`), the step `evidence` of `scripts/check.sh` (in the lint job of CI), `docs/VALIDATION.md` sections 12 and 14, and `CONTRIBUTING.md`. The self-test shows the three cases of the accept check. No run directory exists yet.

### REL-04 — Base versions and the set-aside of a state directory

P1 · M · M3 · merges 0

- **Decision (2026-12-02)**: The stored versions of the first release are the base, with no migration from a development version. A command sets aside a state directory that a build refuses.
- **Behavior**: A command (proposed name `svalnir state set-aside`) renames a state directory of a version that the build does not read to a name beside it with the version and the date. It refuses while a process holds the coordinator lock or the agent is registered and running, and it removes nothing. The version error of the agent, of the CLI, and of the GUI names the command, and `doctor` shows it. The release checklist records the base version of each stored format.
- **Changes**: `svalnir-agent` (`client`), `svalnir-cli`, `svalnir-gui` (the error text). Specification first: `docs/INTERFACES.md`, `docs/ARCHITECTURE.md` section 14.
- **Accept**: Tests with a fixture state directory of another version: the command moves it and removes nothing; it refuses while a test process holds the lock and when no state directory exists; the version error names the command.
- **State**: In code on 2026-12-02, not validated on a host. `svalnir state set-aside [--yes]` (`docs/INTERFACES.md` section 4) moves the state directory of the build (`Svalnir`, or `Svalnir Development` for a debug build, or `SVALNIR_STATE_DIR`) to `NAME.set-aside-YYYY-MM-DD-journal-vN` (or `-catalog-vN`) beside it, with `renameatx_np` and `RENAME_EXCL` in the open parent directory while it holds the coordinator lock, and removes nothing (`client::state`). It refuses no state directory, a directory that is not private, a loaded service of the agent, a held lock, a journal that cannot be read, and a state that the build reads. The version errors of the agent (start-failure record), of the CLI, and of the GPUI client (`journal_version_not_supported`) name the command, and `doctor` has `state_versions`. The agent now refuses a journal of a different version before it makes the catalog store. The base versions are in `docs/INTERFACES.md` section 2, and a test compares them with the constants.

### REL-05 — Performance budgets for approval

P1 · M · M3 · merges 0

- **Decision (2026-12-02)**: A session proposes the budgets from measurements; they apply after the owner approves them.
- **Behavior**: Measure on the Mac of the owner, with fixtures only: the idle CPU time and the footprint of the agent for one hour, the scan duration of the fixture trees of `svalnir-bench`, and the frame time and the response of the screens of the window. Update `docs/validation/val-15-budget-proposal.md` with the measurements and the proposed limits with their margin. After the approval, `docs/VALIDATION.md` section 10 has the limits, and the VAL-15 cases compare with them.
- **Changes**: `docs/validation/val-15-budget-proposal.md`, `docs/VALIDATION.md` section 10, `svalnir-bench` when a measurement is missing.
- **Accept**: A measurement record for each metric with its scope, unit, workload, statistic, duration, and build; the owner decision is recorded.
- **Safety**: The measurement reads no real user data beyond the read-only observation of the agent and changes no system setting.
- **State**: Measured on 2026-12-02, not approved: `docs/validation/val-15-budget-proposal.md` has the measurement record (scope, unit, workload, statistic, duration, and build of each measure) of the idle agent for one hour, the idle GPUI client with a fixture, the four suites of `svalnir-bench`, and scans of 100,000 files, and a proposed limit with its margin for each one; `svalnir-bench sample` is the new measurement of a running process. The host had the heavy load of other builds, so each timing figure must be repeated on a quiet host. The frame time of the client was not measured (the data volume became full during the recording). The owner decision is open, so `docs/VALIDATION.md` section 10 has no limit yet.

### REL-06 — Signing job of the release workflow

P1 · S · M3 · merges 0

- **Decision (2026-12-02)**: A second job of the release workflow, in a protected environment that holds the certificate, signs and notarizes the artifacts of the build job.
- **Behavior**: The build job of `.github/workflows/release.yml` uploads the artifacts with their ad-hoc signature. A second job in a protected environment imports the Developer ID certificate into a temporary keychain, signs, notarizes, and staples through `scripts/package.sh`, runs `scripts/check-artifacts.sh`, and uploads the signed artifacts. With no certificate in the environment, the job ends with a notice and the ad-hoc artifacts stay. The binaries archive keeps the four executables.
- **Changes**: `.github/workflows/release.yml`, `scripts/package.sh` (a step that signs existing artifacts), `packaging/README.md`, `CONTRIBUTING.md`.
- **Accept**: The workflow lint; a run with no certificate gives the ad-hoc artifacts and the notice. A run with the certificate needs the Developer ID.
- **State**: In code on 2026-12-02, not run on GitHub: the job `sign` of `.github/workflows/release.yml` (environment `developer-id`, a tag only) and `scripts/package.sh --sign-artifacts DIR` with `SVALNIR_NOTARY_KEYCHAIN`; the attestation and the draft release use the signed artifacts when the job had a certificate, else the ad-hoc artifacts, and the notes of the draft say which. actionlint and zizmor pass. Its refusals before a change (no directory, no archive, a wrong tag, a checksum that does not match, no identity) were run locally; a full local run with the ad-hoc signature was not made, because the data volume was full on that date. A run with the certificate needs the Developer ID.

### REL-07 — One bounded discovery below `reclaim_below`

P1 · S · M3 · merges 0

- **Decision (2026-12-02)**: When the disk guard has no candidate below `reclaim_below` or in an open disk incident, it starts one bounded discovery for each disk incident.
- **Behavior**: The discovery has the bounds of a discovery in the warning band and runs on the worker thread. A plan is made only from the examination of its result. The guard starts no second discovery in the same incident.
- **Changes**: `svalnir-agent` (`runtime`, `controller`). Specification first: `docs/POLICY_SPEC.md` section 9 (the decision is there), `docs/INTERFACES.md` section 4.
- **Accept**: Fixture tests: an agent that starts below `reclaim_below` runs one discovery and evicts a fixture candidate of a test lifecycle state; a later sample in the same incident starts no discovery; the evaluation of the memory guard does not wait for the discovery.
- **State**: In code on 2026-12-02, not validated on a host. `PreparationMode::IncidentDiscovery`: when the latest candidate set has no candidate on the volume of a ready disk incident, the controller asks for one discovery and records `discovery_requested` in the incident record (controller record version 2, no migration). The driver starts it only when the journal has that record, else it withdraws the request; the open incident does not stop it, a request that the driver does not carry out is withdrawn, and a running discovery of the warning band becomes it only with the same scope and the volume. Fixture tests of `runtime::tests::eviction` cover the four Accept cases, a restart during the discovery, and a locked journal.

### REL-08 — An acknowledgment resolves the unknown outcome of an incident

P1 · S · M3 · merges 0

- **Decision (2026-12-02)**: An acknowledgment of an operation also resolves the unknown outcome of its incident for a rearm.
- **Behavior**: `operations acknowledge` and the Acknowledge control of History record the decision of the user in the controller record of the incident of the operation. A rearm is then possible. The operation keeps its result `UnknownOutcome`, and its leases are released as now.
- **Changes**: `svalnir-agent` (`controller`, `coordinator`), `svalnir-cli`, `svalnir-gui`. Specification first: `docs/POLICY_SPEC.md` section 14, `docs/INTERFACES.md` section 4.
- **Accept**: A test: a rearm is refused with `incident_outcome_unknown`, the acknowledgment is recorded, and a rearm is then admitted; `history` shows the acknowledgment.
- **State**: In code on 2026-12-02, not validated on a host. Each incident record names the operations of its unknown outcome (`UnknownEffects`, controller record version 2). The agent records an acknowledgment that its coordinator serves at once, and reads an acknowledgment of the journal at its start and before each rearm decision; the CLI and the GUI need no change. Tests of `runtime::tests::rearm`: the Accept sequence, an acknowledgment of an operation of no incident, and an acknowledgment with no agent. `history` shows `acknowledged_at` from the journal, as the existing CLI test `an_acknowledgment_releases_the_leases_of_an_unknown_operation_and_keeps_its_result` checks.

### REL-09 — An earlier file of the agent log

P2 · S · M3 · merges 0

- **Decision (2026-12-02)**: The agent keeps one earlier log file.
- **Behavior**: The agent opens its log file itself. At 8 MiB it renames the file to `agent.log.1`, which replaces an earlier one, and opens a new file, so at most 16 MiB of log stays. `agent uninstall` keeps both files, and `doctor --report` includes the redacted end of both.
- **Changes**: `svalnir-agent` (`runtime`, the renderer of the `LaunchAgent` definition), `svalnir-cli`. Specification first: `docs/INTERFACES.md` section 4.
- **Accept**: A test with a small limit: two renames keep one `agent.log.1`; the next host run examines the limit under `launchd`.
- **State**: In code on 2026-12-02, not validated on a host. `runtime::log_file`: the agent opens the log file itself when its standard error stream is that file, makes the new file at `agent.log.new` first, renames the log to `agent.log.1` and the new file to `agent.log` at the limit, and moves descriptor 2 to the new file; a step that fails cuts the file as before, and a new file that cannot be made changes no name. The `LaunchAgent` definition keeps `StandardErrorPath`, so a line before that open goes to the log. `doctor --report` has the section "Agent log" (`client::report::agent_log_section`); the Copy report button of the GPUI client does not. Tests with temporary files: two renames, a rename that fails, a new file that cannot be made, a replaced log path. Not examined under `launchd`.

### REL-10 — The same stop and cancel in the two clients

P1 · M · M3 · merges 0

- **Decision (2026-12-02)**: A membership check before each signal; both clients write the stop fence when the agent does not answer a cancel; a wait of 10 s in both clients; `--timeout` bounds the whole wait; the waits of a stop in the GUI use a monotonic clock.
- **Behavior**: As the five points of `docs/INTERFACES.md` section 4 say.
- **Changes**: `svalnir-agent` (`executor`, `client`), `svalnir-cli`, `svalnir-gui`. Specification first: `docs/INTERFACES.md` section 4, `DESIGN.md` (the Not answered state of a cancel).
- **Accept**: Tests: a member that leaves the instance between the plan and the signal gets no signal and has a reason; a cancel of the GUI with an agent that does not answer writes the fence; each client waits 10 s; `--timeout 3` ends in 3 s and the scheduling time; an injected wall clock that goes back does not make a wait of the GUI longer.
- **State**: In code on 2026-12-02, not validated on a host. (1) `executor::process::membership` reads the responsible process of a listed helper and the job label of a job member (`ProcessSource::job_label`, which the Darwin source does not have, so a job member gets `membership_unknown`) before the identity check; `membership_changed` and `membership_unknown` give no call. (2, 3) `client::cancel::cancel_through_queue` with `CANCEL_WAIT` of 10 s is the cancel of both clients; the GUI shows Accepted with the cause when it wrote the fence. (4) `operations cancel` bounds the wait for the agent and the settle wait with one deadline of `--timeout`. (5) The waits of the GUI were already on `Instant` and the evaluation clock; the port now takes its clocks through one function, and a test sets its wall clock back, which guards against a later use of the wall clock for a wait (the stop path takes no wall time for a wait). A cancel whose fence the journal did not take is Refused with `stop_fence_not_written`. Tests: executor tests with a synthetic host (a job member that left its job, a helper with a different responsible process, an unknown membership, a replaced generation, a helper whose application exited) and a live disposable child that leaves its job and gets no signal, in the executor and through `processes stop --group` (`parity_tests`); GUI tests of a cancel that the agent does not answer (fence written) and refuses (no fence), of the wait of 10 s, and of a wall clock one year back; CLI tests of `--timeout 3s` (at least 3 s and less than 4.6 s, where the settle wait made at least 5 s before) and of the shared wait.

### REL-11 — Fuzzing for VAL-14

P1 · M · M3 · merges 0

- **Behavior**: Run each target of `fuzz/` for a bounded time with its seeds, and record the result in `docs/VALIDATION.md` (VAL-14). Correct each crash and add its input to the seeds. Add a target for each decoder of untrusted input that has none, which the review of the decoders lists.
- **Changes**: `fuzz/`, the crate of each correction, `docs/VALIDATION.md`.
- **Accept**: A record for each target with the time, the revision, and the result; a regression test for each correction.
- **State**: Done on 2026-12-02: fuzz run 1 of `docs/VALIDATION.md` section 14 ran each of the ten targets for 1200 s with no crash, so no correction and no regression test was necessary. The review of the decoders added four targets (`process_arguments`, `git_index`, `property_lists`, `tool_outputs`) for the hand-written parsers of input of other programs, through `svalnir_agent::fuzzing` (feature `test-support`); `fuzz/README.md` lists the decoders with no target and the reason (the MCP message handler needs a handler with no effect first).

### REL-12 — Crash-boundary tests for VAL-07

P1 · L · M3 · merges 0

- **Behavior**: Tests that stop a child coordinator process at each boundary of the matrix of `docs/VALIDATION.md` section 7, through a fault point of the `test-support` build, and then show that a restart reconciles the operation as the matrix says.
- **Changes**: `svalnir-agent` (fault points behind the feature `test-support`), its tests, `docs/VALIDATION.md`.
- **Accept**: One test for each row of the matrix; a release build has no fault point.
- **Safety**: The tests use temporary directories and disposable children only.
- **State**: In code on 2026-12-02, not validated on a host: `svalnir_agent::fault` has nine fault points (the intent, the consumption, the `kill` call of the process executor, the step result, the operation result, the volatile consumption, and the authority write before and after its commit), which only a debug build with the feature `test-support` has; in each other build the macro of a point expands to nothing. `coordinator::tests::fault` stops a coordinator child with `SIGKILL` at each process-stop row and at the volatile row, and `svalnir-cli` `tests/fault_authority.rs` stops `agent pause` in the authority write; the older `coordinator::tests::crash` covers the file rows. `docs/VALIDATION.md` section 7, "Tests of the matrix", maps each row to its tests. The helper row has no test: no helper operation exists in the first release. `scripts/check-artifacts.sh` refuses a release executable with the name of a fault point.

### REL-13 — Upgrade tests for VAL-16

P1 · M · M3 · merges 0

- **Behavior**: Tests of the upgrade steps of `docs/ARCHITECTURE.md` section 14: a state of another version is refused by the agent, the CLI, and the GUI, which write nothing; a paused agent with a pending plan and an `UnknownOutcome` operation keeps the pause and the leases across the replacement of the binaries; an older build refuses a newer state.
- **Changes**: the tests of `svalnir-agent` and `svalnir-cli`, `docs/VALIDATION.md`.
- **Accept**: The tests pass; the record of VAL-16 names them.
- **Depends**: `REL-04`.
- **State**: In code on 2026-12-02, not validated on a host. The tests are in `svalnir-agent` (`tests/upgrade.rs`, `runtime::tests::upgrade`, `client::state::tests`), `svalnir-cli` (`state_tests`), and `svalnir-gui` (`actions::live::tests`); `docs/VALIDATION.md` section 6, VAL-16, names them. The replacement of the binaries is simulated in one test process; no host run replaced installed artifacts.

### REL-14 — Keyboard, focus, and labels of the client

P1 · M · M3 · merges 0

- **Behavior**: Each control of the seven screens, of the dialogs, and of the menu bar item has an accessible label, can be reached with the keyboard in a fixed focus order, and shows its focus, as `DESIGN.md` says. A review lists each gap, and the task corrects it.
- **Changes**: `svalnir-gui`, `DESIGN.md` when a pattern is missing.
- **Accept**: C-GUI screenshots of the focus in the two themes; a test for each focus order that the tests of `gpui-kit` can drive. VoiceOver and Increase Contrast on a host stay with the owner.
- **State**: In code on 2026-12-02, not validated on a host. The review found these gaps, and the change corrects each: the rows of the headroom dial had no accessible label; a segmented control had no group label, no option role or state, and no Home and End; a chart showed no focus ring before an arrow key; the filter toggles of History had no label; a row with a row menu had an implicit focus handle; a control that repeats in rows ("Stop…", "Details", "Cancel", "Acknowledge", "Enable…", "Disable", "Rearm…", "Exclude", "Remove", the plan buttons) did not name its object; the Cancel button of the stop and plan confirmations was not the first stop; the target list of the stop confirmation was not a stop; About had two Close controls; the focus ring was a box shadow, which GPUI draws as a filled shape, so a focused chart or `quiet` button was filled in `brand` (a screenshot of the dial showed it); Tab reached no stop after the focused control went away; and the content did not scroll to a stop below the visible part. `DESIGN.md` sections 4, 9, and 12 record the patterns (`ui::focus`). `tests/keyboard.rs` checks, for the seven screens, Storage after a scan, the first-run view, the four confirmations, and About: a label on each control, a Tab order that reaches each control and that a second window repeats, Shift-Tab in the reverse order, and a visible stop. The menu of the status item is native; a test checks the titles and the order of its commands. Screenshots of the focus are not taken: the session screen was locked, so the client window was never active and showed no reading. The command for each is `scripts/screenshots.sh --fixtures healthy --screens overview --client-args "--tab 4" --suffix tab-dial` (the dial), with `automation` and `--tab 4` (a button), and with `storage` and `--tab 5` (a segmented control), in the four variants of the script (two themes, with and without Reduce Motion). Remaining gaps: the screen and section items of the sidebar are not Tab stops (the `sidebar` component gives them no focus; Command-1 to Command-7, Command-], and Command-[ show a screen); the filter toggles of History, the breadcrumb and "Recent folders" of Storage, and the rows of the headroom dial have no scroll probe. VoiceOver and Increase Contrast on a host stay with the owner.

## CMT: Comment debt

The comment review of 2026-12-04 (`.claude/skills/delete-comment/SKILL.md`) deleted each code comment of `svalnir-core`. A comment that admitted a weak implementation gave one task here. Each **Behavior** line quotes the deleted comment.

### CMT-01 — Reach `LayoutMissing` through `authorize`, or remove it

P3 · S · Later · merges 0

- **Behavior**: The test that requires one case for each `RefusalReason` does not insert a reason by hand. Deleted comment: "no sealed plan gives this reason. It stays for a binding that a later change makes possible." Either a test builds a request with a rule target and no layout and gets `RefusalReason::LayoutMissing` from `authorize`, or the variant is removed because `Plan::seal` makes it unreachable.
- **Changes**: `svalnir-core` (`grant/authorize.rs`, `grant/tests/authorize.rs`).
- **Accept**: The reason-table test passes with no `seen.insert` of a reason that no case gives.

### CMT-02 — A stop target with no binding is an error, not an invented reason

P3 · S · Later · merges 0

- **Behavior**: When `binding_of` fails and `target_reasons` gives no reason, `build_stop_plan` returns a `PlanBuildError` for a broken invariant. It does not report `MembershipNotVerified`, which can be false. Deleted comment: "A binding error always gives a reason. This fallback keeps a target with no binding out if a later change breaks that rule."
- **Changes**: `svalnir-core` (`plan/stop.rs`).
- **Accept**: A test shows that each `CandidateBindingError` gives at least one omission reason, and a test with an injected empty reason list gets the error.

### CMT-03 — Association kinds of one stop instance

P3 · S · Later · merges 0

- **Behavior**: The stop plan builder compares the association kind of each member of an instance, not only the instance identity. An application member and a managed-job member with one `instance_id` give the result that `docs/ACTION_CONTRACTS.md` section 8 states (change that section first). Deleted comment: "The builder compares the instance identity only: it records the present behavior of the membership check."
- **Changes**: `docs/ACTION_CONTRACTS.md` section 8, then `svalnir-core` (`plan/stop.rs`).
- **Accept**: A test with one `Application` member and one `ManagedJob` member of one instance gets the documented result.

### CMT-04 — Code-signing identity in an owner-operation binding

P2 · M · Later · merges 0

- **Behavior**: The plan builder records the code-signing identity of the executable and of the interpreter of an owner operation in the `signature` field of the binding, and the executor compares it again immediately before the suspended start. Deleted comment: "The code-signing identity of the file, when the builder read one. This build reads none, so the value is `None`."
- **Changes**: `docs/ACTION_CONTRACTS.md` section 3 (the owner-operation binding), then `svalnir-core` (`action/owner.rs`) and `svalnir-agent` (`executor/owner`).
- **Accept**: A plan of a signed fixture executable has `Some` signature; an executor test refuses the start when the signature changes between the plan and the start.
- **Safety**: The comparison only adds a refusal; it never permits a start that the present checks refuse.

### CMT-05 — Unicode normalization in the overlap check of a cleanup plan

P2 · S · Later · merges 0

- **Behavior**: The overlap check of `build_cleanup_plan` finds an entry inside a parent whose name has another Unicode normalization form, also when an entry has no object identifiers, so one object never gives two steps. Deleted comment: "An entry with no identifiers, and an entry inside a parent whose name has a different normalization form, is not found: the plan then has two steps for one object, and the second step finds its target absent or changed."
- **Changes**: `svalnir-core` (`plan/cleanup.rs`, `is_same_or_inside`).
- **Accept**: A plan of an NFC parent and a child below an NFD spelling of that parent, with no object evidence, has one target and one omission reason.

### CMT-06 — Release defaults and profile templates of the configuration

P3 · S · Later · merges 0

- **Behavior**: `Template::schema_v1` has the release defaults that `docs/POLICY_SPEC.md` section 4 records, and the three profiles have the values that the section gives each one. Deleted comment: "They are provisional: the specification states that the release defaults are not yet decided." and "The three profiles have the same template at this revision".
- **Changes**: `docs/POLICY_SPEC.md` section 4 (an owner decision), then `svalnir-core` (`config/template.rs`, `TEMPLATE_REVISION`).
- **Accept**: A test compares each profile template with the values of the specification.
- **Depends**: An owner decision on the release defaults.

### CMT-07 — Declared termination priority in the memory guard ranking

P3 · S · Later · merges 0

- **Behavior**: The rank key of `plan_intervention` has the declared termination priority that `docs/POLICY_SPEC.md` "Shared incident and ranking" names, from a configuration field; or the specification no longer names it. Deleted comment: "`docs/POLICY_SPEC.md` also names a declared termination priority. The configuration has no field for it, so the key has none."
- **Changes**: `docs/POLICY_SPEC.md` section 10, then `svalnir-core` (`config/schema.rs`, `policy/memory.rs`).
- **Accept**: A test with two eligible candidates, one with a declared priority, gets the documented order.
