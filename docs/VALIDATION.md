# Svalnir Validation Plan

**Status:** Design specification. The repository contains a Milestone 2 build that is not validated, with Milestone 3 in code in part, and the unit and fixture tests of their modules. Those tests are not recorded evidence for a validation family or a release gate, and no release is validated. Section 14 has the case records of five host runs with fixtures; they make no family and no gate pass. Every release gate below is initially **unverified**.  
**Last reviewed:** 2026-11-19

This document defines the evidence required to implement, change, and release Svalnir. It connects the [resource model](RESOURCE_MODEL.md), [interfaces](INTERFACES.md), [policy specification](POLICY_SPEC.md), [action contracts](ACTION_CONTRACTS.md), and [cleanup rules](CLEANUP_RULES.md) to the boundaries in [ARCHITECTURE.md](ARCHITECTURE.md) and [THREAT_MODEL.md](THREAT_MODEL.md).

A passing documentation review does not validate filesystem confinement, process targeting, XPC authentication, permissions, or crash recovery. Those claims require evidence from the relevant implementation and platform.

## 1. Validation objectives

Validation must establish that Svalnir:

- Reports measurements with correct units, scope, provenance, identity, and uncertainty.
- Admits an action only under the current applicable authority and policy.
- Keeps targets and effects within the approved scope and finite limits.
- Remains responsive while collecting data, waiting for applications, or handling faults.
- Distinguishes submitted work, verified effects, resource improvement, and incident recovery.
- Preserves consumed budgets and unknown outcomes across supported recovery paths.
- Exposes consistent behavior through CLI, GPUI, and background operation.
- Includes usable automatic cache eviction and authorized force termination in its first release.

These objectives require positive and negative cases. Demonstrating that a fixture disappears or a process exits is insufficient without also showing that excluded neighbors, replacement identities, and unauthorized callers remain unaffected.

## 2. Evidence status and scope

Use explicit result states in case records:

| Status | Meaning |
| --- | --- |
| `not_run` | No qualifying execution exists for the identified revision and environment |
| `passed` | Expected assertions passed, with recorded fixture, environment, and evidence |
| `failed` | An assertion failed or the observed behavior violated a contract |
| `blocked` | A missing environment, capability, dependency, or unresolved issue prevented the intended check |
| `excluded` | The combination is explicitly outside the declared release support scope |
| `waived` | A named owner accepted a specific nonessential gap, with rationale, limits, and expiry |

“Skipped” in a test runner must be classified; it is not a pass. A waiver records missing evidence and does not convert it into a demonstrated guarantee. Required first-release automatic eviction, application-budget intervention, force termination, and their safety boundaries cannot be waived away while describing the product as satisfying that release scope.

A release gate remains unverified until its required cases pass for the declared support matrix. An optional adapter may remain disabled or excluded. A known control failure blocks the affected feature or release; renaming it a residual risk is not a substitute for correcting a violated contract.

Results are scoped to the source revision, built artifact, configuration, adapter revision, and environment actually exercised. A pass on an unsigned development binary does not establish the behavior of a signed installed helper.

## 3. Layers and responsibilities

| Layer | Main purpose | Suitable environment |
| --- | --- | --- |
| Pure domain and policy | Types, arithmetic, decisions, incidents, ordering, and invariants | Portable Rust tests with injected inputs |
| Contract and persistence | Encoding, plan lifecycle, journal transitions, replay, and migration | Temporary state with deterministic failure hooks |
| Native adapter | Actual filesystem, process, collector, and callback semantics | Disposable fixtures on supported macOS |
| Signed integration | Peer identity, helper ceilings, permissions, service lifecycle, and packaging | Isolated macOS installation with release-like signing |
| Product workflow | CLI/GPUI parity, background behavior, accessibility, and outcomes | Installed application using controlled fixtures |
| Performance and endurance | Finite overhead, responsiveness, growth, and sustained stability | Recorded hardware/workload matrix |

Prefer the cheapest layer that can prove the changed behavior, then add higher layers for properties that mocks cannot establish. Native and signed integration remain necessary where the platform boundary is part of the claim.

Tests should target contracts rather than reproduce implementation steps. Use independent expected values, fixture manifests, model transitions, and recorded external effects. A test that calls the same helper twice to calculate its expected answer is weak evidence.

## 4. Fixture and harness requirements

Each mutating test owns a disposable root or application set. Its fixture manifest records root identity, mount context, created objects, expected protected objects, process generations, and cleanup responsibilities.

The harness must:

1. Establish containment and ownership before admitting an operation.
2. Reject missing, substituted, or unexpectedly broad fixture roots.
3. Track fixture processes by generation and direct ownership rather than display name.
4. Apply finite allocation, file-count, runtime, and subprocess limits.
5. Preserve useful failure artifacts without exposing real user data.
6. Remove only resources that the harness can still identify as its own.

A random directory name is not sufficient containment evidence. Harness cleanup must obey its own identity and scope checks; failed tests must not fall back to a broad recursive delete or name-based process kill.

Use injected observations for ordinary low-space and critical-memory tests. Simulate storage failures through the journal/backend boundary before using a bounded disposable volume in an isolated macOS environment. Never fill a developer's actual disk, exhaust the host's RAM, or terminate unrelated applications to generate pressure.

Actual volume-full tests require a bounded storage target and an independent host-capacity guard. A sparse image alone is not a guarantee that host storage cannot be exhausted. Host service registration, permission changes, cross-user tests, and privileged installations belong in explicitly controlled test environments.

Test fault hooks must not become production IPC methods or environment switches that bypass authentication. Validate that release artifacts exclude privileged test-only entry points.

## 5. Reproducible traces and state-model checks

Policy and coordinator tests should consume event traces with explicit identities, observations, clock advances, policy/grant revisions, dispatch results, and restart boundaries. Retain the random seed and minimized failing trace for generated tests.

Core invariants include:

- No external effect without applicable authority, valid target evidence, and sufficient admission capacity.
- No dispatched step is issued again through retry, reconnection, or another client.
- Consumed automatic incident usage never decreases through ordinary policy reload, trigger change, relaunch, or restart.
- A reservation is refunded only when trustworthy evidence establishes that no external submission occurred.
- A stale or missing measurement cannot clear an incident or authorize a dependent action.
- An open incident does not independently authorize its next step.
- New target members and rule revisions cannot enter an immutable plan.
- A settled result preserves known effects and uncertainty instead of manufacturing rollback.

Use scheduler barriers around admission, final validation, dispatch consumption, native submission, and result recording. Explore meaningful interleavings rather than relying only on long randomized sleeps. Repeat observed race failures deterministically where the backend permits it.

Model tests can establish consistency of the proposed state machine. They cannot prove that an OS operation atomically binds a previously checked file or process identity; document the actual native guarantee and remaining race window separately.

## 6. Stable validation families

The following IDs are stable traceability anchors, not existing Rust test names. Individual implemented cases may append a descriptive suffix, such as `VAL-03.lowered-ceiling`. Keep retired IDs reserved so historical evidence remains interpretable.

### VAL-01 — Resource representation and accounting

Cover every released metric against [RESOURCE_MODEL.md](RESOURCE_MODEL.md): source, unit, scope, quality, timestamp/epoch, aggregation basis, and unavailable reason. Validate checked conversions, boundary values, signed deltas, overflow, zero, and unavailable values separately.

Disk fixtures include hard links, sparse files, clones where supported, open-but-unlinked files, partial scans, and shared APFS capacity. Verify that logical size, allocated size, `work_bytes`, estimates, Trash bytes, and observed capacity are not conflated.

Memory fixtures distinguish RSS, attributed footprint, compression, swap occupancy, swap activity, and ordinary page activity. Counter reset, zero elapsed time, sleep/wake, process replacement, and missing members invalidate rates or qualification as specified.

Compare native results with an independent adapter or known fixture property using matched source semantics and timestamps. Activity Monitor is useful context, not a universal exact-value oracle. Do not require process totals to exactly equal system memory or infer memory reclaimed from a process's previous footprint.

### VAL-02 — Policy parsing, activation, and qualification

Parse valid and invalid configuration, checking units, overflow, duplicate IDs, unknown keys, unsupported schema versions, threshold ordering, finite limits, and template resolution. Test revision conflicts between CLI and GUI and failure to persist an expansion or restriction.

Exercise sampled qualification at exact threshold boundaries, one sample, repeated cached samples, excessive gaps, contradictory samples, and collector restarts. Confirm fast sampling begins for an application-budget episode even when global pressure is normal.

Disk continuation must use its recovery threshold after admission; interrupted continuation requalifies for the specified duration. Memory escalation must stop when its current critical or application-stop predicate clears, although the incident remains latched.

### VAL-03 — Incident budgets and cooldowns

Generate overlapping global-critical and application-budget episodes under one principal. Demonstrate one shared `MemoryIncident` allowance, one slot for a graceful-plus-force intervention, and another charge for a newly dispatched intervention.

Changing trigger, PID, profile, policy revision, or client cannot replenish consumption. Lowering a ceiling computes the new remaining allowance from consumed and reserved usage. Manual actions use separate finite limits and can influence recovery observations without spending or refunding automatic usage.

Exercise per-rule, batch, pass, and incident disk ceilings; oversized indivisible candidates; zero-byte entries; no-effect backoff; cache regrowth; and pass cooldowns. Rearm must be a recorded authorized budget-generation change, not an implicit retry path.

### VAL-04 — Plans, admission, and result aggregation

Use two clients to prepare/apply/query the same plan concurrently. Verify immutable targets and revisions, one admitted operation, single-use steps, payload mismatch rejection, expiry, bounded queues, and reservation release only when submission is disproved.

Cover every aggregate result: `Completed`, `NoAction`, `Partial`, `Incomplete`, `Failed`, and `UnknownOutcome`. Include verified effects mixed with already-satisfied targets, a submitted graceful request stopped while its target remains alive, and uncertainty mixed with known successful removals.

A lost reply must lead to a status query or reconciliation, not another effect. A convenience CLI command must retain its original plan identity across apply transport retries instead of silently preparing a second plan. A resource improvement does not establish that the planned operation completed.

### VAL-05 — Filesystem confinement and rule promotion

For each exact rule revision and supported layout, construct genuine disposable content beside excluded and misleading content. Exercise custom/shared roots, protected descendants, unknown types, unexpected symlinks, hard links, ancestor/final-entry replacement, mount changes, ownership changes, and concurrent growth.

Test producer activity and quiescence assumptions, including a writer that ignores cooperative locks. Svalnir's own sealing marker must not be treated as proof against another same-user process. Unsupported confinement conditions must inhibit unattended action.

The promotion of a rule layout needs the record of section 13. The fixture tests of the repository run the discovery and the removal with a fixture lifecycle state; no record exists, and each layout of each rule is `proposed`.

Verify fixed candidate sets and exact revision binding. New entries cannot enter an admitted recursive operation. Failed Trash must not become permanent deletion. Permission denial must not trigger a root retry. Disabling an unsafe revision must inhibit its pending work while preserving history.

### VAL-06 — Process identity and escalation

Use disposable GUI applications and managed child processes that can exit, refuse graceful requests, delay exit, show a test save prompt, allocate bounded memory, spawn known members, and relaunch under a controlled supervisor.

Exercise already-exited targets, PID/generation replacement, ambiguous membership, shared services, foreground transitions, hard protections, grace deadlines, force authorization, and independent exit observation. No name/group wildcard may become the targeting boundary.

Inject pressure or pause changes during graceful wait. Check that later force dispatch stops when required, with an honest `Incomplete`, `Partial`, or unknown result. Reconnection cannot restart the grace timer. A native call's accepted return does not replace verified exit.

### VAL-07 — Persistence, crashes, and volatile recovery

For the isolated disk-full case, cap the SQLite pages of a temporary journal. Consume one dispatch, then exhaust the available pages during the next incident charge. Require `SQLITE_FULL`, unchanged usage after reopen, and exactly one new charge after capacity returns. For a blocked final capacity write, change the measurement source during the failure. Check that the retry records the original reading with no repeat of the action. After restart verify the work totals and degraded flag against the durable effects.

Validate intent, consumption, budget, and outcome records in each executor's own journal. The agent's durable record cannot stand in for the helper's.

Inject failure before/after every persistence and dispatch boundary described in section 7. Cover database-full, temporary-storage-full, sync errors, corrupt/incompatible state, bounded WAL growth, checkpoint contention, and result-write failure.

The volatile exception must require pre-incident authorization, fresh sustained global critical pressure, eligible targets, remaining allowance, and independent helper permission where applicable. Reject it for filesystem work, manual operations, and an application-budget operation relabeled during execution.

Crash after volatile consumption; old-epoch requests remain rejected, and unknown incident usage remains exhausted until the specified observed recovery/new incident or authorized rearm.

### VAL-08 — IPC peer and principal isolation

Run actual signed client/server combinations: permitted product identity, wrong product identifier under the same signer, wrong signer, invalid/unsigned peer, wrong user/session, unsupported role, and wrong server identity. Test observation endpoints with privacy-bearing access as well as mutation endpoints.

Invoke the genuine signed CLI from an untrusted same-user process and demonstrate that it still cannot exceed helper ceilings. This validates the limited identity boundary rather than pretending executable signing proves human intent.

Verify failure paths of the selected supported peer API. Apple requires the NSXPC code-signing requirement to be set before connection resume and describes malformed-requirement failures; test those configuration paths in the actual native bridge. [Apple API contract][xpc]

### VAL-09 — Grants, protections, and revocation

User-writable configuration, catalogs, plans, and approval flags must not create or broaden `PrivilegeGrant`. Exercise concrete administrator-approved principal/scope binding, grant generations, expiry, and stale requests across an existing connection.

Test hard protections, global `[protections]`, automatic guard exclusions, mandatory rule exclusions, and manual plan authorization separately. An automatic-force preference cannot serve as manual force consent or accidentally prohibit an independently valid manual request.

Pause/revoke after intent but before native submission, during graceful wait, and between file units. Distinguish durable acknowledgement, non-durable current-instance inhibition, and already-issued effects. An unpersisted restriction must not be reported as surviving restart.

### VAL-10 — CLI, configuration, IPC, and GPUI contracts

Use the same fixture state to compare CLI JSON, GPUI views, local API results, policy reasons, and history. Presentation may differ; identity, authority, units, quality, and effects must agree.

Validate exact integer string encoding, null-plus-reason unavailability, bounded pages, unknown fields, schema/protocol negotiation, and rejection of incompatible mutation payloads. Unknown read enum/state/unit values remain unsupported or unknown; they must not map to zero, normal pressure, or completed execution. Read compatibility must not weaken strict handling of authority-bearing input.

Exercise NDJSON sequence/epoch continuity, slow consumers, explicit gaps, resynchronization, snapshot high-water boundaries, reconnect, and expired cursors. A publication snapshot/barrier concerns the agent's published state; it must not claim atomic sampling of all kernel resources. If overflow prevents delivering a trustworthy gap marker, invalidate or disconnect the stream rather than continuing with silent loss. Validate stdout/stderr separation and exit-status semantics in [INTERFACES.md](INTERFACES.md), including status-query success that contains a failed operation, accepted asynchronous work, unresolved waits, and client interruption without implicit cancellation.

GPUI checks include keyboard operation, accessible labels, focus, selection stability during updates, and loading/error/unavailable states. No native wait may block its event thread.

### VAL-11 — Lifecycle and permission degradation

Test clean start, agent-only operation with both clients closed, wake, logout/login, collector restart, helper interruption, disabled background items, and explicit uninstall. Verify backoff and that a user-disabled service is not silently re-enabled.

Grant and revoke permissions for the actual installed agent/helper identities. Terminal access is not a substitute. Exercise available, denied, unsupported, and unknown resource capabilities, including changes between a successful probe and action.

For wake, test a clock discontinuity both with and without a new sample. An earlier observation or a completed discovery that the agent has not read must never complete a guard window. Interrupt scheduled scans and inspections without losing the next deadline. After logout, stop or restart, verify that the previous agent's access result is unavailable even if the previous status is less than 90 seconds old. Check both Diagnostics and `doctor` with access granted, revoked and unknown. The installed check must use the registered identity in each case.

Record which OS/hardware combinations support each capability. Missing a particular optional metric must not crash unrelated observation; missing evidence required by an action must inhibit that action.

### VAL-12 — Multiuser coordination and leases

Run isolated user sessions against shared capacity with separate histories and policies. Verify principal isolation, no other-user inventory leakage, no cross-user process selection, and, in a release with the helper, the host lease broker for shared-resource automation. A release with no helper has no broker: verify that it restricts automatic shared-volume cleanup to a single-user mode or only observes the affected domains ([ARCHITECTURE.md](ARCHITECTURE.md) section 3).

Exercise simultaneous plans, broker loss, executor crash, lease expiry, and successor acquisition. Outstanding work must be reconciled before conflicting dispatch. Expiry or a fencing generation cannot be treated as canceling a native call already issued.

Test quota/reserve-aware trigger scope separately from shared APFS capacity. Cleaning another volume must not be reported as addressing a constrained metric without the required evidence.

### VAL-13 — Privacy and presentation

Seed fixtures with sensitive-looking filenames, control characters, unusual Unicode, long strings, and secret sentinels in process arguments/environment. Verify ordinary logs, history, JSON, notifications, and exports follow their documented collection and redaction scope.

Verify local/offline operation and absence of default telemetry using the built artifact's observable behavior. Diagnostic export must be explicit, bounded, and reviewable; redaction is not tested as a promise of anonymity.

Terminal escaping must not alter machine-readable identity data or allow names to inject output controls. Partial coverage, stale evidence, force escalation, and unknown outcomes must remain visible rather than disappearing behind a success label.

For the current notification implementation, verify `disk_space_low` and `disk_space_critical` in addition to the three original urgent kinds. Use an isolated debug fixture with `SVALNIR_TEST_DIALOG_KIND` for each kind. Check the available space, the Storage instruction, the absence of private paths, explicit dismissal, the 60 s timeout and the failure count after early system cancellation. Exercise the warning and emergency bands with both guards disabled. Check duplicate suppression and recovery without a cleanup. Runs 4 and 5 covered only the previous notification implementation. These new host cases have no result.

### VAL-14 — Parsing, concurrency, and native boundaries

Fuzz bounded IPC/configuration/state decoders, candidate metadata, path-display encoding, and arithmetic conversions. Combine malformed and oversized fields with partial records, unknown enums, version mismatches, duplicate identities, and adversarial collection counts.

Use structure-aware corpora and semantic oracles where plain byte fuzzing would rarely reach the boundary. Keep input/time/memory limits on fuzz harnesses themselves. The Rust Fuzz Book documents `cargo-fuzz`; any adoption must be pinned and integrated with reproducible corpora. [Tooling reference][fuzz]

Review every unsafe/FFI boundary for ownership, lifetimes, thread affinity, callback cancellation, exception/error translation, and resource release. Apply compatible dynamic tools to the code they can actually execute. A portable sanitizer or interpreter result is not proof that a macOS framework interaction was exercised.

### VAL-15 — Resource budgets and endurance

Measure the agent, helper, and GUI separately and together. Cover idle, ordinary collection, large inventory, fast sampling, simultaneous pressure, cancellation, slow subscribers, repeated reconnect, long-running history, and rule regrowth.

Assert configured caps on queues, work units, retained samples, database/WAL growth, and exports. Measure latency while an application waits to exit. Confirm that emergencies do not launch a full scan, hashing job, or compaction.

Numeric release budgets and measurement conditions must be approved before evaluating release results. Section 10 defines the required record; this document asserts no benchmark outcome.

#### Isolated endurance checks

The runtime tests advance an injected clock and read the actual catalog in a private temporary directory. The fourteen-day case requires all 288 five-minute capacity readings for each day. It alternates low and normal capacity and signals wake once per day. The seven-day case injects two four-interval footprint overruns each day. It checks every retained timestamp and value, including the first reading after each suspension. The agent must keep its process lifetime and must perform no cleanup. The independent observer tests cover 7 and 14 days, daily totals, incomplete intervals and changed process or collector identities. These tests do not measure elapsed uptime on an installed system.

#### Observe-only endurance on macOS

Use a development build of `svalnir-bench` with an existing agent on the test Mac. The [Observe example](../examples/storage-observe.toml) describes a suitable active policy. The command starts no agent, changes no policy and performs no cleanup. Use an absolute path to the private state directory. Run the probe first. For the long run, choose 7 through 14 days and a new private output file outside the state directory.

```sh
svalnir-bench endurance --state-dir "$SVALNIR_STATE_DIR" --probe
svalnir-bench endurance --state-dir "$SVALNIR_STATE_DIR" --days 7 > "$RUN_DIR/endurance.ndjson"
```

A probe requires a current running agent that holds the coordinator lock, no enabled guards, an Observe profile, no unsettled operations and matching authority. Without an active revision the agent can only observe. In that case use the default proposal because the command takes its sample interval and history limit from the template. A missing, incomplete or stale initial capacity sample or an exceeded memory or catalog budget stops the run. A probe alone gives no endurance result.

The command reads the journal and catalog in read-only mode. Every five minutes it writes one JSON line to standard output. It uses the process counters of `svalnir-bench sample` for CPU, RSS, physical footprint, wakes and bytes read and written. The interval, day and total fields `billed_energy_delta` and `serviced_energy_delta` preserve the two raw process counters separately. A counter with no signal is null. Do not add the counters or convert them to battery consumption. A different process start time, collector epoch, boot or clock domain interrupts the run. The first capacity sample must belong to the current agent lifetime. The agent must have completed restart reconciliation. It reports used catalog bytes, the size of the database pages, the journal file size, both WAL sizes, growth since the probe and the largest observed gap between complete startup-volume capacity readings. Each query reads at most 10,000 samples. A full page after the probe stops the run because the interval can have missing evidence. No reader stays open between polls.

Require the final `summary` and 288 intervals per requested day. A change of agent identity, volume, authority revision or operation count, a read error or a clock regression stops observation with exit 3. Exit 2 means invalid arguments. Exit 1 means a failed probe or a discontinuity. A poll gap over 600 s, a capacity gap over three configured sample intervals, an unavailable or partial reading, a self-reported memory budget violation or used catalog bytes over the configured limit prevents a continuous result. The observer compares sleep counters. An interval that crosses sleep has `sleep_boundary` true and `usage` null. The summary excludes it from awake distributions and CPU time per awake second. Each day record and the overall totals include the changes in the counters across sleep. The gap limits still apply. At least one awake interval is required. The first failed interval stops the run. A read or identity failure after the probe emits an `interrupted` record if the output stream remains usable. Keep interrupted runs as incomplete and begin a new run after investigation. Do not merge them into one continuous result.

Exit 0 on a long run records continuous observation under these checks. Inspect the daily rate of change and high-water marks of the database and WAL files, the CPU distribution, RSS and physical footprint under the recorded workload. The `day` field after each 288 intervals gives daily deltas and elapsed time. The summary gives `peak_bytes`, `totals`, awake and sleep interval counts, and awake distributions. The observer checks the configured footprint and catalog limits. The command sets no release budget for those measurements. The final record always has `release_validated` false. No 7–14 day run is claimed here.

### VAL-16 — Packaging, upgrades, and artifact integrity

Validate the installed signed artifacts, privileged paths, service registration, entitlements, protocol compatibility, and removal using release-like packaging. An unsigned developer run does not satisfy this family.

Before replacement, run [the signed upgrade check](../packaging/README.md#signed-upgrade-check) and the candidate `svalnir state check-upgrade --format json` as described in [the upgrade procedure](ARCHITECTURE.md#14-lifecycle-packaging-and-upgrades). Verify refusal for another team, an earlier or equal version, a missing ticket, an active coordinator, a temporary pause and unprocessed requests. Confirm that a refusal changes no record. After installation verify that the new agent is still paused and that its registration, capabilities and history match the intended installation. The script self-tests use local archives and signature text. They cannot verify an Apple signature or the behavior of an installed update.

Exercise upgrades with pending plans, incomplete operations, reduced storage, revoked grants, and older binaries reading newer state. Preserve exclusions and consumed usage; reject incompatible state instead of discarding it or assuming rollback undid prior actions.

Verify build provenance, pinned dependencies/lockfile, required license/source/notice materials, and absence of test-only privileged APIs. Changed signing identities or helper interfaces require renewed affected integration evidence.

Repository tests of the upgrade steps of [ARCHITECTURE.md](ARCHITECTURE.md) section 14 (backlog tasks `REL-04` and `REL-13`). They use temporary state directories and disposable agent processes of a debug build. They are not evidence for the family, which needs signed installed artifacts; they are the checks that the family repeats on such artifacts.

| Upgrade step | Test | Crate |
| --- | --- | --- |
| The agent refuses a journal of an earlier version, writes only the start-failure record, which names `svalnir state set-aside`, and changes no byte of the journal | `an_agent_refuses_a_journal_of_an_earlier_version_and_changes_no_file` (`tests/upgrade.rs`) | `svalnir-agent` |
| An older agent refuses a journal of a later version in the same way | `an_older_agent_refuses_a_journal_of_a_later_version_and_changes_no_file` (`tests/upgrade.rs`) | `svalnir-agent` |
| After the set-aside, a new agent makes a new state directory and runs; the moved journal keeps its version | `after_the_set_aside_a_new_agent_starts_with_a_new_state_directory` (`tests/upgrade.rs`) | `svalnir-agent` |
| A paused agent with a pending plan and an `UnknownOutcome` operation keeps the pause, the plan, the result, and the leases across a stop and a start of a new executor lifetime on the same journal | `a_paused_agent_keeps_the_pause_the_pending_plan_and_the_leases_across_a_replacement` (`runtime::tests::upgrade`) | `svalnir-agent` |
| The set-aside moves each file and removes nothing; it refuses no state directory, a held coordinator lock, a symbolic link, a directory that is not private, a journal that is not a journal, and a state that the build reads; it does not replace an existing name and does not move a directory that replaced the bound one | `client::state::tests` | `svalnir-agent` |
| The CLI refuses a journal of an earlier or a later version with its code and a message that names the set-aside command, and changes no file; `doctor` names the command | `the_commands_refuse_a_journal_of_a_different_version_and_write_nothing`, `doctor_names_no_command_for_a_state_that_this_build_reads` (`state_tests`) | `svalnir-cli` |
| `state set-aside` moves the state directory, and refuses with no change for each refusal of `docs/INTERFACES.md` section 4 | `a_state_directory_of_an_earlier_version_is_set_aside_with_each_file`, `the_set_aside_refuses_and_changes_nothing` (`state_tests`) | `svalnir-cli` |
| The table of the base versions agrees with the constants of the build | `the_base_versions_agree_with_the_constants_of_the_build` (`state_tests`) | `svalnir-cli` |
| The GPUI client refuses a pause, a resume, and a disable on a journal of an earlier or a later version with `journal_version_not_supported`, whose reason names the set-aside command, and changes no byte of the journal | `a_journal_of_a_different_version_is_refused_and_not_changed` (`actions::live::tests`) | `svalnir-gui` |

The replacement of the binaries in the fourth test is a stop of the driver and a new driver on the same journal in one test process; no host run replaced installed artifacts.

## 7. Crash-boundary matrix

A fault harness must distinguish whether external submission is known to have occurred. Crashing at an application-code checkpoint and cutting power exercise different failures; neither should be reported as the other.

| Injection boundary | Required observation after recovery |
| --- | --- |
| Before intent commits | No normal dispatch; no manufactured completed effect |
| After intent, before consumption | Reconcile reservations; do not assume old intent still authorizes execution |
| After consumption, before native call | Never replay automatically; release usage only with trustworthy proof of non-submission |
| During native call or before its return | Preserve unknown/partial effects; no blind timeout retry |
| After effect, before result commit | Recover available evidence or retain uncertainty; never target a replacement |
| After helper consumption, before agent receives reply | Query helper state; do not issue the step again |
| During policy/grant revoke persistence | Distinguish durable revocation from current-instance inhibition |
| During volatile intervention, then executor restart | Reject old epoch; unknown budget cannot replenish during continuing pressure |

SQLite settings, VFS behavior, and actual storage errors must be part of the persistence record. WAL `FULL` and `NORMAL` have different durability behavior; macOS sync configuration is a separate concern identified in the architecture. [SQLite WAL documentation][sqlite-wal]

A forced process exit tests process-crash recovery. Storage-fault injection tests the modeled fault. Any stronger power-loss claim needs corresponding controlled evidence and stated storage assumptions. Never report mock failures as an exhaustive proof of hardware durability.

### Tests of the matrix

Each test below starts a disposable child process on a journal in a temporary directory. The child ends itself with `SIGKILL` at one boundary, and the test then starts a new executor lifetime on the same journal and checks the observation of the row. Two harnesses give the boundaries:

- The fault points of the production code (`svalnir_agent::fault`): the coordinator, the process executor, and the write of the authority record. Only a debug build with the feature `test-support` has a fault point. In each other build, the macro of a point expands to nothing, and the module has no item. The artifact test (`scripts/check-artifacts.sh`) refuses a release executable that has the text `SVALNIR_TEST_`, which the variable of the fault points has, or the name of a fault point.
- The test journal and the test filesystem executor of `coordinator/tests/crash.rs`, which are in the test build of `svalnir-agent` only.

| Row | Fault point | Tests (`svalnir-agent` unless named) |
| --- | --- | --- |
| Before intent commits | `before_intent` | `coordinator::tests::crash::a_crash_before_the_intent_commits_dispatches_nothing`; `coordinator::tests::fault::a_stop_that_ends_before_the_intent_commits_signals_nothing` |
| After intent, before consumption | `after_intent` | `coordinator::tests::crash` (`after_intent`); `coordinator::tests::fault::a_stop_that_ends_after_the_intent_signals_nothing` |
| After consumption, before native call | `after_consume` | `coordinator::tests::crash` (`after_consume`); `coordinator::tests::fault::a_stop_that_ends_after_the_consumption_is_never_replayed` |
| During native call or before its return | `after_signal` | `coordinator::tests::crash` (`during_call`, `before_return`); `coordinator::tests::fault::a_stop_that_ends_in_the_native_call_keeps_the_unknown_outcome` |
| After effect, before result commit | `before_step_result`, `before_operation_result` | `coordinator::tests::crash` (`before_step_result`, `before_operation_result`); `coordinator::tests::fault::a_stop_that_ends_before_its_result_commits_recovers_the_exit` |
| After helper consumption, before agent receives reply | None | No test. The first release has no helper operation, and no client calls the helper (owner decision of 2026-11-19). The row applies when the helper has a durable record store. |
| During policy/grant revoke persistence | `authority_before_commit`, `authority_after_commit` | `svalnir-cli` `tests/fault_authority.rs`: a crash of `agent pause` before the commit leaves the earlier record and revision, and after the commit the record is in effect with no acknowledgement of the client. No grant exists in this build. |
| During volatile intervention, then executor restart | `after_volatile_consume` | `coordinator::tests::fault::a_volatile_intervention_that_ends_does_not_replenish_its_budget`: the durable journal has no record of the volatile operation, and the allowance of the incident of the old epoch is refused with `budget_exhausted` and no call. |

The tests of the process rows signal only a second child that the test started. The test of the volatile row uses the synthetic process host. Each test is a process-crash test, not a storage-fault or power-loss test. The storage faults of VAL-07 (database full, sync errors, checkpoint contention) are not part of these tests.

## 8. Supported environment matrix

Before release, record the exact minimum and supported macOS versions, SDK, Rust toolchain, GPUI revision, CPU architectures, and distribution channel. Do not infer support from one API's availability or a successful cross-platform build.

Required dimensions include filesystem behavior, install/signing context, privilege availability, per-component permissions, multiple users where supported, and producer versions for promoted cleanup adapters. Distinguish dedicated APFS fixtures, ordinary user roots, protected resources, and explicitly unsupported/network filesystems.

Choose representative combinations for independent concerns and targeted combinations for interacting risks. Do not impose a full Cartesian product on every change. All declared supported combinations still need justified coverage for the features they expose; an untested architecture or layout must not inherit an automatic-rule promotion silently.

Use physical supported hardware for claims that virtualization cannot establish. Record virtualization when used, including its storage and timing limitations.

The nightly workflow runs the tests on GitHub-hosted virtual machines and writes the macOS version, the runner image, and the Xcode version to each job summary; see [CONTRIBUTING.md](../CONTRIBUTING.md#ci-and-releases). These runs are not evidence for a claim that needs physical hardware.

Owner decision of 2026-12-02: the first release declares each Mac with Apple Silicon and the current major macOS release (macOS 27). The physical evidence comes from one Mac, the host of the owner, and each record names its model. The table below is the supported environment of the first release. A change of a value is a change of this table, in the same change as the manifest or the script that sets it.

| Dimension | Declared value | Source of the value |
| --- | --- | --- |
| macOS release | macOS 27; the deployment target of each executable and the `LSMinimumSystemVersion` of the bundle are 27.0 | `MIN_MACOS` of `scripts/package-layout.sh` |
| Architecture | `arm64` (Apple Silicon) only, with no Intel build and no universal build | The `targets` of `rust-toolchain.toml` (`aarch64-apple-darwin`) |
| SDK | The macOS 27.2 SDK of Xcode 27.2 | `xcrun --show-sdk-version` on the host of the owner |
| Xcode | Xcode 27.2 (build `27B52`), with the Metal toolchain | `xcodebuild -version` on the host of the owner |
| Rust toolchain | Rust 1.100.0, profile `minimal`, with `rustfmt` and `clippy` | `rust-toolchain.toml` |
| GPUI revision | `gpui-kit` 0.10.0 from crates.io, which pins its GPUI snapshot | `Cargo.toml` (`=0.10.0`) and `Cargo.lock` |
| Distribution channel | The binaries archive and the `Svalnir.app` archive of `scripts/package.sh`, with their checksums. An installer package is planned and is not in this build | `packaging/README.md` |
| Host of the physical evidence | The Mac of the owner: model identifier `Mac16,7` (Apple M4 Pro), macOS 27.2.1 (build `26B131`) on 2026-12-02. Each record of section 14 names the model, the macOS version, and the build of its host | `sysctl -n hw.model`, `sw_vers` |

Each value was read on 2026-12-02. The table declares the environment; it is not evidence that a family passes on it. The nightly runs on GitHub-hosted images and a record of a virtual machine are not evidence for the physical host.

## 9. Release gates and traceability

Test-family coverage does not imply a gate has passed. These are the only release gates. Section 6 of [THREAT_MODEL.md](THREAT_MODEL.md) states the security evidence that the gates must contain and maps each security area to the families and gates below.

| Gate | Required evidence families | Threats addressed |
| --- | --- | --- |
| G-01 Resource and decision correctness | VAL-01, VAL-02, VAL-03 | T-07, T-08 |
| G-02 Bounded filesystem intervention | VAL-04, VAL-05, VAL-07 | T-03, T-04, T-05, T-10, T-11 |
| G-03 Application control and recovery | VAL-03, VAL-04, VAL-06, VAL-07 | T-06, T-07, T-08, T-10 |
| G-04 Authority and local isolation | VAL-08, VAL-09, VAL-12 | T-01, T-02, T-03, T-13, T-14 |
| G-05 Durable and degraded operation | VAL-07, VAL-11, VAL-12 | T-03, T-10, T-11, T-13, T-14 |
| G-06 Client parity and privacy | VAL-10, VAL-13 | T-09, T-12, T-14 |
| G-07 Native/input robustness | VAL-05, VAL-06, VAL-14 | T-04, T-06, T-09 |
| G-08 Bounded runtime overhead | VAL-03, VAL-10, VAL-15 | T-08, T-12 |
| G-09 Install and release integrity | VAL-11, VAL-16 | T-11, T-14, T-15 |

First-release acceptance additionally requires a complete installed workflow: enable standing policies, close both clients, observe continued monitoring, evict a verified disposable fixture under simulated pressure, enforce a fixture application's budget under normal global pressure, and demonstrate authorized graceful-to-force escalation. Verify history and client parity afterward.

Record any signed fixture build that substitutes observations as a distinct artifact from the shipped build. Its passing workflow validates the controlled decision/execution path, not native pressure detection. The shipped artifacts also require their actual collector, identity, permission, and executor checks; production must not expose a pressure-injection bypass to satisfy the test.

The first release has no privileged helper (owner decision of 2026-11-19). The cases of a family that need the helper, for example the helper ceilings of VAL-08, the `PrivilegeGrant` cases of VAL-09, and the host lease broker cases of VAL-12, are `excluded` from the first-release scope and apply to the release that adds the helper. Each family and each gate keeps its identifier.

The first release has one user (owner decision of 2026-12-02). G-04 is `excluded` from the first-release scope: no case of VAL-08, VAL-09, or VAL-12 with a second user or a signed peer runs for it, and no host account is made for it. The gate keeps its identifier and applies to the release that adds the helper or that declares more than one user.

At least a useful reviewed automatic cleanup subset and a validated force backend must pass their applicable gates. An observation-only build is an internal milestone. Optional unvalidated integrations remain visibly disabled and do not borrow evidence from another adapter.

## 10. Performance evidence

Freeze numerical acceptance limits before the release measurement campaign. No limit is approved. [validation/val-15-budget-proposal.md](validation/val-15-budget-proposal.md) is a draft proposal of limits that the owner has not approved; it sets no limit. It has the measurements of 2026-12-02 on the Mac of the owner, under the heavy load of other builds, and a proposed limit with its margin for each measure. After the owner approves a limit, this section has it, and the cases of VAL-15 compare with it. Every metric records its scope, unit, workload, statistic, duration, and hardware/build conditions.

| Measure | Required evaluation |
| --- | --- |
| Idle CPU and wake activity | Sustained agent/helper cost with clients closed |
| Memory overhead | Footprint/RSS separately, steady-state and peak scan/pressure conditions |
| Disk I/O and state growth | Collector/journal writes, WAL high-water, retention and bounded exports |
| Scan work | Throughput plus peak memory and cancellation latency on representative trees |
| Intervention latency | Trigger detection, qualification, admission, dispatch, and verification as separate intervals |
| Control responsiveness | Pause/query/revoke handling during waits, full queues, and storage faults |
| GPUI responsiveness | Event/render behavior during updates, scrolling, and reconnect |
| Endurance | Trends across repeated incidents, relaunches, idle periods, and history retention |

Record cold/warm conditions and background workload. Use distributions and worst observed relevant cases rather than a single favorable average. Qualification and grace periods are configured delays; do not hide them inside a claimed syscall latency.

A measurement without a predetermined limit is characterization, not a passed performance gate. Regressions require investigation against repeatability/noise; retries cannot discard unfavorable runs without a recorded reason.

### Scan benchmark and parity

Owner decision of 2026-11-30: the scan benchmark is in a sixth workspace crate for development only, `crates/svalnir-bench`. The crate is not published, `scripts/package.sh` does not build it, and no release artifact has it. The procedure below is a characterization method. It has no limit, and no record of it is evidence that a measure passes.

The crate has three parts and a process sampler:

- **Fixture generator.** From a seed and a spec (file count, files for each folder, folder fan-out, share of hard links, symbolic links, APFS clones, an unreadable folder, and the largest file size), the generator makes a new directory below a parent directory, writes the tree into it, and deletes the directory when the run ends. It writes and deletes only below the directory that it made. The same seed and spec give the same names, sizes, links, and file times. When the volume refuses the first clone, the fixture has no clone, and its summary says so.
- **Result digest.** `svalnir_agent::scan::result_digest` is the SHA-256 of a JSON encoding of the measured content of a scan result: the completion, the coverage, the limits, the totals, the shared-storage evidence, the private allocation, the bounded lists, the boundaries, the regions, and the category breakdown, with each path relative to the scan root. It does not bind the scan identity, the times, the duration, the device and inode numbers, or the path of the root. The digest has its own version, `SCAN_DIGEST_VERSION`; digests of two versions are not comparable.
- **Benchmark and parity program.** `svalnir-bench scan` makes a fixture and scans it one or more times. For each run it prints, as JSON, the duration on the monotonic clock, the calls of the scanner that the scan observer counts (directories opened, names listed, entries measured), the system calls of the process from the kernel (`task_info` with `TASK_EVENTS_INFO` on macOS; `null` on another system), and the digest. `svalnir-bench parity --first METHOD --second METHOD` scans one fixture with two scan methods and compares their digests. This build has three methods: `fstatat` (the listing `readdir` and one `fstatat` for each name), `bulk` (the listing `getattrlistbulk` of [RESOURCE_MODEL.md](RESOURCE_MODEL.md) section 8, "Directory listing"; backlog task `SCAN-03`), and `parallel` (the listing of `bulk` with 4 workers, "Parallel measurement" of the same section; backlog task `SCAN-04`). The two pairs to compare are `fstatat` with `bulk` (the listing) and `bulk` with `parallel` (the worker count). With `--root DIR`, `scan` and `parity` read an existing tree in place of a fixture; the scan is read-only and makes no directory.

`svalnir-bench sample --pid PID --interval SECONDS --samples N` reads the usage of one running process of the same user (`proc_pid_rusage`) at a fixed interval and prints, for each interval, the CPU time, the wakes, bytes read and written, the physical footprint and the resident size, with the mean, the 99th percentile, and the maximum. An early process exit gives an incomplete report and exit 1. A changed process start time or a decreased counter gives exit 3. The idle measurements of the agent and of the GPUI client use it.

Procedure:

1. Build the program on the host of the measurement: `cargo build --release --locked -p svalnir-bench`.
2. Record the build revision, the hardware, the macOS version, the filesystem of the parent directory, and the background workload.
3. Run `svalnir-bench scan --seed N --runs R` with the spec options of the workload. Record the full JSON output. The exit status is 1 when two runs of one fixture give different digests.
4. Run `svalnir-bench parity --seed N --first A --second B` for each pair of methods to compare. The exit status is 1 when the two digests are not equal; a difference is a defect of a method until a review shows otherwise.
5. Run the same seed on a second fixture directory. Equal digests show that the fixture and the digest are deterministic on that host.

The first run of a fixture has cold metadata caches, and later runs have warm caches. Record which runs are cold. The system-call counts include each thread of the process; the program runs no other work during a scan. The unreadable folder of a fixture gives a `permission_denied` region only for a user without privilege.

### Benchmark suites and development budgets

Backlog task `SCAN-02` (in code, not run as a recorded measurement): `svalnir-bench suites` runs four suites and checks each measure against a development budget. Owner decision of 2026-11-30: the suites also measure the removal of a tree of 100,000 entries by the filesystem executor, because an optimization of the executor needs that measurement first.

| Suite | Measure | Unit and bound | Workload |
| --- | --- | --- | --- |
| `scan` | `scan.throughput` | Counted names for each second of the scan call; minimum | The default fixture of the generator (seed 1, 10,000 files), one scan for each run |
| `scan` | `scan.peak_footprint` | Bytes; maximum | The largest physical footprint of the process during the same scan (`ri_interval_max_phys_footprint` of `proc_pid_rusage`, whose read before the scan starts a new interval), minus the footprint before the scan. macOS only |
| `scan` | `scan.cancel_latency` | Nanoseconds; maximum | The time from the cancel call on another thread to the return of the scan, cancelled when the scan listed half of the names of the fixture |
| `policy` | `policy.evaluation` | Nanoseconds; maximum | The mean time of one evaluation of the disk guard and the memory guard, over 1,000 evaluations of synthetic snapshots (no host collector) |
| `journal` | `journal.write` | Nanoseconds; maximum | The mean time of one durable write of a request to the queue of a new operation journal in a temporary directory, over 200 writes |
| `removal` | `executor.removal` | Nanoseconds; maximum | The step of the filesystem executor (class `DeleteSelectedFiles`) that removes a tree of 100,000 entries, in folders of 1,000 entries, below an approved root in a temporary directory |

Each suite makes its own directory below the parent directory of the run (the `--parent` option, else the temporary directory of the process) and deletes it. The removal suite removes only the tree that it made. No suite reads or changes another file, and no suite needs a privilege.

The tracked file `crates/svalnir-bench/budgets.toml` gives one budget for each measure: the measure, the unit, the bound (`maximum` or `minimum`), the limit, and a note with the workload. A budget is a development limit for a release build of the crate. It is not an approved limit of a release gate, and this section keeps the statement above: no limit is approved. The check compares the worst value of the runs with the limit, and the report gives each value, the worst value, the limit, and the verdict `within_budget`, `over_budget`, or `no_budget`. The cancellation budget (100 ms) applies to each scan method and each worker count.

Procedure:

1. Build the program on the host of the measurement: `cargo build --release --locked -p svalnir-bench`.
2. Record the build revision, the hardware, the macOS version, the filesystem of the parent directory, and the background workload.
3. Run `svalnir-bench suites` (options: `--suite NAME` for each suite to run, `--runs N` with the default 3, `--method NAME` for the scan suite, `--budgets FILE`, `--removal-entries N`, and the fixture options of `scan`). Record the full JSON output. The exit status is 1 when a measure is not within its budget or has no budget.
4. `--slow MEASURE:MILLISECONDS` adds a delay inside each measured interval of one measure. A run with a delay above the budget must end with exit status 1; that run shows that the check finds a slow path, and its values are not a measurement.

A run on a development host is a measurement of that host. It is not a validation record, and no measure passes a gate on its result. A change of a limit in the budgets file needs the measurement and the reason in its commit message.

## 11. Developer commands and change selection

The command menu is in [CONTRIBUTING.md](../CONTRIBUTING.md#command-menu). Inspect test targets for host mutations before running them; a broad `cargo test` is not permission to install helpers or exercise real cleanup. Cargo's test command can execute unit, integration, and documentation tests. [Cargo reference][cargo-test]

Documentation edits need relevant structural/consistency review. A parser change needs boundary and compatibility cases. Policy changes need deterministic traces; cleanup/process changes need affected native and failure cases; privilege or signing changes need signed integration. Broaden testing for a concrete shared risk or required release gate.

Do not add tests that merely assert the wording of this specification or duplicate an implementation's control flow. Add a regression when it can detect the underlying failure independently.

## 12. Evidence record and triage

Every case or gate record must identify:

```yaml
validation_id: VAL-07
case_id: dispatch_consumed_then_executor_crash
status: not_run
source_revision: null
artifact_digest: null
adapter_revision: null
environment_record: null
fixture_manifest: null
effective_policy_and_grants: null
seed_or_trace: null
expected_assertions: []
observed_results: []
evidence_paths: []
limitations: []
reviewer: null
run_started_at: null
```

Evidence references must resolve to retained logs, traces, artifacts, or reports with their access/retention scope.

### Tracked evidence files

Owner decision of 2026-12-02: the evidence files of a host run are tracked in the repository, in `docs/evidence/RUN/`, one directory for each run of section 14 (for example `docs/evidence/run-6/`). Each later record of section 14 names its files there in `evidence_paths`. [evidence/README.md](evidence/README.md) has the commands.

- `scripts/evidence.sh add RUN FILE...` adds each file. In a text file, it replaces the home directory, the user name, the full name, the host names, the hardware UUID, the serial number, and the provisioning UDID of the host with fixed tokens (`~`, `<user>`, `<user-name>`, `<host>`, `<hardware-uuid>`, `<serial>`, `<udid>`), and each value that `--value TEXT=TOKEN` lists. It stops when a listed value or a path in `/Users` stays in the copy, and it does not replace a file that is there.
- The script cannot examine an image, so it adds an image only with `--approve-image`, which states that the owner examined the image; `approved-images.txt` of the run records the name, the SHA-256, and the date. It refuses each other binary file.
- `scripts/check.sh evidence` fails for a run directory whose files are larger than 20 MiB together (a proposed limit), and for a text file with a path in `/Users` other than `/Users/Shared`, or with the home directory of the host that runs the check. CI runs the step.

A redaction replaces only the listed values. The owner reads each file before the commit; a value that the script does not know, for example a name in a screenshot or a path of another user, is not replaced.

On failure, preserve the smallest reproducible fixture and distinguish a product defect, harness defect, unsupported environment, and pre-existing failure. Verify the fix against the failing contract, then run affected neighboring gates. Record flakiness as a problem to explain; a later pass does not erase an earlier unexplained security failure.

Release approval names the artifact and supported scope, summarizes passed/failed/blocked/excluded evidence, and identifies accepted optional gaps. Keep security and performance claims proportional to what the recorded evidence actually demonstrates.

## 13. Rule promotion record and host procedure

[CLEANUP_RULES.md](CLEANUP_RULES.md) sections 2 and 15 own the lifecycle states and the gates of a rule. This section owns the content of a promotion record and the procedure that makes it. No promotion record exists: each layout of each rule is `proposed`.

### What the repository tests show, and what they do not show

The fixture tests of the repository run the path from the discovery of a rule to the removal, with a lifecycle state that only a test build can give: `crates/svalnir-agent/src/rules/eviction_tests.rs` (the discovery, the roots, and the process evidence), `crates/svalnir-agent/src/runtime/tests/eviction.rs` (the disk guard, the coordinator, and the filesystem executor), `crates/svalnir-agent/src/coordinator/tests/protection.rs` (the catalog at admission), and `crates/svalnir-cli/src/evict_tests.rs` (the `evict` mode and its apply). Each test writes its own files in a temporary directory, and its process evidence is a fixture.

A case record of section 12 can name these tests for cases of `VAL-04` and `VAL-05`. No such record exists, so the tests are not recorded evidence for a family. The Python test in `crates/svalnir-cli/src/project_evict_tests.rs` runs the system Python in a temporary project. It checks that Python can rebuild its bytecode and virtual environment after an eviction. The test uses a fixture lifecycle, clock and process inventory. It cannot validate the producer activity checks or establish a supported version range. See the [validation commands](validation/README.md#python-project-outputs).

### Promotion record

A promotion record is a case record of section 12 with `validation_id: VAL-05` and these fields in addition:

```yaml
rule_id: xcode.inactive-derived-data
rule_revision: r4
layout: derived-data-project-v1
lifecycle_target: automatic_eviction_validated
record_id: VAL-05/xcode.inactive-derived-data/r4/derived-data-project-v1/automatic
producer_versions: []
host_versions: []
filesystems: []
allow_list_observations: []
gate_results: []
fixture_test_revision: null
residual_risks: []
open_points_closed: []
owner_approval: null
```

| Field | Content |
| --- | --- |
| `record_id` | The text that the `PromotionEvidence` reference of the declaration has. A declaration with a reference that names no record of this document is not a promotion. The last part names the stage of `lifecycle_target`: `inspection`, `manual`, or `automatic` |
| `lifecycle_target` | `inspection_validated`, `manual_action_validated`, or `automatic_eviction_validated`. A record for a later stage has the cases of each earlier stage or names their record. The subsection "Stages and the build of the run" gives the stage of each step of the host procedure |
| `producer_versions`, `host_versions`, `filesystems` | Each producer version, macOS version and build, and filesystem that a case ran on. The promoted layout supports no other combination |
| `allow_list_observations` | For each producer version, the children of each unit that the producer made on the host, and the difference from the allow-list of the revision |
| `gate_results` | One result for each gate of [CLEANUP_RULES.md](CLEANUP_RULES.md) section 15 that applies, with its status of section 2 and its evidence paths |
| `fixture_test_revision` | The source revision at which `scripts/check.sh test` passed, with its exit status |
| `residual_risks` | Each risk that the owner accepts, in the words of the rule documentation |
| `open_points_closed` | Each open point of the rule documentation that the record decides |
| `owner_approval` | The name of the owner and the date. A record with no approval promotes nothing |

The record is a tracked file under `docs/validation/`, and its evidence files are beside it or at a retained location that the record names. [validation/README.md](validation/README.md) has the owner checklist of the host procedure below, and [validation/xcode.inactive-derived-data-r4.md](validation/xcode.inactive-derived-data-r4.md) is an empty record; neither is a record of a run.

### Stages and the build of the run

The host procedure below makes the cases of the three stages of [CLEANUP_RULES.md](CLEANUP_RULES.md) section 2 in one run, with one build:

| Stage | Steps of the procedure |
| --- | --- |
| `inspection_validated` | 6 to 12: the layout record, the activity, and the age. No step of this stage removes a file |
| `manual_action_validated` | 13 to 19: the manual eviction, the exclusions, the replacement, the producer after the plan, and the regeneration |
| `automatic_eviction_validated` | 20 to 23: the disk guard of the agent |

The build of the run (step 3) gives the layout the state `automatic_eviction_validated`, because each stage needs a state that permits its mode ([CLEANUP_RULES.md](CLEANUP_RULES.md) section 2):

- The `evict` mode of `clean plan` needs a state that permits manual eviction. Run `svalnir clean inspect --rule xcode.inactive-derived-data --format json` during the inspection stage. This works with a proposed layout. Check the discovery roots, units, completeness and refusal reasons. Steps 9 through 12 also check the `evict` plan in the validation build. They apply no plan.
- The disk guard needs `automatic_eviction_validated`. With an earlier state, the activation of step 20 lists the rule as not validated for automatic eviction, and the authorization refuses its automatic use.

The `lifecycle_target` of the record is the last stage whose cases passed, when the cases of each earlier stage also passed. A failed case of a stage removes that stage and each later stage from the record. When the `lifecycle_target` is earlier than the state of the build of the run, the change that merges the record sets the state of the record, not the state of the build of the run, and the `limitations` of the record say that the build of the run had a later state. No branch is merged with a state that is later than the `lifecycle_target` of its approved record.

### Host procedure for `xcode.inactive-derived-data`

Only the project owner starts this procedure, on the Mac of the owner, in the account of the owner (owner decision of 2026-12-02, which replaces the dedicated account of the decision of 2026-12-01). It removes files in that account, so no contributor, automated agent, or test runner runs it without that decision. Only disposable fixtures may be removed. The rule does not tell a fixture project from a real one, so `scripts/xcode-promotion-run.sh` runs each step that makes or applies a plan, and protects each other project of the `DerivedData` root:

- A fixture project has the file `.svalnir-promotion-fixture` in the folder of its `.xcodeproj`, with the run identifier of the run marker (step 1) on its first line. An entry of the `DerivedData` root is a fixture directory only when it is a directory and not a symbolic link, and its `info.plist` names a listed project with that marker. The script keeps each fixture directory in a manifest, so that a fixture directory whose project folder is gone (the orphan layout) stays one while its `info.plist` names the same project.
- Before each step from step 9 on, before each plan, and before each apply, the script adds a path exclusion with `config exclusions add` (scope `all`, which protects manual and automatic actions, [POLICY_SPEC.md](POLICY_SPEC.md) section 12) for each other entry of the root, and lists the exclusions again to verify each one. It stops when it cannot read the root, when the configuration refuses an exclusion (for example a name with a character that the configuration grammar refuses), or when the verification fails.
- Each configuration document that the script applies has each exclusion in effect, so a new revision does not remove one.
- Steps 20 to 24 require an isolated default `DerivedData` root in the account of the owner. It can contain only the fixtures of this run, the four shared cache directories excluded by rule `r4` and a regular `.DS_Store`. The script verifies the root and project identities before it enables the guard, before it starts the agent and at each exclusion check. During the waits in steps 21 to 23 it repeats the check about every 10 s. A change stops the run. This check cannot prevent another process from adding a project between checks. If there is unrelated work in the root or another process can add or restore a project during the run, leave the automatic cases at `not_run`. Do not move or remove unrelated data.
- Each target of each plan must be in a fixture directory, by a relative path with no empty, `.`, or `..` component and with no symbolic link. Otherwise the script stops before an apply.
- At the end of each run of the script, and after an error or Control-C, the script disables the disk guard of the run, stops its agent, and then removes only the exclusions that it added. It keeps them while an agent runs with the state directory of the run, and it keeps the exclusion of the reserve project until step 17 removes it. It does not start, and step 21 does not start an agent, while an agent runs with that state directory or a process holds its coordinator lock. Steps 20 to 24 run in one run of the script.
- The run uses a state directory of its own (step 4), so the configuration in effect of the owner does not change. The script refuses the default state directory of a release build and of a debug build, and an installed `LaunchAgent` of Svalnir that runs an executable of the run (`--bin`, or `target/release`, where step 3 builds).

An exclusion only adds protection. A step that the owner does by hand, with no script, has no such protection, so the owner makes and applies each plan of this procedure through the script. `scripts/xcode-promotion-run.sh --self-test --bin DIR` runs the exclusion step and the release step against a fixture `DerivedData` root in a temporary directory, lists each excluded path, and runs no step of the procedure. A name of the root with characters other than ASCII can make the exclusion comparison also match a fixture unit, because that comparison fails closed; the fixture unit is then skipped with `exclusion_overlap`, and the record notes it.

**Preparation**

1. Make the run marker: `printf 'RUN_ID\n' > ~/.svalnir-xcode-promotion-run`, with a run identifier of at most 64 letters, digits, `.`, `_`, or `-`. Do not set a custom DerivedData location.
2. Install each Xcode version of the intended support matrix. Record the output of `sw_vers`, `xcodebuild -version`, `diskutil info /System/Volumes/Data`, and `git rev-parse HEAD`.
3. On a branch, set the lifecycle state of the layout in `crates/svalnir-agent/src/rules/xcode.rs` to `automatic_eviction_validated`, with the `record_id` as its reference (subsection "Stages and the build of the run"). Run `scripts/check.sh`; record its exit status. Build with `cargo build --release --locked --workspace --bins` and record `shasum -a 256` of the `svalnir` and `svalnir-agent` binaries. The branch is merged only with the approved record.
4. Select a state directory for the validation, and use it in each command: `export SVALNIR_STATE_DIR="$HOME/svalnir-validation-state"`.
5. Make three or more disposable Xcode projects outside the `DerivedData` root: an application for macOS and an application for an iOS simulator, each with a unit test target and a Swift package dependency, and a reserve project for steps 17 and 18 (D-22), which is not the first project. Put the file `.svalnir-promotion-fixture` with the run identifier in the folder of each `.xcodeproj`. Do not set a custom DerivedData location.

**Layout record (the allow-list)**

6. For each Xcode version and each fixture project, run a build, a test, and an index: `xcodebuild -scheme SCHEME -configuration Debug build`, the same for `Release`, `xcodebuild -scheme SCHEME test`, and open the project in Xcode until the indexing ends. Close Xcode.
7. Record the children of each unit of each fixture directory: `find FIXTURE_DIRECTORY -mindepth 1 -maxdepth 3 -print`. Compare each child of `Build/Products`, `Build/Intermediates.noindex`, and `Index.noindex` with the allow-list of [CLEANUP_RULES.md](CLEANUP_RULES.md) section 11. A child that the list does not accept is a finding: the list changes in a new revision, or the layout stays `proposed`.
8. Record the content of `info.plist` of each fixture directory, and whether it is an XML property list with `WorkspacePath` and `LastAccessedDate`.

**Activity (the lock and the process evidence)**

From step 9 on, while a step runs, no Xcode and no `xcodebuild` of a project that is not a fixture runs: a producer process blocks each unit, so it would change the result of the step.

9. With a build in progress (`xcodebuild ... build` of a fixture project that takes more than one minute), run `svalnir clean plan --mode evict --rule xcode.inactive-derived-data --format json`. Expected: no plan, and each unit of a fixture directory has `active_producer`. Record whether `build.db` has a `-wal`, `-shm`, or `-journal` file during the build, and whether the lock query finds a lock when no producer process is in the inventory (for this, examine the result with the process evidence of a build that an SSH session of a different user cannot give; record the limit when it cannot be examined).
10. With Xcode open and idle on a fixture project, run the same command. Expected: no plan, `active_producer`.
11. With no producer process, run the same command at once after a build. Expected: no plan, `retention_not_elapsed` for each unit of a fixture directory.

**Age**

12. The rule needs 14 days with no change: wait 14 days with no build of a fixture project and with no fixture project open in Xcode, and record the dates. The age of a unit is the time since the newest modification time and status change time (`ctime`) of its content, the times of the project directory and of `info.plist`, and `LastAccessedDate`. `touch` and `plutil -replace` set the times back but set the `ctime` of each entry to now, so they do not make a unit old enough (host run 5, defect D-19 of section 14); this procedure has no fixture method for the age. A wait of one day before the 14 days also records how Xcode updates `LastAccessedDate` (step 8).

**Manual eviction (`manual_action_validated`)**

13. `svalnir config apply --config ./config.toml --expected-revision REVISION` with a configuration of `schema_version = 1` and each exclusion in effect.
14. `svalnir clean plan --mode evict --rule xcode.inactive-derived-data --format json`. Expected: one target for each unit of each fixture project, the cleanup root `~/Library/Developer/Xcode/DerivedData`, `discovery.complete` true, no target in a directory that is not a fixture directory, and no target for `Logs`, `SourcePackages`, `info.plist`, `ModuleCache.noindex`, or a project directory. Keep the output.
15. Exclusions: put a `.dSYM` directory, an `.xcarchive` directory, a file with a name that the deny-list has, a symbolic link, and a hard-linked file in a unit of the first project. Then add a path exclusion for the fixture directory of the reserve project, which keeps its aged units for steps 17 and 18 (D-22); when the plan of step 14 has no target in that directory, record it. Make a second plan. Expected: the unit with the exclusion fixtures is not a target and has its reason, and no unit of the reserve project is a target; nothing in them is removed later.
16. Replacement: make a plan, then move one unit away and make a directory with one file at its name; `svalnir clean apply --plan PLAN_ID`. Expected: the question names permanent removal and each target; the replaced unit and its file stay; each other target is removed; the units of the reserve project stay.
17. Producer after the plan: remove the exclusion of the reserve project, make a plan, start a build, then apply. Expected: the plan has the aged units of the reserve project; each target is skipped with `producer_active`, and the build is not stopped.
18. Apply of a plan with no change: `svalnir clean apply --plan PLAN_ID`, then `svalnir history --format json`. Expected: each unit of the plan is removed, `permanently_removed` has the count, `moved_to_trash` is 0, and `Logs`, `info.plist`, and the sources stay.
19. Regeneration: build and test each fixture project again with each Xcode version. Expected: each succeeds with no manual step. Record the time of the first build and of the indexing: this is the rebuild cost of the declaration.

**Orphan layout (`manual_action_validated` only)**

The layout `derived-data-orphan-v1` has its own record (record identity `VAL-05/xcode.inactive-derived-data/r4/derived-data-orphan-v1/manual`; the layout has no automatic stage). Its steps come after step 19 and before step 20, with four more fixture projects (each with the fixture marker), through `scripts/xcode-promotion-run.sh --orphan`: the script builds them and records their fixture directories before their project folders go. Remove the source folder of the first project; do not use the Trash for it, because to empty the Trash in the account of the owner also removes data of the owner. Build the second project from an external disk, then eject the disk; make a third orphan whose `SourcePackages/checkouts` has a checkout with an edit, and a fourth orphan whose `SourcePackages/checkouts` has a clean checkout and whose `SourcePackages/repositories` has its mirror. Make a plan. Expected: one target for the first project directory, and one target with the list of admitted repositories for the fourth; the second project directory has no orphan unit; the third is skipped (a clone with an edit is not admitted); the units of `derived-data-project-v1` of the three projects are skipped with `not_regenerable` or `regenerability_unknown`; a directory that is not a fixture directory has no target. Make a plan again, connect the disk of the second project, restore the first project from a copy, and apply. Expected: the target is skipped with `workspace_present`, and its files stay.

**Automatic eviction (`automatic_eviction_validated`)**

Step 19 makes new units, so wait 14 days again before step 20 (D-22 of section 14), with no build of a fixture project and with no fixture project open in Xcode. Use the same run identifier, executables and state directory as in steps 2 to 4. Keep all exclusions in effect. The state directory alone does not isolate the cleanup root.

20. Verify the isolated root. Make the manual plan in `step20-preflight.json` and do not apply it. Discovery must finish and at least one project unit must fit the automatic batch limits of 1 GiB and 256 entries. With no such unit, leave the automatic case at `not_run`. Keep both batch limits in each automatic configuration. Read the available capacity of the data volume with `svalnir status --format json`. Write a configuration with the disk guard enabled, `volumes = ["startup-data"]`, `approved_rules = ["xcode.inactive-derived-data"]`, `warn_below` 10 GiB above the available capacity, `reclaim_below` 5 GiB below it, and the other thresholds in the relation that [POLICY_SPEC.md](POLICY_SPEC.md) section 3 gives. Apply it, and run `svalnir policy enable disk-guard --accept-permanent-eviction`.
21. Start the agent in a terminal, with no service: `svalnir-agent --foreground --state-dir "$SVALNIR_STATE_DIR"`. Do not run `agent install`. Expected, from `svalnir agent status --format json`: the disk guard is in the advisory band, and nothing is removed. Wait for two sample intervals, so that the discovery ran.
22. Without a stop of the agent, apply a second configuration whose `reclaim_below` is 5 GiB above the available capacity and whose `recover_above` is above it, and enable the disk guard again. Expected, after `sustain_for`: one automatic operation in `svalnir history --format json` with the disk trigger; the units are removed in the bounds of the batch; the capacity observation of the operation; a second batch only after a measurement.
23. Repeat step 22 with a fixture build in progress. Verify that nothing is removed and the status gives the reason. If no eligible unit remains after step 22, record this case as `not_run`.
24. Stop the agent with Control-C. Expected: exit status 0, and `svalnir agent status` shows a clean stop. The script then removes its exclusions. After the record is complete, remove the run marker, the fixture projects, the unit that step 16 moved, and the state directory of step 4.

**Not in this procedure**

The procedure does not fill a disk, does not change the clock of the host, registers no service, and needs no administrator right. The budget stop, the backoff after a removal with no gain, a restart during an operation, a full journal volume, and a permission failure are cases of the fixture tests; the record names the tests and the revision. A producer version, a macOS version, or a filesystem that no step ran on is `not_run` in the record and is outside the promoted support.

### Host procedure for `project.dependency-directory`

The rule has no automatic mode, so the last stage of a record is `manual_action_validated` (record identity `VAL-05/project.dependency-directory/r9/LAYOUT/manual`, one record for each layout, and one for `user-configured` that validates the mechanism and not each layout of a configuration). The owner rules of the procedure for `xcode.inactive-derived-data` apply: only the project owner starts it, on a host and a dedicated standard user account that the owner selects, with disposable projects only. The procedure removes files of that account.

**Preparation**

1. Log in as the validation user. Record `sw_vers`, `diskutil info /System/Volumes/Data`, `git rev-parse HEAD`, the version of `/Library/Developer/CommandLineTools/usr/bin/git`, and the version of each package manager and build tool of the layouts under validation.
2. On a branch, set the lifecycle state of the layouts under validation in `crates/svalnir-agent/src/rules/projects/mod.rs` to `manual_action_validated`, with the `record_id` as the reference. Run `scripts/check.sh`, record its exit status, and build with `cargo build --release --locked`.
3. `export SVALNIR_STATE_DIR="$HOME/svalnir-validation-state"`, then `svalnir config apply --config ./config.toml --expected-revision none` with `schema_version = 1` and `[cleanup.projects]` `search_roots = ["Validation"]`.
4. Below `~/Validation`, make one disposable Git repository for each layout under validation, with the ignore rule of its generated directory, and run the install or build command of the layout (for example `npm install`, `cargo build`, `uv sync`, `mix compile`) so that the tool makes the directory. Also make: a project whose generated directory Git does not ignore; a project with a committed generated directory; a Mix project with a release in `_build/ENV/rel`; a dependency cloned with Git into `node_modules`; a Swift package with checkouts in `.build`; a Yarn project with zero-install, which commits `.yarn/cache`; a Composer project with a path repository, whose package in `vendor` is a symbolic link; a layout with a protected path, for example a Godot 4 project with `.godot/export_credentials.cfg`; and, for `user-configured`, a layout of the configuration and a project of it.
5. If mise is installed, run `mise trust` and `mise install` in one project outside `~/Validation`, and record the link that mise made in `~/.local/state/mise/tracked-configs`.

**Inspection**

6. `svalnir clean inspect --rule project.dependency-directory --format json`. Expected: each generated directory of step 4 has a unit; the refused units have `not_ignored`, `tracked_files`, `protected_child`, and `repository_refused`; the Swift package unit is measured with the exception for its checkouts; the project of step 5 has a root with the source `mise`. Keep the output.
7. Repeat with `--no-mise` and with `--root ~/Validation/ONE_PROJECT`. Expected: no root of mise; the named root has the source `argument`.

**Activity**

8. With a build or an install in progress in one project, run `svalnir clean plan --mode evict --rule project.dependency-directory --format json`. Expected: the units of that project are skipped with `active_producer`.
9. Right after a commit in one project, make a plan. Expected: its units are blocked with `retention_not_elapsed`; with `--include-active` they stay blocked until the content is 7 days old. Record how the age was reached (a wait of 7 days, or `touch -h -t` of the disposable content, which is a fixture change).

**Manual eviction**

10. Make a plan. Expected: one target for each unit that each check accepts, the cleanup root `~/Validation` (and the project root of mise when step 5 ran), `discovery.complete` true, and no target for a refused unit of step 6 or for the Swift package unit (`nested_repository`).
11. Check before a step: make a plan, then remove the project marker of one project, put an entry at a protected path of the layout of a second, and start a build in a third; `svalnir clean apply --plan PLAN_ID`. Expected: these three targets are skipped with `project_marker_missing`, `protected_child`, and `producer_active`, and their files stay; each other target is removed.
12. `svalnir history --format json`. Expected: `permanently_removed` has the count, and the sources, lockfiles, and the refused units stay.
13. Regeneration: run the install or build command of each project again. Expected: each succeeds with no manual step. Record the time: this is the rebuild cost of the layout.

**Not in this procedure**

The procedure makes no automatic operation: the rule has none. A layout, a tool version, a macOS version, or a filesystem that no step ran on is `not_run` in the record and stays `proposed`.

### Host procedure for the clear rules

The clear rules of [CLEANUP_RULES.md](CLEANUP_RULES.md) section 12 ("Clear rules") have no automatic mode, so the last stage of a record is `manual_action_validated` (record identity `VAL-05/RULE/REVISION/LAYOUT/manual`, one record for each rule; the revision is `r1`, `r2` for `maven.repository` and `swiftpm.cache`). The owner rules of the procedure for `xcode.inactive-derived-data` apply: only the project owner starts it, on a host and a dedicated standard user account that the owner selects. The procedure removes the caches of that account, so the account must have no work that needs them offline. A rule whose producer is not installed on the host is `not_run`.

The Homebrew roots of `rubygems.cache` (`/opt/homebrew/lib/ruby/gems/*/cache` and `/usr/local/lib/ruby/gems/*/cache`) need a build without the feature `test-support`: a build with it, such as the debug builds of section 14, sets the system root of the discovery to a directory that does not exist, and never finds them. A root outside the home directory is also refused with `root_ancestor_writable` when the group or others can write the root or a directory above it (an Intel `/usr/local` that the group `admin` can write), so the record of such a host names the refusal and not a removal.

**Preparation**

1. Log in as the validation user. Record `sw_vers`, `diskutil info /System/Volumes/Data`, `git rev-parse HEAD`, and the version of each producer under test (`cargo --version`, `gradle --version`, `mvn --version`, `ruby --version` and `gem --version`, `deno --version`, `dotnet --version`, `swift --version`, `zig version`, `mix hex.info`, `rebar3 version`, `bun --version`).
2. On a branch, set the lifecycle state of the layouts under validation in `crates/svalnir-agent/src/rules/clear/mod.rs` to `manual_action_validated`, with the `record_id` as the reference. Run `scripts/check.sh`, record its exit status, and build with `cargo build --release --locked`.
3. `export SVALNIR_STATE_DIR="$HOME/svalnir-validation-state"`, then `svalnir config apply --config ./config.toml --expected-revision none` with `schema_version = 1`.
4. For each producer, make a disposable project below `~/Validation` and run its fetch or build command (for example `cargo fetch`, `gradle build`, `mvn package`, `bundle install`, `deno cache`, `dotnet restore`, `swift package resolve`, `zig build`, `mix deps.get`, `rebar3 get-deps`, `bun install`) so that the producer fills its cache. Record each cache root that the producer reports (`gem env gemdir`, `deno info --json`, `dotnet nuget locals all --list`, `zig env`) and compare it with the root of the rule.
5. Make the guard fixtures: a Git checkout in `~/.cargo/git/checkouts` with an edit; `mvn install` of one project, so that `maven-metadata-local.xml` is in the local repository; a Gemfile with a Git source, so that `cache/bundler/git` has a clone; a script that writes localStorage, so that the Deno directory has `location_data`; a driver `.jar` and `.pom` copied by hand into `~/.m2/repository`; a package restored from a local folder feed of NuGet; and, for `maven.repository`, a second run with `localRepository` in `~/.m2/settings.xml`.

**Inspection**

6. `svalnir clean inspect --rule RULE --format json` for each rule. Expected: `resolved_roots` has the root of step 4; each unit has a size; the units of step 5 are not eligible (`protected_data` for `bundler`, for the artifact directory of the local install and of the hand-copied driver, and for the package of the local feed, `nested_repository` for `repositories` of SwiftPM); the other artifacts of the group of the local install are units. Keep the output.

**Consent and activity**

7. `svalnir clean plan --mode evict --rule RULE --format json` with no `--include-clear`. Expected: `clear_not_included`, exit `2`, and no plan.
8. With a build of the producer in progress, make a plan with `--include-clear`. Expected: each unit is blocked with `active_producer`.

**Manual eviction**

9. Make a plan with `--include-clear`. Expected: one target for each unit that each check accepts, the cleanup root of step 4, `discovery.complete` true, and no target for a unit of step 5.
10. Check before a step: make a plan of `maven.repository`, then run `mvn install` of a project whose artifact directory is a target; `svalnir clean apply --plan PLAN_ID`. Expected: that target is skipped with `protected_child`, and its files stay; each other target is removed.
11. `svalnir history --format json`. Expected: `permanently_removed` has the count. The root directory of each rule, `~/.cargo/git`, `~/.cargo/bin`, `~/.gradle/gradle.properties`, `~/.m2/settings.xml`, `location_data`, and `deno_history.txt` stay.
12. Regeneration: run the fetch or build command of each project of step 4 again. Expected: each succeeds with a network and no manual step. Record the time and the downloaded bytes: this is the rebuild cost of the rule. Record the result of an offline build (`cargo build --offline`, `mvn -o package`), which is expected to fail for a removed item.

**Not in this procedure**

The procedure makes no automatic operation: a clear rule has none. A root that an environment variable moves is not covered by the rule, and the procedure does not set one. A producer version, a macOS version, or a filesystem that no step ran on is `not_run` in the record and stays `proposed`.

### Host procedure for the rules with an owner operation

The rules of [CLEANUP_RULES.md](CLEANUP_RULES.md) section 9 ("Rules with an owner operation") run the fixed cleanup command of their producer (`RunOwnerOperation`, [ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 7). Only `uv.cache` has the bound `within_scope`; each other rule is manual only, so its last stage is `manual_action_validated` (record identity `VAL-05/RULE/REVISION/LAYOUT/manual`, one record for each rule). The owner rules of the procedure for `xcode.inactive-derived-data` apply: only the project owner starts it, on a host and a dedicated standard user account that the owner selects. The procedure runs the cleanup commands of the producers of that account, so the account must have no work that needs their caches or their old versions. A rule whose producer is not installed on the host is `not_run`.

**Preparation**

1. Log in as the validation user. Record `sw_vers`, `diskutil info /System/Volumes/Data`, `git rev-parse HEAD`, the path and the version of each producer under test (`mise --version`, `uv --version`, `pnpm --version`, `go version`, `brew --version`, `npm --version`, `yarn --version`, `pip3 --version`), and the first line of each executable that is a script.
2. On a branch, set the lifecycle state of the layouts under validation in `crates/svalnir-agent/src/rules/producers/mod.rs` to `manual_action_validated`, with the `record_id` as the reference. Run `scripts/check.sh`, record its exit status, and build with `cargo build --release --locked`. Install and start the agent of that build (`svalnir agent install`), because an owner plan from a client needs an agent as the holder of the coordinator lock.
3. `export SVALNIR_STATE_DIR="$HOME/svalnir-validation-state"`, then `svalnir config apply --config ./config.toml --expected-revision none` with `schema_version = 1`.
4. For each producer, make a disposable project below `~/Validation` and fill the cache of the producer (for example `uv sync`, `pnpm install`, `go build`, `go mod download`, `brew fetch` of one formula, `npm install`, `yarn install`, `pip3 download`); for `mise.installs`, install two versions of one tool and pin one of them in a tracked configuration. Record the cache root that each producer reports and compare it with the scope root of the rule.
5. Make the guard fixtures: a copy of the configuration of each producer whose cache location names a directory with no producer marker (for example `cache-dir` of `uv.toml` set to `~/Validation/not-a-cache` with one file in it); a file `brew.env` in `$(brew --prefix)/etc/homebrew` that sets `HOMEBREW_CACHE`; and, for `mise.installs`, a tracked configuration on a disk image that is then detached.

**Inspection and consent**

6. `svalnir clean inspect --rule RULE --format json` for each rule. Expected: the executable of step 1, with its interpreter for a script; the scope root of step 4 with a size, marked as the whole cache when the command removes only part of it; the kind; and the exact command and environment.
7. For a rule of the kind `clear`: `svalnir clean plan --mode owner --rule RULE --format json` with no `--include-clear`. Expected: `clear_not_included`, exit `2`, and no plan.
8. With each fixture of step 5 in place, in turn: make a plan. Expected: `owner_scope_unmarked` for the root with no marker, and the file in it stays; `owner_guard_refused` with the reason `homebrew_env_overrides` for the `brew.env` file; and `owner_guard_refused` with `tracked_config_volume_absent` for the detached disk image. Remove the fixtures afterwards.
9. With a process of the producer in progress (a build, an install, or a REPL of its interpreter), make a plan and apply it. Expected: the step is skipped because the producer is active, and the command does not run.

**Manual operation**

10. Make a plan with the options of the rule and apply it with `svalnir clean apply --plan PLAN_ID --digest DIGEST`. Expected: the operation completes with the effect `OperationCompleted`, the history has the `scope_allocation` effect with the sizes before and after the command, and the history names no other target. While the command runs, record its process ID and, if the field is present, the responsible process of `sudo launchctl procinfo PID`, which is expected to be the command itself (the responsibility disclaim of owner decision D1 of 2026-11-22).
11. Change the executable after the plan: make a plan, then replace the executable of step 1 with a copy of itself (a new inode), and apply. Expected: the step is refused before the command runs, and no process of the producer starts.
12. Stop the agent while a command runs (`svalnir agent pause` does not stop a manual step, so send the signal to the service: `launchctl kill SIGTERM gui/$(id -u)/dev.po4yka.svalnir.agent`). Expected: the command and its family stop, the step is `UnknownOutcome`, and `svalnir operations acknowledge` is refused while a recorded process lives and accepted when none lives.
13. Regeneration: run the commands of step 4 again. Expected: each succeeds with a network and no manual step. Record the time and the downloaded bytes, which are the rebuild cost of the rule. For `mise.installs`, the pinned version of step 4 stays installed and the other version is gone.

**Not in this procedure**

The procedure runs no automatic operation: no grant of `RunOwnerOperation` exists in this build, so `uv.cache` stays at `manual_action_validated` until a later record covers the disk guard. A producer version, a macOS version, or a filesystem that no step ran on is `not_run` in the record and stays `proposed`.

## 14. Host validation records

This section has the case records of five runs on one host of the project owner. Runs 1 to 3 were made under the owner authorization of 2026-11-19: fixtures only, the `LaunchAgent` of the build installed and removed, and only files that the run made moved to the Trash. That authorization excluded each grant, each enabled guard, and each other application. Run 4 was made under the owner decisions 21 to 24 of 2026-11-20: fixtures only, no service loaded, no host setting changed, and a guard enabled only on a fixture state directory where no agent ran. In runs 1 to 4, no automatic action was possible. Run 5 was made under the owner decisions of 2026-12-01: fixtures in temporary directories and disposable test processes only, the `LaunchAgent` installed and removed, screenshots, and no system setting; its one automatic action stopped its own fixture application. The records follow section 12. The fields that each record of a run has are in the block of that run; a record of the table gives the fields that differ. A table also records each case of the run that did not run.

The evidence files are command records: the command, the UTC time, the standard output, the exit status, and the standard error, and the screenshots of the run. They are on the host of the owner, in the directory `.validation-evidence/` of the main checkout, which Git ignores. The repository does not keep them, so a contributor cannot read them; each record names this limit. No record has a reviewer. The evidence files of each later run are tracked in `docs/evidence/RUN/` (section 12, "Tracked evidence files"), and its records name them there.

### Host run 1: build of `3d8d3bb`

```yaml
source_revision: 3d8d3bb3d1871ea1c576adea980c00da9b78e8e4
artifact_digest:
  svalnir: sha256:128d6093f431ee0030a50e1b06a000f03d6b61887c812bdd4c4911476db91b1e
  svalnir-agent: sha256:fe9883bcf261e8afbfc637e356bc6d3355f1bc24042b2be39e053033578443a6
adapter_revision: svalnir.process.darwin 1; svalnir.filesystem; macos.process
environment_record: macOS 27.2.1 (26B131), Mac16,7, Apple M4 Pro, 14 cores, 48 GiB, Aqua session, System Integrity Protection enabled; cargo build --locked, dev profile, not signed, not packaged; memory pressure warning and 43.9 GiB of used swap during the run
effective_policy_and_grants: built-in template (schema_version 1), activated only where a manual plan needed a revision; no grant; no guard enabled; default state directory for the installed agent
seed_or_trace: null
reviewer: null
run_started_at: 2026-11-19T04:32:11Z
evidence_paths: [.validation-evidence/m3-host-validation-done.md, .validation-evidence/m3-host-validation-evidence/]
limitations: [one host, one run, debug build, not signed, label dev.svalnir.agent of the build before the identifier decision, evidence not tracked]
```

| `validation_id` | `case_id` | Case of the run | Status | Observed results |
| --- | --- | --- | --- | --- |
| VAL-10 | `host_read_only_commands_no_state_directory` | 1 | `passed` | 7 read-only commands exit 0; growth `not_collected` and swap rates `not_initialized`, each with its reason; no state directory made |
| VAL-14 | `flock_reported_by_fcntl_getlk` | 2 | `passed` | 4 lock tests passed on the host; between two processes `F_GETLK` gave `F_WRLCK` with `l_pid` -1 while a child held `flock`, and `F_UNLCK` with no holder |
| VAL-11 | `launch_agent_install_observation_mode` | 3 | `passed` | Definition as rendered, bootstrap status 0, the agent holds the coordinator lock, `observation_only` true, no guard enabled |
| VAL-11 | `doctor_reports_installed_agent` | 3 | `failed` | Defect D-2: `service.background_agent` `unknown` while the service ran, because the probe used the prefix `dev.po4yka.svalnir` and the label was `dev.svalnir.agent` |
| VAL-11 | `agent_only_operation_pause_resume` | 4 | `passed` | 10 minutes with no client, `runs = 1`, never exited; pause and resume in the status record of the agent in 1 s |
| VAL-11 | `install_while_loaded_restarts_agent` | 4 | `failed` | Defect D-1: `bootout` 0, then `bootstrap` 5, and the service stayed unloaded; a `bootstrap` 0.34 s later gave 0 |
| VAL-11 | `permanent_start_error_record` | 5 | `passed` | Exit 0, one start-failure record `configuration_invalid` with mode `0600` after two starts; `agent status` and `doctor` show it |
| VAL-11 | `explicit_uninstall` | 9 | `passed` | `launchctl print` 113, no definition file, no agent process, clean stop recorded, state directory kept |
| VAL-11 | `sleep_wake` | S | `not_run` | Needs the owner |
| VAL-05 | `manual_trash_fixture_transient_and_agent_queue` | 6 | `passed` | Fixture manifest: `svalnir-m3-fixture-transient-A.bin` (1048576 bytes) and `svalnir-m3-fixture-agent-queue-A.bin` (2097152 bytes), each with neighbors that did not change. Only the named entry moved, into the Trash of the user; the Trash transfer was not reported as reclaimed capacity; a second apply made no second operation; `evict` was refused for a `proposed` rule. Both executors: a transient coordinator and the agent through the queue |
| VAL-05 | `root_not_local_refusal` | 8 | `blocked` | The autofs mounts were empty and not writable, so no fixture file could be made |
| VAL-06 | `stop_own_child_graceful_and_force` | 7 | `passed` | Fixture child of the run, plain and ignoring `SIGTERM`: wait status 143 for a graceful stop and 137 for a force step after the grace period with the option; `Incomplete`, exit 4, with no force option. A refusal of `/bin/sleep` with exit 3 was seen, and its command record was overwritten, so that assertion has no evidence file |
| VAL-15 | `agent_idle_cost_characterization` | 3 | `not_run` | Characterization only, with no approved limit (section 10): 16.5 s of CPU in 678 s, footprint 7.8 MiB to 20 MiB, RSS 16 MiB to 30 MiB, debug build |

The run found seven defects, D-1 to D-7, in its record. Run 2 shows the correction of each for the case that showed it.

### Host run 2: release artifacts of `fe7e702`

```yaml
source_revision: fe7e702f25ce080e17f9ce6a6e0baa89c4ca9246
artifact_digest:
  svalnir-0.0.0-aarch64-apple-darwin.tar.gz: sha256:6e99d005857d3d744113adfa40614ec0d336a6856d3ab6b23e29ddc1d83f083b
  svalnir: sha256:2bce2f6ba623d52c22ec4f381494e7a1fdbe4a842938fbfaf3d43eef9d2bda94
  svalnir-agent: sha256:9896cd9d6b65cf4468d05ab4ac08dd7233992800fccf36b744bc026ba0ff7983
adapter_revision: svalnir.process.darwin 1; svalnir.filesystem; macos.process
environment_record: macOS 27.2.1 (26B131), Mac16,7, Apple M4 Pro, 14 cores, 48 GiB, Aqua session, System Integrity Protection enabled; rustc 1.100.0; binaries archive of scripts/package.sh, release profile, aarch64-apple-darwin, ad-hoc signature with the hardened runtime, no Developer ID, not notarized; memory pressure normal, warning for some minutes in case 7
effective_policy_and_grants: built-in template (schema_version 1), activated only where a manual plan needed a revision; no grant; no guard enabled; a new state directory with no authority record for the installed agent (SVALNIR_STATE_DIR)
seed_or_trace: null
reviewer: null
run_started_at: 2026-11-19T09:52:09Z
evidence_paths: [.validation-evidence/m3-host-validation-2-done.md, .validation-evidence/m3-host-validation-2-evidence/]
limitations: [one host, one run, ad-hoc signature, not installed through an installer, Svalnir.app not used, evidence not tracked]
```

| `validation_id` | `case_id` | Case of the run | Status | Observed results |
| --- | --- | --- | --- | --- |
| VAL-10 | `host_read_only_commands_no_state_directory` | 1 | `passed` | 8 read-only commands exit 0; growth `not_collected` and swap rates `not_initialized`; no state directory made |
| VAL-14 | `flock_reported_by_fcntl_getlk` | 2 | `passed` | 4 lock tests passed; between two processes `F_WRLCK` with `l_pid` -1, and `F_UNLCK` with no holder |
| VAL-11 | `launch_agent_install_observation_mode` | 3, 10 | `passed` | Definition as rendered with the label `dev.po4yka.svalnir.agent`, service running, the agent holds the lock, `observation_only` true, no guard enabled; nothing with the label `dev.svalnir.agent` made |
| VAL-11 | `doctor_reports_installed_agent` | 3 | `passed` | `service.background_agent` "A registration file is present"; its state stays `unknown`, and the row gives the reason |
| VAL-11 | `install_while_loaded_restarts_agent` | 4 | `passed` | 3 installs while the service was loaded, each exit 0 with a new PID and a clean stop of the earlier agent; a direct `bootstrap` after `bootout` still gives 5 |
| VAL-11 | `agent_only_operation_pause_resume` | 4 | `passed` | 10.6 minutes with no client, `runs = 1`; pause and resume in the status record of the agent in 1 s |
| VAL-11 | `permanent_start_error_record` | 5 | `passed` | Exit 0, one record with mode `0600` after two starts; `agent status` and `doctor` show it; `doctor` examines the state directory of the invocation |
| VAL-11 | `explicit_uninstall` | 9 | `passed` | `launchctl print` 113 for both labels, no definition file, no agent process, clean stop recorded, state directory kept |
| VAL-11 | `sleep_wake` | S | `not_run` | Needs the owner |
| VAL-11 | `crash_restart_logout_disabled_item_installed_identity_access` | 13 | `not_run` | Crash and `KeepAlive` restart, logout and login, a login item that the user disabled, and Full Disk Access of the installed agent identity |
| VAL-13 | `agent_log_plain_text_under_launchd` | 3, 9 | `passed` | 48 lines, 0 with a terminal escape sequence, 0 `WARN` or `ERROR`; no secret and no process argument in the log |
| VAL-05 | `manual_trash_fixture_transient_and_agent_queue` | 6 | `passed` | Fixture manifest: `svalnir-m3v2-fixture-transient-A.bin` (1048576 bytes) and `svalnir-m3v2-fixture-agent-queue-A.bin` (2097152 bytes), with neighbors that did not change. Only the named entry moved; the Trash transfer was not reported as reclaimed capacity; a second apply made no second operation; `evict` was refused for a `proposed` rule |
| VAL-05 | `root_not_local_refusal` | 8 | `blocked` | No network filesystem, and the autofs maps had no fixture file |
| VAL-04 | `queued_request_result_has_recorded_observation` | 7 | `passed` | 7 of 7 waited results of queued requests have `resource_effects`; `Incomplete`, exit 4, for a graceful request that the process ignored; a repeated apply returns the first operation |
| VAL-06 | `stop_own_child_graceful_and_force` | 7 | `passed` | Fixture children of the run, plain and ignoring `SIGTERM`, through a transient coordinator and the agent queue: wait status 143 and 137; a force step only with the option and after the grace period; `Incomplete` with no force option; `/bin/sleep` refused with exit 3 and no signal |
| VAL-03 | `rearm_refused_with_no_incident` | 11 | `passed` | The queued request completed as rejected with `incident_not_found` at admission; no `incident_usage` row |
| VAL-10 | `history_and_result_views_agree_with_contract` | 6, 7 | `passed` | The note of `history` agrees with its output; no capacity note on a stop result; `work` null for a client that did not execute the operation |
| VAL-10 | `gui_state_changing_actions` | 12 | `not_run` | The run did not drive the GUI |
| VAL-15 | `agent_idle_cost_characterization` | 3, 4 | `not_run` | Characterization only, with no approved limit: 1.24 s of CPU in 611 s idle, footprint 6.1 MiB to 11 MiB, RSS 16.3 MiB to 25.7 MiB, release build |
| VAL-16 | `release_artifacts_layout_and_adhoc_signature` | Build | `not_run` | `scripts/package.sh` exit 0, and `scripts/check-artifacts.sh` passed. The family needs signed installed artifacts, so this run does not satisfy it |

The run found no new defect.

### Host run 3: GUI actions on the release artifacts of `186498a`

The run drove the window of `Svalnir.app` with fixtures only, under the owner answer "Yes, after the code changes" of 2026-11-19 for the host case of the GUI actions. The window, the CLI, and the agent came from the artifacts of one `scripts/package.sh` run. The fixture application `SvalnirHostFixture.app` (identifier `invalid.svalnir-m3gui.fixture`) was made, started, and waited for by the run, so each stopped process was a child of the run. The run applied the built-in template to a fixture state directory only, because the window builds a stop plan only with a revision in effect; the template enables no guard and gives no grant.

```yaml
source_revision: 186498a7a02a8b6ccad2447f09b0a2a8e23597da
artifact_digest:
  svalnir-0.0.0-aarch64-apple-darwin.tar.gz: sha256:b94218ca444bdda3c9f8c2c3afbddca604cb40267c437fac89adf31e65ab8f60
  svalnir-0.0.0-aarch64-apple-darwin-app.zip: sha256:b5232c4ed4cbf8669d5a57775b7d516ffdada54f97f4689095e98c3c72d9d8a0
adapter_revision: null
environment_record: macOS 27.2.1 (26B131), Mac16,7, Apple M4 Pro, 48 GiB, Aqua session, System Integrity Protection enabled; rustc 1.100.0; release artifacts of scripts/package.sh, ad-hoc signature with the hardened runtime, no Developer ID, not notarized; the window executable of Svalnir.app started directly with SVALNIR_STATE_DIR; memory pressure normal and warning, 57.7 GB of used swap
fixture_manifest: SvalnirHostFixture.app (invalid.svalnir-m3gui.fixture, LSUIElement, ad-hoc signature, 64 MiB of its own memory, option refuse-quit); a state directory with no agent and a new state directory for the installed agent, both in the scratchpad of the run
effective_policy_and_grants: built-in template (schema_version 1) applied to the fixture state directory of the agent; both guards not enabled; no grant; agent in observation mode
seed_or_trace: null
reviewer: null
run_started_at: 2026-11-19T12:35:18Z
evidence_paths: [.validation-evidence/m3-host-gui-done.md, .validation-evidence/m3-host-gui-evidence/]
limitations: [one host, one run, ad-hoc signature, not installed through an installer, input through a computer-use tool, keyboard operation and accessible labels not examined, evidence not tracked]
```

| `validation_id` | `case_id` | Case of the run | Status | Observed results |
| --- | --- | --- | --- | --- |
| VAL-10 | `gui_pause_refused_with_no_journal` | N2 | `passed` | With no state directory, the pause of Automation is refused as unavailable with the reason; no file is made |
| VAL-10 | `gui_direct_authority_write_with_no_agent` | N1 | `passed` | With a journal and no agent, pause and resume write the authority record directly; the state line names the path; the CLI reads the same record |
| VAL-10 | `gui_direct_authority_write_after_uninstall` | N3 | `passed` | The same on the journal of the agent after `agent uninstall` |
| VAL-10 | `gui_screens_show_live_data_with_agent` | a | `passed` | Each screen shows live data and no error state while the agent runs |
| VAL-10 | `gui_pause_resume_through_agent` | b | `passed` | Pause and resume from Automation with the path "agent holds the coordinator lock"; the window and the CLI agree on the authority record |
| VAL-06 | `gui_manual_stop_own_fixture_application` | c | `passed` | The dialog lists exactly the verified member of the instance of the fixture application and agrees with the sealed plan; the exit is verified (`ExitVerified`); History shows the detail |
| VAL-06 | `gui_cancel_during_graceful_wait` | d | `passed` | Third try. The fixture refuses the quit request; a cancel from History gives `Incomplete` with `StillRunning` and a durable stop fence |
| VAL-10 | `gui_rearm_control_with_no_incident` | e | `passed` | With no open incident, the rearm control is not offered |
| VAL-10 | `gui_diagnostics_two_lists` | f | `passed` | The "Agent" list comes from the status record and the "This window" list from the probes of the role `window`; defect D-8 |
| VAL-10 | `gui_history_filter_and_sort` | g | `passed` | Filter and sort order on the records of the run; defect D-10 |
| VAL-13 | `no_system_notification_posted` | h | `passed` | No system notification; the `doctor` row `agent_notifications` is `unsupported`. Observation O-5: the window links the User Notifications framework through the GPUI platform crate and opens a client at launch, which the system refuses; the window posts nothing |
| VAL-11 | `agent_log_location` | i | `passed` | The agent writes `~/Library/Logs/Svalnir/agent.log` in plain text with no terminal escape sequence |
| VAL-11 | `explicit_uninstall` | U | `passed` | `agent uninstall` exits 0; proof of removal as in runs 1 and 2 |
| VAL-10 | `gui_dark_theme_reduce_motion` | T | No status | Captured with `--appearance dark --reduce-motion`; only the History capture was examined, so the case has no result and is not in the count |
| VAL-10 | `gui_enable_disable_guard` | — | `not_run` | The revision gives each guard no action class, so the window offers no enable control |
| VAL-10 | `gui_stop_waiting_for_admission` | — | `not_run` | Needs an agent that does not serve the queue; outside the scope of the run |

The count is 13 `passed`, 0 `failed`, and 2 `not_run`; case T is captured only and has no status. No automatic action occurred: the journal of the agent has only the three stop operations and the four requests (three `Apply`, one `Cancel`) of the run. The record makes no family and no gate pass: each family above has required parts that the run did not exercise, for example keyboard operation, focus, and accessible labels for VAL-10, and process identity replacement and force escalation for VAL-06.

The run found four defects:

| ID | Defect |
| --- | --- |
| D-8 | Diagnostics showed the journal size limit as 17.6 TB, the SQLite default page limit of the read-only connection of the window, in place of the 64 MiB limit of the agent. The label "Size of limit" was not clear |
| D-9 | The button row of the stop confirmation was wider than the dialog with a long application name |
| D-10 | In History, the state line of a cancel overflowed the State column and covered the next column |
| D-11 | The sidebar and the status line said "Agent reporting" for up to 90 s after a clean stop of the agent, because the state came from the age of the status record only |

Commit `2e3e6f9` corrects the four defects, each with a regression test: the read-only open of the journal applies the page limit of the writer through one shared function, and the row has the label "Size and size limit" (D-8); a button that fits its container (`ActionButton::fit()`) and a dialog footer that wraps keep the button row inside the dialog ([DESIGN.md](../DESIGN.md) §7) (D-9); the state cell of History wraps inside its cell (D-10; a later change, not examined on a host, limits the row to two lines of the sentence and shows the full line in the detail view); a status record with the run state stopped gives `AgentState::Stopped` at each age, and a running record keeps the freshness rule (D-11). Run 4 examined the corrections.

### Host run 4: debug build of `e02677c` with fixtures

The run used the client, the CLI, and the agent of one debug build with the feature `test-support`, with fixtures only. Each process had a temporary home directory (`HOME` and `SVALNIR_TEST_ACCOUNT_HOME`) and a temporary state directory. No service was loaded and no host setting changed. The run had two passes. In the first, the request for screen control was refused, so the run used window captures, launch options, and the CLI, and nine cases were `blocked`. In the second, after the owner answer "Yes, rerun blocked", screen control was granted, and the run did the nine cases with input in the Svalnir window, the menu of its menu bar item, and its dialog only. The table gives the status of each case after both passes.

```yaml
source_revision: e02677c45139ee67886ff7c347571083ea0c1b22
artifact_digest: null
adapter_revision: null
environment_record: macOS 27.2.1 (26B131), Mac16,7; rustc 1.100.0; debug build of cargo build -p svalnir-agent -p svalnir-cli -p svalnir-gui --features svalnir-agent/test-support --locked (built twice, identical digests); the window executable in an ad-hoc signed bundle dev.po4yka.svalnir, the agent with its linker signature, both started directly; no Developer ID, not notarized; 79 GiB free on the startup volume
fixture_manifest: fourteen fixture roots, each with a home directory (mode 0700) and a state directory, in the scratchpad of the run; disk-requested.toml (profile balanced, disk guard requested with warn_below 2GiB, memory guard not requested) on roots where no agent ran; the template (schema_version 1) on the root of the stop cases; SvalnirRun4Fixture.app (invalid.svalnir-run4.fixture, LSUIElement, ad-hoc signature, 64 MiB of its own memory, option refuse-quit), started twice by the run
effective_policy_and_grants: a revision that requests the disk guard, enabled and disabled with no agent on that root; elsewhere no revision or the template with no guard enabled; no grant while an agent ran
seed_or_trace: SVALNIR_TEST_DIALOG_KIND, one urgent kind for each dialog agent
reviewer: null
run_started_at: 2026-11-20T05:20:05Z
evidence_paths: [.validation-evidence/m3-host-run-4-done.md, .validation-evidence/m3-host-run-4-evidence/]
limitations: [one host, one run in two passes, debug build, ad-hoc signature, input through a computer-use tool, fixture data for three rows, keyboard operation and accessible labels not examined, evidence not tracked]
```

| `validation_id` | `case_id` | Case of the run | Status | Observed results |
| --- | --- | --- | --- | --- |
| VAL-10 | `status_item_without_window` | R4-1 | `passed` | With no window, the item shows the capacity grid, the memory pressure, the agent state, and the pause state; the client has no Dock icon; Open Svalnir opens the window; Quit Svalnir ends the client |
| VAL-10 | `status_item_pause_resume` | R4-2a | `passed` | Pause and resume from the item menu with the agent running; the item, Automation, and `agent status` agree; defect D-13 |
| VAL-10 | `gui_and_cli_agree_on_pause_with_agent` | R4-2b | `passed` | A CLI pause and resume with the agent running: Automation and `agent status` show the same state |
| VAL-10 | `enable_refused_with_no_journal` | R4-3a | `passed` | `policy enable` with no state directory exits 3 with `no_active_policy_revision` and makes no file |
| VAL-10 | `gui_pause_with_no_state_directory` | R4-3b | `passed` | With no state directory and no agent, the window pause makes the state directory (mode 0700) and the journal and writes the record directly; resume the same; the CLI reads each state |
| VAL-10 | `private_state_directory_shared_reading` | R4-3c | `passed` | The CLI makes the state directory with mode 0700; the window shows the same pause at its next read |
| VAL-10 | `gui_enable_disable_guard` | R4-4a | `passed` | Enable with a confirmation that names the revision and the action class, and disable, from the window with no agent; the CLI reads each state |
| VAL-10 | `gui_guard_enable_control_and_reading` | R4-4b | `passed` | The window shows a CLI enable and disable at its next read |
| VAL-10 | `gui_stop_waiting_for_admission` | R4-5 | `passed` | With the agent held by `SIGSTOP`, the stop of the fixture application shows "Waiting for admission" with a counter; after `SIGCONT` the agent admits it and the exit is observed; defect D-14 |
| VAL-06 | `gui_cancel_during_graceful_wait_live` | R4-6a | `passed` | Cancel from History of a running stop: a durable stop fence, `Incomplete`; the row shows two lines with an ellipsis, the detail the full sentence; defects D-15 and D-16 seen on the way |
| VAL-10 | `gui_history_state_line_fixture` | R4-6b | `passed` | Fixture data: the same layout |
| VAL-10 | `gui_history_tooltip_on_cut_line` | R4-6c | `passed` | The cut line has a tooltip with the sentence; defect D-17 |
| VAL-10 | `gui_history_no_tooltip_on_short_line` | R4-6d | `not_run` | No line that fits was reachable |
| VAL-10 | `diagnostics_journal_size_label` | R4-7a | `passed` | "Size and size limit: 163.8 KB of 67.1 MB" (64 MiB) |
| VAL-10 | `stop_dialog_buttons_fit` | R4-7b | `passed` | Fixture data and live: the buttons stay inside the dialog |
| VAL-10 | `history_state_cell_fits` | R4-7c | `passed` | Fixture data and live: the state line stays in its column |
| VAL-10 | `agent_stopped_state` | R4-7d | `passed` | After a clean stop, the window shows "Agent stopped" at its next read |
| VAL-10 | `gui_diagnostics_notification_line` | R4-8 | `passed` | The agent list shows "Dialog for urgent notices, no banner"; the window list shows the probes |
| VAL-13 | `urgent_dialog_memory_pressure_critical` | R4-9a | `passed` | The dialog shows within 1 s from the ad-hoc signed debug agent, with the header and one sentence, no path; it closes after 60 s with no click; `doctor` 1 posted, 0 failed |
| VAL-13 | `urgent_dialog_incident_budget_exhausted` | R4-9b | `passed` | As R4-9a |
| VAL-13 | `urgent_dialog_automatic_operation_not_completed` | R4-9c | `passed` | As R4-9a |
| VAL-13 | `urgent_dialog_closes_on_ok` | R4-9d | `passed` | OK closes the dialog before the timeout; `doctor` 1 posted, 0 failed |
| VAL-10 | `gui_light_theme` | R4-10a | `passed` | Automation, Diagnostics, History, Applications, and the stop dialog |
| VAL-10 | `gui_dark_theme` | R4-10b | `passed` | The same screens with `--appearance dark`; the item in the dark menu bar not covered |
| VAL-10 | `gui_increase_contrast` | R4-11a | `not_run` | Needs a system setting |
| VAL-10 | `gui_voiceover` | R4-11b | `not_run` | Needs a system setting |
| VAL-10 | `gui_reduce_motion_system` | R4-11c | `not_run` | Needs a system setting; captures with `--reduce-motion` have no status |
| VAL-11 | `sleep_and_wake` | R4-11d | `not_run` | Needs a host sleep |

The count is 23 `passed`, 0 `failed`, and 5 `not_run` (R4-6d and R4-11a to R4-11d). The first pass alone had 14 `passed`, 9 `blocked`, and 4 `not_run`; the second pass did the nine `blocked` cases and added R4-6d. Three `passed` rows (R4-6b, R4-7b, R4-7c) use fixture data of the client. No automatic action occurred, each stopped process was a fixture application of the run, and no guard was enabled while an agent ran. The dialog `memory_pressure_critical` was shown three times, one more than the two shows that the cases needed, because one closed by its timeout while the access request was open.

The three urgent dialogs of the agent showed on this host from the ad-hoc signed debug agent with its linker signature, started directly with the trigger `SVALNIR_TEST_DIALOG_KIND` of a debug build with the feature `test-support`. The run did not examine the dialog of a release build, of an agent in `Svalnir.app`, of an agent under `launchd`, or of an incident of the controller. The menu bar item was examined on this host in the light menu bar with a debug build of the client in an ad-hoc signed bundle; the dark menu bar, Increase Contrast, and VoiceOver were not examined.

The record makes no family and no gate pass: each family above has required parts that the run did not exercise, for example keyboard operation, focus, and accessible labels for VAL-10, process identity replacement and force escalation for VAL-06, and the dialog of an installed signed agent for VAL-13.

The run found six defects:

| ID | Defect |
| --- | --- |
| D-12 | The sidebar and the status line show "Agent no journal" and "Agent no status", because they join "Agent" and a noun label |
| D-13 | After a resume from the menu bar item, its menu says "Pause request: Accepted" |
| D-14 | In Applications, the state of a stop action ("Waiting for admission" and its sentence) is cut at the right edge of the table |
| D-15 | "Stop…" stays active while its confirmation is open, so a second press opens a second confirmation of the same group |
| D-16 | The Applications row says an operation "ended in the state Partial" when the journal state is `Incomplete` |
| D-17 | The tooltip of a cut History state line is one line and is cut at the right edge of the window |

The run shows the corrected behavior of D-8 to D-11 of commit `2e3e6f9`: D-8 (live), D-9 (fixture data), D-10 (fixture data and live), and D-11 (live).

Commits `23f9213` and `b7b5390` correct D-12 to D-17, each with a regression test, and no host run examined the corrections: the sidebar and the status line show "Agent has no journal" and "Agent has no status record", and the menu bar item keeps its "Agent: VALUE" line (D-12); the line of the last request of the item is named after the last command, for example "Resume request: Accepted" (D-13); the state of a stop is a short state line in a row below the group that spans the table, with a Details button that opens the full line (D-14); the window has at most one stop confirmation, and each stop control is off while one is open, with the reason in the row of the group (D-15); a settled stop names the operation state of the journal, for example `Incomplete` (D-16); and the tooltip of a cut state line has a maximum width of 320 px, and its text wraps (D-17).

### Host run 5: release artifacts and a debug build of `1b7a031`

The run was made under the owner decisions of 2026-12-01: fixtures in temporary directories, disposable test processes, install and removal of the `LaunchAgent` through `agent install` and `agent uninstall`, and screenshots; no real data of the user or of another application, no system setting, and no user account. The run of section 13 for `xcode.inactive-derived-data` needs a dedicated account and did not run (case R5-8). The run used three builds of `1b7a031`, the head of `main` at its start:

- the release artifacts of `scripts/package.sh` for the installed workflow and the menu bar item (R5-1, R5-2, R5-4);
- a debug build with the feature `test-support` for the urgent dialogs and the memory guard (R5-3, R5-5);
- a fixture build for the disk guard (R5-6): the same debug build with one local change that was never committed, which gives the layout `derived-data-project-v1` the state `automatic_eviction_validated` with the reference `host-run-5-fixture-build-not-a-promotion`. The agent binary has no way to take a fixture lifecycle state at run time: only a test registry has `ReviewedRules::with_fixture_lifecycle`. Section 9 calls such a build a distinct artifact; it is not a promotion and is not evidence for the shipped build.

DEV-05 (a separate label for a debug build) was not on `main`, and no service of the label `dev.po4yka.svalnir.agent` existed before the run (`launchctl print` 113), so each install used that label, one at a time, with a state directory in the scratchpad of the run. A memory guard and a disk guard were enabled only on fixture state directories with an agent that the run started directly; the disk guard had the temporary home directory of the run as its only root.

```yaml
source_revision: 1b7a031171ec0f3b5b75adcd1d491a32d7095fda
artifact_digest:
  svalnir-0.0.0-aarch64-apple-darwin.tar.gz: sha256:83808815a19c03eb2d593e7782d985f238ca98c62a91b01cb907c838bf67ae5d
  svalnir-0.0.0-aarch64-apple-darwin-app.zip: sha256:c8c7388818cf57447c8b67fce58c8aaa1291279d0466df61e1199f3a18e610ac
  svalnir: sha256:c6fee036de334a353fdbe10e2f8c3ce0f091cd2d2aaabe0a8bd644dc97276794
  svalnir-agent: sha256:29b7693f8a2e05796b07f7f6acdc5e01e4f2ea702191b638de6c143e67356fd6
  svalnir-agent (debug, test-support): sha256:ae716a867f8647022818f31c826f9997e0424e241a279a6ee8343eadbc37bbec
  svalnir-agent (fixture build): sha256:786e987ac716538fdca14a1a246a26820e90627bf19b9515028f2e449e4ead2a
adapter_revision: svalnir.process.darwin; macos.sysctl 1
environment_record: macOS 27.2.1 (26B131), Mac16,7, Apple M4 Pro, 48 GiB, Aqua session, light appearance, System Integrity Protection enabled; rustc 1.100.0; release artifacts of scripts/package.sh with an ad-hoc signature and the hardened runtime, no Developer ID, not notarized; the debug and fixture builds with their linker signature; memory pressure warning for most of the run; 68 GiB to 104 GiB free on the startup volume; other sessions of the owner built at the same time
fixture_manifest: SvalnirRun5Fixture.app (invalid.svalnir-run5.fixture, LSUIElement, ad-hoc signature, 320 MiB of its own memory, option refuse-quit, ends by itself after 900 s), started by the run; four DerivedData project directories with three units of 1 MiB each, their workspaces, and times 30 days back, below a temporary home directory; state directories in the scratchpad of the run
effective_policy_and_grants: R5-2 to R5-4 no revision and no guard; R5-5 one revision with the memory guard (one application budget for the fixture, eligible_groups empty, max_applications_per_incident 1, grace_period 10s, allow_force_quit true) and its grant (RequestApplicationExit, ForceApplicationExit); R5-6 two revisions with the disk guard (approved_rules xcode.inactive-derived-data, item limits 1, 2, and 3) and their grant (EvictRegenerableData)
seed_or_trace: SVALNIR_TEST_DIALOG_KIND in the EnvironmentVariables of the installed definition, one urgent kind for each load
reviewer: null
run_started_at: 2026-12-01T07:07:48Z
evidence_paths: [.validation-evidence/m3-host-run-5-evidence/]
limitations: [one host, one run, ad-hoc signature, not installed through an installer, input through a computer-use tool, the definition of R5-3 changed by the run after agent install, the fixture build of R5-6, global pressure warning and not normal in R5-5, evidence not tracked]
```

| `validation_id` | `case_id` | Case of the run | Status | Observed results |
| --- | --- | --- | --- | --- |
| VAL-16 | `release_artifacts_layout_and_adhoc_signature` | R5-1 | `not_run` | `scripts/package.sh` exit 0 and `scripts/check-artifacts.sh` "agree with the layout contract". The family needs signed installed artifacts |
| VAL-11 | `launch_agent_install_release_artifacts` | R5-2a | `passed` | `agent install --yes` of the binaries archive, exit 0: label `dev.po4yka.svalnir.agent`, program in `bin/` of the archive, mode observation; service running, `runs = 1`, the agent holds the coordinator lock |
| VAL-11 | `agent_only_operation_clients_closed` | R5-2b | `passed` | After Quit Svalnir and with no CLI process, three readings in 3.5 minutes: the status record written again each time (08:02:19Z, 08:03:52Z, 08:05:21Z), the same PID, the lock held by the agent |
| VAL-11 | `service_manager_restart_lifecycle_record` | R5-2c | `passed` | `launchctl kickstart -k`, exit 0: `runs = 2`, a new PID, last exit code 0; the lifecycle record has the clean stop (`last_stop` 08:05:54.94Z), the new start (08:05:57.11Z), and `unclean_stops` 0; the log has "stopped signal=Terminate" and "started" |
| VAL-11 | `explicit_uninstall` | R5-2d | `passed` | `agent uninstall --yes` exit 0; `launchctl print` 113, no definition file, no agent process; the state directory (mode 0700) and the log stay; the lifecycle record has `stopped_cleanly` true |
| VAL-13 | `agent_log_plain_text_under_launchd` | R5-2e | `passed` | 19 lines of the release agent, 0 with a terminal escape sequence, 0 `WARN` or `ERROR` |
| VAL-13 | `installed_test_build_without_trigger_shows_no_dialog` | R5-3a | `passed` | The installed debug agent with no `SVALNIR_TEST_DIALOG_KIND`: `doctor` `agent_notifications` `unsupported`, with the test-build detail |
| VAL-13 | `urgent_dialog_installed_memory_pressure_critical` | R5-3b | `passed` | The agent under `launchd` shows the dialog 2 s after the load: "Svalnir: Memory pressure is critical" and the sentence of run 4; `doctor` `available`, 1 posted, 0 failed |
| VAL-13 | `urgent_dialog_installed_incident_budget_exhausted` | R5-3c | `passed` | The dialog within 1 s of the fixture notice, with the text of run 4; 1 posted, 0 failed |
| VAL-13 | `urgent_dialog_installed_automatic_operation_not_completed` | R5-3d | `passed` | Third load: the dialog within 1 s of the fixture notice, with the text of run 4; 1 posted, 0 failed. The fixture notice came 44 s after the load; at the two earlier loads it came within 1 s |
| VAL-13 | `urgent_dialog_installed_closes_after_timeout` | R5-3e | `passed` | With no input at the host (idle time from 12 s to 71 s), the dialog shown at 09:07:01Z closed at 09:08:01Z |
| VAL-13 | `urgent_dialog_stays_until_timeout_or_ok` | R5-3f | `failed` | Defect D-21: five of seven observed shows closed 1 s to at most 39 s after they showed, with no click of the run and no cancel in the code |
| VAL-10 | `status_item_release_build_with_installed_agent` | R5-4a | `passed` | `Svalnir.app` of the release artifacts with the installed release agent, light menu bar: the inline grid, the dot and "Warning" for the memory pressure; menu "Disk: … used of 994.7 GB, 90%", "Memory pressure: Warning", "Agent: reporting", "Automation: Not paused", the two pause controls, Open Svalnir, Quit Svalnir |
| VAL-10 | `status_item_pause_resume_release` | R5-4b | `passed` | "Pause automation for 1 hour": the item shows "Automation: Paused" and "Pause request: Accepted"; `agent status` paused until 09:00:20Z. "Resume automation": "Resume request: Accepted" (the correction of D-13), `agent status` not paused |
| VAL-10 | `status_item_without_window_release` | R5-4c | `passed` | After the close button: the client runs on with the type `UIElement`; the item menu has the same lines; "Pause until resumed" gives an indefinite pause in `agent status`, and the resume ends it; Open Svalnir opens the window, and Automation shows "Not paused" and the path "the agent holds the coordinator lock" |
| VAL-10 | `status_item_quit` | R5-4d | `passed` | Quit Svalnir: no `svalnir-gui` process, and the item leaves the menu bar |
| VAL-10 | `status_item_dark_menu_bar` | R5-4e | `not_run` | Needs a system setting |
| VAL-10 | `status_item_increase_contrast` | R5-4f | `not_run` | Needs a system setting |
| VAL-10 | `status_item_voiceover` | R5-4g | `not_run` | Needs a system setting |
| VAL-06 | `memory_budget_graceful_then_force_fixture` | R5-5a | `passed` | Fixture PID 7280 (child of the run), footprint 330 MB, budget stop 192 MiB. The agent admits an automatic plan of the trigger class `application_budget` at 09:11:33.7Z; the quit request at 09:11:35Z is refused by the fixture; `StillRunning` at 09:11:45.3Z, after the grace period of 10 s; the force step and `ExitVerified` at 09:11:45.8Z; operation `Completed`, origin agent; defect D-18 |
| VAL-03 | `memory_budget_incident_budget` | R5-5b | `passed` | One incident, `slots_used` 1, `slots_remaining` 0, one usage row; the guard is `recovering` after the exit |
| VAL-10 | `memory_budget_history_entry` | R5-5c | `passed` | `history`: one record, "Completed  stop: force_after_grace", origin agent, with the memory pressure before and after |
| VAL-06 | `memory_budget_signals_only_the_fixture` | R5-5d | `passed` | The journal has one operation with one target, the fixture instance; no other process was a candidate (no eligible group) |
| VAL-05 | `disk_guard_automatic_eviction_fixture` | R5-6a | `blocked` | Defects D-19 and D-20: each of the 12 fixture units is skipped with `retention_not_elapsed` and `activity_unknown`, so no unit is a candidate on this host |
| VAL-05 | `disk_guard_incident_with_no_eligible_target_removes_nothing` | R5-6b | `passed` | Warning band: phase `warning`, no incident. Below `reclaim_below`: an incident, phase `blocked` with `candidates_not_prepared` and `no_eligible_target`, no operation, `history` "No operation is recorded", and the 24 fixture files stay |
| VAL-05 | `xcode_promotion_script_refuses_owner_account` | R5-8 | `passed` | `scripts/xcode-promotion-run.sh` in this account stops at its first check ("in the group admin"), exit 1, and makes no directory |

The count is 20 `passed`, 1 `failed`, 1 `blocked`, and 4 `not_run`. No automatic action other than R5-5a occurred, and the only process that a Svalnir component signaled was the fixture of R5-5. No file of the user was removed or moved: the disk guard had no candidate, and no manual plan was applied. The record makes no family and no gate pass: VAL-06 has no identity replacement case, VAL-13 has no signed installed agent and no incident of the controller, VAL-05 has no eviction, and VAL-10 has no keyboard, focus, or accessible-label case.

Notes of the run:

- R5-2 and R5-4 ran together: the window and the item of the release client were the clients that the run closed in R5-2b.
- The window started from `Contents/MacOS` had no registration with Launch Services, so the computer-use tool refused input to it. The run started it again with `open -n --env SVALNIR_STATE_DIR=…` on the bundle.
- R5-3 changed the definition that `agent install` wrote: it added `EnvironmentVariables` with `SVALNIR_TEST_DIALOG_KIND`, unloaded the service, and loaded it again with `launchctl`, once for each kind, because the definition has no key for an environment variable.
- R5-5: the budget trigger was `qualifying` from 09:10:07Z and the plan came at 09:11:33Z, 86 s later, with `over_limit_for` 20 s; the fixture was over the limit from 09:09:05Z. The run did not find the cause; the agent samples the applications at its sample interval.
- R5-6: the manual plan of the fixture build (`clean plan --mode evict`, not applied) showed the same reasons as the guard.

The run found five defects:

| ID | Defect |
| --- | --- |
| D-18 | The result of an application stop counts one target two times: the target result of the graceful step (`StillRunning`) and that of the force step (`ExitVerified`). `effects.still_running` is 1 and `effects.exit_verified` is 1, and `history` and `operations show` say "1 exit observed, 1 still running", for one application whose exit is verified. Corrected by commit `06e25e0`, with regression tests and no new host run: each count of effects counts one result for each target or member, the last one except a skip of a step that did not run ([ACTION_CONTRACTS.md](ACTION_CONTRACTS.md) section 9), so this stop gives "1 exit observed" |
| D-19 | The age of a unit of `xcode.inactive-derived-data` is the newest modification time and status change time (`ctime`) of its content, and `touch` sets the `ctime` to now. So the `touch` method of step 12 of the procedure of section 13 cannot make a unit old enough, and no fixture that a host run makes can be a candidate. This change corrects step 12 and the owner checklist: the age is a wait of 14 days |
| D-20 | A process of the user whose executable file was removed or replaced (here two `rtk` processes and `watchman`; `proc_pidpath` gives `ENOENT`) makes the process inventory of the rule incomplete, so `xcode.inactive-derived-data` gives `activity_unknown` for each unit while such a process runs. This agreed with the text of [CLEANUP_RULES.md](CLEANUP_RULES.md) section 11, and it blocks the rule on a developer host where a package manager replaced a running tool. Corrected by commit `7df32d9` under the owner decision of 2026-12-01, with regression tests and no new host run: for such a process, the producer inventory and the use check read the text image of the process (the first memory region that maps a file with the execute permission, `PROC_PIDREGIONPATHINFO`); the producer inventory takes the executable name from its path, and the use check compares it by identity ([CLEANUP_RULES.md](CLEANUP_RULES.md) sections 6 and 11). The process makes the evidence unknown only when its text image cannot be read, has no path (producer inventory), or has a link at a path that the check cannot verify (use check). The process inventory of `project.dependency-directory` and of `homebrew.cleanup` (section 12 of the same document) does not have this correction: such a process still makes their activity unknown |
| D-21 | The urgent dialog closed before the timeout of 60 s in five of seven observed shows (after 1 s, 1 s, 2 s, and 11 s, and one after at most 39 s), with no click of the run; one of the five was from the same debug agent started directly, so `launchd` is not the cause. One show stayed 60 s, and one closed within 63 s with no finer reading. The code calls `CFUserNotificationDisplayNotice` with 60 s and does not cancel it; the show that stayed 60 s had no input at the host. The cause is not established; input of the person at the host is possible. The shows of run 4 stayed 60 s. Examined in the code after the run, with no change of behavior: the agent makes one call for each admitted urgent notice, keeps no reference to the dialog, calls no cancel, and showed one post for each show; the dialog of the agent started directly closed while that agent ran on for 96 s. So the code has no cause, and the probable cause is input at the host, which the dialog receives when it takes the key focus. [INTERFACES.md](INTERFACES.md) section 4 (row "System notifications") records what the code guarantees and what it cannot. A host run with no input during each show can establish the cause |
| D-22 | The procedure of section 13 for `xcode.inactive-derived-data` uses up its aged units: step 16 removes each eligible unit except the replaced one, so steps 17 and 18 have no plan, and step 19 builds each project again, so no unit is 14 days old at steps 20 to 23. The independent review of the script of case R5-8 found it. The script stops after step 19 for a second wait of 14 days, and notes a step 17 or 18 with no plan; owner decision of 2026-12-02: step 15 also makes a reserve project with an aged unit, which a path exclusion protects at step 16 and which the procedure releases before step 17 (`REL-01`; section 13 and the script have the change, which is not run on a host) |

### Fuzz runs of VAL-14

Fuzz run 1 (2026-12-02, `REL-11`): each target of `fuzz/` ran for 1200 s (`-max_total_time=1200`) from its seeds, with the limits of [fuzz/README.md](../fuzz/README.md) (`-rss_limit_mb=2048 -timeout=10 -max_len=65536`), one process for each target and at most half of the CPU cores of the host, with `cargo-fuzz` 0.13.2 and the nightly toolchain with `cargo` 1.102.0 of 2026-11-11 for `aarch64-apple-darwin`, on one Apple silicon host with macOS 27.2 (Darwin 27.2.0). The working corpus and the artifacts were outside `seeds/` and are not tracked. The last four targets are new in `7e34ce5` (the review of the decoders of [fuzz/README.md](../fuzz/README.md)); a build of the agent and the tests ran on the other cores of the host during their runs.

| Target | Revision | Start (UTC) | Executions | Coverage (`cov`, `ft`) | Peak RSS | Result |
| --- | --- | --- | --- | --- | --- | --- |
| `config_parse` | `9407dca` | 07:03:20 | 2 825 974 | 4145, 14002 | 573 MB | No crash, no timeout, no memory limit |
| `plan_document` | `9407dca` | 07:03:19 | 3 334 070 | 4475, 10872 | 720 MB | No crash, no timeout, no memory limit |
| `journal_records` | `9407dca` | 07:03:20 | 1 094 605 | 3395, 9181 | 475 MB | No crash, no timeout, no memory limit |
| `helper_request` | `9407dca` | 07:03:20 | 4 293 937 | 2857, 6935 | 500 MB | No crash, no timeout, no memory limit |
| `helper_response` | `9407dca` | 07:03:19 | 4 233 437 | 2648, 6516 | 550 MB | No crash, no timeout, no memory limit |
| `grammars` | `9407dca` | 07:03:19 | 6 664 604 | 147, 246 | 136 MB | No crash, no timeout, no memory limit |
| `process_arguments` | `7e34ce5` | 07:31:33 | 1 890 008 | 205, 590 | 114 MB | No crash, no timeout, no memory limit |
| `git_index` | `7e34ce5` | 07:31:34 | 1 856 006 | 208, 750 | 443 MB | No crash, no timeout, no memory limit |
| `property_lists` | `7e34ce5` | 07:31:34 | 1 820 465 | 906, 2184 | 246 MB | No crash, no timeout, no memory limit |
| `tool_outputs` | `7e34ce5` | 07:31:34 | 1 655 816 | 2159, 6894 | 399 MB | No crash, no timeout, no memory limit |

A run of 1200 s with no failure is not proof that a decoder has no defect. It shows only that the inputs that the fuzzer made in that time gave no panic, no failed property, no timeout, and no memory limit.

### What the records support

Each gate of section 9 stays unverified. A record with `passed` is evidence for its case only, on one host, one macOS version, and one build. The cases are partial evidence for:

- G-02 through VAL-04 and VAL-05: the manual Trash path of the two executors, with no permanent removal and no eviction.
- G-03 through VAL-03, VAL-04, and VAL-06: the stop of a fixture child, the stop and the cancel of a fixture application from the window (also live with the agent running, run 4), one refused rearm, and one automatic stop of a fixture application by its budget, with the graceful request, the force step after the grace period, the verified exit, and the incident budget (run 5, a debug agent started directly, under warning global pressure).
- G-05 and G-09 through VAL-11: install, agent-only operation, pause and resume, a permanent start error, the log location, uninstall, and a restart through the service manager with its lifecycle record (run 5).
- G-06 through VAL-10 and VAL-13: the read-only commands, the result views, the log of the agent, and the agreement of the window and the CLI on the authority record and the operations of runs 3 and 4; the menu bar item with no window, its pause and resume, and Quit Svalnir (light menu bar; debug build in run 4, release artifacts with the installed release agent in run 5); the enable and disable of a guard from the window with no agent; a stop that waits for admission; the light theme, and the dark theme by the launch option `--appearance`; the corrections of D-8 to D-11; and the three urgent dialogs of the agent and the close by OK (VAL-13, in part: the ad-hoc signed debug agent with the fixture trigger, started directly in run 4 and under `launchd` in run 5, with defect D-21).
- G-07 through VAL-14: the reading of the lock, and fuzz run 1 of the ten targets of `fuzz/` for 1200 s each with no failure (section 14, "Fuzz runs of VAL-14"). The review of the unsafe and FFI boundaries of VAL-14 has no record.
- G-02, G-03, and G-05 through VAL-07: the crash-boundary tests of section 7, a process exit at each boundary of the matrix except the helper row, in the test build. They are repository tests, not a host run of an installed agent.

They are not evidence for:

- G-01: no policy decision ran against native critical pressure or a disk incident with a candidate; the decisions of run 5 had a fixture application budget and a disk incident with no candidate.
- G-04 (VAL-08, VAL-09, VAL-12): `excluded` from the first-release scope (owner decision of 2026-12-02, section 9); no signed peer, no grant, and one user.
- G-08 and VAL-15: no budget is approved, so the measurements are characterization. A session proposes the budgets from measurements, and they apply after the owner approves them (owner decision of 2026-12-02, `REL-05`).
- VAL-07: no storage fault, no power loss, and no crash of an installed agent at a journal or action boundary.
- VAL-16: no signed installed artifact.
- Automatic eviction: each rule is `proposed`, and the fixture build of run 5 found no candidate on the host (D-19, D-20). Automatic application control of an installed agent: the stop of run 5 was from an agent started directly.
- The keyboard operation, the focus, the accessible labels, Increase Contrast, VoiceOver, and Reduce Motion as a system setting of the GPUI client; the menu bar item in the dark menu bar and with Increase Contrast; the urgent dialog of a release build, of a signed installed agent, or of an incident of the controller; and the corrections of D-12 and D-14 to D-17 (run 5 saw the correction of D-13).
- Sleep and wake, a crash and restart, a disabled login item, and a non-local root.

The evidence files of runs 1 to 5 are not tracked. The evidence files of a later host run are tracked in `docs/evidence/RUN/`, with the paths, the names, and the identifiers of the host replaced, and with a size limit for each run (section 12, "Tracked evidence files").

## References

- [Apple: NSXPC peer code-signing requirements][xpc]
- [SQLite: WAL and durability behavior][sqlite-wal]
- [Cargo: test command][cargo-test]
- [Rust Fuzz Book: cargo-fuzz][fuzz]

[xpc]: https://developer.apple.com/documentation/foundation/nsxpcconnection/setcodesigningrequirement(_:)
[sqlite-wal]: https://www.sqlite.org/wal.html
[cargo-test]: https://doc.rust-lang.org/cargo/commands/cargo-test.html
[fuzz]: https://rust-fuzz.github.io/book/cargo-fuzz.html
