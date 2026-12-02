# Draft: VAL-15 release budgets

**Status:** Draft proposal. The project owner has not approved it. **Each number below is a proposal, not an approved limit.** [VALIDATION.md](../VALIDATION.md#10-performance-evidence) section 10 requires that the owner freezes the limits before the release measurement campaign; until then, this file sets no limit, and a measurement against it is characterization, not a passed gate. Owner decision of 2026-12-02: a session proposes the budgets from measurements, and they apply after the owner approves them (`REL-05`). The section "Measurements of 2026-12-02" has the measurements of this proposal; they are of a release build of the workspace, not of the release artifacts.

The draft has two kinds of rows:

- **A cap of the code.** The code has a constant that bounds the quantity. The proposed limit is that a measurement never shows a value above the constant. The basis is the constant at its source path; a change of the constant changes the proposal.
- **A measured budget.** The code and the documents give no number. The row names the measure and the conditions, and the limit stays open for the owner.

Each row keeps the scope, the unit, the workload, the statistic, and the duration that section 10 requires.

## Caps of the code

| Measure | Proposed limit (not approved) | Unit and statistic | Basis |
| --- | --- | --- | --- |
| Agent log file | At most 8 MiB for `agent.log` and 8 MiB for `agent.log.1`, in each state of the agent | Bytes, maximum over the run | `AGENT_LOG_LIMIT_BYTES`, `crates/svalnir-agent/src/runtime/log_file.rs` |
| Write-ahead log of the store after a checkpoint | At most 4 MiB after each checkpoint | Bytes, maximum after a checkpoint | `JOURNAL_SIZE_LIMIT_BYTES`, `crates/svalnir-agent/src/store/mod.rs`. The high-water mark between two checkpoints has no basis: open |
| Settled operations in the memory of the coordinator | At most 256 | Count, maximum | `MAX_RETAINED_OPERATIONS`, `crates/svalnir-agent/src/coordinator/board.rs` |
| Targets of one plan | At most 4096 | Count, maximum | `MAX_PLAN_TARGETS`, `crates/svalnir-core/src/action/plan.rs` |
| Candidates that the controller prepares | At most 1024 | Count, maximum | `MAX_PREPARED_CANDIDATES`, `crates/svalnir-agent/src/controller/model.rs` |
| Notification queue of the agent | At most 8 notices in the queue; at most 6 notices in each 10 minutes | Count, maximum | `QUEUE_CAPACITY`, `RATE_LIMIT`, `RATE_WINDOW`, `crates/svalnir-agent/src/notify.rs` |
| Examination of the known candidates in a disk incident | At most 2 s for each examination, with no directory listing | Seconds, maximum | `KNOWN_ONLY_DURATION`, `crates/svalnir-agent/src/runtime/candidates.rs`; [POLICY_SPEC.md](../POLICY_SPEC.md) section 9 |
| Stop of the agent at a safe point, with no step in progress | At most 1 s from the stop request until each thread reads it | Seconds, maximum | `STOP_CHECK`, `crates/svalnir-agent/src/runtime/service.rs`. The time to the exit after that has no basis: open |
| Restart backoff of the agent | At most 600 s between two starts | Seconds, maximum | `RESTART_BACKOFF_MAX`, `crates/svalnir-agent/src/runtime/record.rs` |
| Stored scan result | At most 16 MiB for each scan record | Bytes, maximum | `MAX_SCAN_RESULT_BYTES`, `crates/svalnir-agent/src/store/scan.rs` |
| Readings that the GPUI client keeps | At most 180 for each series | Count, maximum | `MAX_READINGS`, `crates/svalnir-gui/src/app.rs`; `HISTORY_MAX`, `crates/svalnir-gui/src/data/model.rs` |

A cap of the code is a bound on a quantity, not a budget of the cost of the work. A row of this table can pass while the cost of the work is too high; the second table covers the cost.

## Measurements of 2026-12-02

Each measurement used fixtures only: a fixture tree of `svalnir-bench` in a temporary directory, a release agent in the foreground with a temporary state directory and no configuration, and the GPUI client with the fixture `healthy`. No measurement read user data beyond the read-only observation of the agent, and no measurement changed a system setting.

| Field | Value |
| --- | --- |
| Build | Release profile (`cargo build --release --locked`) of `9407dca` with the uncommitted changes of `REL-05` (the command `svalnir-bench sample`); not the release artifacts |
| Host | The Mac of the owner: `Mac16,7` (Apple M4 Pro, 14 cores, 48 GiB), macOS 27.2.1 (`26B131`), APFS on the internal SSD ([VALIDATION.md](../VALIDATION.md#8-supported-environment-matrix) section 8) |
| Background workload | Heavy: about ten other development sessions compiled and tested the workspace at the same time. The load average was 190 to 450, and the data volume became full once during the run. Each duration, throughput, and latency below is therefore a figure under load, not of a quiet host |
| Agent of the idle measurement | `svalnir-agent --foreground --state-dir TEMPORARY`, no policy revision, so both guards were `degraded` and the agent only observed. The standard error went to a file, so the agent log of the account did not change |
| Tool | `svalnir-bench sample --pid PID --interval SECONDS --samples N` (`proc_pid_rusage`, `RUSAGE_INFO_V4`: user and system CPU time, package idle and interrupt wakes, bytes written, physical footprint, resident size) and `svalnir-bench suites` and `scan` ([VALIDATION.md](../VALIDATION.md#10-performance-evidence) section 10) |

| Measure | Scope | Workload | Duration | Statistic | Result |
| --- | --- | --- | --- | --- | --- |
| Idle CPU time | Agent | Idle, after a warm start of 11 min, from 07:42:49Z to 08:42:49Z | 60 intervals of 60 s | Mean, 99th percentile, and maximum CPU time of an interval; share of one core | 309 ms, 705 ms, and 705 ms of 60 s; 0.52 % of one core (18.6 s in 3,600 s; `ps` gave the same CPU time) |
| Wakes | Agent | The same | The same | Wakes of an interval: mean, 99th percentile, maximum | 113, 120, and 120 |
| Memory | Agent | The same | The same | Physical footprint and resident size at the end of each interval: mean and maximum | Physical footprint 11.7 MiB and 29.5 MiB; resident size 13.2 MiB and 20.2 MiB |
| Bytes written | Agent | The same | The same | Bytes of an interval: mean and maximum | 81 KiB and 624 KiB; 4.7 MiB in the hour |
| Idle CPU time | GPUI client | `svalnir-gui --fixture healthy --readings 180 --no-status-item`, window open, no input | 20 intervals of 15 s, after 20 s | Mean, 99th percentile, and maximum of an interval; share of one core | 17.8 ms, 47.9 ms, and 47.9 ms of 15 s; 0.12 % of one core |
| Wakes | GPUI client | The same | The same | Mean and maximum of an interval of 15 s | 7.6 and 22 |
| Memory | GPUI client | The same | The same | Physical footprint: mean and maximum; resident size: maximum | 79 MiB and 195 MiB; 93 MiB |
| Scan throughput | Scanner (`scan` suite) | Default fixture: seed 1, 10,000 files, 200 folders, 187 hard links, 100 symbolic links, 50 clones, one unreadable folder; method `fstatat` | 5 runs | Counted names for each second: each run and the worst | 9,284, 11,641, 10,022, 10,813, and 15,590; worst 9,284 |
| Scan peak memory | Scanner | The same | 5 runs | Physical footprint above the start: worst | 2.9 MiB (3,063,808 bytes) |
| Cancellation latency | Scanner | The same, cancelled at half of the names | 5 runs | Worst | 231 ms (the runs: 142 ms, 0.14 ms, 231 ms, 0.14 ms, and 3.9 ms) |
| Large scan | Scanner (`scan` command) | 100,000 files (104,215 entries), seed 1 | 3 runs for each method; the first run is cold | Duration of each run | `fstatat`: 7.6, 6.4, and 4.3 s; `bulk`: 12.5, 5.6, and 5.5 s; `parallel` (4 workers): 30.8, 14.4, and 11.2 s. The digests of the runs of one method were equal |
| Policy evaluation | Controller (`policy` suite) | 1,000 evaluations of synthetic snapshots | 5 runs | Mean of one evaluation: worst | 2.5 µs |
| Journal write | Journal (`journal` suite) | 200 durable writes of a request | 5 runs | Mean of one write: worst | 12.0 ms |
| Removal | Filesystem executor (`removal` suite) | 100,000 entries in folders of 1,000 | 5 runs | Duration of the step: each run and the worst | 33.6, 24.1, 25.9, 25.0, and 92.2 s; worst 92.2 s |
| Frame time | GPUI client | `xctrace` template "Animation Hitches" for 60 s | Not measured | Hitches and frame durations | Not measured: the recording was not complete, because the data volume became full during it. A frame time under a load average of 400 would also not be a figure of the client |

`svalnir-bench suites` gave exit status 1: `scan.throughput`, `scan.cancel_latency`, and `executor.removal` were over the development budgets of `crates/svalnir-bench/budgets.toml` under this load. A repetition on a quiet host decides whether a budget or the code changes; the development budgets stay as they are in this change.

## Proposed limits (not approved)

Each limit is a proposal for the release measurement campaign on a quiet host (no other build, the agent and the client of the release artifacts). The margin is the factor between the limit and the measured value of the table above. Where the measurement was under load, the limit is from the measured value and a quiet host must confirm it before the approval.

| Measure | Proposed limit | Unit and statistic | Measured | Margin |
| --- | --- | --- | --- | --- |
| Agent idle CPU | At most 1 % of one core over 1 hour, and at most 1.5 s in an interval of 60 s | Share of one core; maximum of an interval | 0.52 %; 705 ms | About 1.9 and 2.1 |
| Agent wakes | At most 300 in an interval of 60 s | Maximum of an interval | 120 | 2.5 |
| Agent memory | At most 64 MiB physical footprint | Maximum over 1 hour idle | 29.5 MiB | About 2.2 |
| Agent writes | At most 16 MiB in an hour, and at most 2 MiB in an interval of 60 s | Sum of the hour; maximum of an interval | 4.7 MiB; 624 KiB | About 3.4 and 3.3 |
| GPUI client idle CPU | At most 1 % of one core over 5 min, and at most 300 ms in an interval of 15 s | Share of one core; maximum of an interval | 0.12 %; 47.9 ms | About 8 and 6 |
| GPUI client memory | At most 300 MiB physical footprint | Maximum over 5 min idle with a fixture | 195 MiB | About 1.5 |
| Scan throughput | At least 10,000 counted names for each second on the default fixture | Minimum of 5 runs | 9,284 under load | Below the measured worst under load; a quiet host must show at least 20,000, the development budget |
| Scan peak memory | At most 64 MiB above the start on the default fixture | Maximum of 5 runs | 2.9 MiB | About 20 |
| Cancellation latency | At most 250 ms | Maximum of 5 runs | 231 ms under load | About 1.1 under load; the development budget is 100 ms |
| Large scan | At most 15 s for 100,000 files with the default method of the agent | Maximum of 3 runs, warm | 4.3 to 7.6 s (`fstatat`) | About 2 |
| Policy evaluation | At most 1 ms | Maximum of the mean of 5 runs | 2.5 µs | About 400 |
| Journal write | At most 50 ms | Maximum of the mean of 5 runs | 12.0 ms | About 4 |
| Removal of 100,000 entries | At most 120 s | Maximum of 5 runs | 92.2 s under load (24 to 34 s in four runs) | About 1.3 under load |
| GPUI frame time | Open: a measurement on a quiet host with `xctrace record --template 'Animation Hitches'` comes first | Hitches and the 99th percentile of the frame duration | Not measured | None |

The rows of the table "Measured budgets (open)" that have no row here (disk I/O and state growth over 24 hours, intervention latency, control responsiveness, endurance) have no measurement in this proposal.

## Measured budgets (open)

The code and the documents give no basis for a number in these rows. The owner sets each limit, or decides that the row is characterization only.

| Measure | Scope | Workload and conditions | Statistic | Limit |
| --- | --- | --- | --- | --- |
| Idle CPU and wake activity | Agent, with both clients closed | Ordinary collection, no incident, 1 hour after a warm start | Mean and 99th percentile of CPU time for each minute; wakes for each minute | Open |
| Memory overhead | Agent; GPUI client; both | Steady state; peak during a scan of a large tree; peak during an incident | Physical footprint and RSS, separately; maximum | Open |
| Disk I/O and state growth | Agent | 24 hours of ordinary collection; 100 incidents | Bytes written for each hour; size of the store and of `operations.sqlite` | Open |
| Scan work | Agent and CLI | A representative tree of a stated entry count | Entries for each second; peak memory; cancellation latency | Open |
| Intervention latency | Agent | Fixture trigger to the verified effect, as separate intervals of section 10 | Median and maximum of each interval, with the configured delays left out | Open |
| Control responsiveness | Agent and CLI | Pause, query, and cancel during an application wait, with a full request queue, and with a storage fault | Maximum time to the recorded result | Open |
| GPUI responsiveness | GPUI client | Updates, scrolling, and a restart of the agent | Frame time; longest block of the event thread | Open. [DESIGN.md](../../DESIGN.md) gives motion durations, not a frame budget |
| Endurance | Agent | Repeated incidents, relaunches, idle periods, and history retention over a stated duration | Trend of each measure above | Open |

## Open questions for the owner

1. Approve, change, or reject each cap of the first table as a release limit.
2. Set a limit for each row of the second table, or mark it as characterization only.
3. Name the hardware and the build of the measurement campaign (section 8 of [VALIDATION.md](../VALIDATION.md#8-supported-environment-matrix)). This proposal measured on the Mac of the owner under heavy load.
4. Approve, change, or reject each row of the table "Proposed limits (not approved)". After the approval, [VALIDATION.md](../VALIDATION.md#10-performance-evidence) section 10 gets the approved limits, and the cases of VAL-15 compare with them.
