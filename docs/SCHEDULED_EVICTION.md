# Scheduled eviction

A schedule is optional. To request it, add the following table to an enabled disk guard. Use only rules that the guard already lists in `approved_rules`. The example requests an unpromoted rule. It cannot remove data in a release with no validated automatic layout.

```toml
[disk_guard.schedule]
interval = "7d"
byte_limit = "512MiB"
unit_limit = 8
quiet_period = "2d"
approved_rules = ["xcode.inactive-derived-data"]
```

All five keys are required. The minimum interval is 24 hours. The quiet period is from one hour to 90 days. Both limits must be positive. A unit is one rule target. Its full work charge counts against the byte limit. The normal batch, item, time and rule limits also apply. Remove the table to stop the schedule. A proposal alone does not start a schedule.

Review the values with `svalnir policy show disk-guard`. Apply the configuration. To approve both triggers for the active revision, use `svalnir policy enable disk-guard --accept-permanent-eviction --accept-scheduled-eviction`. A noninteractive request also needs `--expected-revision`. Automation shows the schedule in the disk guard card and in the enable dialog. Adding or changing a schedule requires a new approval, even if the rule list does not change. The grant allows permanent eviction under pressure and on the schedule. Disabling the disk guard stops both paths.

The first run waits one full interval. The agent starts at most one batch of one rule on one volume per interval. It does not accumulate missed runs. It uses the monotonic clock on the same boot. The controller saves elapsed time at least once an hour while it evaluates the guard. It also saves that time on a clean stop and when the run becomes due. A new boot or a change of clock domain keeps the last saved duration for the same grant. The agent does not count time across clocks. A change of the wall clock cannot shorten the wait. The agent requires fresh, verified volume data, normal memory pressure, no open incident, an available journal and a current grant. A pause, a stop, a restart delay or an exceeded agent budget defers the run. The schedule does not require low disk space.

The controller selects only inactive units of the scheduled rules. Each layout must permit automatic eviction. A release with no such layout starts no discovery or operation. Manual clear rules, user layouts and owner commands are outside the schedule. A due run can request one background refresh with the agent discovery limits. The refresh, the check of known units and the result that the controller accepts use only the scheduled rules. A broader warning search cannot substitute for this work. If a warning search is in progress, the agent requests cancellation and keeps the schedule due until the worker is free. The pressure guard retains its own approved rule list. The driver checks for the result between samples. If the result is too old for a decision, the next fresh sample can request one check of the known candidates. A restart during discovery leaves the run due. The agent needs fresh measurements and can restart the discovery. No candidates survive a restart. A result with no eligible unit, an incomplete or invalidated result, a timeout or a plan failure ends that run. The interval then starts again. This prevents a failed search from starting on every sample.

Automation shows the most recent decision of the cleanup schedule. The text output of `agent status` shows the five most recent decisions, newest first. The `status.controller.scheduled_eviction_history` field of `agent status --format json` lists the last 32 changes of schedule state with their UTC times. The controller keeps this list in its journal. It records why a due run had to wait, when discovery or a check started, why a run ended without a plan, and whether the controller prepared a plan or the coordinator refused admission. Repeated observations of the same condition use one entry. An empty history omits the field. The `plan_prepared` event gives no credit for released space. Read the operation result for the measured effect.

The agent records the time and the run identity before it submits a plan. Each plan has a `scheduled_eviction` trigger and a separate budget. A restart cannot submit the same plan again. Admission and execution use the normal coordinator checks and outcome verification. A later failure does not reset the interval.
