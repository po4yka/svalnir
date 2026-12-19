# Roadmap and release criteria

This document has the milestones of Svalnir and the acceptance criteria of the first release. Each item is planned behavior, not a statement that something ships. The [README](README.md) gives the product scope, and the specifications in `docs/` own the contracts. [docs/BACKLOG.md](docs/BACKLOG.md) has proposed tasks and the owner decisions of 2026-11-30; it is not a specification, and this document changes only when a task of it is done.

## Milestone 1 — Core model and observation

Establish the Rust workspace, CLI contract, macOS collectors, volume-aware scans, process identity model, local state, capability diagnostics, and deterministic policy simulation. This is an internal foundation milestone.

## Milestone 2 — Controlled intervention

Implement manual cleanup plans, the operation coordinator, reviewed cache adapters, background disk protection, application budgets, graceful termination, force escalation, cooldowns, and crash recovery. Validate resource limits. The privileged boundary moves to after the first release.

## Milestone 3 — First usable release

Package the agent, CLI, and core GPUI experience. The privileged helper has no operation in this release (owner decision of 2026-11-19); its code stays, not registered and not called. Its registration, its grant enrollment, and its validation with a signed build come after the release, in a milestone that is not decided. Complete setup, permission diagnostics, background registration, notifications (in this release, a system dialog of the agent for the five urgent kinds only, with no banner; owner decision of 2026-11-20, [INTERFACES.md](docs/INTERFACES.md) section 4), policy controls, history, upgrade behavior, and uninstall.

Owner decisions of 2026-11-20 for this milestone: the rule registry has six more package and build caches ([CLEANUP_RULES.md](docs/CLEANUP_RULES.md) section 10), each `proposed` until its promotion; the release has the FSEvents invalidation of the candidate catalog, which replaces the decision of the same day that it has none; and a Homebrew cask follows the Developer ID signature.

This release includes **automatic disk eviction and automatic application force termination under enabled policies**. An observation-only prototype does not satisfy the first-release goal.

Release acceptance requires:

- CLI and GUI agree on state, policy, targets, and history.
- Monitoring continues with both clients closed while the user agent can run.
- The disk guard reclaims only approved candidates and stops at its budgets.
- The memory guard supports both global pressure and per-application thresholds.
- Foreground preferences, protected identities, action limits, and restart controls work.
- Permanent eviction, Trash operations, estimated reclaim, and observed capacity remain distinct.
- Degraded permissions and unavailable metrics are visible.
- Crash recovery and low-space journal failure follow documented behavior.
- Validation covers the supported hardware and macOS matrix.
- Distribution includes the license and required source/notice materials.
- All nine release gates in the [validation plan](docs/VALIDATION.md) pass for the declared release scope.

## Milestone 4 — Deeper integrations

Milestone 4 starts after Milestone 3 (owner decision of 2026-11-19). Owner decision of 2026-12-02: the code of the P2 tasks of Milestone 4 in [BACKLOG.md](docs/BACKLOG.md) starts now, beside the release work of Milestone 3, which comes first; each new rule stays `proposed`. Expand developer adapters, managed jobs, application storage maps, duplicate review, uninstall assistance, open-file diagnosis, APFS tooling, and optional event/network/energy modules. Each module must preserve the same identity, authorization, and outcome contracts. Duplicate review: the read-only duplicate detection ([RESOURCE_MODEL.md](docs/RESOURCE_MODEL.md) section 8, "Duplicate files") and the manual Trash plan that keeps one copy of each group ([ACTION_CONTRACTS.md](docs/ACTION_CONTRACTS.md) section 7, `MoveToTrash`) are in code for the CLI and the MCP server (backlog tasks `DUP-01` and `DUP-02`), and are not validated on a host.

The first items of this milestone have this order (owner decision of 2026-11-20):

1. The incremental catalog from FSEvents, with a full reconciliation when the event history has a gap ([ARCHITECTURE.md](docs/ARCHITECTURE.md)). This item moved to the first release.
2. Rules for project dependency and build directories ([CLEANUP_RULES.md](docs/CLEANUP_RULES.md) section 10).
3. Simulator, container build cache, and Homebrew cleanup through the owner tool, as producer-supported operations. Owner decision of 2026-11-30: Svalnir runs two fixed `simctl` commands of `simulator.devices` as owner operations (`xcrun simctl delete unavailable` and `xcrun simctl delete UDID` for one device that is shut down) and the usage query of a container engine as a read ([CLEANUP_RULES.md](docs/CLEANUP_RULES.md) sections 9 and 12). Both are in code and not validated on a host.
4. A read-only report of the capacity that the scanned categories do not explain ([RESOURCE_MODEL.md](docs/RESOURCE_MODEL.md) section 7).
5. A history of the available capacity and an estimate of the time to a threshold.
6. The listening ports and the working directory in the detail of one process ([RESOURCE_MODEL.md](docs/RESOURCE_MODEL.md) section 11).
7. Manual Git worktree cleanup that preserves uncommitted work.

State of 2026-11-20: the owner asked for items of this list before the end of Milestone 3. Items 1, 4, 5, and 6 are in code and are not validated on a host. In item 4, the entry for the local snapshots is always unavailable, because the snapshot list needs superuser rights and an entitlement. Items 2, 3, and 7 are in code as `proposed` rules with the inspection mode only ([CLEANUP_RULES.md](docs/CLEANUP_RULES.md) sections 10 and 12): no build runs an owner tool that removes data, and no build removes a project directory or a worktree. `svalnir clean inspect` shows the inspection of the project directories, of the worktrees, and of the cache rules; no screen shows them. State of 2026-11-22 (owner decision): `project.dependency-directory` has a discovery for a manual eviction, the search roots of the configuration, of `--root`, and of mise, and a check of each unit before its step, with fixture tests and a host procedure ([VALIDATION.md](docs/VALIDATION.md) section 13); its layouts stay `proposed` until a promotion record exists, so a released build removes no project directory. Owner decision of 2026-11-30 for item 7: the removal of a worktree is a manual plan with Trash transfers of the directory of the worktree and of its record, with no new action class. The Trash keeps the files of the work tree; staged content that differs from the work tree is not kept, which the confirmation states, and a worktree with a commit that no branch has is refused. The journal record of the operation is the durable record of the removal ([CLEANUP_RULES.md](docs/CLEANUP_RULES.md) section 12, `git.linked-worktree`). State of 2026-11-30: the removal is in code for the CLI (`clean plan --mode trash --rule git.linked-worktree --worktree PATH`) with fixture tests and is not validated on a host; its layout is `proposed`, so a released build refuses the plan. State of 2026-12-02: the MCP `plan` request (`worktree`), the exception for a coding agent (a plan with the verdict `no_work_seen` and "landed" `yes` only), and the mark of `clean inspect` are in code and not validated on a host; a control of the GUI is not in code.

State of 2026-12-02: the application storage maps and the uninstall assistance are in code in part and are not validated on a host: the read-only application inventory (backlog task `APP-01`), the inspection of the application caches (`APP-03`), the groups of the capacity report (`STOR-16`), and the manual Trash plan of one application in the CLI (`APP-05`; [ACTION_CONTRACTS.md](docs/ACTION_CONTRACTS.md) section 7). No screen shows them yet.

Owner decision of 2026-11-30: Milestone 4 also has the attribution of processes to a coding-agent session, with the manual stop of the leftover processes of a closed session ([RESOURCE_MODEL.md](docs/RESOURCE_MODEL.md) section 11). It is not in the ordered list above. It is specified and is not in code.

The 2026-11-30 decision adds [scheduled eviction](docs/SCHEDULED_EVICTION.md). A schedule needs explicit approval. The agent can also [scan and inspect on a schedule](docs/POLICY_SPEC.md#scheduled-storage-readings) with no removal grant. These features need host validation. No production rule has been promoted.

Considered and not on the roadmap (owner decision of 2026-11-20): rules that a user edits as data, an undo of a permanent removal, an update check in the product, and automatic removal of local snapshots. On that date, a Model Context Protocol server and the attribution of processes to a coding-agent session also had no milestone. The server is now in code ([INTERFACES.md](docs/INTERFACES.md) section 17), and the attribution is in Milestone 4 (see above).
