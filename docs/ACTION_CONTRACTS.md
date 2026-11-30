# Svalnir Action Contracts

**Status:** Design specification. This document defines required behavior for the first implementation; the examples are conceptual, and the types are not a shipped API or evidence of runtime validation. The `action` module of `svalnir-core` has the types of this contract and the serialized spellings that this document fixes. No executor, journal, or coordinator is implemented.

**Last reviewed:** 2026-11-22

These contracts connect [policy decisions](POLICY_SPEC.md) and [cleanup rules](CLEANUP_RULES.md) to observable effects. They refine the component boundaries in [ARCHITECTURE.md](ARCHITECTURE.md) and address the threats in [THREAT_MODEL.md](THREAT_MODEL.md). [RESOURCE_MODEL.md](RESOURCE_MODEL.md) defines the identities and resource observations used here, [INTERFACES.md](INTERFACES.md) defines how clients see these states, and [VALIDATION.md](VALIDATION.md) owns the release evidence. A contract applies equally to CLI, GPUI, and background requests.

## 1. Scope and mandatory properties

The initial action surface contains six classes:

| Action class | Intended effect | Normal authority |
| --- | --- | --- |
| `MoveToTrash` | Move explicitly selected filesystem entries through a supported Trash operation | Plan-bound manual authorization |
| `DeleteSelectedFiles` | Permanently remove explicitly selected user-owned entries | Separate plan-bound manual authorization for permanent deletion |
| `EvictRegenerableData` | Permanently remove candidates selected by a reviewed cleanup rule | Manual authorization or an applicable standing automatic grant |
| `RunOwnerOperation` | Run the fixed cleanup operation of a producer on one measured scope of a reviewed cleanup rule (section 7) | Manual authorization; a standing automatic grant only for a bounded `prune` operation |
| `RequestApplicationExit` | Ask a verified application or managed job to exit gracefully | Manual authorization or an applicable standing automatic grant |
| `ForceApplicationExit` | Escalate termination, or force an explicitly approved disposable target immediately | Explicit force permission within the applicable authorization |

The serialized spelling of an action class is its name in this table. The trigger class of a plan is `manual`, `disk_pressure`, `global_critical_memory`, or `application_budget`. `MoveToTrash` and `DeleteSelectedFiles` accept only the `manual` trigger. A `disk_pressure` trigger selects only `EvictRegenerableData` and `RunOwnerOperation`, and the two memory triggers select only the two application classes. `RunOwnerOperation` is a filesystem class: it changes the filesystem, it needs durable recording, and a plan does not mix it with a different class.

Graceful and forced termination are separate steps of one application intervention. A cooperative operation that unloads a model or releases another application-owned resource needs a typed adapter and its own completion predicate; it must not be mislabeled as application exit.

Every mutation must bind a concrete target to current authority, reserve its budget, record intent and dispatch consumption, execute a bounded step, and report what was observed. A successful native call, an accepted IPC request, and improved system pressure are different facts.

No action class accepts arbitrary shell text, arbitrary privileged executables, unrestricted recursive-delete paths, or process-name kill selectors. There is no automatic fallback from a narrow operation to a broader one. `RunOwnerOperation` runs only the executable, the arguments, and the environment that the sealed plan binds from a reviewed rule declaration; no value comes from user input or configuration text.

## 2. Plans, operations, steps, and epochs

| Identifier | Meaning |
| --- | --- |
| `PlanId` | Server-owned immutable description of the requested effect, its targets, preconditions, estimates, and limits |
| `OperationId` | One admitted application of a plan, including execution, cancellation, history, and reconciliation |
| `StepId` | One bounded executable unit with its own target, dispatch consumption, and outcome |
| `IncidentId` | Policy incident whose budgets and stop conditions govern automatic work |
| `ExecutorEpoch` | One executor lifetime; distinguishes stale in-memory requests and volatile consumption records |

A cleanup operation may contain several bounded candidate steps. An application intervention contains a graceful step and, if authorized, a force step. Neither hierarchy permits silently adding targets.

One plan has the steps of one filesystem action class, with one step for each target, or it has application steps only. The force strategy of an application plan is `none`, `force_after_grace`, or `immediate_force`. For each application target the steps are, in that sequence of strategies: one graceful step; one graceful step and then one force step; or one force step.

A plan has a content digest: the text `sha256:` and the lowercase hexadecimal SHA-256 of the JSON encoding of the plan content. The JSON encoding is the one that `svalnir-core` writes: the fields in their declared sequence and no insignificant white space. It is a part of the schema version of the plan. The digest covers the action classes, the trigger, the target bindings, the limits with the force strategy and the grace period, the expiry, and the policy, grant, and rule revisions. An approval names the `PlanId` and the digest. A plan whose content does not agree with its digest is rejected.

The expiry of a plan is a monotonic time in one clock domain and one boot. The plan is expired at that time. It is also expired when the clock of the check is in a different clock domain or boot, or is before the time at which the plan was built.

Plan creation is observational. It does not reserve the target, consume an intervention budget, or authorize execution. A displayed preview may become stale immediately.

A plan can produce at most one admitted operation. Repeating its application returns the existing operation or a rejection; preparing a new plan is an explicit new evaluation, not a retry loophole. A rejected pre-admission request does not make a plan executable after its expiry or invalidation.

Executor restarts invalidate ephemeral prepared requests. An admitted durable operation remains queryable and reconcilable by its recorded identity; it is not executable again simply because a new executor started.

## 3. Immutable request envelope

The executor resolves plan content from trusted local state. A client submits references and expected revisions rather than replacements for paths or target identities.

The conceptual envelope contains:

| Field group | Required contents |
| --- | --- |
| Contract | Schema version, action class, supported adapter/rule version |
| Correlation | Plan, operation, and step IDs; parent operation where applicable |
| Principal | Authenticated user/session and client role derived from the live transport |
| Authority | Effective `PolicyRevision`, `ActionGrant` references/generations, and applicable `PrivilegeGrant` |
| Trigger | Manual plan approval or automatic incident/decision identity and the budget generation of the incident; original trigger class |
| Target | Verified file, application, or process identity and exact scope |
| Evidence | Observation provenance, timestamps, validity limits, and relevant boot/mount/executor epochs |
| Limits | Budget reservation, deadline, candidate bounds, grace/verification windows, and allowed escalation |
| Coordination | Required resource domains and current lease ownership |
| Recording | Required durability and whether the critical-memory exception was explicitly admitted |

The authenticated principal cannot be replaced by a UID supplied in a payload. Opaque identifiers correlate records; possession alone does not authorize access.

The client role of a principal is `cli`, `gui`, `agent`, or `coding_agent` (owner decision of 2026-11-30, task `AGT-02` of [BACKLOG.md](BACKLOG.md)). `coding_agent` is the role of the apply request of `clean apply --coding-agent`, which the `apply` tool of `svalnir mcp` gives ([INTERFACES.md](INTERFACES.md) section 17); a coding agent that runs that command in a shell with the option gets the role too. The plan keeps the principal of the client that prepared it: the role of an operation in the history is the role of the apply request that admitted it, which the journal records with the consumption of the plan. A principal with the role `coding_agent` can have a declared client name (`client_name`): the `clientInfo.name` of the MCP `initialize` request. The name is a label that the client gives about itself. It is not an identity and it is not authenticated, and no policy decision, admission check, authorization, protection, budget, or lease reads it: two requests that differ only in the name have the same authority. A name has 1 to 64 characters (Unicode scalar values), is not only white space, and has only printable characters: no control character (U+0000 to U+001F and U+007F to U+009F), and no character that changes how the text around it is shown and has no glyph of its own, the list with which a display label of a path escapes a character: U+00AD, U+034F, U+061C, U+115F, U+1160, U+180E, U+200B to U+200F, U+2028 to U+202E, U+2060 to U+2069, U+3164, U+FEFF, U+FFA0, U+FFF9 to U+FFFB, U+E0001, and U+E0020 to U+E007F. A stored principal with a name that breaks this rule, or with a name and a role other than `coding_agent`, is not decoded. Two principals that differ only in the name are the same requester: a repeated apply of a consumed plan with a different name, or with no name, finds the same operation. The role and the name are copied to the operation record for the filter of the history; the consumption record of the plan is the record. This build has the role and the name in code; no host run examined them.

File bindings of a manual eviction can also have a list of admitted repositories (section 7). File bindings include approved root identity, the absolute path and the native object identifiers of that root, relative entry, volume/mount identity, object type and owner, and available native object identifiers. A file binding of a target that a rule selected also has the rule revision and the producer layout that the rule found for the target; a target with no rule has neither. Each file binding has the hard-link policy (`hard_links`, `refuse` or `confined`, [CLEANUP_RULES.md](CLEANUP_RULES.md) section 6, "Hard links in a unit"): the plan builder copies the policy of the layout from the declaration of the rule, and each other target has `refuse`. Sealing refuses `confined` for a class other than `EvictRegenerableData` or for a target with no rule, and refuses a policy that the build does not recognize. The authorization of each step compares the bound policy with the policy of the layout in the declaration of the exact rule revision, and refuses a difference with `hard_link_policy_mismatch` (family `eligibility`). The plan digest covers each of these values. Thus an approval of a plan is for one place, and the authorization reads the layout of a rule target from the sealed plan and not from its caller. A root path is absolute, has at least one component, and has no empty, `.`, or `..` component: the path `/`, a path that ends with `/`, and a path with `//` are refused when the plan is sealed, as the filesystem executor refuses them. One root identity of a plan has one root path and one root object. An executor acts under a root record only when that record has the root path and the root object of the binding; a different record gives the evidence error `approved_root_mismatch`, and no call is issued.

The schema version of a plan and of a request envelope is 9. A development build has one present plan schema and no migration. A stored plan or envelope of a different version is refused by its version number before a field of it is read: it is not decoded, and no absent field gets a default value. The user makes a new plan. A plan is valid for a short time in one boot. Version 2 added the root path, the root object, and the layout to the file binding; version 3 added the budget generation of the trigger and the target of one process; version 4 added the target of an owner operation; version 5 added the admitted repositories of a file binding; version 6 added the hard-link policy of a file binding; version 7 added the sealed session facts of a process target (section 8); version 8 added the client role `coding_agent` and the declared client name (`client_name`, `null` when there is none) of a principal; version 9 added the worktree binding of a plan that moves one linked Git worktree to the Trash (`worktree`, `null` for each other plan; "MoveToTrash" below). In the serialized form of a file binding, a field with no value is `null`, and a binding with an absent key is not decoded.

Process bindings include PID, start identity, UID, executable identity, application/job association, and explicitly attributed members.

A target has one of four bindings: a file, an application or managed-job instance with its members, one process, or an owner operation. The binding of an owner operation (serialized kind `owner_operation`) is the only target of a `RunOwnerOperation` step, and it has these values, which the plan digest covers:

- The scope: the root identity, the absolute root path, the native identifiers of the root directory, its volume and mount generation, and its owner. The scope is the approved root of the rule, so a lease on its cleanup root conflicts with each file operation on the same root.
- The rule revision and the layout that the rule found for the scope.
- The operation kind: `prune` (the producer removes the data that it does not use) or `clear` (the producer removes its cache data, also data that a project can use). A `clear` binding has the flag `clear_opt_in`. The flag is a redundancy check of the binding only: the consent of the user to a `clear` operation is the manual approval of the plan digest, which covers the kind. Only a manual plan can have the flag.
- The bound of the declaration: `within_scope` (the rule states that the command changes only data below the scope root, and the coordinator measures the scope again after the command) or `unbounded`.
- The resolved executable: its absolute path (the canonical form of a location of the declaration), its device and inode, its change time (`st_ctimespec`) and its modification time, its owner, its mode bits, its size, the SHA-256 digest of its content, and its code-signing identity when the builder read one (this build reads none, so the value is `null`). When the executable is a script with a `#!` line, the binding also has its interpreter with the same values and the interpreter arguments of the `#!` line (owner decision D2 of 2026-11-22). The interpreter is the canonical form of an interpreter location of the declaration; for `#!/usr/bin/env NAME`, it is the interpreter location of the declaration whose file name is `NAME`, so `env` never searches `PATH`. An interpreter is a Mach-O file; a script as an interpreter is refused.
- The fixed argument vector and the fixed environment of the rule declaration, with the typed parameters of the declaration resolved (the scope root and the home directory). The vector does not include the name of the executable.
- The working directory (the home directory of the user), the deadline of the command, the measured size of the scope (allocated bytes, private allocated bytes when known, entries, and whether the measurement is complete), the work charge, and the expected effect statement of the declaration.

The plan check refuses an owner-operation binding when a path is not absolute, when the owner of the scope is not the principal for the user executor, when the helper executor is named, when an argument or an environment value has a NUL byte or is too long, when there are more than 32 arguments or 16 environment entries, when an environment name is not an upper-case name or is a name that changes the loading of code (`DYLD_*`, `LD_*`, `NODE_OPTIONS`, `BASH_ENV`, `ENV`, `PYTHON*`, `RUBYOPT`, `PERL5OPT`), when the deadline of the command is zero or longer than the execution deadline of the plan, when the charge does not cover the measurement, when the executable mode permits a write by the group or by others, or when the executable owner is not root or the principal. An automatic plan with an owner-operation binding must have the kind `prune`, the bound `within_scope`, and no `clear_opt_in`; each other combination is refused when the plan is sealed (`PlanError::Trigger`). The kind and the bound are closed values: a reader that does not know one refuses the plan.

The binding of one process is for a process for which no application or job evidence was found. It has the identity evidence of that process and no member list: a child, a process with a similar name, and a process group are not targets. These rules apply to it in the sealed plan and again in the envelope of each step:

- Only a manual plan has it. A guard selects an application or a job instance and never one process.
- The executor is the user executor.
- No application or job evidence was found for the process. A member of an application or of a job is a target only through its instance, so that the member rules of section 8 apply to it. A process with an association kind or an attribution method that the build does not recognize is not a target of this binding: a different build can know it as a member of an instance.
- The process is a process of the principal, is not a process of root, and is not `launchd`.
- The process has executable evidence, so that an executor can revalidate its identity.
- One process generation is one target: it is not a second target of the plan and not a member of an application target of the plan.

The hard protections of section 8 apply to the one process as they apply to an instance with one member, and only a process with no protection is a target. In the serialized form the kind of this binding is `process`. A reader that does not know a binding kind rejects the plan and does not read the target as a different kind. The plan builder of a manual stop makes this binding only for a candidate of exactly one such process. The step of this binding is one signal to the process ID of the one process, after the revalidation of section 8 for PID-based control; the process has no application request and no helper. Its target result names the process generation as its member.

The envelope of a step repeats the checks of its plan, because it has its own copy of the target: the binding of the target, the trigger identities, and the agreement of the action class with the force strategy and the grace period. An automatic trigger has an incident identity and a decision identity, and a manual trigger has none. The application slot of an automatic step is a slot of the incident of its trigger. A plan or an envelope of the helper executor names a `PrivilegeGrant`, and one of the user executor names none. The initial process-control surface has the user executor only, so an application plan with the helper executor is rejected. The helper condition of the critical-memory exception in section 12 applies when a later surface gives the helper a step of an application intervention.

Absent native evidence is represented as absent. A path string, bundle name, parent PID, or previously successful probe must not substitute for missing evidence required by the adapter.

## 4. Admission and authorization

Admission is the boundary between a prepared plan and scheduled mutation.

The coordinator must establish all of the following:

1. The client and principal may request this operation and inspect its result.
2. The plan exists, matches the request, is unconsumed, and has not expired.
3. Policy, adapter versions, action grants, and any privilege grant still match.
4. Required capabilities and identity evidence are current.
5. Targets pass hard protections and the applicable manual or automatic eligibility rules.
6. The original trigger remains valid for automatic work.
7. Required budgets, leases, queue capacity, and recording capacity are available.
8. A finite deadline and cancellation path exist.

Manual execution requires authorization bound to the reviewed plan and consequences. An earlier preview or a generic confirmation flag is insufficient. Standing authorization permits eligible automatic intervention without prompting at every incident, but does not make an incompatible rule or broader target valid.

Hard OS and control-plane protections are never overridden. Generic personal-data exclusions govern automatic eviction; deliberate manual selection can address appropriate user-owned files. User exclusions apply in their declared scope: `[protections]` covers manual and automatic actions, guard-specific controls govern their automatic guard, and mandatory rule exclusions apply whenever that rule executes. Changing an applicable exclusion requires a separate policy change. A force flag or applying an automatic preview cannot change these boundaries or switch the action class.

`PolicyRevision` describes behavior; `ActionGrant` authorizes product actions; `PrivilegeGrant` limits helper authority independently. Same-user state is not a protected human-consent channel. The helper must retain its own constraints even when a legitimate signed client submits an undesirable request.

An automatic plan is admitted only with the incident allowance that the controller of the agent holds for the incident of the plan. The allowance is not in the journal and not in a request. Thus an automatic plan that arrives through the request queue of the journal, or that a client applies from a stored plan, has no allowance and is refused with `incident_allowance_missing` (family `limits`). A stored automatic plan gives a client no way to use the standing authorization of a guard.

The coordinator applies the catalog of protected file locations ([CLEANUP_RULES.md](CLEANUP_RULES.md) section 5) to each file target of a plan at admission, for a manual and for an automatic plan. It uses the home directory and the state directory of its own process, each with its symbolic links resolved, so a plan that a different process built does not reach the executor with a protected target. The entry is the root path that the plan binds and then its relative entry. The coordinator examines the text of that path, and, when the mount table reports the root on a local filesystem, the directory of the entry with its symbolic links resolved and the entry with each symbolic link resolved. A form that does not exist gives no fact: an entry that is absent at admission gets no call, and the other targets of the plan are not held back. A protected target refuses the plan with `target_protected` (family `eligibility`). A target whose protection is not known, because a location of the coordinator is not known or a form cannot be read, refuses the plan with `target_protection_unknown` (family `evidence`). The coordinator reads the mount table one time for the plan. When the mount table cannot be read, the protection of no path is known, and a plan with a file target or an owner-operation target is refused with `target_protection_unknown`; a plan with no such target is not changed by this. One such target refuses the whole plan, and nothing is reserved or recorded. For an owner-operation target, the entry is the scope root itself, with the same forms and the same codes.

The coordinator also applies the `[protections]` table of the policy revision in effect to each target at admission, with the predicates of the plan builders ([POLICY_SPEC.md](POLICY_SPEC.md) section 12) and the one reading of the mount table of the plan, so a plan that a process built under a different configuration is examined against the table in effect. A file target or an owner scope root that `excluded_paths` covers (the entry, a path that contains it, or a path inside it, in the same forms as the catalog), and a process target that `protected_bundle_ids` or `protected_executable_paths` protects, refuse the plan with `target_protected` (family `eligibility`). When the table is not known, for example with no policy revision in effect, when a path of the table that starts with `~/` does not resolve, or when a process has no executable evidence, or an executable path that is not canonical, while `protected_executable_paths` is not empty, the plan is refused with `target_protection_unknown` (family `evidence`). Nothing is reserved or recorded.

The approved roots of an automatic operation are the roots of the rule declarations: for each rule that the configuration in effect approves for the disk guard and that the registry permits for automatic eviction, each root of its declaration that exists on the host, bound to its object, its volume, and its mount generation. The agent resolves them immediately before it applies an automatic plan. No root of an automatic operation comes from the plan, and these roots give a manual plan no root. A target of an automatic plan whose root is not in the set, or whose root record has a different path or object, gets no call.

Failed admission returns reasons and issues no external mutation. Transient failure may justify preparing or admitting a later operation; it never converts an expired plan into current authority.

## 5. Budgets and resource leases

Reserve budgets when an operation is admitted. Queued or waiting work holds its reservation so two clients cannot independently spend the same remaining allowance.

An application slot is charged together with the dispatch consumption of the first termination step, before the external call (section 6). Graceful and force steps share that slot; a submitted attempt that fails, times out, or becomes uncertain still consumes it. Reconnecting or escalating does not create another slot. A replacement application generation needs new eligibility evaluation and remains subject to restart cooldowns and incident limits. Automatic global-critical and application-budget interventions share the principal's `MemoryIncident` accounting, so changing triggers cannot reset the allowance. Manual operations use separate finite one-shot limits; they neither spend nor reset automated incident counters.

A reservation may be released when the executor establishes that no external operation was submitted. Once submitted, a native failure or lack of resource improvement does not automatically refund the intervention budget.

Filesystem steps carry `work_bytes`, a known conservative charge or bound supplied by the rule under the accounting convention in [POLICY_SPEC.md](POLICY_SPEC.md). That charge bounds admitted disposal work; it is not physical I/O, estimated reclaimable bytes, or guaranteed capacity gain. Unknown or unbounded work rejects unattended dispatch. Oversized indivisible candidates cannot consume an unbounded remainder. Revalidate changed candidate size before dispatch and skip candidates that no longer fit. Item and time limits apply independently.

A `RunOwnerOperation` step charges the measured scope of its binding. The producer selects what its command removes, so the command can remove data that appeared after the plan, and the charge is a bound of the admitted work only when the declaration states the bound `within_scope` and the measurement after the command verifies it (section 7). Thus only a `prune` operation with that bound can be admitted under a standing automatic grant ([CLEANUP_RULES.md](CLEANUP_RULES.md) section 7); each other owner operation is manual only.

Budget consumption and dispatch consumption must be committed consistently within the responsible executor's journal. A helper also enforces its own grant ceilings. Agent counters cannot authorize an over-budget helper action.

Acquire conflict leases for the application generation, cleanup root, and shared capacity domain as appropriate. The host broker coordinates cooperating Svalnir sessions. Leases do not prevent external writers or application relaunch.

A lease names one conflict domain: a process generation of an application, a cleanup root, a shared capacity domain, or a volume with exclusive free space. A request envelope of an application target has one lease for the process generation of each member; a lease for one member does not cover the envelope.

Budget arithmetic is checked. A reservation, a consumption, or a release that does not fit or that overflows is an error and changes no allowance. A budget change applies at each level (batch, pass, rule, incident, grant, executor) or at no level.

Loss of a lease blocks the next step. Lease expiry does not prove an already submitted effect stopped. A successor owner must reconcile unresolved work before conflicting dispatch; it must not rely on a fencing number to cancel an OS call already in progress.

## 6. Execution lifecycle

Use a durable normal path for all initial filesystem mutations, including Trash, and for process intervention by default.

| State | Required meaning |
| --- | --- |
| `Prepared` | Immutable plan exists; no mutation authority has been consumed |
| `Admitted` | Operation, reservations, and executor ownership established |
| `IntentCommitted` | Required intent and budget context are durably recorded |
| `DispatchConsumed` | This exact step is single-use and cannot be submitted by another request |
| `Verifying` | External call was submitted; observe its actual outcome |
| `Completed` / `Partial` / `Incomplete` / `NoAction` / `Failed` | Settled result with per-target evidence |
| `UnknownOutcome` | Evidence cannot establish the effect; reconciliation is required before conflicting retry |

`Prepared` describes a plan and `Admitted` describes an operation. `IntentCommitted`, `DispatchConsumed`, and `Verifying` apply to each step. The settled states apply to a step and, through the aggregation rules in section 9, to its operation. A request that fails admission creates no operation. It is reported as a rejection with reasons (section 4), not as an operation state.

A step that has no intent record has the state of its operation, `Admitted`. An operation stays `Admitted` until its target results aggregate to a result state. The serialized spelling of a state is its name in the table. The permitted step transitions are:

| From | To |
| --- | --- |
| `Admitted` | `IntentCommitted`; `NoAction` (canceled or already satisfied); `Failed` (the intent cannot be recorded); `DispatchConsumed`, only for the critical-memory exception of section 12, with the durability `volatile` |
| `IntentCommitted` | `DispatchConsumed`; `NoAction` (stopped before the dispatch is consumed); `Failed` (the dispatch consumption cannot be recorded) |
| `DispatchConsumed` | `Verifying`; `NoAction` (the final check fails and no call is issued); `UnknownOutcome` (a crash or lost evidence) |
| `Verifying` | `Completed`, `Partial`, `Incomplete`, `Failed`, `UnknownOutcome` |
| `UnknownOutcome` | `Completed`, `Partial`, `Incomplete`, `Failed`, only when reconciliation establishes the result; `NoAction`, only for a step whose dispatch state is `submission_uncertain` and for which reconciliation proves that no call was submitted |

Each other step transition is rejected, and a settled state does not change. An operation goes from `Admitted` to each result state, and from `UnknownOutcome` to a settled state through reconciliation.

A state is reported with two more values. The dispatch state is `not_submitted`, `submitted`, or `submission_uncertain`. The durability is `durable`, `volatile`, or `persistence_failed`. `Admitted`, `IntentCommitted`, `DispatchConsumed`, and `NoAction` are `not_submitted`. `Verifying` is `submitted`. `Completed`, `Partial`, `Incomplete`, and `UnknownOutcome` are `submitted` or `submission_uncertain`; a settled state is `submission_uncertain` only when reconciliation settles a step whose submission stays uncertain. `Failed` is `not_submitted` or `submitted`. A submission is recorded only for a step whose dispatch was consumed, so a step that fails before that boundary is `not_submitted`. A recorded submission is not removed; only reconciliation can change `submission_uncertain` to `not_submitted`. `Admitted` is `durable` or `volatile`. A `volatile` or `persistence_failed` record does not become `durable`, and a `durable` record does not become `volatile`. A record that was `volatile` keeps that value when it is written to the durable journal later.

A step with a result state has a minimum of one target result, and the state is the aggregate of those results (section 9). No component writes a result state directly.

The journal records an intent only for a request envelope that agrees with the stored plan of the operation: the target binding, the principal, the trigger, the authority, the executor, and the escalation and grace limits. An envelope that differs in one of them is a conflict and records nothing. A rejection is recorded only for the digest of the stored plan.

After recording intent and before the external call, consume the step and its applicable budget charge. Immediately before submission, check cancellation, revisions, grant generation, deadline, target identity, protection state, and trigger continuity again.

An open incident does not alone authorize the next step. A latched disk incident may continue bounded eviction toward its recovery threshold while its fresh continuation predicate holds. Memory steps, including force escalation, require the current qualified critical-pressure or application-stop predicate; remaining in an incident's hysteresis band is insufficient. Evidence gaps or wake require requalification without resetting consumed budgets. Plan expiry or a deadline blocks a later step; waiting for graceful exit does not extend either.

An executor result whose dispatch state is `submission_uncertain` has no recorded submission, so its step has no `Verifying` record. The coordinator records such a result as `UnknownOutcome` (`effect_not_established`), also when the executor observed a final condition, for example an absent entry. The step goes from `DispatchConsumed` to `UnknownOutcome`, the operation settles to `UnknownOutcome`, and reconciliation can later establish the result. The same is true for one member of an application step whose other members have a recorded submission: the step goes through `Verifying`, the result of that member is `UnknownOutcome`, and the aggregation of section 9 gives the state of the step.

If that final check fails, record that no external call was issued. The consumed step remains consumed; releasing a provably unused budget reservation does not reactivate it.

Never hold scheduling locks while awaiting an application, native callback, or storage transaction. Collectors, pause/revoke handling, and operation queries must remain responsive.

The critical-memory exception in section 12 uses explicitly marked volatile intent and consumption. It must never label those records `IntentCommitted` with durable status. A step of that exception goes from `Admitted` to `DispatchConsumed` with the durability `volatile`. It does not have the state `IntentCommitted`, which is always `durable`.

## 7. Filesystem execution

### Shared preconditions

All filesystem action classes require anchored roots, valid object/volume identity, supported file types, applicable ownership, and an adapter whose namespace assumptions are satisfied. The automatic path additionally requires a reviewed regenerable-data rule, minimum age, activity checks, exclusions, supported layout, and rebuilding consequences.

Resolve paths without shell expansion. A display path is not a deletion capability. Avoid following unexpected symlinks, crossing unapproved mounts, or trusting a string-prefix scope check.

An approved root must be on a filesystem that the mount flags report as local (`MNT_LOCAL`); a local external disk is local, and a network filesystem or an automounter map is not ([CLEANUP_RULES.md](CLEANUP_RULES.md) section 4). Before it opens the root, the filesystem executor reads the mount table with `getfsstat` and `MNT_NOWAIT` and compares the text of the root path and the device of the root object of the plan with it. That comparison makes no call on the filesystem of the root. A root on a filesystem that is not local is refused with `root_not_local` (family `eligibility`). A root for which the table has no mount, or a table that cannot be read, is refused with `root_locality_unknown` (family `evidence`). In both cases no call is issued and the result is `Skipped`.

Descriptor-relative traversal and identity checks reduce substitution risk; they do not make a later name-based unlink conditional on the previously inspected inode. macOS has no unlink that is conditional on the inode: an actor that can write to the parent directory can move the planned object away and put another object at its name between the comparison and the call, and the call then removes that object. The executor cannot detect this. Each successful unlink (of a file target, of each entry of a directory target, and of the directory itself) thus has the attribution `possible`, never `established` (section 9). A rename into quarantine also changes the source before post-move inspection. Unattended mutation requires the tested confinement argument specified in [CLEANUP_RULES.md](CLEANUP_RULES.md), including explicitly accepted residual risks where applicable.

A dataless object (a cloud placeholder of a File Provider or iCloud Drive domain, with the flag `SF_DATALESS`) gets no call: its removal, or its move to the Trash, can remove the copy in the cloud, which the plan does not measure. A dataless regular file that is a target is refused with `dataless_object` (family `eligibility`) and the result `Skipped`, for each action class. A dataless directory that is a target is refused in the same way with `dataless_directory`. The measurement of a directory target reads metadata only and refuses the whole tree when it has a dataless directory (`dataless_directory`) or a dataless regular file (`dataless_object`); nothing is removed. An entry that becomes dataless after the measurement gets no call, and the target follows the rules of a partial removal of `DeleteSelectedFiles`. A move to Trash of a directory target does not measure its entries, so this rule refuses only a target that is itself dataless.

A locked object gets no call. An object is locked when it has a flag that makes its removal, or the removal of the entries of a directory, fail with `EPERM`: `uchg`, `uappnd`, `schg`, `sappnd`, or `restricted`. A locked target is refused with `locked_object` (family `eligibility`) and the result `Skipped`, for each action class. For a permanent removal, a locked parent directory of the target is refused in the same way. The measurement of a directory target refuses the whole tree when an entry is locked, so that the removal does not stop after a part of the tree; nothing is removed. An entry that becomes locked after the measurement gets no call, and the target follows the rules of a partial removal of `DeleteSelectedFiles`.

The binding of a target has its work charge (`work_bytes` and items, section 5): the plan does not authorize data or entries that appeared after it was made. Before the first call of a permanent removal (`DeleteSelectedFiles` or `EvictRegenerableData`), the filesystem executor compares the target with that charge. A regular file or a symbolic link whose allocated bytes are larger than the work bytes of the charge is refused with `target_grew` (family `evidence`) and the result `Skipped`. For a directory target, the measurement counts the entries, the target included, and the allocated bytes of the entries below the target, with no bytes for a regular file of more than one name (a scan counts such a file only at the first name it reads, which can be outside the target, and the removal of one name releases no storage), except for an eviction with the `confined` hard-link policy, which counts such an object one time, at its first name (below); a tree with more entries than the items of the charge or more bytes than its work bytes is refused as a whole in the same way, and nothing is removed. A move to Trash removes no data and is not compared with the charge.

For `EvictRegenerableData`, a regular file with more than one name is refused with `target_hard_linked` (family `eligibility`): the removal of one name frees no space while another name keeps the data. The measurement of a directory target of this class refuses the whole tree when it has such a file, except for a binding with the `confined` hard-link policy. For that policy, the measurement before the first removal call counts the names of each such file in the tree by its inode, on the open directory descriptors of the walk and not by a path string (each entry is on the device of the target, or the tree is refused), and refuses the whole tree with `target_hard_linked` when a count is not equal to the link count of the file, or when the link count of two names of one file differs; no removal call is issued then. The measurement counts the allocated bytes of such a file one time, at its first name, in the comparison with the charge; with this policy, a symbolic link with more than one name is counted the same way, as the measurement of the rule counts it. The removal then proceeds as for a tree with no hard link, with one more check immediately before the call of each regular file of an eviction: a link count that is larger than the names that the measurement and the earlier calls of the step leave the file (one for a file with one name) stops the removal with `target_hard_linked`: no later entry is removed, and each directory that keeps an entry stays. A call whose result is possible or not known, and a name that is absent at its call, count as one name less, so the check of a later name is not weaker. A name that appears outside the tree between that check and the call is a residual race, as for each name check (above). A regular-file target of this class with more than one name stays refused for each policy. The policy has fixture tests only; no host run exists. A manual `DeleteSelectedFiles` target with more than one name is not refused; its removal releases no storage of the object, and the executor counts it apart from the removed bytes.

For `EvictRegenerableData`, a directory target that holds a Git repository is refused with `nested_repository` (family `eligibility`): a repository can hold commits and changes that exist nowhere else, so no build makes it again ([CLEANUP_RULES.md](CLEANUP_RULES.md) section 6, "Repositories in a unit"). A tree holds a repository when it has an object with the name `.git` at any depth, or a Git directory: a directory with `HEAD` as a file or a symbolic link and `objects` and `refs` as directories. Each comparison of a name ignores the case of ASCII letters. The measurement of the tree refuses the whole tree before the first call. The removal pass then reads the names of each directory again immediately before it removes the entries of that directory; when a repository appeared there after the measurement, the executor issues no further call for the tree, the entries that it removed before stay removed, and the result of the target has `nested_repository`. A repository that appears in a directory after that reading is not seen. The one exception is the list of admitted repositories of the file binding ([CLEANUP_RULES.md](CLEANUP_RULES.md) section 6, "Checkouts of Swift Package Manager"). Each entry has a path relative to the target, a kind (`checkout` or `bare_mirror`), and the file identity of the Git directory or of the `.git` entry. Only a manual plan of `EvictRegenerableData` can have the list: an automatic plan with a non-empty list, a list with more than 256 entries, and a list with a path that is not relative and canonical or that is twice in it are plan errors. The executor refuses a `.git` object or a Git directory unless its path relative to the target and its identity (`fstat` of the open descriptor, `fstatat` for a `.git` entry) are in the list. It reads the Git objects of each directory again before the removal and halts on one that is not admitted with the same identity. It runs no Git query. The check before each step must give exactly the sealed list; if not, the step is refused with `repository_changed`, and without a Git executable the check is unknown with `git_unavailable`. A step of a rule that has no such check refuses a plan that lists an admitted repository with `repository_changed`. The check runs a walk of at most 60 s and Git queries of at most 10 s each inside the coordinator, and it does not observe the stop signal: the coordinator reads the stop conditions at the next boundary of a step. A commit that a person makes between that check and the removal is lost: a residual risk. A target of `DeleteSelectedFiles` or `MoveToTrash` is not refused for a repository; `clean plan` warns about it ([INTERFACES.md](INTERFACES.md) section 4).

Ordinary user-cache mutation runs as its owner. Initial root deletion is limited to helper-owned data or reviewed administrator-controlled disposable namespaces. A denied user-scope action must not be retried automatically as root.

### MoveToTrash

The plan lists exact selected entries, supported Trash behavior, and the effect to be confirmed. The user names each selected entry; a client makes no plan of this class or of `DeleteSelectedFiles` from a scan with no named entry ([INTERFACES.md](INTERFACES.md) section 4). The one exception is the worktree plan at the end of this part, for which the user names one worktree and a rule gives the targets. Generic automatic exclusions do not turn a deliberate manual selection of an ordinary personal file into an automatic rule; manual selection remains separately scoped and reviewed.

Use a supported operation and retain its result or resulting item reference when available. If the backend cannot support the target, return an unsupported result. Do not silently permanently delete, copy to an arbitrary fallback location, empty Trash, or expand selection.

Record source and destination evidence without promising automatic restoration. Destination names may differ because of collisions. Moving bytes to Trash must not be counted as reclaimed capacity.

Owner decision of 2026-11-30 (in code for the CLI, not validated on a host): the removal of a linked Git worktree is a plan of this class that a cleanup rule makes ([CLEANUP_RULES.md](CLEANUP_RULES.md) section 12, `git.linked-worktree`). It is the one plan of this class whose targets come from a rule and not from entries that the user names in a scan. These rules apply to it in addition to the rules of this class:

- The plan has the trigger `manual`, one linked worktree, and at most two targets in a fixed sequence: the directory of the worktree, then its record in the repository. Each target is one step. A worktree with no directory has the record as its one target.
- The plan seals the worktree binding of the rule. The digest covers it, and a stored plan of an earlier schema version is refused, with no migration.
- The rule revision and the lifecycle state of its layout are bound as for `EvictRegenerableData`: the step needs the state `manual_action_validated`.
- Before the first step, the coordinator runs the check of the rule and needs the sealed binding again; a difference gives the result `Skipped` for each step. Before the step of the record, the coordinator reads the record again and needs its sealed identity and the sealed commit of its `HEAD`. In a plan with two targets, that step is dispatched only when the first has the result of a complete transfer. A step that fails a condition is `Skipped`, and the result of the operation names the record that stayed: the result of the target of the record has `worktree_directory_not_moved`, `worktree_record_changed`, or the error of a Trash transfer that failed. The check of the directory refuses with `worktree_changed`, and with no trusted Git executable with `git_unavailable` (family `evidence`).
- The executor issues the Trash calls and no other call. It runs no Git command, and it does not open, copy, or change a file of the worktree or of the repository; the coordinator makes the checks of the rule.
- The journal record of the operation, with the sealed binding and the Trash item reference of each transfer, is the durable record of the removal. It records where the files of the work tree are; the Trash does not keep staged content that differs from the work tree, and the rule refuses a worktree with a commit that no branch has. The journal stays "not an undo mechanism": Svalnir does not put the items back.

### DeleteSelectedFiles

This manual-only class requires an immutable plan that identifies the exact selected entries and explicitly presents permanent deletion. It does not require personal files to be classified as regenerable, but it still enforces supported namespaces, applicable global/manual exclusions, identity checks, finite work/item/time limits, and durable recording. The executor uses the owning user's privileges; the helper provides no generic root deletion override.

A selected directory must be represented by a bounded, reviewed enumeration protocol. The selection does not authorize newly appearing entries, traversal outside the selected scope, or indiscriminate recursive deletion. Unsupported application-managed data may still require a dedicated lifecycle adapter. Neither an automatic incident nor a failed Trash operation can select this class.

A file target is one unit: one call removes it, and the executor reads no stop condition during that call. A directory target is one target of the plan and more than one unit of execution: each entry below it is one call. The executor reads the stop conditions (a stop fence, a pause, a changed policy revision or grant, an expired lease or deadline) before each directory below the target and at intervals between the other entries. After a stop it issues no further call. The entries that were removed stay removed, the directory of the target stays, and the result of the target is `UnknownOutcome` with the stop reason of the condition and with the counts of the removed entries and bytes. A stop before the first call of the target gives `Skipped`. The removal of a directory target is thus not atomic, and a stop inside it leaves a part of the tree.

### EvictRegenerableData

The rule defines the smallest supported candidate and executable unit. A folder candidate is not permission to run an unrestricted recursive deletion that discovers new children during execution.

Enumerate bounded units under the approved protocol; revalidate before each unit or specifically justified batch. Skip newly appearing or changed entries. If a rule requires an indivisible native lifecycle operation, the entire operation must fit its bounds before submission.

Record each removal, skipped item, or uncertain effect. Successful unlink removes a directory entry; storage reclamation can wait for open references. [Apple documents this behavior][unlink]. A removal has the attribution `possible` (Shared preconditions). Capacity measurements remain separate.

Immediately before the call of each step whose target a rule found, the coordinator reads the activity of the producer of that rule again, from evidence that this reading makes (for `xcode.inactive-derived-data`, the process inventory of [CLEANUP_RULES.md](CLEANUP_RULES.md) section 11; for a rule with an owner operation, the process inventory with the executable names of the rule, [CLEANUP_RULES.md](CLEANUP_RULES.md) section 9). Only evidence that the producer is inactive permits the call. An active producer skips the target with `producer_active` (family `eligibility`), and evidence that is not known skips it with `producer_activity_unknown` (family `evidence`); the result is `Skipped` with the stop reason `TARGET_SKIPPED`, the charge of the step is released, and no call is issued. Each later step has its own reading. The coordinator never stops a producer to make an eviction possible. The reading is of the process evidence; the lock of a build database is examined by the discovery and not again at this point. After the producer reading, the coordinator makes the use check of [CLEANUP_RULES.md](CLEANUP_RULES.md) section 6 for the target path, with the target path as the only scope. A process of the user that uses the target skips the target with `unit_in_use` (family `eligibility`), and an inventory that is not complete and has no use skips it with `unit_use_unknown` (family `evidence`), with the same result and release as a producer refusal. The check does not stop or signal the process that uses the target. After the use check, the coordinator makes the checks of the rule for the target, when the rule has them: for `project.dependency-directory`, the layout that the sealed plan binds, the markers, the protected children, and the build processes of the project ([CLEANUP_RULES.md](CLEANUP_RULES.md) section 12, "Check before a step"). That rule has no producer of the rule as a whole, so its producer reading permits the call and this check decides. A refusal has the same result and release as a producer refusal; a check with no evidence has the family `evidence`.

Stop before the next unit if the deadline, policy, activity evidence, namespace condition, lease, or budget is invalid. Earlier removals remain performed; the contract provides no transactional rollback. A unit that is a directory is removed entry by entry, with the stop rule of a directory target of `DeleteSelectedFiles`.

A step of the privileged helper has stricter units. An entry is one file, one symbolic link, or one empty directory, and it gets one call. The helper does not remove a directory entry by entry: a directory that is not empty is refused (`helper_directory_not_empty`). The helper removes an object only when the helper user or user 0 owns the object and each directory from the approved root to the object, and no other user can write to one of those directories. Each directory above the root also has such an owner, and another user can write to it only when it has the sticky bit. The helper skips an object with more than one link (`helper_target_hard_linked`). It skips a directory that is the home directory of the user of the step or a directory that contains it, by the native identifiers of the home directory of the account record of that user and of each directory above it, with symbolic links resolved (`helper_home_directory_protected`, family `eligibility`). When the helper cannot establish those identifiers, it skips each directory entry with the same code. It opens the root and then reads the mount flags of the root with `fstatfs` on the open root, where the filesystem executor of the agent compares the mount table before the open (Shared preconditions). The ownership rule and the order of the locality check are the rules of the helper code of this build, and each one is an open decision of the project owner ([INTERFACES.md](INTERFACES.md) section 4). No agent calls the helper, and its executor runs only in tests.

### RunOwnerOperation

A step of this class runs one command of a producer, for example a prune command of a package manager, on the scope of its owner-operation binding (section 3). [CLEANUP_RULES.md](CLEANUP_RULES.md) section 9 owns the declaration and the kinds. The producer, not Svalnir, selects the data that the command removes, so the step does not enumerate units, and the data that the command removes can be outside the set that the plan measured (section 5 and [CLEANUP_RULES.md](CLEANUP_RULES.md) section 7).

**Admission.** The plan builder is not trusted for the command. At admission, the coordinator makes the command again from the reviewed owner-operation declaration of the rule revision (`RuleRegistry::owner_operation`), with the scope root of the binding and the home directory of the coordinator process: the argument vector, the environment, the kind, the bound, the deadline of the command, the expected effect statement, the working directory, and the interpreter argument. The executable path must be the canonical form of an executable location of the declaration. The interpreter path and the interpreter argument must be one declared pair: the canonical form of an interpreter location and the one interpreter argument that the declaration gives for that location. A binding has an interpreter exactly when its executable is a script with a `#!` line. So a plan cannot give a declared interpreter an option such as `--eval` or `--require`. A difference, a rule with no declaration, or a home directory that the coordinator does not know refuses the plan with `owner_binding_mismatch` (family `evidence`). So a plan that a different process stored in the journal, for example with `/bin/rm` as its executable or with an extra environment entry, runs nothing. The deadline of the command must also fit in the time that the plan has before its expiry at admission; else the plan is refused with `owner_deadline_beyond_plan` (family `limits`). The coordinator then applies the catalog of protected file locations to the scope root (section 4).

**Before the start.** The coordinator makes the checks of an eviction step: the boundary checks, the intent, the dispatch consumption with the charge of the measured scope, the final check, then the producer activity of the rule and the use check of [CLEANUP_RULES.md](CLEANUP_RULES.md) section 6 with the scope root as the only scope. It then gives the step to the owner executor, which does the rest of the step on a worker thread of its own. The coordinator does not wait for the command: each later call of the coordinator reads the state of the worker, so observation, the controller, the status record, and the reload of the authority records continue while the command runs. The worker does these checks, in this sequence, and starts no command when one fails:

1. Compares the root record of the executing process with the scope (`approved_root_mismatch`), and the mount table with the scope root (`root_not_local`, `root_locality_unknown`), as the filesystem executor does.
2. Reads the scope root with `lstat`: it must be a directory, not a symbolic link, with the device, the inode, and the owner of the binding (`scope_root_changed`, family `evidence`).
3. Measures the scope again with the read-only scanner. A measurement that is not complete gives `scope_not_measured` (family `evidence`), and a scope that is larger than the charge of the binding, in allocated bytes or in items, gives `target_grew`.
4. Resolves the private responsibility functions of the system (owner decision D1 of 2026-11-22, below). A function that is not present gives `owner_disclaim_unavailable` (family `native`).
5. As the last check before the start, reads the executable, and the interpreter when the binding has one, with `lstat` and reads its content one time for its digest: each must be a regular file, not a symbolic link, with the device, the inode, the change time, the modification time, the owner, the mode bits, the size, and the digest of the binding (`owner_executable_changed`, family `evidence`). Its owner must be root or the principal, its mode must not permit a write by the group or by others, and each directory above it must have the same owner rule and mode rule (`owner_executable_not_trusted`, family `eligibility`). The worker reads the first 256 bytes of each file from the descriptor of its digest, before the check that the file did not change, so the `#!` line is a part of the bytes of the digest: a Mach-O file must have no interpreter in the binding, a script must name the bound interpreter with the bound interpreter argument, and the interpreter must be a Mach-O file (`owner_executable_changed`).
6. Reads the stop request again. The measurement of step 3 and the digest of step 5 end at once at a stop request, so a stop of the agent during the checks stays in its bound; such a step is `Skipped` with the stop reason of the request, and no command starts.

Each failed check gives the result `Skipped` with the stop reason `TARGET_SKIPPED`, and the charge is released.

**The start.** The worker starts the Mach-O file of the binding (the executable, or the interpreter of a script with the interpreter arguments and the script path before the arguments of the binding) with `posix_spawn`, by its absolute path, with no shell and no `PATH` lookup, with only the environment of the binding, the working directory of the binding, an empty standard input, the default action for each signal, no other inherited descriptor (`POSIX_SPAWN_CLOEXEC_DEFAULT`), a process group of its own, and `POSIX_SPAWN_START_SUSPENDED`. Owner decision D1 of 2026-11-22: the start attributes have the responsibility disclaim of the system (`responsibility_spawnattrs_setdisclaim`, a private function of `libquarantine`, which the worker resolves with `dlsym`), so the command is its own responsible process and gets no privacy (TCC) permission of Svalnir. When the function is absent or a call fails, the worker starts no command: no step runs without the disclaim. While the process is suspended, the worker reads the file-backed executable regions of the process with `proc_pidinfo` (`PROC_PIDREGIONPATHINFO`). The first one must have the device and the inode of the bound Mach-O file, whose change time must be unchanged, and each other one must be `/usr/lib/dyld`. A different region, or a reading that fails, stops the process with `SIGKILL` and gives `owner_executable_changed`; the suspended process ran no instruction of the command, so the result is `Skipped`. The coordinator then records the process ID, the start time, and the process group of the command in the journal, and Svalnir resumes the process with `SIGCONT` only after that record. A different process of the same user can send `SIGCONT` to the suspended process earlier; that is a residual risk ([THREAT_MODEL.md](THREAT_MODEL.md) T-09). On the host of this build (macOS 27.2.1), a process that `POSIX_SPAWN_START_SUSPENDED` starts has the state `SSTOP` and exactly two file-backed executable regions (its main executable and `/usr/lib/dyld`), and `SIGCONT` resumes it. A record that fails stops the suspended process and gives `Skipped` with `owner_process_not_recorded` (family `recording`). A start that the system refuses issues no command (`owner_operation_not_started`, family `native`, result `Skipped`).

**While the command runs.** The worker reads, at intervals of at most 100 ms, the stop request of the coordinator, and keeps a set of the descendants of the command, each one by its process ID and its start time: at each reading of the exit (at most each 10 ms) the children of the command and of each process of the set (`proc_listchildpids`) and each live process of the user whose responsible process is the command. The worker reads the children of the command only while it did not collect the exit of the command, and the children of a process of the set only while that process lives with its recorded start time. It adds no process that started before the command. So a process ID that the system gives again adds no unrelated process to the set. The system sets the responsible process of a process at its start, so each reading examines the responsibility only of the processes that the last listing of the host did not have; on a host with about 1,500 processes, one reading then uses about 0.2 ms of processor time, and a reading of each process used about 4 ms. The set keeps at most 4096 live descendants for one step: when it is full, the descendants that ended go first, and a live descendant that then finds no room makes the set truncated. The coordinator records each change of the set in the journal: the new descendants, and the descendants that went. A set that is truncated, or a change that the journal does not record, makes the process record of the step truncated (the journal writes that mark when it can), and the step cannot be `OperationCompleted`. The system gives that responsibility only while the command lives; after its exit, a process that it left is its own responsible process, so the set is the evidence after the exit. The coordinator reads, at least one time each second, only these conditions: a cancel request, the stop fence of the journal, the authority records (a pause, a disabled guard, a revoked or expired grant, and a changed policy revision, read with the authorization stage `execution`, at which neither the expiry of the plan nor the trigger evidence refuses the step), the stop of the agent, the lease of the step, and the deadline of the command. It does not read the standing of the trigger or the expiry of the plan: a command whose trigger clears or whose plan expires while it runs is not stopped for that reason. A manual step is not stopped by a pause, as at each other boundary (section 4). A stop condition or the deadline stops the command: `SIGTERM` to the process group, to each live descendant, and to each live process whose responsible process is the command, a wait of at most 2 seconds, a new reading of the group, and then `SIGKILL` to each process that is still there. The wait for the end of the command after `SIGKILL` has a bound: the wait of the stop for a command that runs, and 5 seconds for a command that is still suspended. Only a collected exit ends the wait: a `waitpid` call that fails is not a collection. At the bound, the executor gives the process to a thread that collects its exit when it comes, so that the process does not stay a zombie of the agent; the result of the step does not change. At the bound the worker waits no longer, so a process that does not end does not hold the worker and the coordinator; the step is `UnknownOutcome`, and the recovery (below) handles the process. A stop does not undo what the command removed before it. The result is `UnknownOutcome`: with the stop reason of the condition, or with the stop reason `FAILED` and `owner_operation_deadline` (family `outcome`) for the deadline. The operation is then `UnknownOutcome`, and its leases stay until a reconciliation or an acknowledgment (section 12). At the stop of the agent, the command is stopped in the same way, the result is recorded, and the agent then exits.

**The end.** When the command exits, the worker records its exit status (native result `exit_status`). The effect is `OperationCompleted`, with the attribution `possible`, only when all of these are true: the exit status is 0, the process group has no process, the readers of the standard output and the standard error read the end of their streams within 500 ms, no live process has the command as its responsible process (D1), no live descendant of the set is left, the set was never truncated, and the journal recorded each change of the set. Else the worker stops each process that is left, and the result is `UnknownOutcome`: with `owner_operation_children_remained` (family `outcome`) for a process that was left, with `owner_descendants_truncated` (family `outcome`) for a truncated set, and with `owner_descendants_not_recorded` (family `recording`) for a change that the journal did not record. A child that leaves the process group with `setsid` keeps the command as its responsible process while the command lives, so the worker adds it to the set at its next reading. A process that leaves the group and whose parent exits within one reading interval (10 ms) before the exit of the command is not seen; this is a residual risk ([THREAT_MODEL.md](THREAT_MODEL.md) T-09). An exit with a status other than 0, or an end by a signal, gives `UnknownOutcome` with `owner_operation_failed` (family `outcome`): the command can have removed a part of the data before it failed. After an exit, the worker measures the scope again with the scanner, and the step reports the measurement before the command and the measurement after it as a `scope_allocation` resource effect (section 9); after a stop, the worker makes no measurement after the command, so that a stop of the agent stays bounded. For an automatic step with the bound `within_scope`, a measurement after the command that is not complete, or that is larger than the measurement before the command, gives `UnknownOutcome` with `owner_operation_bound_not_verified` (family `outcome`) in place of `OperationCompleted`.

**The diagnostic tail.** The worker keeps at most 2 KiB of the end of the standard output and 2 KiB of the end of the standard error. It replaces each byte that is not UTF-8 and the home directory path, removes the user information of each URL (`scheme://user:secret@` becomes `scheme://***@`), and replaces the value after `_authToken=`, `token=`, and `Bearer `. It then replaces each control character, and cuts the tail at a line boundary and at a UTF-8 boundary. It writes no value of the environment. The tail goes to the log of the process, at the level `info` for a result that is not `OperationCompleted` and at the level `debug` for `OperationCompleted`; the journal does not keep it.

**Recovery.** A step of this class is consumed one time, as each other step: a repeated apply returns the existing operation, and a restart after a consumed dispatch with no result does not run the command again. The processes of a recorded command are, by their identities (the process ID with the start time): the command; each member of its process group, while the group is the group of the record (no other process has the process ID of the group with a different start time) and the member started after the command; and each recorded descendant. After the exit of the command, a member of the group counts only as an orphan of the command: its parent is the launch process, a member that counts, or a recorded descendant that lives. The system can give the group identity again to a process that then exits, and the members of that group (for example the jobs of a shell of the user) have a parent that lives outside the group, so they get no signal. The system does not give the responsibility of a command after its exit, so the recovery does not read it. The reconciliation of a restart stops each of these processes that lives: `SIGKILL` at once to a process that is still suspended, `SIGTERM` to each other one, a wait of at most 2 seconds, a new reading, and `SIGKILL` to each process that is left. The step then stays `UnknownOutcome` with its leases: no evidence settles the effect of a command. Before the coordinator accepts an acknowledgment of the operation (`svalnir operations acknowledge`), it reads the process records of the journal again: while one of these processes lives, the acknowledgment is refused with `owner_process_alive` (family `outcome`) and the leases stay. A truncated process record does not name each process of the command. After the exit of the command, a descendant that the record does not have has the launch process as its parent and is its own responsible process, so no reading of the host can find it. So a truncated record counts as a live process until the system started again after the start of the command (`kern.boottime`); a host that does not give its start time keeps the refusal. The reconciliation stops each recorded process that lives and keeps the refusal. To release the leases of such an operation, the user restarts the Mac and then acknowledges the operation.

## 8. Application intervention

An application plan freezes the verified application instance and members to which its selected backend applies. Descendants, similarly named executables, shared services, and process groups are not automatically included.

Hard protected identities include essential system processes and Svalnir's control plane. The initial process-control surface excludes other-user, root, and system targets; the rule "System executable" below has one planned limit for a manual stop.

The catalog of hard protections gives one fact for each application or job instance, and for the one process of a process target (section 3), which is evaluated as an instance with that one member: protected, not protected, or unknown. An instance is protected when one of its members agrees with one of these rules:

| Rule | A member is protected when |
| --- | --- |
| Owner | Its owner is not the principal of the evaluation, or is root |
| `launchd` | Its process ID is 1 |
| Control plane | It is the evaluating Svalnir process or one of its ancestors. An ancestor is identified by its process ID together with its start time |
| Session application | Its bundle identifier is one of `com.apple.finder`, `com.apple.dock`, `com.apple.loginwindow`, `com.apple.systemuiserver`, `com.apple.controlcenter`, `com.apple.notificationcenterui`, `com.apple.WindowManager`, `com.apple.Spotlight`, `com.apple.SecurityAgent`, and `com.apple.coreservices.uiagent`. The comparison ignores ASCII case |
| Svalnir component | Its bundle identifier is `dev.po4yka.svalnir` or starts with `dev.po4yka.svalnir.`, or its executable has the file name `svalnir`, `svalnir-agent`, `svalnir-privileged`, or `svalnir-gui`. The comparison ignores ASCII case |
| System executable | Its executable is below `/System/`, `/usr/`, `/bin/`, `/sbin/`, or `/Library/Apple/`, and not below `/usr/local/`. The comparison ignores ASCII case |

A rule can only add a protection. A name, a path, or a bundle identifier never selects a target. A bundle identifier protects also when the membership of the process is not verified.

Owner decision of 2026-11-30: the rule "System executable" gets one limit. The build has it (`LeftoverLimit` and `process_target_protection` of the catalog), and it is not validated on a host. It does not protect the one process of a process target when each of these conditions is true:

- The plan has the trigger `manual`. An automatic plan never has this limit, also when the memory guard prefers the processes of an idle coding-agent session ([POLICY_SPEC.md](POLICY_SPEC.md) section 10).
- The process is a leftover of a coding-agent session ([RESOURCE_MODEL.md](RESOURCE_MODEL.md) section 11): its session marker is present, it is `detached`, and either its session is known to be `closed` or no agent process generation of its agent kind is alive for the user. A detached process of a session that is open or not known is not a leftover.
- The plan seals those facts, which is a change of the plan schema (section 3), and the executor reads them again immediately before each signal, with the identity evidence of the process generation. A fact that is different or `unknown` gives no signal.
- Each other rule of the table gives "not protected": the owner is the principal and is not root, the process ID is not 1, the process is not the control plane, and it is not a session application or a Svalnir component.

The reason is that the coding agent, or a process that it started, started such a process: usually a program of the user that runs through an interpreter or a tool of the system, for example a script that `/usr/bin/python3` or `/bin/sh` runs. A process that the system starts for the user does not have the marker. A tool of the system that the agent started itself, for example `/usr/bin/caffeinate`, has the marker, and the limit applies to it also. The limit applies to a process target only, never to an application or job instance, and a membership snapshot gets no member through it.

This limit is a part of the definition of the rule "System executable". It is not an override: no caller, flag, configuration value, or policy removes a protection, and the statements of section 4 and of this section on hard protections stay as they are.

In this build, the plan seals the facts in the process target (`ProcessBinding::session`: the markers, the attribution `detached`, and the leftover condition), and the check of a plan refuses sealed facts that are not those of a leftover. The coordinator gives the limit to the catalog at admission and at dispatch only for a process target with such facts in a manual plan. Immediately before each signal, the executor makes a new session snapshot and attribution, and then checks the identity evidence as the last query before the call: a process whose markers, attribution, or leftover condition is different is `Skipped` with `session_changed` (family `eligibility`), and a process whose facts are not known, or that has no marker reading, is `Skipped` with `session_fact_unknown` (family `evidence`); neither gets a signal. A leftover that a live agent of its kind makes not a leftover, for example because the session opened again, is thus refused. One plan has at most 64 such targets, under one approval, which the check of a plan enforces. The coordinator runs the steps of the targets one after another and dispatches no step after the plan expired, so the builder refuses an execution deadline that does not end before the plan expires.

The application target of a plan is the membership snapshot that the policy candidate has: the same processes and the same membership identity. A candidate whose fact is protected or unknown gives no target, for a manual plan and for an automatic plan. The check of a plan and of a request envelope also rejects a member of another user; that check repeats the owner rule and does not replace the catalog, which needs the control plane of the evaluating process. The executor asks the catalog again for the members of the target at each later boundary. The catalog has application and job instances and the one process of a process target, and no file. The hard protection of a file candidate is a fact that its cleanup rule establishes ([CLEANUP_RULES.md](CLEANUP_RULES.md) section 6).

With no protected member, the fact is unknown when the instance has no member, a member has no executable evidence, an executable path is relative or has an empty, `.`, or `..` component, or the control plane is not known. An evaluation skips an instance of unknown protection. No profile, policy, or grant changes the catalog; a user protection in the configuration is a separate exclusion. Automatic foreground protection is evaluated at each automatic termination boundary. Manual requests enforce their own exact authorization and applicable global/manual protections; `memory_guard.allow_force_quit` neither grants nor independently prohibits manual force quit.

The normal sequence is:

1. Revalidate identity, owner, protection, trigger, grants, and limits.
2. Record and submit one graceful-exit request through the supported backend.
3. Start the configured grace deadline from that submission and observe asynchronously.
4. If the target exits, record the observation and do not escalate.
5. If it remains and the deadline expires, revalidate every force precondition.
6. Submit at most one admitted force step, then observe within the verification window.

In the `force_after_grace` strategy, a force step follows only a graceful step that was submitted and that left the target running: the state of the graceful step is `Incomplete`, `Partial`, or `Failed`, and its dispatch state is `submitted`. A graceful step that is `Completed`, `NoAction`, `UnknownOutcome`, not settled, or `Failed` with no submitted call permits no force step.

Reconnection, unrelated events, or repeated queries must not restart the grace period. A sleep of the host is the one event that starts it again: the time of a sleep gave the application no time to exit, so when the clock continuity changed after the dispatch of the graceful step, the grace period starts at the wake. The force step is thus never earlier than without the sleep. An immediate-force disposable-job policy skips the graceful step only when that consequence and target are separately authorized.

The record of the graceful request that permits a force step is the record of the same operation and of its graceful step. A record of a different operation, or of a different step, on the same target identity permits no force step. A graceful step whose effect is not known needs a reconciliation first: the force step is refused with `reconcile_before_force` and no dispatch is consumed for it.

An application may decline graceful termination or show a save dialog. Neither response authorizes bypassing the current foreground rule or force policy. If global pressure recovers, an application budget is no longer violated, or required evidence becomes unavailable before escalation, stop further automatic steps according to [POLICY_SPEC.md](POLICY_SPEC.md). An already issued graceful request may still complete.

AppKit's `forceTerminate()` may return before exit and can return false for an already-exited application. Observe exit independently. [Apple's API documentation][force-terminate] therefore supports separate submission, already-exited, and verified-exit outcomes.

For PID-based control, use positive individual PIDs and revalidate start/owner/executable evidence immediately before submission. The documented `kill` interface addresses PIDs and also has broad group forms that these contracts forbid. A preceding check does not produce an atomic signal-to-generation operation. [Source][kill]

Do not chase replacement generations or newly discovered helpers under the old operation. Verify the intended application instance and required members; retain partial or uncertain membership results rather than claiming the entire application tree stopped.

## 9. Outcomes and aggregation

Expose dispatch, target effect, aggregate completion, and resource observation separately.

A target record includes:

| Field | Meaning |
| --- | --- |
| `dispatch` | Not submitted, submitted, or submission uncertain |
| `effect` | Action-specific observed result |
| `evidence` | Native result and observation source/time, including unavailable evidence |
| `attribution` | Whether Svalnir's action is established, merely possible, or not applicable |
| `durability` | Durable, volatile, or persistence failed after an earlier durable boundary |
| `stop_reason` | Cancellation, pause, policy change, cleared trigger, deadline, missing authority, skipped target, failure, or normal completion |

A target record of an application can name one member. A record with no member is for the target as a whole.

The action-specific effects are `Trashed`, `Removed`, `ExitVerified`, `OperationCompleted`, `AlreadyAbsent`, `AlreadyExited`, `Skipped`, `Refused`, `StillRunning`, and `UnknownOutcome`. The serialized spelling of an effect is its name. `OperationCompleted` states that the command of a `RunOwnerOperation` step exited with status 0 and that no process of it is left (the conditions of section 7); it is a verified effect with the attribution `possible`, and it is not a statement about the data that the command removed. `attribution` is `established`, `possible`, or `not_applicable`. `stop_reason` is `COMPLETED`, `CANCELED`, `PAUSED`, `POLICY_CHANGED`, `TRIGGER_CLEARED`, `DEADLINE_EXPIRED`, `AUTHORITY_MISSING`, `TARGET_SKIPPED`, or `FAILED`.

`TARGET_SKIPPED` means that the fresh check before dispatch did not permit this target because of its evidence, its eligibility, or a limit. It is not an execution error. A record with `TARGET_SKIPPED` or `FAILED` has the error of section 10, and no other record has one.

The fields of a record agree with each other. `Trashed`, `Removed`, `ExitVerified`, `OperationCompleted`, `Refused`, and `StillRunning` need a `submitted` call. `Skipped` needs `not_submitted`. A verified effect has the attribution `established` or `possible`, and its evidence names the observation source: a verified effect with no observation is rejected. `AlreadyAbsent` and `AlreadyExited` have `not_applicable` before a call and `possible` after a submitted or possibly submitted call. `UnknownOutcome` has `possible`. `Skipped`, `Refused`, and `StillRunning` have `not_applicable`. `Refused` has the stop reason `FAILED`. A target in its final condition (a verified effect, `AlreadyAbsent`, or `AlreadyExited`) does not have the stop reason `FAILED` or `TARGET_SKIPPED`. A record that does not agree with these rules is rejected.

The native result of a record is `not_called`, `succeeded`, `errno` with the error number, `exit_status` with the exit status of the command of a `RunOwnerOperation` step, `refused`, `unavailable`, or `covered_by_application_request`. A record with `not_submitted` has `not_called`, and each other record has a different value. `covered_by_application_request` is for one member of an application target: no call was issued for that member, because the request to its application covers it. Such a record names its member and has the dispatch state `submitted`. The value states that no native call was issued to the member itself. The request to the application is the graceful request for the member also, so a force step can follow for a covered member that is still running. The value was added after the first form of the record. The record has no schema version of its own: a reader that does not know the value applies the rule for a field value that it does not recognize, and a record with one of the other values is read unchanged.

No effect names a directory target that was removed in part. Such a target has `UnknownOutcome`, the attribution `possible`, and the stop reason of the condition that stopped it (section 7); the entry and byte counts of the removed part are in the work totals of the operation, not in the target record. An effect of its own for a partial removal is not defined: it would be a new value of a serialized field, and a reader that does not know the value reads the record as an indeterminate effect.

`Removed` states that the name of the target is absent after a call of the executor. Its attribution is `possible` for each removal of the filesystem executor (section 7): the final condition is verified, and that the call removed the planned object is not established. `Removed` with `possible` is a verified effect for the aggregation below, so an operation of such targets can be `Completed`. The removed entry and byte counts of the work totals are the sizes that the executor measured for the planned objects immediately before each call; they are an estimate of what the calls removed, not a measurement. Neither the counts nor the attribution are reclaimed capacity: the observed capacity change is a separate before/after observation. `Trashed` has `established` when the backend gives the identity of the item in Trash, and `possible` otherwise.

A pre-dispatch already-absent/exited result is a no-op. After a crash, finding the target absent may establish current state without establishing who removed or stopped it. Preserve that attribution uncertainty.

Aggregate as follows:

- **Completed:** at least one step was submitted, all requested final target conditions are verified, and every submitted effect is settled. A mixture of verified actions and already-satisfied no-op targets is allowed; per-target attribution and counts remain explicit.
- **NoAction:** no external mutation was submitted and no execution error needs a failed result; targets were already absent, skipped, or canceled before dispatch.
- **Partial:** some effects were verified but other requested work was skipped, refused, or failed.
- **Incomplete:** work was submitted, no requested effect was verified, and a known intentional stop leaves the target condition unmet without an execution error; for example, an application remains running when cleared pressure prevents force escalation.
- **Failed:** no requested effect was verified and a known failure prevents completion.
- **UnknownOutcome:** at least one submitted or possibly submitted step has an indeterminate effect; retain all known per-target results.

A submitted graceful request that leaves an application running is not `NoAction`. An intentional stop with a known still-running target is `Incomplete`; a verified exit followed by incomplete work on another required member is `Partial`. All pre-dispatch already-satisfied targets produce `NoAction`. Cancellation after a verified removal produces partial completion with a cancellation reason, not a claim of zero effects. Unknown effects take precedence over aggregate completion; a settled error without verified effects takes precedence over `Incomplete` or `NoAction`.

These rules decide the cases that the list leaves open:

- When more than one step has a result for one target, or for one member of an application, the last result is the final condition of that target or member. A later record for the target as a whole replaces each earlier record of the target and of its members, and a later record for one member replaces the earlier record for the target as a whole. A force step that is not necessary because the target exited records `AlreadyExited` with no submission.
- A possibly submitted call counts as a submitted call.
- A record with the stop reason `FAILED` is the known failure of the `Failed` rule. A record with `TARGET_SKIPPED` is not: an operation whose targets were all skipped is `NoAction`.
- A record with a field value that the reader does not recognize (effect, dispatch state, attribution, durability, stop reason, or native result) is an indeterminate effect. It is never read as a known result.
- An operation has a minimum of one target record. An operation that stops before its first target records `Skipped` for each target.

Report resource effects as before/after observations with source, scope, time window, signed capacity delta, pressure state, and quality. The capacity delta is the later value minus the earlier value. It has a value only when the two observations have a value and the same scope; an unavailable observation gives no delta, not zero. A negative delta is valid. Concurrent workloads prevent treating an observed improvement as exact causal reclamation. A completed operation may yield no resource improvement.

A `RunOwnerOperation` step also reports a `scope_allocation` resource effect: the target, the measurement of the scope immediately before the command, the measurement after it, and the change of the private allocated bytes (the later value minus the earlier value). Each measurement has its allocated bytes, its private allocated bytes when the scanner gives them, its entries, whether it is complete, and its wall-clock time. The change has a value only when the two measurements are complete and have private allocated bytes; otherwise it has none, not zero. A negative change is a decrease of the scope. The change is a measurement of the scope only: other writers change it too, and it is not the available capacity of the volume.

## 10. Error and retry taxonomy

Errors describe the failed contract boundary, whether submission occurred, and how to proceed. They must not be reduced to a generic permission failure.

| Error family | Examples | Permitted next step |
| --- | --- | --- |
| Request | Malformed schema, conflicting duplicate ID, unsupported action/version | Correct request; do not mutate |
| Authority | Wrong principal, missing/revoked grant, policy revision mismatch | Resolve authority; prepare a current plan |
| Evidence | Stale sample, unsupported identity, changed target, ambiguous membership | Refresh or inspect; no stale-target retry |
| Eligibility | Protected target, active cache, unsupported layout | Skip; no broader fallback |
| Limits | Budget exhausted, deadline expired, queue full, lease unavailable | Respect cooldown/admission policy |
| Recording | Full database, sync failure, unavailable journal | Stop normal mutation; consider only the exact critical exception |
| Native | Refusal, access denied, unsupported backend, definite no-effect failure | Report; retry only after fresh admission if safe |
| Outcome | Lost reply, interrupted execution, unverifiable effect | Reconcile before any conflicting action |

The serialized family names are `request`, `authority`, `evidence`, `eligibility`, `limits`, `recording`, `native`, and `outcome`. The permitted next steps are, in the same sequence, `correct_request`, `resolve_authority`, `refresh_observation`, `skip_target`, `respect_limits`, `stop_mutation`, `report_and_readmit`, and `reconcile`. The next step of a family applies only when no call was submitted. After a submitted or possibly submitted call, the next step is `reconcile` in each family. A family that the reader does not recognize also needs `reconcile`. An error code has lower-case letters, digits, and `_`.

A native error is not universally proof of no effect. Map each backend's actual semantics; do not automatically retry `EINTR`, timeouts, or connection resets as if nothing happened.

Read-only observations may be retried with bounded backoff. A mutation retry needs either proof of no submission or a new plan after reconciliation, current eligibility, and remaining budget. The new plan cannot be used to evade a cooldown or consume the same approved target indefinitely.

## 11. Deduplication, cancellation, and revocation

### Deduplication and replay

Deduplicate by principal, operation/step identity, and executor context. The same identifier with different action content is an invalid request, not an update. For a helper step, the validity window of the request is a part of its content: a repeat with a new validity window is refused as a conflicting duplicate ([INTERFACES.md](INTERFACES.md) section 12).

Record durable dispatch consumption before normal external submission. Duplicate apply/dispatch messages return status and must not create a second native call. Keep consumption records for at least the request's full validity window; after retention expires, reject an old request rather than treating it as new.

A request of the request queue of the journal names its plan and has no plan content, and the queue can deliver it again after a restart of the coordinator. For such a request, after the approval binds the stored plan, the coordinator reads the consumption of the plan from the journal. When the journal has an operation of the plan for the same principal and the same plan digest, that operation is the answer, before each check that changes with time (the expiry, a revision, a grant, a lease). Thus a plan that an earlier lifetime admitted is not answered as rejected. An operation of a different principal or of a different digest refuses the request with `plan_conflict` (family `request`). When the consumption cannot be read, the request is refused with `admission_not_recorded`.

Agent and helper maintain their own consumption state. The helper associates a delegated step with its authenticated principal, the login session of its caller, and its parent operation. A request for that step from another login session of the same user is refused, and it gets no state of the step ([INTERFACES.md](INTERFACES.md) section 10). A missing helper reply causes a status query and reconciliation, not a second deletion or signal. When the helper starts again, a delegated step that its earlier lifetime consumed and did not settle has an unknown outcome: the call was possibly submitted, and no executor has the step now. The helper records that state for the step, and its storage layer writes the changed record back. The step stays consumed, so the same request gets the recorded state and no second acceptance. The agent thus expects `unknown_outcome` from a status query after a restart of the helper, and it reconciles the step before it reports a result. A step of an earlier login session cannot be queried: after a restart of the host or a logout, the caller has a new login session, and the helper refuses the status query with `helper_login_session_mismatch`. For the agent, such a step stays `UnknownOutcome` and keeps its leases (section 12), and only an acknowledgment of its operation (`svalnir operations acknowledge`) releases them.

The helper accepts a delegated step only when its privilege grant applies until the expiry of the request. The executor can submit a call until that expiry, so a grant that expires earlier would permit a call after its own end. The helper adds the time that remains of the request to the wall-clock time of its check and refuses the request when the result is after the expiry of the grant. This check covers the expiry of a grant only. A grant that is revoked after the helper accepted a step is not covered by it: the revocation rule of this section applies at the next dispatch boundary of the helper.

### Cancellation

Cancellation is an operation-scoped request to inhibit future dispatch. The acknowledgement must distinguish:

- A stop request accepted for current-instance processing.
- A persistent stop fence that survives restart.
- A settled result with no step still executing.

A settled canceled result does not imply no earlier effects. A client timeout or disconnect is not cancellation.

Once the executor observes a stop fence, it must not dispatch the next unit or force escalation. An OS call already issued cannot be recalled. Native work may complete after a cancellation request; record its actual outcome.

### Pause, revision changes, and revocation

Pause or revocation invalidates affected future dispatch at the next boundary, including a force step after a graceful wait. Re-enabling a policy does not revive an old consumed step or bypass a new evaluation.

A durable-success acknowledgement requires persistent state first. If persistence fails, inhibit current-instance dispatch and return an explicit non-durable/degraded status. After restart, older durable settings may return; do not claim otherwise.

## 12. Durability, the critical exception, and recovery

### Normal path

Journal records cover principal, authority generations, target evidence, budget reservation/consumption, lease context, dispatch state, native response, and observed outcome. Do not store unnecessary file contents, process arguments, environments, or credentials.

The user executor and privileged helper each persist their own authoritative action records. The agent cannot treat its journal as proof that the helper recorded an intent. If either required recording boundary fails, do not issue the associated external operation. The helper then records the step as `NoAction` with the error `helper_record_not_durable`; the step stays consumed. A result that the helper cannot make durable after the effect is reported with the durability `persistence_failed` and the error `helper_result_not_durable`, and a restart of the helper restores that step as `UnknownOutcome`. The helper of this build has no durable record store ([INTERFACES.md](INTERFACES.md) section 4), so its record is never durable and it issues no call.

SQLite WAL with `synchronous=FULL` is the architectural baseline; the actual build, VFS, sync options, and storage-error behavior require validation. WAL with `NORMAL` can lose committed transactions after power failure. [SQLite's WAL documentation][sqlite-wal] describes that distinction.

A database transaction cannot atomically include an external unlink or signal. The journal is evidence for recovery, not an undo log for operating-system effects.

The journal interface has this contract. A call of the durable journal returns success only after its record is durable. The bounded record of the critical-memory exception returns success with the durability `volatile`. The consumption of a plan and its operation are one transaction. A plan is consumed one time for its plan identity; a repeated apply of the same principal returns the operation or the recorded rejection of the first apply, and an apply of a different principal is a conflict. The consumption of a dispatch tells the caller whether this call consumed the step; only that caller submits the external call. The same transaction reads the stop fence of the operation, and a fenced operation consumes no dispatch. The result of a consumption states the durability of its record, and the dispatch check uses that value. The recording mode of a step is `durable` or `volatile_critical_exception`. A step with a `volatile` record is dispatched only when its mode is `volatile_critical_exception`, its action class is an application class, and its original trigger is `global_critical_memory`.

### Explicit critical-memory exception

`allow_volatile_journal_on_critical` is the only planned exception. Admission requires all of the following:

- The option and applicable action/escalation grant were enabled before the incident.
- Fresh sustained global critical-memory pressure satisfies the policy.
- The target remains otherwise eligible and within its budget.
- Durable recording is unavailable because the storage of the journal failed, and bounded volatile recording is available.
- Any participating helper independently permits the same exception within its own ceiling.

A locked journal is not a storage failure. When a different process holds the lock of the journal for longer than the bounded wait of a write, the write records nothing and the admission is refused with `admission_not_recorded`. No volatile record is made, and the controller evaluates again at its next evaluation with no pacing wait. The same applies to each write of the agent before or during an admission: the controller record before an automatic plan, and the read of the usage of an incident that the coordinator does not know yet. A locked journal does not mark the journal as unavailable, and the refusal does not count in the sequence of refusals that doubles the pacing wait of the incident. Only a failure of the storage, for example a full volume, a failed synchronization, or a damaged file, permits the exception.

The exception never applies to any filesystem mutation, manual process control, or an operation admitted solely through an application-budget violation. A budget-triggered operation cannot relabel itself critical during execution. Settle the old operation before admitting a fresh critical-trigger plan under the same memory incident; preserve its consumed charge and charge a newly dispatched intervention another slot. Current grants, cooldowns, and the remaining incident allowance still apply.

Record intent, dispatch consumption, and budget consumption together in bounded volatile state before submission. Duplicates remain consumed within that executor epoch; earlier-epoch requests cannot be replayed.

Mark all resulting history as volatile/degraded, and persist it later when possible. If a restart cannot establish that prior incident and budget state were preserved, treat the affected budget as exhausted until fresh observations establish sustained recovery and a new incident, or the user explicitly rearms it. Restart must not replenish an unknown budget during continuing pressure.

The journal keeps one usage record for each budget generation of an incident: the number of operations with a consumed application step, where a graceful step and its force step use one slot, and the sum of the work charges of the consumed filesystem steps. An automatic plan binds the incident and its budget generation, and the operation records them at admission. The consumption of a dispatch changes the usage record of that generation in the same transaction, so the record and the consumed steps agree; a consumption whose generation is not known fails closed and records nothing. A restart reads the usage record of the current generation to know the usage that counts against the allowance: after a rearm, the usage of an earlier generation does not count against the new generation, and it stays recorded in its own record. With no rearm, the current generation is the generation of the earlier usage, so a restart does not replenish the allowance. The retention can remove the settled operations of an open incident; it keeps each usage record of each incident that the controller names as open. It removes all usage records of an incident that is not open when the latest operation of the incident was admitted before the retention cutoff. The budget of an open incident thus does not depend on the retention cutoff, the start time of the incident, or the wall clock.

### Recovery matrix

| Last trustworthy state | Recovery behavior |
| --- | --- |
| Prepared/admitted, no consumed dispatch | Invalidate stale execution; release only provably unused reservations |
| Durable intent, no consumed dispatch | Inspect consistency; no automatic assumption that execution is still desired |
| Dispatch consumed, no conclusive outcome | Mark unknown; inspect current identity and effects |
| Verified result, result commit failed | Recover available executor evidence; retain uncertainty if evidence was lost |
| Helper reply lost | Query the helper's operation state; do not resubmit the effect |
| Volatile history possibly lost | Reject old-epoch execution and preserve the conservative budget rule |

Reconciliation is observational. A same-path replacement or reused PID is a different target. Never delete or terminate it merely to complete an old operation. Preserve unknown attribution and incomplete history when available evidence cannot settle them.

An operation that stays `UnknownOutcome` after the reconciliation of a restart holds the leases of its targets (section 5): the coordinator restores them from the stored plan, so a conflicting plan is refused or waits as for a live lease. The coordinator reconciles such an operation again at a bounded interval, from fresh evidence and with no executor call. A reconciliation that settles the operation releases the leases. For a target that no evidence can settle, the user acknowledges the operation (`svalnir operations acknowledge`). The acknowledgment is accepted only for an `UnknownOutcome` operation; it is a durable record with its time and its principal, it releases the leases, and it does not change the recorded result: the history shows `UnknownOutcome` with the acknowledgment. A repeated acknowledgment returns the first one and changes nothing. A restart does not restore the leases of an acknowledged operation, and a reconciliation does not read it again: an acknowledged operation does not count against the bound of the operations that one reconciliation reads. An `UnknownOutcome` operation of the current executor lifetime keeps its leases in the same way, and an acknowledgment releases them.

A step of an earlier lifetime whose dispatch was consumed and for which the reconciliation records no result holds the leases of its operation in the same way, whatever the state of the operation: for example a record of a form that this build does not recognize, or a result that the state machine refuses also as `UnknownOutcome`. The call was possibly issued. Only a reconciliation that settles the operation releases these leases, because an acknowledgment is accepted only for an `UnknownOutcome` operation.

One reconciliation attempt of a step has one of three results:

| Result | Meaning | Reconciliation of the step |
| --- | --- | --- |
| Recorded | The journal has what the evidence establishes, which can be `UnknownOutcome` | Complete |
| Not recorded | A write of the journal failed, and the record is as it was | Pending: a later attempt reads the step again |
| Not settled, inspected | The result check or the state machine refused the result that the evidence gave. A step whose dispatch was consumed is recorded as `UnknownOutcome`; a step that issued no call keeps its record | Complete: a later write cannot change a record that the state machine refuses |

## 13. Required acceptance scenarios

| Scenario | Required result |
| --- | --- |
| Two clients apply the same plan concurrently | One operation; one dispatch per consumed step |
| Duplicate ID carries different targets | Rejected without mutation |
| Policy/grant changes after intent but before native call | No new submission; accurate unused-reservation handling |
| Pause arrives during graceful wait | No later force dispatch once the pause is observed |
| File entry, parent, owner, or mount changes | Affected step rejected or stopped under the adapter protocol |
| Recursive candidate gains new entries | New entries remain outside the admitted operation |
| Trash is unsupported or fails | No silent permanent deletion |
| Unlink succeeds but capacity is unchanged | Removal recorded; zero/unknown improvement reported separately |
| Target exits before submission or PID is reused | Already-exited/no-op or identity rejection; no replacement target |
| AppKit returns before exit | Submission recorded; completion waits for observation |
| Target becomes foreground or trigger clears before force | Reevaluate and stop escalation where policy requires |
| Graceful request was submitted, target remains alive, and pause stops force | Settled `Incomplete` with known still-running state and pause reason; no false failure or zero-dispatch claim |
| Native call or helper reply times out | No blind mutation retry; reconcile |
| Journal fails before consumption | No normal mutation; only the exact critical exception may be admitted |
| Crash follows consumed dispatch | Unknown outcome handled without replay |
| Repeated restart loses volatile counts | No silent budget reset during continuing pressure |
| Client or subscriber is slow | Bounded delivery; observation and cancellation remain responsive |
| Shared-domain broker disappears | Block future conflicting steps; reconcile outstanding work |

Use disposable filesystem fixtures and child applications, injected clocks and pressure observations, and isolated privileged environments. Runtime validation must establish actual backend semantics, including remaining identity race windows. No test requires destructive operation against the developer's real caches or unrelated applications.

## References

- [Apple: unlink semantics][unlink]
- [Apple: process signaling][kill]
- [Apple: application force termination][force-terminate]
- [SQLite: write-ahead logging and durability][sqlite-wal]

[unlink]: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/unlink.2.html
[kill]: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/kill.2.html
[force-terminate]: https://developer.apple.com/documentation/appkit/nsrunningapplication/forceterminate()
[sqlite-wal]: https://www.sqlite.org/wal.html
